"""OBSIDIAN NEXUS API (NEXUS CORE)."""
from __future__ import annotations

import asyncio
import logging
import secrets
import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import select

import onx.registry  # noqa: F401  (job handlers)
from onx import __version__
from onx.api import admin, auth, detection, intel, operations, platform, soc
from onx.api.deps import resolve_token
from onx.config import get_settings
from onx.core import audit
from onx.core.events import hub
from onx.core.ratelimit import limiter
from onx.core.rbac import permissions_for
from onx.core.security import hash_password
from onx.db import SessionLocal, migrate
from onx.models import User

log = logging.getLogger("onx")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")


def bootstrap() -> None:
    migrate()
    s = get_settings()
    with SessionLocal() as db:
        if db.execute(select(User).limit(1)).first() is None:
            pwd = s.bootstrap_admin_password or secrets.token_urlsafe(18)
            db.add(User(username="admin", email="admin@onx.local", full_name="Platform administrator", role="admin",
                        password_hash=hash_password(pwd), must_change_password=True))
            db.commit()
            audit.record(db, "system", "bootstrap.admin_created", "user:admin", actor_type="system")
            if not s.bootstrap_admin_password:
                log.warning("Initial admin password (shown once, change it at first login): %s", pwd)
        from onx.demo.library import install
        install(db)
        from onx.agents.orchestrator import recover_interrupted
        n = recover_interrupted(db)
        if n:
            log.info("recovered %s interrupted mission tasks", n)
        if s.load_demo_data:
            from onx.demo.seed import seed
            seed(db)


def _scheduler(stop: threading.Event) -> None:
    from onx.core.jobs import HANDLERS
    while not stop.wait(30):
        try:
            HANDLERS["maintenance"]({})
        except Exception:
            log.exception("maintenance cycle failed")


@asynccontextmanager
async def lifespan(app: FastAPI):
    hub.bind_loop(asyncio.get_running_loop())
    bootstrap()
    hub.start_relay()  # events published by workers (through Redis) reach this process's WebSocket clients
    stop = threading.Event()
    if get_settings().env != "test":
        threading.Thread(target=_scheduler, args=(stop,), daemon=True, name="onx-scheduler").start()
    yield
    stop.set()
    hub.stop_relay()


app = FastAPI(title="OBSIDIAN NEXUS API", version=__version__, lifespan=lifespan,
              description="Unified Cyber Intelligence and Autonomous Security Operations", docs_url="/api/docs", openapi_url="/api/openapi.json")
app.add_middleware(CORSMiddleware, allow_origins=get_settings().cors_origins, allow_credentials=False,
                   allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"], allow_headers=["Authorization", "Content-Type"])


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    ip = request.client.host if request.client else "?"
    if request.url.path.startswith("/api/") and not limiter.hit(f"api:{ip}", get_settings().rate_limit_per_minute):
        return JSONResponse({"detail": "rate limit exceeded"}, status_code=429, headers={"Retry-After": "60"})
    response = await call_next(request)
    response.headers.update({"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
                             "Cache-Control": "no-store", "Permissions-Policy": "geolocation=(), camera=(), microphone=()"})
    if request.url.path.startswith("/api/") and not request.url.path.startswith("/api/docs"):
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    return response


@app.exception_handler(RequestValidationError)
async def validation_handler(request: Request, exc: RequestValidationError):
    return JSONResponse({"detail": "validation error", "errors": [{"loc": e["loc"], "msg": e["msg"]} for e in exc.errors()]}, status_code=422)


for r in [auth.router, admin.router, intel.router, soc.router, detection.router, operations.router, platform.router]:
    app.include_router(r, prefix="/api")


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "obsidian-nexus", "version": __version__}


@app.websocket("/api/ws")
async def websocket(ws: WebSocket):
    """Live event stream. Authenticate with the first message: {"token": "<access token>"}."""
    await ws.accept()
    try:
        msg = await asyncio.wait_for(ws.receive_json(), timeout=10)
        with SessionLocal() as db:
            user, _ = resolve_token(db, str(msg.get("token", "")))
            perms = permissions_for(user.role, user.extra_permissions)
    except Exception:
        await ws.close(code=4401)
        return
    if user.must_change_password:
        await ws.close(code=4403, reason="password change required")
        return
    q = hub.subscribe(perms)  # only topics these permissions allow
    await ws.send_json({"topic": "system", "data": {"connected": True, "user": user.username}})
    try:
        while True:
            data = await q.get()
            await ws.send_text(data)
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        hub.unsubscribe(q)
