"""OBSIDIAN NEXUS API (NEXUS CORE)."""
from __future__ import annotations

import asyncio
import logging
import secrets
import threading
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy import select, text
from sqlalchemy.exc import DataError, IntegrityError
from sqlalchemy.exc import TimeoutError as PoolTimeout
from sqlalchemy.orm.exc import StaleDataError

import onx.registry  # noqa: F401  (job handlers)
from onx import __version__
from onx.api import admin, auth, detection, intel, operations, platform, soc, tenants
from onx.api.deps import resolve_token
from onx.config import get_settings
from onx.core import audit
from onx.core.events import hub
from onx.core.observability import configure_logging, metrics, request_id
from onx.core.ratelimit import limiter
from onx.core.rbac import permissions_for
from onx.core.security import hash_password
from onx.core.tenancy import PLATFORM_TENANT, session_for
from onx.db import SessionLocal, migrate
from onx.models import User

log = logging.getLogger("onx")
access = logging.getLogger("onx.access")
configure_logging(get_settings().log_format, get_settings().log_level)


def bootstrap() -> None:
    migrate()
    s = get_settings()
    with session_for(PLATFORM_TENANT) as db:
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
        if s.load_demo_data:
            from onx.demo.seed import seed
            seed(db)
    with SessionLocal() as db:  # every organisation's interrupted missions
        from onx.agents.orchestrator import recover_interrupted
        n = recover_interrupted(db)
        if n:
            log.info("recovered %s interrupted mission tasks", n)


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


_docs = get_settings().env != "production" or get_settings().api_docs
app = FastAPI(title="OBSIDIAN NEXUS API", version=__version__, lifespan=lifespan,
              description="Unified Cyber Intelligence and Autonomous Security Operations",
              # interactive API documentation: on outside production, opt-in there (ONX_API_DOCS=true)
              docs_url="/api/docs" if _docs else None, openapi_url="/api/openapi.json" if _docs else None, redoc_url=None)
app.add_middleware(CORSMiddleware, allow_origins=get_settings().cors_origins, allow_credentials=False,
                   allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"], allow_headers=["Authorization", "Content-Type"])


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    started = time.perf_counter()
    rid = request_id(request.headers.get("x-request-id"))
    ip = request.client.host if request.client else "?"
    if "%00" in request.url.query or "\x00" in request.url.path:
        response = JSONResponse({"detail": "NUL characters are not accepted"}, status_code=400)
    elif request.url.path.startswith("/api/") and not limiter.hit(f"api:{ip}", get_settings().rate_limit_per_minute):
        response = JSONResponse({"detail": "rate limit exceeded"}, status_code=429, headers={"Retry-After": "60"})
    else:
        try:
            response = await _admitted(request, call_next)
        except Exception:
            _observe(request, rid, ip, 500, started)
            raise
    _observe(request, rid, ip, response.status_code, started)
    response.headers["X-Request-ID"] = rid
    response.headers.update({"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
                             "Cache-Control": "no-store", "Permissions-Policy": "geolocation=(), camera=(), microphone=()"})
    if request.url.path.startswith("/api/") and not request.url.path.startswith("/api/docs"):
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    return response


_UNMETERED = {"/api/health", "/api/ready", "/api/metrics"}
_admission: asyncio.Semaphore | None = None


async def _admitted(request: Request, call_next):
    """Admission control. Each request holds a database connection from its first query to its end, and its synchronous
    parts need a thread from a pool of 40. With more requests in flight than connections, threads block waiting for a
    connection while the requests holding connections wait for a thread: throughput collapses and even health checks
    stall. Requests beyond the limit wait here, on the event loop without a thread, then get 503 if the wait is too long."""
    global _admission
    if not request.url.path.startswith("/api/") or request.url.path in _UNMETERED:
        return await call_next(request)
    s = get_settings()
    if _admission is None:
        _admission = asyncio.Semaphore(s.max_concurrent_requests)
    try:
        await asyncio.wait_for(_admission.acquire(), timeout=s.request_queue_seconds)
    except TimeoutError:
        metrics.rejected()
        return JSONResponse({"detail": "service busy, retry shortly"}, status_code=503, headers={"Retry-After": "5"})
    try:
        return await call_next(request)
    finally:
        _admission.release()


def _observe(request: Request, rid: str, ip: str, status: int, started: float) -> None:
    seconds = time.perf_counter() - started
    route = request.scope.get("route")
    template = getattr(route, "path", None) or "unmatched"  # templates, never raw paths: bounded label values
    if template.startswith("/") and not template.startswith("/api/"):
        template = "/api" + template  # routers are included under /api; the matched route carries its own path
    if template != "/api/metrics":
        metrics.observe(request.method, template, status, seconds)
    # one line per request; the query string is left out (it can carry search terms or OIDC codes)
    access.info("request", extra={"fields": {"request_id": rid, "client": ip, "method": request.method,
                                             "path": request.url.path, "route": template, "status": status,
                                             "duration_ms": round(seconds * 1000, 1)}})


@app.exception_handler(PoolTimeout)
async def overloaded_handler(request: Request, exc: PoolTimeout):
    log.warning("database connection pool exhausted on %s %s", request.method, request.url.path)
    return JSONResponse({"detail": "service busy, retry shortly"}, status_code=503, headers={"Retry-After": "5"})


# Client mistakes the request models did not catch must not surface as 500 (found by an authenticated ZAP scan).
# The database refused the statement, so nothing was written; the session is closed when the request ends.
@app.exception_handler(IntegrityError)
async def integrity_handler(request: Request, exc: IntegrityError):
    return JSONResponse({"detail": "the request refers to a record that does not exist, or conflicts with an existing one"},
                        status_code=409)


@app.exception_handler(DataError)
async def data_handler(request: Request, exc: DataError):
    return JSONResponse({"detail": "a value is too long or not valid for its field"}, status_code=422)


@app.exception_handler(StaleDataError)
async def stale_handler(request: Request, exc: StaleDataError):
    return JSONResponse({"detail": "the record was changed or deleted by another request; reload it"}, status_code=409)


@app.exception_handler(ValueError)
async def value_handler(request: Request, exc: ValueError):
    if "NUL (0x00)" in str(exc):  # PostgreSQL text cannot hold NUL characters
        return JSONResponse({"detail": "NUL characters are not accepted"}, status_code=422)
    raise exc


@app.exception_handler(RequestValidationError)
async def validation_handler(request: Request, exc: RequestValidationError):
    return JSONResponse({"detail": "validation error", "errors": [{"loc": e["loc"], "msg": e["msg"]} for e in exc.errors()]}, status_code=422)


for r in [auth.router, admin.router, intel.router, soc.router, detection.router, operations.router, platform.router, tenants.router]:
    app.include_router(r, prefix="/api")


@app.get("/api/health")
async def health():
    """Liveness: the process answers."""
    return {"status": "ok", "service": "obsidian-nexus", "version": __version__}


@app.get("/api/ready")
def ready():
    """Readiness: the database (and Redis, when configured) answer. No details in the body: it is unauthenticated."""
    checks = {}
    try:
        with SessionLocal() as db:
            db.execute(text("SELECT 1"))
        checks["database"] = "ok"
    except Exception:
        log.exception("readiness: database check failed")
        checks["database"] = "failed"
    if get_settings().redis_url:
        try:
            from onx.core import redisconn
            redisconn.client(socket_timeout=2, socket_connect_timeout=2).ping()
            checks["redis"] = "ok"
        except Exception:
            log.exception("readiness: redis check failed")
            checks["redis"] = "failed"
    ok = all(v == "ok" for v in checks.values())
    return JSONResponse({"status": "ok" if ok else "unavailable", "checks": checks}, status_code=200 if ok else 503)


@app.get("/api/metrics", include_in_schema=False)
def prometheus_metrics(request: Request):
    """Prometheus text format. Disabled (404) unless ONX_METRICS_TOKEN is set; the scraper sends it as a bearer token."""
    token = get_settings().metrics_token
    if not token:
        return JSONResponse({"detail": "Not Found"}, status_code=404)
    given = request.headers.get("authorization", "")
    if not secrets.compare_digest(given.encode(), f"Bearer {token}".encode()):
        return JSONResponse({"detail": "invalid metrics token"}, status_code=401, headers={"WWW-Authenticate": "Bearer"})
    try:
        with SessionLocal() as db:
            body = metrics.render(db)
    except Exception:  # the database is down: still answer, so the outage is an alert and not a missing scrape
        log.exception("metrics: database unavailable")
        body = metrics.render(None) + 'onx_dependency_up{name="database"} 0\n'
    return PlainTextResponse(body, media_type="text/plain; version=0.0.4")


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
    q = hub.subscribe(perms, user.tenant_id)  # only this organisation's messages, on topics these permissions allow
    metrics.ws(1)
    await ws.send_json({"topic": "system", "data": {"connected": True, "user": user.username}})
    try:
        while True:
            data = await q.get()
            await ws.send_text(data)
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        metrics.ws(-1)
        hub.unsubscribe(q)
