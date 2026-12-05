"""Users, audit, settings, approvals, system status."""
from __future__ import annotations

import shutil

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from onx.api.common import get_or_404, to_dict
from onx.api.deps import Principal, require
from onx.config import get_settings
from onx.core import audit, oidc
from onx.core.approvals import decide
from onx.core.control import get_setting, kill_switch_engaged, put_setting, set_kill_switch
from onx.core.events import hub
from onx.core.rbac import ALL_PERMISSIONS, ROLES
from onx.core.security import hash_password, password_policy_errors
from onx.db import get_db
from onx.models import Approval, AuditLog, TaskJob, User, UserSession

router = APIRouter(tags=["administration"])


class UserIn(BaseModel):
    username: str = Field(pattern=r"^[a-zA-Z0-9._-]{3,64}$")
    email: EmailStr
    full_name: str = ""
    role: str = "analyst"
    password: str = Field(min_length=12, max_length=256)
    extra_permissions: list[str] = []


class UserPatch(BaseModel):
    full_name: str | None = None
    role: str | None = None
    is_active: bool | None = None
    extra_permissions: list[str] | None = None
    reset_password: str | None = None


def _user_out(u: User) -> dict:
    return {**to_dict(u, {"password_hash", "mfa_secret"})}


@router.get("/users")
def list_users(p: Principal = Depends(require("users:read")), db: Session = Depends(get_db)):
    return [_user_out(u) for u in db.execute(select(User).order_by(User.id)).scalars()]


@router.get("/users/roles")
def roles(p: Principal = Depends(require("users:read"))):
    return {"roles": {r: sorted(perms) for r, perms in ROLES.items()}, "permissions": sorted(ALL_PERMISSIONS)}


@router.post("/users", status_code=201)
def create_user(body: UserIn, p: Principal = Depends(require("users:admin")), db: Session = Depends(get_db)):
    if body.role not in ROLES:
        raise HTTPException(422, "unknown role")
    errs = password_policy_errors(body.password)
    if errs:
        raise HTTPException(422, "password policy: " + "; ".join(errs))
    # unique across organisations: sign-in does not ask for the organisation
    if db.execute(select(User.id).where((User.username == body.username) | (User.email == body.email)),
                  execution_options={"all_tenants": True}).first():
        raise HTTPException(409, "username or email already in use")
    u = User(username=body.username, email=body.email, full_name=body.full_name, role=body.role, password_hash=hash_password(body.password),
             extra_permissions=[x for x in body.extra_permissions if x in ALL_PERMISSIONS], must_change_password=True)
    db.add(u)
    db.commit()
    audit.record(db, p.name, "user.created", f"user:{u.id}", details={"username": u.username, "role": u.role}, ip=p.ip)
    return _user_out(u)


@router.patch("/users/{uid}")
def update_user(uid: int, body: UserPatch, p: Principal = Depends(require("users:admin")), db: Session = Depends(get_db)):
    u = get_or_404(db, User, uid)
    changes = body.model_dump(exclude_none=True)
    if "role" in changes and changes["role"] not in ROLES:
        raise HTTPException(422, "unknown role")
    if u.id == p.user.id and (changes.get("role", u.role) != u.role or changes.get("is_active") is False):
        raise HTTPException(400, "you cannot change your own role or disable yourself")
    if u.auth_source != "local" and ("reset_password" in changes or changes.get("role", u.role) != u.role):
        raise HTTPException(409, "this account signs in through the identity provider, which sets its role; it has no local password")
    if "reset_password" in changes:
        errs = password_policy_errors(changes["reset_password"])
        if errs:
            raise HTTPException(422, "password policy: " + "; ".join(errs))
        u.password_hash, u.must_change_password = hash_password(changes.pop("reset_password")), True
    for k in ["full_name", "role", "is_active"]:
        if k in changes:
            setattr(u, k, changes[k])
    if "extra_permissions" in changes:
        u.extra_permissions = [x for x in changes["extra_permissions"] if x in ALL_PERMISSIONS]
    if changes.get("is_active") is False or "role" in changes:
        for s in db.execute(select(UserSession).where(UserSession.user_id == u.id)).scalars():
            s.revoked = True
    db.commit()
    audit.record(db, p.name, "user.updated", f"user:{u.id}", details={k: v for k, v in changes.items() if k != "reset_password"}, ip=p.ip)
    return _user_out(u)


@router.get("/audit")
def audit_list(p: Principal = Depends(require("audit:read")), db: Session = Depends(get_db), actor: str | None = None,
               action: str | None = None, outcome: str | None = None, limit: int = Query(200, le=2000), offset: int = 0):
    stmt = select(AuditLog)
    if actor:
        stmt = stmt.where(AuditLog.actor.ilike(f"%{actor}%"))
    if action:
        stmt = stmt.where(AuditLog.action.ilike(f"%{action}%"))
    if outcome:
        stmt = stmt.where(AuditLog.outcome == outcome)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = db.execute(stmt.order_by(AuditLog.id.desc()).offset(offset).limit(limit)).scalars().all()
    return {"total": total, "items": [to_dict(r) for r in rows]}


@router.get("/audit/verify")
def audit_verify(p: Principal = Depends(require("audit:read")), db: Session = Depends(get_db)):
    return audit.verify_chain(db)


@router.get("/settings")
def settings_get(p: Principal = Depends(require("settings:read")), db: Session = Depends(get_db)):
    from onx.integrations.geo import available as geo_ok
    from onx.llm.providers import get_provider
    s = get_settings()
    return {"environment": s.env, "queue_backend": s.queue_backend, "event_store": s.event_store, "storage_backend": s.storage_backend,
            "sso": {"enabled": oidc.enabled(), "issuer": s.oidc_issuer, "role_claim": s.oidc_role_claim,
                    "default_role": s.oidc_default_role, "require_mfa": s.oidc_require_mfa},
            "sandbox": {"mode": s.sandbox, "network": s.sandbox_network or "default bridge", "recon_network": s.sandbox_recon_network or s.sandbox_network or "default bridge", "docker_cli": shutil.which("docker") is not None, "timeout_s": s.tool_timeout_seconds},
            "llm": {"provider": s.llm_provider, "model": s.llm_model, "available": get_provider().available(), "max_tokens_per_run": s.llm_max_tokens_per_run},
            "geoip": geo_ok(), "rate_limit_per_minute": s.rate_limit_per_minute, "kill_switch": get_setting(db, "agents.kill_switch"),
            "retention": {"events_days": get_setting(db, "retention", {"events_days": 90}).get("events_days", 90),
                          "last_run": get_setting(db, "retention.last_run", {})},
            "ioc_default_ttl_days": get_setting(db, "intel", {"default_ttl_days": 365}).get("default_ttl_days", 365)}


class RetentionIn(BaseModel):
    events_days: int = Field(ge=7, le=3650)


class SettingsPatch(BaseModel):
    retention: RetentionIn | None = None
    ioc_default_ttl_days: int | None = Field(default=None, ge=1, le=3650)


@router.put("/settings")
def settings_put(body: SettingsPatch, p: Principal = Depends(require("settings:admin")), db: Session = Depends(get_db)):
    if body.retention is not None:
        put_setting(db, "retention", {"events_days": body.retention.events_days}, p.name)
    if body.ioc_default_ttl_days is not None:
        put_setting(db, "intel", {"default_ttl_days": body.ioc_default_ttl_days}, p.name)
    audit.record(db, p.name, "settings.updated", details=body.model_dump(exclude_none=True), ip=p.ip)
    return {"ok": True}


class KillIn(BaseModel):
    engaged: bool
    reason: str = ""


@router.post("/settings/kill-switch")
def kill_switch(body: KillIn, p: Principal = Depends(require("agents:read")), db: Session = Depends(get_db)):
    # anyone who can see agents may ENGAGE the emergency stop; releasing it needs settings:admin
    from onx.core.rbac import has_permission
    if not body.engaged and not has_permission(p.permissions, "settings:admin"):
        raise HTTPException(403, "releasing the emergency stop requires settings:admin")
    v = set_kill_switch(db, body.engaged, p.name, body.reason)
    if body.engaged:
        from onx.models import Mission, ToolExecution
        for m in db.execute(select(Mission).where(Mission.status.in_(["running", "awaiting_approval"]))).scalars():
            m.status = "paused"
        for t in db.execute(select(ToolExecution).where(ToolExecution.status == "queued", ToolExecution.actor_type != "user")).scalars():
            t.status, t.block_reason = "cancelled", "emergency stop"
        db.commit()
    audit.record(db, p.name, "agents.kill_switch", details=v, ip=p.ip)
    hub.publish("system", {"kill_switch": v}, tenant=p.tenant_id)
    return v


@router.get("/approvals")
def approvals(p: Principal = Depends(require("approvals:read")), db: Session = Depends(get_db), status: str | None = "pending"):
    stmt = select(Approval)
    if status:
        stmt = stmt.where(Approval.status == status)
    return [to_dict(a) for a in db.execute(stmt.order_by(Approval.id.desc()).limit(500)).scalars()]


class DecisionIn(BaseModel):
    approve: bool
    note: str = ""


@router.post("/approvals/{aid}/decision")
def approval_decide(aid: int, body: DecisionIn, p: Principal = Depends(require("approvals:approve")), db: Session = Depends(get_db)):
    ap = get_or_404(db, Approval, aid)
    try:
        decide(db, ap, body.approve, p.name, body.note)
    except PermissionError as e:
        raise HTTPException(403, str(e)) from e
    except ValueError as e:
        raise HTTPException(409, str(e)) from e
    if ap.kind == "tool_execution":
        from onx.tools.gateway import on_approval
        on_approval(db, ap.payload["execution_id"], body.approve)
    elif ap.kind == "mission_task":
        from onx.agents.orchestrator import on_task_approval
        from onx.core.jobs import enqueue
        on_task_approval(db, ap.payload["task_id"], body.approve)
        enqueue("mission.step", {"mission_id": ap.payload["mission_id"]}, p.name, tenant_id=p.tenant_id)
    elif ap.kind == "workflow_step":
        from onx.automation.engine import on_approval as wf_approval
        wf_approval(db, ap.payload["run_id"], ap.payload["node"], body.approve)
    return to_dict(ap)


@router.get("/system/status")
def system_status(p: Principal = Depends(require("overview:read")), db: Session = Depends(get_db)):
    jobs = dict(db.execute(select(TaskJob.status, func.count()).group_by(TaskJob.status)).all())
    pending = db.scalar(select(func.count()).select_from(Approval).where(Approval.status == "pending"))
    return {"jobs": jobs, "pending_approvals": pending, "kill_switch": kill_switch_engaged(db)}


@router.get("/jobs")
def jobs(p: Principal = Depends(require("overview:read")), db: Session = Depends(get_db), limit: int = 100):
    return [to_dict(j) for j in db.execute(select(TaskJob).order_by(TaskJob.id.desc()).limit(min(limit, 500))).scalars()]
