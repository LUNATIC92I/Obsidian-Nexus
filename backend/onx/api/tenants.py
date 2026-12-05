"""Organisations (tenants) served by this deployment. Managed by administrators of the platform tenant only."""
from __future__ import annotations

import secrets

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from onx.api.deps import Principal, require
from onx.core import audit
from onx.core.security import hash_password
from onx.core.tenancy import PLATFORM_TENANT, session_for
from onx.db import get_db
from onx.models import Alert, SecurityEvent, Tenant, User, UserSession

router = APIRouter(prefix="/tenants", tags=["tenants"])
ALL = {"all_tenants": True}


def platform_admin(p: Principal = Depends(require("users:admin"))) -> Principal:
    if p.tenant_id != PLATFORM_TENANT:
        raise HTTPException(403, "only administrators of the platform organisation manage organisations")
    return p


class TenantIn(BaseModel):
    slug: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,62}$")
    name: str = Field(min_length=2, max_length=255)
    admin_username: str = Field(pattern=r"^[a-zA-Z0-9._-]{3,64}$")
    admin_email: EmailStr
    admin_full_name: str = Field(default="", max_length=128)


class TenantPatch(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=255)
    is_active: bool | None = None


def _count(db: Session, model, tid: int) -> int:
    return db.execute(select(func.count()).select_from(model).where(model.tenant_id == tid), execution_options=ALL).scalar() or 0


def _out(db: Session, t: Tenant) -> dict:
    return {"id": t.id, "slug": t.slug, "name": t.name, "is_active": t.is_active, "platform": t.id == PLATFORM_TENANT,
            "created_at": t.created_at, "created_by": t.created_by,
            "users": _count(db, User, t.id), "events": _count(db, SecurityEvent, t.id), "alerts": _count(db, Alert, t.id)}


@router.get("")
def list_tenants(p: Principal = Depends(platform_admin), db: Session = Depends(get_db)):
    return [_out(db, t) for t in db.execute(select(Tenant).order_by(Tenant.id)).scalars()]


@router.post("", status_code=201)
def create_tenant(body: TenantIn, p: Principal = Depends(platform_admin), db: Session = Depends(get_db)):
    """Creates the organisation, installs the bundled detection library in it, and creates its first administrator
    with a one-time password (shown once, to be changed at first sign-in)."""
    if db.execute(select(Tenant.id).where(Tenant.slug == body.slug)).first():
        raise HTTPException(409, "an organisation with this identifier already exists")
    # user names and e-mail addresses are unique across organisations: sign-in does not ask for the organisation
    if db.execute(select(User.id).where((User.username == body.admin_username) | (User.email == body.admin_email)),
                  execution_options=ALL).first():
        raise HTTPException(409, "username or email already in use")
    tenant = Tenant(slug=body.slug, name=body.name, created_by=p.name)
    db.add(tenant)
    db.commit()
    initial = secrets.token_urlsafe(18)
    with session_for(tenant.id) as tdb:
        admin = User(username=body.admin_username, email=body.admin_email, full_name=body.admin_full_name, role="admin",
                     password_hash=hash_password(initial), must_change_password=True)
        tdb.add(admin)
        tdb.commit()
        from onx.demo.library import install
        install(tdb)
        audit.record(tdb, p.name, "tenant.created", f"tenant:{tenant.id}", details={"administrator": admin.username},
                     ip=p.ip, actor_type="system")
    audit.record(db, p.name, "tenant.created", f"tenant:{tenant.id}",
                 details={"slug": tenant.slug, "name": tenant.name, "administrator": body.admin_username}, ip=p.ip)
    return {**_out(db, tenant), "administrator": {"username": body.admin_username, "initial_password": initial}}


@router.patch("/{tid}")
def update_tenant(tid: int, body: TenantPatch, p: Principal = Depends(platform_admin), db: Session = Depends(get_db)):
    t = db.get(Tenant, tid)
    if t is None:
        raise HTTPException(404, "organisation not found")
    changes = body.model_dump(exclude_none=True)
    if changes.get("is_active") is False and t.id == PLATFORM_TENANT:
        raise HTTPException(400, "the platform organisation cannot be disabled")
    for k, v in changes.items():
        setattr(t, k, v)
    revoked = 0
    if changes.get("is_active") is False:  # its users are signed out now, not at the end of their access token
        user_ids = select(User.id).where(User.tenant_id == t.id)
        for s in db.execute(select(UserSession).where(UserSession.user_id.in_(user_ids), UserSession.revoked.is_(False)),
                            execution_options=ALL).scalars():
            s.revoked = True
            revoked += 1
    db.commit()
    audit.record(db, p.name, "tenant.updated", f"tenant:{t.id}", details={**changes, "sessions_revoked": revoked}, ip=p.ip)
    return _out(db, t)
