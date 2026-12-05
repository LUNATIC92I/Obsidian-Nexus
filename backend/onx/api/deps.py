from __future__ import annotations

from dataclasses import dataclass

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from onx.core import audit
from onx.core.rbac import has_permission, permissions_for
from onx.core.security import decode_token
from onx.core.tenancy import bind
from onx.db import get_db
from onx.models import Tenant, User, UserSession, utcnow

bearer = HTTPBearer(auto_error=False)
PASSWORD_CHANGE_REQUIRED = "password change required"  # noqa: S105 - message, not a secret


@dataclass
class Principal:
    user: User
    session_id: str
    permissions: set[str]
    ip: str

    @property
    def name(self) -> str:
        return self.user.username

    @property
    def tenant_id(self) -> int:
        return self.user.tenant_id


def client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


def resolve_token(db: Session, token: str) -> tuple[User, str]:
    try:
        payload = decode_token(token, "access")
    except jwt.PyJWTError as e:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid or expired token") from e
    sess = db.get(UserSession, payload.get("sid"))
    now = utcnow()
    if sess is None or sess.revoked:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "session revoked")
    exp = sess.expires_at if sess.expires_at.tzinfo else sess.expires_at.replace(tzinfo=now.tzinfo)
    if exp < now:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "session expired")
    user = db.get(User, int(payload["sub"]))
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "account disabled")
    tenant = db.get(Tenant, user.tenant_id)
    if tenant is None or not tenant.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "organisation disabled")
    if user.mfa_enabled and not payload.get("mfa"):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "MFA required")
    return user, sess.id


def current(request: Request, creds: HTTPAuthorizationCredentials | None = Depends(bearer), db: Session = Depends(get_db)) -> Principal:
    if creds is None or creds.scheme.lower() != "bearer":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "authentication required", headers={"WWW-Authenticate": "Bearer"})
    user, sid = resolve_token(db, creds.credentials)
    bind(db, user.tenant_id)  # from here on, this request's session only sees and writes its own tenant's rows
    return Principal(user, sid, permissions_for(user.role, user.extra_permissions), client_ip(request))


def require(perm: str):
    def dep(p: Principal = Depends(current), db: Session = Depends(get_db)) -> Principal:
        # Only the /auth endpoints (me, password, MFA, sessions, logout) work until a forced password change is done.
        if p.user.must_change_password:
            raise HTTPException(status.HTTP_403_FORBIDDEN, PASSWORD_CHANGE_REQUIRED)
        if not has_permission(p.permissions, perm):
            audit.record(db, p.name, "access.denied", perm, "denied", ip=p.ip)
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"missing permission {perm}")
        return p
    return dep
