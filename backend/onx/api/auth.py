from __future__ import annotations

import secrets
from datetime import timedelta

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from onx.api.deps import Principal, client_ip, current
from onx.config import get_settings
from onx.core import audit
from onx.core.ratelimit import limiter
from onx.core.security import (
    create_access_token,
    create_mfa_challenge_token,
    decode_token,
    hash_password,
    new_refresh_token,
    new_totp_secret,
    password_policy_errors,
    sha256_hex,
    totp_uri,
    verify_password,
    verify_totp,
)
from onx.db import get_db
from onx.models import User, UserSession, utcnow

router = APIRouter(prefix="/auth", tags=["auth"])
LOCK_AFTER = 5
LOCK_MINUTES = 15


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class MfaIn(BaseModel):
    challenge: str
    code: str = Field(min_length=6, max_length=6)


class RefreshIn(BaseModel):
    refresh_token: str


class CodeIn(BaseModel):
    code: str = Field(min_length=6, max_length=6)


class PasswordIn(BaseModel):
    current_password: str
    new_password: str = Field(min_length=12, max_length=256)


def _issue(db: Session, user: User, request: Request, mfa: bool) -> dict:
    s = get_settings()
    refresh, refresh_hash = new_refresh_token()
    sess = UserSession(id=secrets.token_hex(16), user_id=user.id, refresh_hash=refresh_hash, ip=client_ip(request),
                       user_agent=request.headers.get("user-agent", "")[:255], expires_at=utcnow() + timedelta(hours=s.refresh_token_hours))
    db.add(sess)
    user.last_login, user.failed_logins, user.locked_until = utcnow(), 0, None
    db.commit()
    return {"access_token": create_access_token(user.id, sess.id, user.role, mfa), "refresh_token": refresh, "token_type": "bearer",
            "expires_in": s.access_token_minutes * 60, "must_change_password": user.must_change_password}


@router.post("/login")
def login(body: LoginIn, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    if not limiter.hit(f"login:{ip}", get_settings().login_rate_limit_per_minute):
        raise HTTPException(429, "too many login attempts")
    user = db.execute(select(User).where(User.username == body.username)).scalar_one_or_none()
    now = utcnow()
    if user and user.locked_until:
        lu = user.locked_until if user.locked_until.tzinfo else user.locked_until.replace(tzinfo=now.tzinfo)
        if lu > now:
            audit.record(db, body.username, "auth.login", outcome="denied", details={"reason": "locked"}, ip=ip)
            raise HTTPException(423, "account temporarily locked")
    if user is None or not user.is_active or not verify_password(body.password, user.password_hash):
        if user:
            user.failed_logins += 1
            if user.failed_logins >= LOCK_AFTER:
                user.locked_until = now + timedelta(minutes=LOCK_MINUTES)
            db.commit()
        else:
            verify_password(body.password, "scrypt$16384$8$1$AAAAAAAAAAAAAAAAAAAAAA==$" + "A" * 88)  # constant-ish timing
        audit.record(db, body.username, "auth.login", outcome="failure", ip=ip)
        raise HTTPException(401, "invalid credentials")
    if user.mfa_enabled:
        audit.record(db, user.username, "auth.password_ok_mfa_pending", ip=ip)
        return {"mfa_required": True, "challenge": create_mfa_challenge_token(user.id)}
    audit.record(db, user.username, "auth.login", ip=ip)
    return _issue(db, user, request, mfa=False)


@router.post("/mfa/verify")
def mfa_verify(body: MfaIn, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    if not limiter.hit(f"mfa:{ip}", 10):
        raise HTTPException(429, "too many attempts")
    try:
        payload = decode_token(body.challenge, "mfa_challenge")
    except jwt.PyJWTError as e:
        raise HTTPException(401, "challenge expired") from e
    user = db.get(User, int(payload["sub"]))
    if not user or not user.mfa_secret or not verify_totp(user.mfa_secret, body.code):
        audit.record(db, user.username if user else "?", "auth.mfa", outcome="failure", ip=ip)
        raise HTTPException(401, "invalid code")
    audit.record(db, user.username, "auth.login", details={"mfa": True}, ip=ip)
    return _issue(db, user, request, mfa=True)


@router.post("/refresh")
def refresh(body: RefreshIn, request: Request, db: Session = Depends(get_db)):
    h = sha256_hex(body.refresh_token.encode())
    sess = db.execute(select(UserSession).where(UserSession.refresh_hash == h)).scalar_one_or_none()
    now = utcnow()
    if sess is None or sess.revoked:
        raise HTTPException(401, "invalid refresh token")
    exp = sess.expires_at if sess.expires_at.tzinfo else sess.expires_at.replace(tzinfo=now.tzinfo)
    if exp < now:
        raise HTTPException(401, "session expired")
    user = db.get(User, sess.user_id)
    if not user or not user.is_active:
        raise HTTPException(401, "account disabled")
    new_refresh, new_hash = new_refresh_token()  # rotation
    sess.refresh_hash, sess.last_seen = new_hash, now
    db.commit()
    return {"access_token": create_access_token(user.id, sess.id, user.role, user.mfa_enabled), "refresh_token": new_refresh,
            "token_type": "bearer", "expires_in": get_settings().access_token_minutes * 60}


@router.post("/logout")
def logout(p: Principal = Depends(current), db: Session = Depends(get_db)):
    sess = db.get(UserSession, p.session_id)
    if sess:
        sess.revoked = True
        db.commit()
    audit.record(db, p.name, "auth.logout", ip=p.ip)
    return {"ok": True}


@router.get("/me")
def me(p: Principal = Depends(current)):
    u = p.user
    return {"id": u.id, "username": u.username, "email": u.email, "full_name": u.full_name, "role": u.role, "mfa_enabled": u.mfa_enabled,
            "permissions": sorted(p.permissions), "must_change_password": u.must_change_password}


@router.post("/mfa/setup")
def mfa_setup(p: Principal = Depends(current), db: Session = Depends(get_db)):
    if p.user.mfa_enabled:
        raise HTTPException(400, "MFA already enabled")
    secret = new_totp_secret()
    p.user.mfa_secret = secret
    db.commit()
    return {"secret": secret, "otpauth_uri": totp_uri(secret, p.user.username)}


@router.post("/mfa/enable")
def mfa_enable(body: CodeIn, p: Principal = Depends(current), db: Session = Depends(get_db)):
    if not p.user.mfa_secret or not verify_totp(p.user.mfa_secret, body.code):
        raise HTTPException(400, "invalid code")
    p.user.mfa_enabled = True
    db.commit()
    audit.record(db, p.name, "auth.mfa_enabled", ip=p.ip)
    return {"ok": True}


@router.post("/mfa/disable")
def mfa_disable(body: CodeIn, p: Principal = Depends(current), db: Session = Depends(get_db)):
    if not p.user.mfa_enabled or not verify_totp(p.user.mfa_secret or "", body.code):
        raise HTTPException(400, "invalid code")
    p.user.mfa_enabled, p.user.mfa_secret = False, None
    db.commit()
    audit.record(db, p.name, "auth.mfa_disabled", ip=p.ip)
    return {"ok": True}


@router.post("/password")
def change_password(body: PasswordIn, p: Principal = Depends(current), db: Session = Depends(get_db)):
    if not verify_password(body.current_password, p.user.password_hash):
        raise HTTPException(400, "current password is incorrect")
    if body.new_password == body.current_password:
        raise HTTPException(422, "the new password must differ from the current one")
    errs = password_policy_errors(body.new_password)
    if errs:
        raise HTTPException(422, "password policy: " + "; ".join(errs))
    p.user.password_hash, p.user.must_change_password = hash_password(body.new_password), False
    for s in db.execute(select(UserSession).where(UserSession.user_id == p.user.id, UserSession.id != p.session_id)).scalars():
        s.revoked = True
    db.commit()
    audit.record(db, p.name, "auth.password_changed", ip=p.ip)
    return {"ok": True}


@router.get("/sessions")
def sessions(p: Principal = Depends(current), db: Session = Depends(get_db)):
    rows = db.execute(select(UserSession).where(UserSession.user_id == p.user.id, UserSession.revoked.is_(False))).scalars().all()
    return [{"id": s.id, "ip": s.ip, "user_agent": s.user_agent, "created_at": s.created_at, "last_seen": s.last_seen,
             "current": s.id == p.session_id} for s in rows]


@router.delete("/sessions/{sid}")
def revoke_session(sid: str, p: Principal = Depends(current), db: Session = Depends(get_db)):
    s = db.get(UserSession, sid)
    if not s or s.user_id != p.user.id:
        raise HTTPException(404, "session not found")
    s.revoked = True
    db.commit()
    return {"ok": True}
