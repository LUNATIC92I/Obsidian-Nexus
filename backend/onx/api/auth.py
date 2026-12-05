from __future__ import annotations

import re
import secrets
from datetime import timedelta
from urllib.parse import quote, urlencode

import httpx
import jwt
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import RedirectResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from onx.api.deps import Principal, client_ip, current
from onx.config import get_settings
from onx.core import audit, oidc, saml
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
from onx.core.tenancy import bind
from onx.db import get_db
from onx.models import Tenant, User, UserSession, utcnow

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


def _tenant_open(db: Session, user: User) -> bool:
    t = db.get(Tenant, user.tenant_id)
    return t is not None and t.is_active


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
    if user is not None:
        bind(db, user.tenant_id)  # the attempt is audited in the account's organisation
    if user is not None and not _tenant_open(db, user):
        audit.record(db, body.username, "auth.login", outcome="denied", details={"reason": "organisation disabled"}, ip=ip)
        raise HTTPException(401, "invalid credentials")
    if user and user.locked_until:
        lu = user.locked_until if user.locked_until.tzinfo else user.locked_until.replace(tzinfo=now.tzinfo)
        if lu > now:
            audit.record(db, body.username, "auth.login", outcome="denied", details={"reason": "locked"}, ip=ip)
            raise HTTPException(423, "account temporarily locked")
    if user is not None and user.auth_source != "local":  # single sign-on accounts have no usable local password
        audit.record(db, body.username, "auth.login", outcome="denied", details={"reason": "single sign-on account"}, ip=ip)
        raise HTTPException(401, "invalid credentials")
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
    if user is not None:
        bind(db, user.tenant_id)
    if not user or not user.mfa_secret or not _tenant_open(db, user) or not verify_totp(user.mfa_secret, body.code):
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
    if not user or not user.is_active or not _tenant_open(db, user):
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
            "permissions": sorted(p.permissions), "must_change_password": u.must_change_password, "auth_source": u.auth_source,
            "tenant": _tenant_info(p)}


def _tenant_info(p: Principal) -> dict:
    from onx.core.tenancy import PLATFORM_TENANT
    from onx.db import SessionLocal
    with SessionLocal() as db:
        t = db.get(Tenant, p.tenant_id)
        return {"id": t.id, "slug": t.slug, "name": t.name, "platform": t.id == PLATFORM_TENANT} if t else {}


@router.post("/mfa/setup")
def mfa_setup(p: Principal = Depends(current), db: Session = Depends(get_db)):
    if p.user.auth_source != "local":
        raise HTTPException(409, "multi-factor authentication for this account is handled by the identity provider")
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
    if p.user.auth_source != "local":
        raise HTTPException(409, "this account signs in through the identity provider and has no local password")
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


# ---- OpenID Connect single sign-on ----------------------------------------------------------------------------------
OIDC_COOKIE = "onx_oidc"
_USERNAME_OK = re.compile(r"[^a-zA-Z0-9._-]")


@router.get("/oidc/config")
def oidc_config():
    return {"enabled": oidc.enabled(), "label": get_settings().oidc_label if oidc.enabled() else None}


@router.get("/oidc/login")
def oidc_login(request: Request, next: str = "/"):
    if not oidc.enabled():
        raise HTTPException(404, "single sign-on is not configured")
    if not limiter.hit(f"oidc:{client_ip(request)}", get_settings().login_rate_limit_per_minute):
        raise HTTPException(429, "too many sign-in attempts")
    try:
        url, cookie = oidc.start(next)
    except oidc.OidcError as e:
        return RedirectResponse(oidc.console_url("/login?" + urlencode({"sso_error": str(e)})), status_code=302)
    resp = RedirectResponse(url, status_code=302)
    resp.set_cookie(OIDC_COOKIE, cookie, max_age=oidc.STATE_TTL, httponly=True, samesite="lax", path="/api/auth/oidc",
                    secure=(get_settings().oidc_redirect_uri or "").startswith("https://"))
    return resp


def _unique_username(db: Session, ident: oidc.Identity) -> str:
    base = _USERNAME_OK.sub("", ident.preferred_username or ident.email.split("@")[0])[:56] or "user"
    base = base if len(base) >= 3 else f"{base}-sso"
    name, n = base, 1
    while db.execute(select(User.id).where(User.username == name)).first():
        n += 1
        name = f"{base}-{n}"
    return name


def _sso_tenant(db: Session) -> Tenant:
    """Accounts created by single sign-on join the organisation named by ONX_SSO_TENANT (slug)."""
    slug = get_settings().sso_tenant
    t = db.execute(select(Tenant).where(Tenant.slug == slug)).scalar_one_or_none()
    if t is None or not t.is_active:
        raise oidc.OidcError("single sign-on is not attached to an active organisation")
    return t


def _sso_user(db: Session, ident: oidc.Identity, ip: str, source: str = "oidc") -> User:
    user = db.execute(select(User).where(User.external_subject == ident.subject)).scalar_one_or_none()
    if user is not None:
        bind(db, user.tenant_id)
        if not _tenant_open(db, user):
            raise oidc.OidcError("this organisation is disabled")
    if user is None:
        tenant = _sso_tenant(db)
        if db.execute(select(User.id).where(User.email == ident.email)).first():
            # never attach an identity to an existing account on the strength of an e-mail claim
            raise oidc.OidcError("an account with this e-mail address already exists; an administrator must rename or "
                                 "remove it before single sign-on can create yours")
        bind(db, tenant.id)
        user = User(username=_unique_username(db, ident), email=ident.email, full_name=ident.name[:128], role=ident.role,
                    password_hash=hash_password(secrets.token_urlsafe(32)), auth_source=source,
                    external_subject=ident.subject, must_change_password=False)
        db.add(user)
        db.commit()
        audit.record(db, user.username, "user.created_by_sso", f"user:{user.id}", details={"role": user.role}, ip=ip)
        return user
    if not user.is_active:
        raise oidc.OidcError("this account is disabled")
    if user.role != ident.role:
        audit.record(db, user.username, "user.role_from_sso", f"user:{user.id}", details={"from": user.role, "to": ident.role}, ip=ip)
        user.role = ident.role
        for sess in db.execute(select(UserSession).where(UserSession.user_id == user.id)).scalars():
            sess.revoked = True  # earlier sessions carry the old role
    if ident.name:
        user.full_name = ident.name[:128]
    db.commit()
    return user


@router.get("/oidc/callback")
def oidc_callback(request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    q = request.query_params

    def fail(reason: str, detail: str | None = None) -> RedirectResponse:
        audit.record(db, "?", "auth.sso_login", outcome="failure", details={"reason": detail or reason}, ip=ip)
        resp = RedirectResponse(oidc.console_url("/login?" + urlencode({"sso_error": reason})), status_code=302)
        resp.delete_cookie(OIDC_COOKIE, path="/api/auth/oidc")
        return resp

    if not oidc.enabled():
        raise HTTPException(404, "single sign-on is not configured")
    if not limiter.hit(f"oidc:{ip}", get_settings().login_rate_limit_per_minute):
        return fail("too many sign-in attempts")
    if q.get("error"):  # e.g. access_denied when the user cancels at the provider
        return fail("the identity provider did not sign you in", f"provider error {q.get('error')}"[:120])
    try:
        state = oidc.read_state(request.cookies.get(OIDC_COOKIE), q.get("state"))
        if not q.get("code"):
            raise oidc.OidcError("the identity provider returned no authorization code")
        ident, next_path = oidc.complete(q["code"], state)
        user = _sso_user(db, ident, ip)
    except oidc.OidcError as e:
        return fail(str(e))
    except httpx.HTTPError:
        return fail("the identity provider is unavailable")
    audit.record(db, user.username, "auth.login", details={"sso": True, "mfa": ident.mfa}, ip=ip)
    tokens = _issue(db, user, request, mfa=ident.mfa)
    # tokens travel in the URL fragment: browsers do not send it to servers or in Referer headers
    fragment = urlencode({"access_token": tokens["access_token"], "refresh_token": tokens["refresh_token"], "next": next_path},
                         quote_via=quote)
    resp = RedirectResponse(oidc.console_url(f"/login/sso#{fragment}"), status_code=302)
    resp.delete_cookie(OIDC_COOKIE, path="/api/auth/oidc")
    resp.headers["Cache-Control"] = "no-store"
    return resp


# ---- SAML 2.0 single sign-on ----------------------------------------------------------------------------------------
SAML_COOKIE = "onx_saml"


def _saml_cookie_kwargs() -> dict:
    # the response arrives as a cross-site POST from the identity provider: the state cookie must be SameSite=None,
    # which browsers accept only with Secure (https). Plain http (lab) keeps Lax.
    https = (get_settings().saml_acs_url or "").startswith("https://")
    return {"httponly": True, "samesite": "none" if https else "lax", "secure": https, "path": "/api/auth/saml"}


@router.get("/saml/config")
def saml_config():
    return {"enabled": saml.enabled(), "label": get_settings().saml_label if saml.enabled() else None}


@router.get("/saml/metadata")
def saml_metadata():
    """Service provider metadata to register this platform at the identity provider."""
    if not saml.enabled():
        raise HTTPException(404, "SAML single sign-on is not configured")
    return Response(saml.sp_metadata(), media_type="application/samlmetadata+xml")


@router.get("/saml/login")
def saml_login(request: Request, next: str = "/"):
    if not saml.enabled():
        raise HTTPException(404, "SAML single sign-on is not configured")
    if not limiter.hit(f"saml:{client_ip(request)}", get_settings().login_rate_limit_per_minute):
        raise HTTPException(429, "too many sign-in attempts")
    try:
        url, cookie = saml.start(next)
    except saml.SamlError as e:
        return RedirectResponse(saml.console_url("/login?" + urlencode({"sso_error": str(e)})), status_code=302)
    resp = RedirectResponse(url, status_code=302)
    resp.set_cookie(SAML_COOKIE, cookie, max_age=saml.STATE_TTL, **_saml_cookie_kwargs())
    return resp


@router.post("/saml/acs")
async def saml_acs(request: Request):
    """Assertion consumer service (HTTP-POST binding). Reads the form here, validates in a worker thread."""
    if not saml.enabled():
        raise HTTPException(404, "SAML single sign-on is not configured")
    form = await request.form(max_files=0, max_fields=10, max_part_size=saml.MAX_RESPONSE + 1024)
    return await run_in_threadpool(_saml_finish, request, str(form.get("SAMLResponse") or ""), str(form.get("RelayState") or ""))


def _saml_finish(request: Request, saml_response: str, relay: str):
    from onx.db import SessionLocal
    ip = client_ip(request)
    with SessionLocal() as db:
        def fail(reason: str) -> RedirectResponse:
            audit.record(db, "?", "auth.sso_login", outcome="failure", details={"reason": reason, "protocol": "saml"}, ip=ip)
            resp = RedirectResponse(saml.console_url("/login?" + urlencode({"sso_error": reason})), status_code=303)
            resp.delete_cookie(SAML_COOKIE, path="/api/auth/saml")
            return resp

        if not limiter.hit(f"saml:{ip}", get_settings().login_rate_limit_per_minute):
            return fail("too many sign-in attempts")
        try:
            state = saml.read_state(request.cookies.get(SAML_COOKIE), relay)
            if not saml_response:
                raise saml.SamlError("the identity provider returned no response")
            ident, next_path = saml.complete(saml_response, state)
            user = _sso_user(db, ident, ip, source="saml")
        except oidc.OidcError as e:  # SamlError included
            return fail(str(e))
        except httpx.HTTPError:
            return fail("the identity provider is unavailable")
        audit.record(db, user.username, "auth.login", details={"sso": "saml", "mfa": ident.mfa}, ip=ip)
        tokens = _issue(db, user, request, mfa=ident.mfa)
    fragment = urlencode({"access_token": tokens["access_token"], "refresh_token": tokens["refresh_token"], "next": next_path},
                         quote_via=quote)
    # 303: the browser follows with GET, so the console page is not re-POSTed
    resp = RedirectResponse(saml.console_url(f"/login/sso#{fragment}"), status_code=303)
    resp.delete_cookie(SAML_COOKIE, path="/api/auth/saml")
    resp.headers["Cache-Control"] = "no-store"
    return resp
