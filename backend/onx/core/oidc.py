"""OpenID Connect single sign-on: authorization code flow with PKCE (RFC 7636), ID token checked against the provider's
published keys (signature, issuer, audience, expiry, nonce). The provider is authoritative for the user's role: it is
derived from a claim at every sign-in, so removing someone from a group in the provider takes effect at their next one.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import threading
import time
from dataclasses import dataclass
from urllib.parse import urlencode, urlsplit

import httpx
import jwt

from onx.config import get_settings
from onx.core.rbac import ROLES

# when several claim values map to roles, the most privileged one wins
ROLE_PRECEDENCE = ["admin", "soc_manager", "analyst", "pentester", "auditor", "viewer"]
ALLOWED_ALGS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"]
STATE_TTL = 600
_CACHE_TTL = 3600
_cache: dict[str, tuple[float, dict]] = {}
_lock = threading.Lock()


class OidcError(Exception):
    """Sign-in refused. The message is shown to the user, so it never contains tokens or provider responses."""


@dataclass
class Identity:
    subject: str  # issuer|sub, stable across e-mail or name changes
    email: str
    name: str
    preferred_username: str
    role: str
    mfa: bool


def enabled() -> bool:
    s = get_settings()
    return bool(s.oidc_issuer and s.oidc_client_id and s.oidc_redirect_uri)


def _http() -> httpx.Client:
    return httpx.Client(timeout=10, follow_redirects=False)


def _get_json(url: str) -> dict:
    with _lock:
        hit = _cache.get(url)
        if hit and hit[0] > time.time():
            return hit[1]
    with _http() as c:
        r = c.get(url)
    if r.status_code != 200:
        raise OidcError("the identity provider is unavailable")
    data = r.json()
    with _lock:
        _cache[url] = (time.time() + _CACHE_TTL, data)
    return data


def discovery() -> dict:
    s = get_settings()
    issuer = s.oidc_issuer.rstrip("/")
    doc = _get_json(f"{issuer}/.well-known/openid-configuration")
    if doc.get("issuer", "").rstrip("/") != issuer:  # OpenID Connect Discovery 1.0, section 4.3
        raise OidcError("the identity provider's discovery document names another issuer")
    for key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        if not str(doc.get(key, "")).startswith(("https://", "http://")):
            raise OidcError("the identity provider's discovery document is incomplete")
    return doc


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def start(next_path: str = "/") -> tuple[str, str]:
    """Returns (authorization URL, signed state cookie value)."""
    s = get_settings()
    doc = discovery()
    state, nonce, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(48)
    challenge = _b64(hashlib.sha256(verifier.encode()).digest())
    if not next_path.startswith("/") or next_path.startswith("//"):
        next_path = "/"  # only paths of this console: no open redirect
    params = {"response_type": "code", "client_id": s.oidc_client_id, "redirect_uri": s.oidc_redirect_uri,
              "scope": s.oidc_scopes, "state": state, "nonce": nonce, "code_challenge": challenge,
              "code_challenge_method": "S256"}
    cookie = jwt.encode({"typ": "oidc_state", "state": state, "nonce": nonce, "verifier": verifier, "next": next_path,
                         "exp": int(time.time()) + STATE_TTL}, s.secret_key, algorithm="HS256")
    return f"{doc['authorization_endpoint']}?{urlencode(params)}", cookie


def read_state(cookie: str | None, state: str | None) -> dict:
    if not cookie or not state:
        raise OidcError("the sign-in attempt expired or was started in another browser; start again")
    try:
        data = jwt.decode(cookie, get_settings().secret_key, algorithms=["HS256"])
    except jwt.PyJWTError as e:
        raise OidcError("the sign-in attempt expired; start again") from e
    if data.get("typ") != "oidc_state" or not secrets.compare_digest(str(data.get("state")), state):
        raise OidcError("the sign-in response does not match this browser's request")
    return data


def _exchange(code: str, verifier: str) -> dict:
    s = get_settings()
    doc = discovery()
    form = {"grant_type": "authorization_code", "code": code, "redirect_uri": s.oidc_redirect_uri, "code_verifier": verifier}
    auth = None
    methods = doc.get("token_endpoint_auth_methods_supported") or ["client_secret_basic"]
    if s.oidc_client_secret and "client_secret_basic" in methods:
        auth = (s.oidc_client_id, s.oidc_client_secret)
    else:  # public client, or a provider that only accepts the secret in the body
        form["client_id"] = s.oidc_client_id
        if s.oidc_client_secret:
            form["client_secret"] = s.oidc_client_secret
    with _http() as c:
        r = c.post(doc["token_endpoint"], data=form, auth=auth, headers={"accept": "application/json"})
    if r.status_code != 200:
        raise OidcError("the identity provider refused the authorization code")
    body = r.json()
    if not body.get("id_token"):
        raise OidcError("the identity provider returned no ID token")
    return body


def _signing_key(token: str):
    doc = discovery()
    header = jwt.get_unverified_header(token)
    if header.get("alg") not in ALLOWED_ALGS:  # never "none" or a shared-secret algorithm chosen by the token
        raise OidcError("the ID token uses an algorithm that is not accepted")
    kid = header.get("kid")
    for attempt in range(2):
        jwks = _get_json(doc["jwks_uri"])
        keys = [k for k in jwks.get("keys", []) if k.get("use", "sig") == "sig" and (kid is None or k.get("kid") == kid)]
        if keys:
            return jwt.PyJWK(keys[0], algorithm=header["alg"]).key
        if attempt == 0:  # key rotation: reload the key set once
            with _lock:
                _cache.pop(doc["jwks_uri"], None)
    raise OidcError("the ID token was signed with an unknown key")


def verify_id_token(token: str, nonce: str) -> dict:
    s = get_settings()
    try:
        claims = jwt.decode(token, _signing_key(token), algorithms=ALLOWED_ALGS, audience=s.oidc_client_id,
                            issuer=discovery()["issuer"], leeway=60, options={"require": ["exp", "iat", "iss", "aud", "sub"]})
    except jwt.PyJWTError as e:
        raise OidcError(f"the ID token is not valid ({type(e).__name__})") from e
    if not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
        raise OidcError("the ID token does not match this sign-in attempt")
    aud = claims["aud"]
    if isinstance(aud, list) and len(aud) > 1 and claims.get("azp") != s.oidc_client_id:
        raise OidcError("the ID token was issued to another client")
    return claims


def _claim(claims: dict, path: str):
    v = claims
    for part in path.split("."):  # nested claims, e.g. realm_access.roles (Keycloak)
        if not isinstance(v, dict):
            return None
        v = v.get(part)
    return v


def pick_role(values: list[str], role_map: str, default: str | None, setting: str) -> str:
    """The most privileged ONX role mapped from the provider's group or role values (shared with SAML)."""
    try:
        mapping = json.loads(role_map or "{}")
    except json.JSONDecodeError as e:
        raise OidcError(f"single sign-on is misconfigured ({setting} is not valid JSON)") from e
    roles = {mapping[v] for v in values if v in mapping and mapping[v] in ROLES}
    for r in ROLE_PRECEDENCE:
        if r in roles:
            return r
    if default in ROLES:
        return default
    raise OidcError("your account has no role in this platform; ask an administrator to grant one in the identity provider")


def role_for(claims: dict) -> str:
    s = get_settings()
    raw = _claim(claims, s.oidc_role_claim)
    values = [raw] if isinstance(raw, str) else [str(v) for v in raw] if isinstance(raw, list) else []
    return pick_role(values, s.oidc_role_map, s.oidc_default_role, "ONX_OIDC_ROLE_MAP")


def complete(code: str, state_data: dict) -> tuple[Identity, str]:
    """Exchanges the code and returns the verified identity and the console path to open."""
    s = get_settings()
    tokens = _exchange(code, state_data["verifier"])
    claims = verify_id_token(tokens["id_token"], state_data["nonce"])
    amr = claims.get("amr") or []
    mfa = isinstance(amr, list) and any(m in amr for m in ("mfa", "otp", "hwk", "swk", "fido", "sc"))
    if s.oidc_require_mfa and not mfa:
        raise OidcError("multi-factor authentication at the identity provider is required")
    email = str(claims.get("email") or "")
    host = urlsplit(s.oidc_issuer).hostname or "sso"
    ident = Identity(subject=f"{claims['iss']}|{claims['sub']}", email=email,
                     name=str(claims.get("name") or ""), preferred_username=str(claims.get("preferred_username") or ""),
                     role=role_for(claims), mfa=mfa)
    if not ident.email:
        ident.email = f"{claims['sub']}@{host}"[:255]
    return ident, state_data.get("next") or "/"


def console_url(path: str) -> str:
    """Absolute console URL on the same origin as the redirect URI."""
    u = urlsplit(get_settings().oidc_redirect_uri or "")
    return f"{u.scheme}://{u.netloc}{path}"
