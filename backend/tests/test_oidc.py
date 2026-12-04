"""OpenID Connect sign-in against a simulated identity provider (keys, discovery, token endpoint checking PKCE)."""
import base64
import hashlib
import json
import time
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from onx.config import get_settings
from onx.core import oidc

ISSUER = "https://idp.lab.example"
CLIENT = "onx-console"
REDIRECT = "https://onx.lab.example/api/auth/oidc/callback"


class FakeIdP:
    def __init__(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.kid = "k1"
        self.codes: dict[str, dict] = {}
        self.claims: dict = {}
        self.token_requests: list[dict] = []
        self.sign_with = None  # override the signing key (forged token)
        self.alg = "RS256"

    def jwks(self):
        pub = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key()))
        return {"keys": [{**pub, "kid": self.kid, "use": "sig", "alg": "RS256"}]}

    def authorize(self, url: str, sub: str = "u-123", **claims) -> str:
        """What the provider does after the user signs in: remember the request, return a code."""
        q = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
        code = f"code-{len(self.codes)}"
        self.codes[code] = {"q": q, "claims": {"sub": sub, **claims}}
        return code

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/.well-known/openid-configuration":
            return httpx.Response(200, json={
                "issuer": ISSUER, "authorization_endpoint": f"{ISSUER}/authorize", "token_endpoint": f"{ISSUER}/token",
                "jwks_uri": f"{ISSUER}/jwks", "token_endpoint_auth_methods_supported": ["client_secret_basic"]})
        if path == "/jwks":
            return httpx.Response(200, json=self.jwks())
        if path == "/token":
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            self.token_requests.append({"form": form, "auth": request.headers.get("authorization")})
            entry = self.codes.pop(form.get("code"), None)
            if entry is None:
                return httpx.Response(400, json={"error": "invalid_grant"})
            q = entry["q"]
            challenge = base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"].encode()).digest()).rstrip(b"=").decode()
            if challenge != q["code_challenge"] or form["redirect_uri"] != q["redirect_uri"]:
                return httpx.Response(400, json={"error": "invalid_grant"})
            now = int(time.time())
            claims = {"iss": ISSUER, "aud": CLIENT, "iat": now, "exp": now + 300, "nonce": q["nonce"], **entry["claims"]}
            token = jwt.encode(claims, self.sign_with or self.key, algorithm=self.alg, headers={"kid": self.kid})
            return httpx.Response(200, json={"access_token": "at", "token_type": "Bearer", "id_token": token})
        return httpx.Response(404)


@pytest.fixture
def web(client):
    """A browser on the console's HTTPS origin: the state cookie is Secure, so it is not sent over plain HTTP."""
    from fastapi.testclient import TestClient

    from onx.main import app
    return TestClient(app, base_url="https://testserver")


@pytest.fixture
def idp(monkeypatch):
    fake = FakeIdP()
    env = {"ONX_OIDC_ISSUER": ISSUER, "ONX_OIDC_CLIENT_ID": CLIENT, "ONX_OIDC_CLIENT_SECRET": "s3cret",
           "ONX_OIDC_REDIRECT_URI": REDIRECT, "ONX_OIDC_LABEL": "Lab IdP", "ONX_OIDC_ROLE_CLAIM": "groups",
           "ONX_OIDC_ROLE_MAP": json.dumps({"soc-analysts": "analyst", "soc-admins": "admin", "readers": "viewer"})}
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    get_settings.cache_clear()
    oidc._cache.clear()
    monkeypatch.setattr(oidc, "_http", lambda: httpx.Client(transport=httpx.MockTransport(fake.handler)))
    yield fake
    for k in env:
        monkeypatch.delenv(k)
    get_settings.cache_clear()
    oidc._cache.clear()


def sign_in(web, idp, sub="u-123", next_path="/soc", **claims):
    r = web.get("/api/auth/oidc/login", params={"next": next_path}, follow_redirects=False)
    assert r.status_code == 302, r.text
    url = r.headers["location"]
    q = parse_qs(urlsplit(url).query)
    assert url.startswith(f"{ISSUER}/authorize?")
    assert q["code_challenge_method"] == ["S256"] and q["client_id"] == [CLIENT] and q["redirect_uri"] == [REDIRECT]
    code = idp.authorize(url, sub=sub, **claims)
    return web.get("/api/auth/oidc/callback", params={"code": code, "state": q["state"][0]}, follow_redirects=False)


def tokens_from(resp):
    loc = resp.headers["location"]
    assert loc.startswith("https://onx.lab.example/login/sso#"), loc
    return {k: v[0] for k, v in parse_qs(urlsplit(loc).fragment).items()}


def sso_error(resp):
    loc = resp.headers["location"]
    assert "/login?" in loc, loc
    return parse_qs(urlsplit(loc).query)["sso_error"][0]


def test_config_reports_disabled_without_settings(client):
    assert client.get("/api/auth/oidc/config").json() == {"enabled": False, "label": None}
    assert client.get("/api/auth/oidc/login", follow_redirects=False).status_code == 404


def test_sign_in_creates_user_with_mapped_role(client, web, idp, admin):
    assert client.get("/api/auth/oidc/config").json() == {"enabled": True, "label": "Lab IdP"}
    r = sign_in(web, idp, sub="ana-1", email="ana@lab.example", name="Ana Analyst", preferred_username="ana",
                groups=["staff", "soc-analysts"], amr=["pwd", "mfa"])
    t = tokens_from(r)
    assert t["next"] == "/soc"
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {t['access_token']}"}).json()
    assert (me["username"], me["role"], me["must_change_password"], me["auth_source"]) == ("ana", "analyst", False, "oidc")
    # the client secret went in the Authorization header, with the PKCE verifier in the form
    req = idp.token_requests[-1]
    assert req["auth"].startswith("Basic ") and "code_verifier" in req["form"] and "client_secret" not in req["form"]
    users = client.get("/api/users", headers=admin).json()
    ana = next(u for u in users if u["username"] == "ana")
    assert ana["auth_source"] == "oidc" and ana["external_subject"] == f"{ISSUER}|ana-1"
    # no local password for this account
    assert client.post("/api/auth/login", json={"username": "ana", "password": "anything"}).status_code == 401
    h = {"Authorization": f"Bearer {t['access_token']}"}
    assert client.post("/api/auth/password", headers=h, json={"current_password": "x", "new_password": "Whatever!Passw0rd-1"}).status_code == 409
    assert client.patch(f"/api/users/{ana['id']}", headers=admin, json={"role": "admin"}).status_code == 409
    assert client.post("/api/auth/mfa/setup", headers=h).status_code == 409


def test_role_follows_the_provider_and_old_sessions_end(client, web, idp):
    first = tokens_from(sign_in(web, idp, sub="bob-1", email="bob@lab.example", preferred_username="bob", groups=["soc-admins"]))
    h1 = {"Authorization": f"Bearer {first['access_token']}"}
    assert client.get("/api/auth/me", headers=h1).json()["role"] == "admin"
    second = tokens_from(sign_in(web, idp, sub="bob-1", email="bob@lab.example", preferred_username="bob", groups=["readers"]))
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {second['access_token']}"}).json()["role"] == "viewer"
    assert client.get("/api/auth/me", headers=h1).status_code == 401  # the admin session was revoked
    # most privileged mapped role wins when several groups match
    t = tokens_from(sign_in(web, idp, sub="bob-1", email="bob@lab.example", groups=["readers", "soc-admins"]))
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {t['access_token']}"}).json()["role"] == "admin"


def test_unmapped_user_is_refused(client, web, idp):
    assert "no role" in sso_error(sign_in(web, idp, sub="eve-1", email="eve@lab.example", groups=["marketing"]))


def test_existing_local_email_is_not_taken_over(client, web, idp, admin):
    # admin@onx.local is the bootstrap account: an identity claiming that address must not get it
    msg = sso_error(sign_in(web, idp, sub="mallory", email="admin@onx.local", groups=["soc-admins"]))
    assert "already exists" in msg


def test_forged_or_mismatched_tokens_are_refused(client, web, idp):
    idp.sign_with = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert "not valid" in sso_error(sign_in(web, idp, sub="x1", email="x1@lab.example", groups=["readers"]))
    idp.sign_with = None
    # a token for another client
    assert "not valid" in sso_error(sign_in(web, idp, sub="x2", email="x2@lab.example", groups=["readers"], aud="other-app"))
    # a shared-secret algorithm chosen by the token is refused
    idp.alg, idp.sign_with = "HS256", "s3cret-shared-with-the-client-0123456789"
    assert "algorithm" in sso_error(sign_in(web, idp, sub="x3", email="x3@lab.example", groups=["readers"]))


def test_state_must_match_this_browser(client, web, idp):
    r = web.get("/api/auth/oidc/login", follow_redirects=False)
    code = idp.authorize(r.headers["location"], sub="s1", email="s1@lab.example", groups=["readers"])
    bad = web.get("/api/auth/oidc/callback", params={"code": code, "state": "forged"}, follow_redirects=False)
    assert "does not match" in sso_error(bad)
    r2 = web.get("/api/auth/oidc/login", follow_redirects=False)
    state = parse_qs(urlsplit(r2.headers["location"]).query)["state"][0]
    web.cookies.clear()  # callback in a browser that did not start the sign-in
    assert "start again" in sso_error(web.get("/api/auth/oidc/callback", params={"code": "c", "state": state}, follow_redirects=False))


def test_provider_error_and_mfa_requirement(client, web, idp, monkeypatch):
    r = web.get("/api/auth/oidc/callback", params={"error": "access_denied"}, follow_redirects=False)
    assert "did not sign you in" in sso_error(r)
    monkeypatch.setenv("ONX_OIDC_REQUIRE_MFA", "true")
    get_settings.cache_clear()
    assert "multi-factor" in sso_error(sign_in(web, idp, sub="m1", email="m1@lab.example", groups=["readers"], amr=["pwd"]))
    t = tokens_from(sign_in(web, idp, sub="m1", email="m1@lab.example", groups=["readers"], amr=["pwd", "otp"]))
    assert t["access_token"]


def test_next_path_cannot_leave_the_console(client, web, idp):
    t = tokens_from(sign_in(web, idp, sub="n1", email="n1@lab.example", groups=["readers"], next_path="//evil.example/x"))
    assert t["next"] == "/"
