"""SAML 2.0 sign-in against a simulated identity provider that really signs (signxml) and encrypts its assertions."""
import base64
import copy
import datetime as dt
import json
import os
import secrets
import tempfile
import zlib
from urllib.parse import parse_qs, urlsplit

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID
from lxml import etree
from signxml import XMLSigner

from onx.config import get_settings
from onx.core import saml

IDP = "https://idp.saml.lab.example/metadata"
SSO = "https://idp.saml.lab.example/sso"
ACS = "https://onx.lab.example/api/auth/saml/acs"
SP = "https://onx.lab.example/api/auth/saml/metadata"
P, A = saml.NS["samlp"], saml.NS["saml"]


def keypair(cn: str):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=30)).sign(key, hashes.SHA256()))
    return key, cert


def pem(obj) -> bytes:
    if isinstance(obj, x509.Certificate):
        return obj.public_bytes(serialization.Encoding.PEM)
    return obj.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def iso(d: dt.datetime) -> str:
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


class FakeSamlIdP:
    def __init__(self):
        self.key, self.cert = keypair("idp.saml.lab.example")

    def assertion(self, rid: str, name_id: str, attrs: dict, *, audience=SP, recipient=ACS, issuer=IDP, minutes=5,
                  context="urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport", fmt="persistent"):
        now = dt.datetime.now(dt.UTC)
        a = etree.Element(f"{{{A}}}Assertion", nsmap={"saml": A}, ID="_a" + secrets.token_hex(16), Version="2.0", IssueInstant=iso(now))
        etree.SubElement(a, f"{{{A}}}Issuer").text = issuer
        subj = etree.SubElement(a, f"{{{A}}}Subject")
        etree.SubElement(subj, f"{{{A}}}NameID", Format=f"urn:oasis:names:tc:SAML:2.0:nameid-format:{fmt}").text = name_id
        sc = etree.SubElement(subj, f"{{{A}}}SubjectConfirmation", Method=saml.BEARER)
        etree.SubElement(sc, f"{{{A}}}SubjectConfirmationData", InResponseTo=rid, Recipient=recipient,
                         NotOnOrAfter=iso(now + dt.timedelta(minutes=minutes)))
        cond = etree.SubElement(a, f"{{{A}}}Conditions", NotBefore=iso(now - dt.timedelta(seconds=30)),
                                NotOnOrAfter=iso(now + dt.timedelta(minutes=minutes)))
        etree.SubElement(etree.SubElement(cond, f"{{{A}}}AudienceRestriction"), f"{{{A}}}Audience").text = audience
        authn = etree.SubElement(a, f"{{{A}}}AuthnStatement", AuthnInstant=iso(now))
        etree.SubElement(etree.SubElement(authn, f"{{{A}}}AuthnContext"), f"{{{A}}}AuthnContextClassRef").text = context
        st = etree.SubElement(a, f"{{{A}}}AttributeStatement")
        for k, vs in attrs.items():
            at = etree.SubElement(st, f"{{{A}}}Attribute", Name=k)
            for v in vs if isinstance(vs, list) else [vs]:
                etree.SubElement(at, f"{{{A}}}AttributeValue").text = v
        return a

    def sign(self, element, key=None, cert=None):
        signer = XMLSigner(signature_algorithm="rsa-sha256", digest_algorithm="sha256", c14n_algorithm="http://www.w3.org/2001/10/xml-exc-c14n#")
        signed = signer.sign(element, key=pem(key or self.key), cert=pem(cert or self.cert).decode())
        # SAML puts the signature right after Issuer
        sig = signed.find("{http://www.w3.org/2000/09/xmldsig#}Signature")
        signed.remove(sig)
        signed.insert(1, sig)
        return signed

    def response(self, rid: str, assertion, *, sign_response=False, destination=ACS, status=saml.SUCCESS):
        now = dt.datetime.now(dt.UTC)
        r = etree.Element(f"{{{P}}}Response", nsmap={"samlp": P, "saml": A}, ID="_r" + secrets.token_hex(16), Version="2.0",
                          IssueInstant=iso(now), Destination=destination, InResponseTo=rid)
        etree.SubElement(r, f"{{{A}}}Issuer").text = IDP
        etree.SubElement(etree.SubElement(r, f"{{{P}}}Status"), f"{{{P}}}StatusCode", Value=status)
        if assertion is not None:
            r.append(assertion)
        if sign_response:
            r = self.sign(r)
        return base64.b64encode(etree.tostring(r)).decode()


def encrypt(assertion, sp_cert) -> etree._Element:
    """EncryptedAssertion: AES-256-GCM content, RSA-OAEP (MGF1 SHA-1) key transport to the SP certificate."""
    key = AESGCM.generate_key(bit_length=256)
    iv = os.urandom(12)
    blob = iv + AESGCM(key).encrypt(iv, etree.tostring(assertion), None)
    ek = sp_cert.public_key().encrypt(key, padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None))  # noqa: S303 - rsa-oaep-mgf1p is SHA-1 by definition
    X, D = saml.NS["xenc"], saml.NS["ds"]
    ea = etree.Element(f"{{{A}}}EncryptedAssertion", nsmap={"saml": A, "xenc": X, "ds": D})
    ed = etree.SubElement(ea, f"{{{X}}}EncryptedData", Type="http://www.w3.org/2001/04/xmlenc#Element")
    etree.SubElement(ed, f"{{{X}}}EncryptionMethod", Algorithm="http://www.w3.org/2009/xmlenc11#aes256-gcm")
    eki = etree.SubElement(etree.SubElement(ed, f"{{{D}}}KeyInfo"), f"{{{X}}}EncryptedKey")
    etree.SubElement(eki, f"{{{X}}}EncryptionMethod", Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p")
    etree.SubElement(etree.SubElement(eki, f"{{{X}}}CipherData"), f"{{{X}}}CipherValue").text = base64.b64encode(ek).decode()
    etree.SubElement(etree.SubElement(ed, f"{{{X}}}CipherData"), f"{{{X}}}CipherValue").text = base64.b64encode(blob).decode()
    return ea


@pytest.fixture
def web(client):
    from fastapi.testclient import TestClient

    from onx.main import app
    return TestClient(app, base_url="https://testserver")


@pytest.fixture
def idp(monkeypatch):
    fake = FakeSamlIdP()
    d = tempfile.mkdtemp(prefix="onx-saml-")
    fake.sp_key, fake.sp_cert = keypair("onx.lab.example")
    with open(f"{d}/sp.key", "wb") as f:
        f.write(pem(fake.sp_key))
    with open(f"{d}/sp.crt", "wb") as f:
        f.write(pem(fake.sp_cert))
    metadata = f"""<md:EntityDescriptor xmlns:md="{saml.NS['md']}" xmlns:ds="{saml.NS['ds']}" entityID="{IDP}">
      <md:IDPSSODescriptor protocolSupportEnumeration="{P}">
        <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{
            ''.join(pem(fake.cert).decode().splitlines()[1:-1])}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
        <md:SingleSignOnService Binding="{saml.REDIRECT}" Location="{SSO}"/>
      </md:IDPSSODescriptor></md:EntityDescriptor>"""
    with open(f"{d}/idp.xml", "w") as f:
        f.write(metadata)
    env = {"ONX_SAML_ACS_URL": ACS, "ONX_SAML_IDP_METADATA_FILE": f"{d}/idp.xml", "ONX_SAML_SP_KEY_FILE": f"{d}/sp.key",
           "ONX_SAML_SP_CERT_FILE": f"{d}/sp.crt", "ONX_SAML_LABEL": "Lab SAML", "ONX_SAML_ROLE_ATTRIBUTE": "groups",
           "ONX_SAML_ROLE_MAP": json.dumps({"soc-analysts": "analyst", "soc-admins": "admin", "readers": "viewer"})}
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    get_settings.cache_clear()
    saml._seen.clear()
    yield fake
    for k in env:
        monkeypatch.delenv(k)
    get_settings.cache_clear()


def begin(web, next_path="/soc"):
    r = web.get("/api/auth/saml/login", params={"next": next_path}, follow_redirects=False)
    assert r.status_code == 302, r.text
    loc = r.headers["location"]
    assert loc.startswith(f"{SSO}?")
    q = {k: v[0] for k, v in parse_qs(urlsplit(loc).query).items()}
    req = etree.fromstring(zlib.decompress(base64.b64decode(q["SAMLRequest"]), -15))
    assert req.get("AssertionConsumerServiceURL") == ACS and req.get("Destination") == SSO
    assert req.findtext(f"{{{A}}}Issuer") == SP
    cookie = r.headers["set-cookie"]
    assert "SameSite=none" in cookie and "Secure" in cookie and "HttpOnly" in cookie
    return req.get("ID"), q["RelayState"]


def post(web, response: str, relay: str):
    return web.post("/api/auth/saml/acs", data={"SAMLResponse": response, "RelayState": relay}, follow_redirects=False)


def tokens(resp):
    assert resp.status_code == 303, resp.text
    loc = resp.headers["location"]
    assert loc.startswith("https://onx.lab.example/login/sso#"), loc
    return {k: v[0] for k, v in parse_qs(urlsplit(loc).fragment).items()}


def error(resp):
    loc = resp.headers["location"]
    assert "/login?" in loc, loc
    return parse_qs(urlsplit(loc).query)["sso_error"][0]


ANA = {"email": "sam@lab.example", "displayName": "Sam Saml", "uid": "sam", "groups": ["staff", "soc-analysts"]}


def test_disabled_without_settings(client):
    assert client.get("/api/auth/saml/config").json() == {"enabled": False, "label": None}
    assert client.get("/api/auth/saml/login", follow_redirects=False).status_code == 404
    assert client.post("/api/auth/saml/acs", data={"SAMLResponse": "x"}).status_code == 404


def test_signed_assertion_signs_in_with_mapped_role_and_cannot_be_replayed(client, web, idp):
    assert client.get("/api/auth/saml/config").json() == {"enabled": True, "label": "Lab SAML"}
    rid, relay = begin(web)
    state_cookie = web.cookies.get("onx_saml")
    resp = idp.response(rid, idp.sign(idp.assertion(rid, "persist-sam-1", ANA)))
    t = tokens(post(web, resp, relay))
    assert t["next"] == "/soc"
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {t['access_token']}"}).json()
    assert (me["username"], me["role"], me["auth_source"], me["email"]) == ("sam", "analyst", "saml", "sam@lab.example")
    assert me["tenant"]["slug"] == "platform"
    # replayed with the same browser state: the assertion id was already used
    web.cookies.set("onx_saml", state_cookie, domain="testserver.local", path="/api/auth/saml")
    assert "already used" in error(post(web, resp, relay))
    # replayed from another sign-in attempt: it answers another request
    _, relay2 = begin(web)
    assert "does not match" in error(post(web, resp, relay2))
    # a later sign-in follows the provider's groups
    rid3, relay3 = begin(web)
    t = tokens(post(web, idp.response(rid3, idp.sign(idp.assertion(rid3, "persist-sam-1", {**ANA, "groups": ["readers"]}))), relay3))
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {t['access_token']}"}).json()
    assert (me["username"], me["role"]) == ("sam", "viewer")


def test_signed_response_with_encrypted_assertion(client, web, idp):
    rid, relay = begin(web)
    enc = encrypt(idp.assertion(rid, "persist-enc-1", {**ANA, "email": "enc@lab.example", "uid": "enc",
                                                       "groups": ["soc-admins"]},
                                context="https://refeds.org/profile/mfa"), idp.sp_cert)
    t = tokens(post(web, idp.response(rid, enc, sign_response=True), relay))
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {t['access_token']}"}).json()
    assert (me["username"], me["role"]) == ("enc", "admin")


@pytest.mark.parametrize("case", ["unsigned", "other_key", "tampered", "wrong_audience", "wrong_recipient", "wrong_issuer",
                                  "expired", "other_request", "transient", "failed_status", "two_assertions", "no_role", "wrapped"])
def test_invalid_responses_are_refused(client, web, idp, case):
    rid, relay = begin(web)
    attrs = {**ANA, "uid": f"bad-{case}", "email": f"{case}@lab.example"}
    a = idp.assertion(rid, f"persist-{case}", attrs)
    if case == "unsigned":
        resp = idp.response(rid, a)
    elif case == "other_key":
        k, c = keypair("attacker")
        resp = idp.response(rid, idp.sign(a, k, c))
    elif case == "tampered":
        signed = idp.sign(a)
        for v in signed.iter(f"{{{A}}}AttributeValue"):
            if v.text == "soc-analysts":
                v.text = "soc-admins"
        resp = idp.response(rid, signed)
    elif case == "wrong_audience":
        resp = idp.response(rid, idp.sign(idp.assertion(rid, "p", attrs, audience="https://other.example/sp")))
    elif case == "wrong_recipient":
        resp = idp.response(rid, idp.sign(idp.assertion(rid, "p", attrs, recipient="https://other.example/acs")))
    elif case == "wrong_issuer":
        resp = idp.response(rid, idp.sign(idp.assertion(rid, "p", attrs, issuer="https://evil.example/idp")))
    elif case == "expired":
        resp = idp.response(rid, idp.sign(idp.assertion(rid, "p", attrs, minutes=-10)))
    elif case == "other_request":
        resp = idp.response("_other", idp.sign(idp.assertion("_other", "p", attrs)))
    elif case == "transient":
        resp = idp.response(rid, idp.sign(idp.assertion(rid, "t-123", attrs, fmt="transient")))
    elif case == "failed_status":
        resp = idp.response(rid, None, status="urn:oasis:names:tc:SAML:2.0:status:Responder")
    elif case == "two_assertions":
        r = etree.fromstring(base64.b64decode(idp.response(rid, idp.sign(a))))
        r.append(idp.sign(idp.assertion(rid, "p2", attrs)))
        resp = base64.b64encode(etree.tostring(r)).decode()
    elif case == "no_role":
        resp = idp.response(rid, idp.sign(idp.assertion(rid, "p", {**attrs, "groups": ["staff"]})))
    else:  # signature wrapping: the signed assertion is hidden inside an unsigned evil one that claims admin
        genuine = idp.sign(a)
        evil = idp.assertion(rid, "persist-evil", {**attrs, "uid": "evil", "groups": ["soc-admins"]})
        sig = copy.deepcopy(genuine.find("{http://www.w3.org/2000/09/xmldsig#}Signature"))
        evil.insert(1, sig)
        ext = etree.SubElement(evil, f"{{{A}}}Advice")
        ext.append(genuine)
        resp = idp.response(rid, evil)
    r = post(web, resp, relay)
    # wrapped: either refused, or the verifier hands back only the genuine, signed assertion
    if case == "wrapped" and r.headers["location"].startswith("https://onx.lab.example/login/sso#"):
        t = tokens(r)
        me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {t['access_token']}"}).json()
        assert (me["username"], me["role"]) == (f"bad-{case}", "analyst")
        return
    expected = {"unsigned": "not signed", "other_key": "signature is not valid", "tampered": "signature is not valid",
                "wrong_audience": "another service", "wrong_recipient": "subject confirmation", "wrong_issuer": "another identity provider",
                "expired": "expired", "other_request": "does not match", "transient": "stable identifier",
                "failed_status": "did not sign you in", "two_assertions": "exactly one assertion", "no_role": "no role",
                "wrapped": "signature"}
    assert expected[case] in error(r), (case, error(r))


def test_state_cookie_is_required(web, idp):
    rid, relay = begin(web)
    resp = idp.response(rid, idp.sign(idp.assertion(rid, "persist-nocookie", ANA)))
    web.cookies.clear()
    assert "start again" in error(post(web, resp, relay))


def test_service_provider_metadata(client, idp):
    r = client.get("/api/auth/saml/metadata")
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/samlmetadata+xml")
    md = etree.fromstring(r.content)
    ns = saml.NS
    assert md.get("entityID") == SP
    acs = md.find("md:SPSSODescriptor/md:AssertionConsumerService", ns)
    assert (acs.get("Location"), acs.get("Binding")) == (ACS, saml.POST)
    assert md.find("md:SPSSODescriptor", ns).get("WantAssertionsSigned") == "true"
    assert md.find(".//ds:X509Certificate", ns).text in pem(idp.sp_cert).decode().replace("\n", "")


def test_sso_accounts_join_the_configured_organisation(client, web, idp, admin, monkeypatch):
    client.post("/api/tenants", headers=admin, json={"slug": "saml-org", "name": "SAML Org", "admin_username": "samlorg-admin",
                                                     "admin_email": "admin@saml-org.example"})
    monkeypatch.setenv("ONX_SSO_TENANT", "saml-org")
    get_settings.cache_clear()
    rid, relay = begin(web)
    t = tokens(post(web, idp.response(rid, idp.sign(idp.assertion(rid, "persist-org-1", {**ANA, "uid": "orgsam", "email": "orgsam@lab.example"}))), relay))
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {t['access_token']}"}).json()
    assert me["tenant"]["slug"] == "saml-org"
    monkeypatch.setenv("ONX_SSO_TENANT", "missing-org")
    get_settings.cache_clear()
    rid, relay = begin(web)
    r = post(web, idp.response(rid, idp.sign(idp.assertion(rid, "persist-org-2", {**ANA, "uid": "nobody", "email": "nobody@lab.example"}))), relay)
    assert "organisation" in error(r)
