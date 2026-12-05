"""SAML 2.0 single sign-on (Web Browser SSO profile): SP-initiated, AuthnRequest by HTTP-Redirect, Response by HTTP-POST.

Checks on every response, before any account is created or signed in:
* XML signature with the identity provider's certificate (signxml): the Response or the Assertion must be signed, and
  only the signed subtree returned by the verifier is read afterwards (no signature wrapping); SHA-1 is refused;
* exactly one assertion; encrypted assertions are decrypted with the service provider's key (RSA-OAEP key transport,
  AES-CBC or AES-GCM content; RSA PKCS#1 v1.5 is refused);
* Issuer, Destination and Recipient, Audience, InResponseTo bound to this browser's request (signed state cookie),
  NotBefore / NotOnOrAfter with two minutes of clock skew, bearer subject confirmation, success status;
* assertion ids are remembered until they expire, so a captured response cannot be posted twice.

As with OpenID Connect, the provider is authoritative for the role: it is read from an attribute at every sign-in.
"""
from __future__ import annotations

import base64
import secrets
import threading
import time
import zlib
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlencode, urlsplit

import httpx
import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from lxml import etree

from onx.config import get_settings
from onx.core.oidc import Identity, OidcError, pick_role

NS = {
    "samlp": "urn:oasis:names:tc:SAML:2.0:protocol", "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
    "md": "urn:oasis:names:tc:SAML:2.0:metadata", "ds": "http://www.w3.org/2000/09/xmldsig#",
    "xenc": "http://www.w3.org/2001/04/xmlenc#", "xenc11": "http://www.w3.org/2009/xmlenc11#",
}
STATE_TTL = 600
SKEW = timedelta(minutes=2)
MAX_RESPONSE = 512 * 1024
BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
TRANSIENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
POST = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
EMAIL_ATTRS = ["email", "mail", "emailaddress", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
               "urn:oid:0.9.2342.19200300.100.1.3"]
NAME_ATTRS = ["displayName", "name", "cn", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
              "urn:oid:2.16.840.1.113730.3.1.241"]
USERNAME_ATTRS = ["uid", "username", "preferred_username", "urn:oid:0.9.2342.19200300.100.1.1"]
_PARSER = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False, remove_comments=True,
                          load_dtd=False, dtd_validation=False)
_lock = threading.Lock()
_metadata_cache: dict[str, tuple[float, IdpConfig]] = {}
_seen: dict[str, float] = {}


class SamlError(OidcError):
    """Sign-in refused; the message is shown to the user and never contains the provider's response."""


@dataclass
class IdpConfig:
    entity_id: str
    sso_url: str
    certs: list[str]  # PEM


def enabled() -> bool:
    s = get_settings()
    return bool(s.saml_acs_url and (s.saml_idp_metadata_url or s.saml_idp_metadata_file
                                    or (s.saml_idp_entity_id and s.saml_idp_sso_url and (s.saml_idp_cert or s.saml_idp_cert_file))))


def sp_entity_id() -> str:
    s = get_settings()
    return s.saml_sp_entity_id or s.saml_acs_url.rsplit("/", 1)[0] + "/metadata"


def console_url(path: str) -> str:
    u = urlsplit(get_settings().saml_acs_url or "")
    return f"{u.scheme}://{u.netloc}{path}"


# ---------------------------------------------------------------------------------------------- identity provider
def _pem(text: str) -> str:
    body = "".join(text.replace("-----BEGIN CERTIFICATE-----", "").replace("-----END CERTIFICATE-----", "").split())
    pem = "-----BEGIN CERTIFICATE-----\n" + "\n".join(body[i:i + 64] for i in range(0, len(body), 64)) + "\n-----END CERTIFICATE-----\n"
    x509.load_pem_x509_certificate(pem.encode())  # refuse anything that is not a certificate
    return pem


def parse_metadata(xml: bytes, entity_id: str | None = None) -> IdpConfig:
    root = etree.fromstring(xml, _PARSER)
    entities = [root] if etree.QName(root).localname == "EntityDescriptor" else root.findall("md:EntityDescriptor", NS)
    for ent in entities:
        if entity_id and ent.get("entityID") != entity_id:
            continue
        idp = ent.find("md:IDPSSODescriptor", NS)
        if idp is None:
            continue
        sso = next((e.get("Location") for e in idp.findall("md:SingleSignOnService", NS) if e.get("Binding") == REDIRECT), None)
        certs = [_pem(c.text or "") for kd in idp.findall("md:KeyDescriptor", NS) if kd.get("use") in (None, "signing")
                 for c in kd.findall(".//ds:X509Certificate", NS)]
        if sso and certs:
            return IdpConfig(ent.get("entityID"), sso, certs)
    raise SamlError("the identity provider's metadata has no usable HTTP-Redirect sign-on service and signing certificate")


def idp() -> IdpConfig:
    s = get_settings()
    meta: IdpConfig | None = None
    if s.saml_idp_metadata_url:
        with _lock:
            hit = _metadata_cache.get(s.saml_idp_metadata_url)
        if hit and hit[0] > time.time():
            meta = hit[1]
        else:
            try:
                r = httpx.get(s.saml_idp_metadata_url, timeout=10, follow_redirects=False)
                r.raise_for_status()
            except httpx.HTTPError as e:
                raise SamlError("the identity provider's metadata is unavailable") from e
            meta = parse_metadata(r.content, s.saml_idp_entity_id)
            with _lock:
                _metadata_cache[s.saml_idp_metadata_url] = (time.time() + 3600, meta)
    elif s.saml_idp_metadata_file:
        meta = parse_metadata(Path(s.saml_idp_metadata_file).read_bytes(), s.saml_idp_entity_id)
    cert_text = s.saml_idp_cert or (Path(s.saml_idp_cert_file).read_text() if s.saml_idp_cert_file else "")
    return IdpConfig(
        entity_id=s.saml_idp_entity_id or (meta.entity_id if meta else ""),
        sso_url=s.saml_idp_sso_url or (meta.sso_url if meta else ""),
        certs=[_pem(cert_text)] if cert_text else (meta.certs if meta else []),
    )


# ---------------------------------------------------------------------------------------------- request
def _now() -> datetime:
    return datetime.now(UTC)


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def start(next_path: str = "/") -> tuple[str, str]:
    """Returns (identity provider URL with the AuthnRequest, signed state cookie value)."""
    s = get_settings()
    conf = idp()
    rid, relay = "_" + secrets.token_hex(20), secrets.token_urlsafe(24)
    if not next_path.startswith("/") or next_path.startswith("//"):
        next_path = "/"
    req = etree.Element(f"{{{NS['samlp']}}}AuthnRequest", nsmap={"samlp": NS["samlp"], "saml": NS["saml"]},
                        ID=rid, Version="2.0", IssueInstant=_iso(_now()), Destination=conf.sso_url,
                        AssertionConsumerServiceURL=s.saml_acs_url, ProtocolBinding=POST)
    etree.SubElement(req, f"{{{NS['saml']}}}Issuer").text = sp_entity_id()
    etree.SubElement(req, f"{{{NS['samlp']}}}NameIDPolicy", AllowCreate="true")
    raw = etree.tostring(req)
    deflated = zlib.compress(raw)[2:-4]  # raw DEFLATE (RFC 1951), as the HTTP-Redirect binding requires
    query = urlencode({"SAMLRequest": base64.b64encode(deflated).decode(), "RelayState": relay})
    cookie = jwt.encode({"typ": "saml_state", "rid": rid, "relay": relay, "next": next_path,
                         "exp": int(time.time()) + STATE_TTL}, s.secret_key, algorithm="HS256")
    sep = "&" if "?" in conf.sso_url else "?"
    return f"{conf.sso_url}{sep}{query}", cookie


def read_state(cookie: str | None, relay: str | None) -> dict:
    if not cookie or not relay:
        raise SamlError("the sign-in attempt expired or was started in another browser; start again")
    try:
        data = jwt.decode(cookie, get_settings().secret_key, algorithms=["HS256"])
    except jwt.PyJWTError as e:
        raise SamlError("the sign-in attempt expired; start again") from e
    if data.get("typ") != "saml_state" or not secrets.compare_digest(str(data.get("relay")), relay):
        raise SamlError("the sign-in response does not match this browser's request")
    return data


# ---------------------------------------------------------------------------------------------- response
def _verify(element, certs: list[str]):
    """Verifies the enveloped signature of `element`; returns the signed subtree (the only part read afterwards)."""
    from signxml import XMLVerifier
    from signxml.exceptions import InvalidInput, InvalidSignature
    last: Exception | None = None
    for cert in certs:
        try:
            return XMLVerifier().verify(element, x509_cert=cert).signed_xml
        except (InvalidSignature, InvalidInput) as e:
            last = e
    raise SamlError("the identity provider's signature is not valid") from last


def _sp_key():
    s = get_settings()
    if not s.saml_sp_key_file:
        raise SamlError("the identity provider encrypted the assertion, but no service provider key is configured")
    return serialization.load_pem_private_key(Path(s.saml_sp_key_file).read_bytes(), password=None)


def _oaep(method) -> padding.OAEP:
    # SHA-1 inside OAEP (the XML Encryption default) is not affected by SHA-1 collisions; most identity providers use it.
    alg = method.get("Algorithm")
    digest_el = method.find("ds:DigestMethod", NS)
    digests = {"http://www.w3.org/2000/09/xmldsig#sha1": hashes.SHA1(), "http://www.w3.org/2001/04/xmlenc#sha256": hashes.SHA256(),  # noqa: S303
               "http://www.w3.org/2001/04/xmlenc#sha512": hashes.SHA512()}
    digest = digests.get(digest_el.get("Algorithm") if digest_el is not None else "http://www.w3.org/2000/09/xmldsig#sha1")
    if alg == "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p":
        mgf = hashes.SHA1()  # noqa: S303
    elif alg == "http://www.w3.org/2009/xmlenc11#rsa-oaep":
        mgf_el = method.find("xenc11:MGF", NS)
        mgf_alg = mgf_el.get("Algorithm") if mgf_el is not None else "http://www.w3.org/2009/xmlenc11#mgf1sha1"
        mgf = {"http://www.w3.org/2009/xmlenc11#mgf1sha1": hashes.SHA1(), "http://www.w3.org/2009/xmlenc11#mgf1sha256": hashes.SHA256(),  # noqa: S303
               "http://www.w3.org/2009/xmlenc11#mgf1sha512": hashes.SHA512()}.get(mgf_alg)
    else:
        raise SamlError("the assertion's key is encrypted with an algorithm that is not accepted (use RSA-OAEP)")
    if digest is None or mgf is None:
        raise SamlError("the assertion's key encryption parameters are not supported")
    return padding.OAEP(mgf=padding.MGF1(mgf), algorithm=digest, label=None)


def _decrypt(encrypted_assertion):
    data = encrypted_assertion.find("xenc:EncryptedData", NS)
    if data is None:
        raise SamlError("the encrypted assertion is malformed")
    ek = data.find("ds:KeyInfo/xenc:EncryptedKey", NS)
    if ek is None:
        ek = encrypted_assertion.find("xenc:EncryptedKey", NS)
    if ek is None:
        raise SamlError("the encrypted assertion carries no key")
    key = _sp_key().decrypt(base64.b64decode(ek.findtext("xenc:CipherData/xenc:CipherValue", namespaces=NS) or ""),
                            _oaep(ek.find("xenc:EncryptionMethod", NS)))
    alg = data.find("xenc:EncryptionMethod", NS).get("Algorithm")
    blob = base64.b64decode(data.findtext("xenc:CipherData/xenc:CipherValue", namespaces=NS) or "")
    try:
        if alg in ("http://www.w3.org/2009/xmlenc11#aes128-gcm", "http://www.w3.org/2009/xmlenc11#aes256-gcm"):
            plain = AESGCM(key).decrypt(blob[:12], blob[12:], None)
        elif alg in ("http://www.w3.org/2001/04/xmlenc#aes128-cbc", "http://www.w3.org/2001/04/xmlenc#aes256-cbc"):
            dec = Cipher(algorithms.AES(key), modes.CBC(blob[:16])).decryptor()
            padded = dec.update(blob[16:]) + dec.finalize()
            pad = padded[-1]
            if not 1 <= pad <= 16:
                raise ValueError("padding")
            plain = padded[:-pad]
        else:
            raise SamlError("the assertion is encrypted with an algorithm that is not accepted (use AES-GCM or AES-CBC)")
    except (ValueError, IndexError) as e:
        raise SamlError("the encrypted assertion could not be decrypted") from e
    root = etree.fromstring(plain, _PARSER)
    if root.tag != f"{{{NS['saml']}}}Assertion":
        raise SamlError("the encrypted content is not an assertion")
    return root


def _time(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC)


def _remember(assertion_id: str, until: datetime) -> None:
    """One use per assertion id, across API replicas when Redis is configured."""
    ttl = max(int((until - _now()).total_seconds()) + int(SKEW.total_seconds()), 60)
    url = get_settings().redis_url
    if url:
        from onx.core import redisconn
        if not redisconn.client(url, socket_timeout=2, socket_connect_timeout=2).set(f"onx:saml:seen:{assertion_id}", 1, nx=True, ex=ttl):
            raise SamlError("this sign-in response was already used")
        return
    now = time.time()
    with _lock:
        for k in [k for k, v in _seen.items() if v < now]:
            _seen.pop(k, None)
        if assertion_id in _seen:
            raise SamlError("this sign-in response was already used")
        _seen[assertion_id] = now + ttl


def _attributes(assertion) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for attr in assertion.findall("saml:AttributeStatement/saml:Attribute", NS):
        values = [(v.text or "").strip() for v in attr.findall("saml:AttributeValue", NS)]
        for key in {attr.get("Name"), attr.get("FriendlyName")} - {None}:
            out.setdefault(key, []).extend(v for v in values if v)
    return out


def _first(attrs: dict[str, list[str]], names: list[str]) -> str:
    lower = {k.lower(): v for k, v in attrs.items()}
    for n in names:
        if lower.get(n.lower()):
            return lower[n.lower()][0]
    return ""


def complete(saml_response: str, state: dict) -> tuple[Identity, str]:
    """Validates the POSTed SAMLResponse against this browser's request and returns the identity and console path."""
    s = get_settings()
    conf = idp()
    if not conf.certs:
        raise SamlError("single sign-on is misconfigured (no identity provider certificate)")
    if len(saml_response) > MAX_RESPONSE:
        raise SamlError("the sign-in response is too large")
    try:
        root = etree.fromstring(base64.b64decode(saml_response, validate=False), _PARSER)
    except (ValueError, etree.XMLSyntaxError) as e:
        raise SamlError("the sign-in response is not a SAML response") from e
    if root.tag != f"{{{NS['samlp']}}}Response":
        raise SamlError("the sign-in response is not a SAML response")
    if root.find("ds:Signature", NS) is not None:  # signed Response: read nothing outside the verified tree
        root = _verify(root, conf.certs)
        response_signed = True
    else:
        response_signed = False
    status = root.find("samlp:Status/samlp:StatusCode", NS)
    if status is None or status.get("Value") != SUCCESS:
        raise SamlError("the identity provider did not sign you in")
    if root.get("Destination") and root.get("Destination") != s.saml_acs_url:
        raise SamlError("the sign-in response was sent to another service")
    if root.get("InResponseTo") != state["rid"]:
        raise SamlError("the sign-in response does not match this browser's request")
    plain = root.findall("saml:Assertion", NS)
    encrypted = root.findall("saml:EncryptedAssertion", NS)
    if len(plain) + len(encrypted) != 1:
        raise SamlError("the sign-in response must carry exactly one assertion")
    assertion = plain[0] if plain else _decrypt(encrypted[0])
    if assertion.find("ds:Signature", NS) is not None:
        assertion = _verify(assertion, conf.certs)
    elif not response_signed:
        raise SamlError("the identity provider's response is not signed")

    if (assertion.findtext("saml:Issuer", namespaces=NS) or "").strip() != conf.entity_id:
        raise SamlError("the sign-in response comes from another identity provider")
    now = _now()
    cond = assertion.find("saml:Conditions", NS)
    if cond is None:
        raise SamlError("the assertion has no validity conditions")
    not_before, not_after = _time(cond.get("NotBefore")), _time(cond.get("NotOnOrAfter"))
    if not_after is None or now >= not_after + SKEW or (not_before and now < not_before - SKEW):
        raise SamlError("the sign-in response has expired or is not valid yet; check the clocks")
    audiences = [(a.text or "").strip() for a in cond.findall("saml:AudienceRestriction/saml:Audience", NS)]
    if sp_entity_id() not in audiences:
        raise SamlError("the sign-in response was issued to another service")
    subject = assertion.find("saml:Subject", NS)
    confirmed = False
    for sc in subject.findall("saml:SubjectConfirmation", NS) if subject is not None else []:
        data = sc.find("saml:SubjectConfirmationData", NS)
        if sc.get("Method") != BEARER or data is None:
            continue
        until = _time(data.get("NotOnOrAfter"))
        if (data.get("Recipient") == s.saml_acs_url and data.get("InResponseTo") == state["rid"]
                and until is not None and now < until + SKEW):
            confirmed = True
    if not confirmed:
        raise SamlError("the assertion's subject confirmation does not match this service")
    authn = assertion.find("saml:AuthnStatement", NS)
    if authn is None:
        raise SamlError("the assertion does not state an authentication")
    assertion_id = assertion.get("ID") or ""
    if not assertion_id:
        raise SamlError("the assertion has no identifier")
    _remember(assertion_id, not_after)

    attrs = _attributes(assertion)
    name_id = subject.find("saml:NameID", NS)
    if s.saml_subject_attribute:
        key = _first(attrs, [s.saml_subject_attribute])
    else:
        if name_id is None or not (name_id.text or "").strip() or name_id.get("Format") == TRANSIENT:
            raise SamlError("the identity provider sent no stable identifier (persistent NameID, or set ONX_SAML_SUBJECT_ATTRIBUTE)")
        key = name_id.text.strip()
    if not key:
        raise SamlError("the identity provider sent no stable identifier")
    context = (authn.findtext("saml:AuthnContext/saml:AuthnContextClassRef", namespaces=NS) or "").strip()
    mfa = context in {c.strip() for c in s.saml_mfa_contexts.split(",") if c.strip()}
    if s.saml_require_mfa and not mfa:
        raise SamlError("multi-factor authentication at the identity provider is required")
    roles = attrs.get(s.saml_role_attribute, [])
    email = _first(attrs, [s.saml_email_attribute, *EMAIL_ATTRS])
    if not email and name_id is not None and (name_id.get("Format") or "").endswith("emailAddress"):
        email = (name_id.text or "").strip()
    host = urlsplit(conf.sso_url).hostname or "saml"
    ident = Identity(subject=f"saml:{conf.entity_id}|{key}"[:512], email=(email or f"{key}@{host}")[:255],
                     name=_first(attrs, NAME_ATTRS)[:128], preferred_username=_first(attrs, USERNAME_ATTRS) or email.split("@")[0],
                     role=pick_role(roles, s.saml_role_map, s.saml_default_role, "ONX_SAML_ROLE_MAP"), mfa=mfa)
    return ident, state.get("next") or "/"


def sp_metadata() -> str:
    s = get_settings()
    ed = etree.Element(f"{{{NS['md']}}}EntityDescriptor", nsmap={"md": NS["md"], "ds": NS["ds"]}, entityID=sp_entity_id())
    sp = etree.SubElement(ed, f"{{{NS['md']}}}SPSSODescriptor", AuthnRequestsSigned="false", WantAssertionsSigned="true",
                          protocolSupportEnumeration=NS["samlp"])
    if s.saml_sp_cert_file:
        pem = Path(s.saml_sp_cert_file).read_text()
        body = "".join(pem.replace("-----BEGIN CERTIFICATE-----", "").replace("-----END CERTIFICATE-----", "").split())
        kd = etree.SubElement(sp, f"{{{NS['md']}}}KeyDescriptor", use="encryption")
        etree.SubElement(etree.SubElement(etree.SubElement(kd, f"{{{NS['ds']}}}KeyInfo"), f"{{{NS['ds']}}}X509Data"),
                         f"{{{NS['ds']}}}X509Certificate").text = body
    etree.SubElement(sp, f"{{{NS['md']}}}NameIDFormat").text = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
    etree.SubElement(sp, f"{{{NS['md']}}}AssertionConsumerService", Binding=POST, Location=s.saml_acs_url, index="0",
                     isDefault="true")
    return etree.tostring(ed, xml_declaration=True, encoding="UTF-8").decode()
