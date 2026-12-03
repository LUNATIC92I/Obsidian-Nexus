"""IOC detection, normalisation, extraction and local (offline) analysis."""
from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from urllib.parse import urlparse

HASH_LEN = {32: "md5", 40: "sha1", 64: "sha256"}
_HEX = re.compile(r"^[a-fA-F0-9]+$")
_DOMAIN = re.compile(r"^(?=.{4,253}$)((?!-)[a-z0-9-]{1,63}(?<!-)\.)+[a-z][a-z0-9-]{1,62}$")
_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")

# Extraction regexes (run on refanged text)
_RX = {
    "url": re.compile(r"\bhttps?://[^\s\"'<>()\]]+", re.I),
    "ipv4": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "domain": re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I),
}
# Common file extensions that the domain regex would otherwise capture
_NOT_TLDS = {"exe", "dll", "ps1", "bat", "vbs", "js", "txt", "log", "doc", "docx", "xls", "xlsx", "pdf", "zip",
             "rar", "7z", "png", "jpg", "gif", "json", "xml", "yml", "yaml", "py", "sh", "lnk", "tmp", "dat", "bin",
             "sys", "msi", "iso", "hta", "jar", "csv", "html", "htm", "php", "aspx", "cfg", "ini", "md"}
SUSPICIOUS_TLDS = {"zip", "mov", "top", "xyz", "tk", "ml", "ga", "cf", "gq", "work", "click", "country", "kim",
                   "loan", "men", "party", "review", "stream", "download", "racing", "win", "bid", "cam", "rest",
                   "icu", "buzz", "sbs", "cfd", "monster"}
SUSPICIOUS_URL_TOKENS = ["login", "verify", "update", "secure", "account", "wp-admin", "invoice", "payment",
                         ".php?", "token=", "redirect=", "base64", "/raw/", "pastebin", "@"]
SEVERITY_FROM_SCORE = [(85, "critical"), (65, "high"), (40, "medium"), (0, "low")]


def refang(text: str) -> str:
    t = text
    for a, b in [("hxxps", "https"), ("hxxp", "http"), ("[.]", "."), ("(.)", "."), ("{.}", "."), ("[dot]", "."),
                 ("[:]", ":"), ("[://]", "://"), ("[@]", "@"), ("[at]", "@")]:
        t = t.replace(a, b).replace(a.upper(), b)
    return t


def defang(value: str) -> str:
    return value.replace("http", "hxxp").replace(".", "[.]")


def detect_type(value: str) -> str | None:
    v = refang(value.strip())
    if not v:
        return None
    if v.lower().startswith(("http://", "https://")):
        return "url" if urlparse(v).hostname else None
    try:
        ip = ipaddress.ip_address(v)
        return "ipv4" if ip.version == 4 else "ipv6"
    except ValueError:
        pass
    if "/" in v:
        try:
            ipaddress.ip_network(v, strict=False)
            return "cidr"
        except ValueError:
            pass
    if _HEX.match(v) and len(v) in HASH_LEN:
        return HASH_LEN[len(v)]
    if _EMAIL.match(v):
        return "email"
    if _DOMAIN.match(v.lower().rstrip(".")) and v.lower().rsplit(".", 1)[-1] not in _NOT_TLDS:
        return "domain"
    return None


def normalize(value: str, ioc_type: str | None = None) -> tuple[str, str]:
    v = refang(value.strip())
    t = ioc_type or detect_type(v)
    if t is None:
        raise ValueError(f"unrecognised indicator: {value[:80]}")
    if t in {"md5", "sha1", "sha256", "domain", "email"}:
        v = v.lower().rstrip(".")
    elif t in {"ipv4", "ipv6"}:
        v = str(ipaddress.ip_address(v))
    elif t == "cidr":
        v = str(ipaddress.ip_network(v, strict=False))
    elif t == "url":
        u = urlparse(v)
        v = u._replace(scheme=u.scheme.lower(), netloc=u.netloc.lower()).geturl()
    if detect_type(v) != t and t != "cidr":
        raise ValueError(f"value does not match type {t}")
    return t, v


def extract(text: str) -> list[dict]:
    """Extract IOCs from free text (reports, emails, logs). Handles defanged notation."""
    t = refang(text)
    found: dict[tuple[str, str], dict] = {}
    urls = _RX["url"].findall(t)
    url_hosts = set()
    for u in urls:
        u = u.rstrip(".,;:")
        try:
            typ, val = normalize(u, "url")
            found[(typ, val)] = {"type": typ, "value": val}
            url_hosts.add((urlparse(val).hostname or "").lower())
        except ValueError:
            continue
    for typ in ["sha256", "sha1", "md5", "ipv4", "email", "domain"]:
        for m in _RX[typ].findall(t):
            try:
                ntyp, val = normalize(m, None if typ == "domain" else typ)
            except ValueError:
                continue
            if ntyp != typ:
                continue
            if typ == "domain" and any(val == e.split("@")[-1] for (k, e) in found if k == "email"):
                continue  # domain part of an e-mail address already extracted
            found[(ntyp, val)] = {"type": ntyp, "value": val}
    # remove hashes contained in longer hashes
    vals = {v["value"] for v in found.values() if v["type"] in {"sha256", "sha1"}}
    return [f for f in found.values() if not (f["type"] in {"md5", "sha1"} and any(f["value"] in x and x != f["value"] for x in vals))]


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def analyze_ip(value: str) -> dict:
    ip = ipaddress.ip_address(value)
    flags = []
    for attr in ["is_private", "is_loopback", "is_reserved", "is_multicast", "is_link_local", "is_global"]:
        if getattr(ip, attr, False):
            flags.append(attr[3:])
    return {"version": ip.version, "flags": flags, "routable": ip.is_global, "reverse_pointer": ip.reverse_pointer}


def analyze_domain(value: str) -> dict:
    labels = value.split(".")
    tld = labels[-1]
    sld = labels[-2] if len(labels) > 1 else value
    ent = shannon_entropy(sld)
    vowels = sum(c in "aeiou" for c in sld) / max(len(sld), 1)
    digits = sum(c.isdigit() for c in sld) / max(len(sld), 1)
    dga_score = 0
    if len(sld) >= 12:
        dga_score += 25
    if ent > 3.5:
        dga_score += 35
    if vowels < 0.25:
        dga_score += 20
    if digits > 0.25:
        dga_score += 20
    return {"tld": tld, "registered_label": sld, "subdomain_depth": max(len(labels) - 2, 0),
            "entropy": round(ent, 3), "vowel_ratio": round(vowels, 3), "digit_ratio": round(digits, 3),
            "suspicious_tld": tld in SUSPICIOUS_TLDS, "dga_likelihood": min(dga_score, 100),
            "punycode": any(label.startswith("xn--") for label in labels)}


def analyze_url(value: str) -> dict:
    u = urlparse(value)
    host = u.hostname or ""
    host_type = detect_type(host) or "unknown"
    tokens = [t for t in SUSPICIOUS_URL_TOKENS if t in value.lower()]
    info = {"scheme": u.scheme, "host": host, "host_type": host_type, "port": u.port, "path": u.path,
            "query_length": len(u.query), "length": len(value), "suspicious_tokens": tokens,
            "uses_ip_host": host_type in {"ipv4", "ipv6"}, "tls": u.scheme == "https"}
    if host_type == "domain":
        info["domain"] = analyze_domain(host)
    return info


def local_analysis(ioc_type: str, value: str) -> dict:
    if ioc_type in {"ipv4", "ipv6"}:
        return analyze_ip(value)
    if ioc_type == "domain":
        return analyze_domain(value)
    if ioc_type == "url":
        return analyze_url(value)
    if ioc_type in {"md5", "sha1", "sha256"}:
        return {"algorithm": ioc_type, "bits": len(value) * 4, "collision_resistant": ioc_type == "sha256"}
    return {}


def risk_score(ioc_type: str, value: str, confidence: int, sources: list, enrichment: dict, sightings: int = 0) -> int:
    """Explainable 0..100 score. Combines confidence, source count, local heuristics, enrichment verdicts, sightings."""
    score = confidence * 0.4
    score += min(len(sources), 5) * 4
    local = enrichment.get("local") or local_analysis(ioc_type, value)
    if ioc_type == "domain":
        score += local.get("dga_likelihood", 0) * 0.15 + (8 if local.get("suspicious_tld") else 0)
    elif ioc_type == "url":
        score += len(local.get("suspicious_tokens", [])) * 3 + (8 if local.get("uses_ip_host") else 0)
        score += local.get("domain", {}).get("dga_likelihood", 0) * 0.1
    elif ioc_type in {"ipv4", "ipv6"} and not local.get("routable", True):
        score *= 0.3  # internal address: weak as external IOC
    for verdict in enrichment.values():
        if isinstance(verdict, dict) and "malicious_score" in verdict:
            score += verdict["malicious_score"] * 0.25
    score += min(sightings or 0, 10) * 2
    return int(max(0, min(100, round(score))))


def severity_for(score: int) -> str:
    for threshold, sev in SEVERITY_FROM_SCORE:
        if score >= threshold:
            return sev
    return "low"
