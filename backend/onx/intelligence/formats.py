"""Import/export of intelligence formats: STIX 2.1, MISP event JSON, CSV, plain text."""
from __future__ import annotations

import csv
import io
import json
import re
import uuid
from datetime import UTC, datetime

from onx.core import csvsafe
from onx.intelligence.ioc import extract, normalize

# Simple STIX patterns: [ipv4-addr:value = '1.2.3.4'] OR [file:hashes.'SHA-256' = '...']
_STIX_CMP = re.compile(r"([a-z0-9-]+):([A-Za-z0-9_.'\-]+)\s*(=|MATCHES|LIKE)\s*'((?:[^'\\]|\\.)*)'")
_STIX_OBJ_TYPE = {"ipv4-addr": "ipv4", "ipv6-addr": "ipv6", "domain-name": "domain", "url": "url", "email-addr": "email"}
_STIX_HASH = {"MD5": "md5", "SHA-1": "sha1", "SHA1": "sha1", "SHA-256": "sha256", "SHA256": "sha256"}


def _parse_dt(v: str | None) -> datetime | None:
    if not v:
        return None
    try:
        return datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None


def parse_stix_pattern(pattern: str) -> list[tuple[str, str]]:
    out = []
    for obj, prop, op, value in _STIX_CMP.findall(pattern or ""):
        if op != "=":
            continue  # only equality patterns become atomic IOCs
        value = value.replace("\\'", "'")
        if obj == "file" and prop.startswith("hashes."):
            algo = prop.split(".", 1)[1].strip("'")
            if algo.upper() in _STIX_HASH:
                out.append((_STIX_HASH[algo.upper()], value))
        elif obj in _STIX_OBJ_TYPE and prop == "value":
            out.append((_STIX_OBJ_TYPE[obj], value))
    return out


def import_stix(data: str | dict) -> list[dict]:
    bundle = json.loads(data) if isinstance(data, str) else data
    objects = bundle.get("objects", [bundle] if bundle.get("type") else [])
    by_id = {o.get("id"): o for o in objects}
    # relationships: indicator --indicates--> malware/threat-actor/campaign/attack-pattern
    rel_targets: dict[str, list[dict]] = {}
    for o in objects:
        if o.get("type") == "relationship" and o.get("relationship_type") in {"indicates", "attributed-to", "uses"}:
            tgt = by_id.get(o.get("target_ref"))
            if tgt:
                rel_targets.setdefault(o.get("source_ref"), []).append(tgt)
    results = []
    for o in objects:
        if o.get("type") != "indicator" or o.get("revoked"):
            continue
        ctx = {"malware_family": "", "threat_actor": "", "campaign": "", "mitre_techniques": []}
        for tgt in rel_targets.get(o.get("id"), []):
            if tgt["type"] == "malware":
                ctx["malware_family"] = tgt.get("name", "")
            elif tgt["type"] in {"threat-actor", "intrusion-set"}:
                ctx["threat_actor"] = tgt.get("name", "")
            elif tgt["type"] == "campaign":
                ctx["campaign"] = tgt.get("name", "")
            elif tgt["type"] == "attack-pattern":
                for ref in tgt.get("external_references", []):
                    if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                        ctx["mitre_techniques"].append(ref["external_id"])
        for typ, value in parse_stix_pattern(o.get("pattern", "")):
            try:
                typ, value = normalize(value, typ)
            except ValueError:
                continue
            results.append({
                "type": typ, "value": value, "confidence": int(o.get("confidence", 50) or 50),
                "description": o.get("description", "") or o.get("name", ""),
                "tags": list(o.get("labels", []) or []) + list(o.get("indicator_types", []) or []),
                "valid_until": _parse_dt(o.get("valid_until")), "first_seen": _parse_dt(o.get("valid_from")),
                "stix_id": o.get("id"), **ctx,
            })
    return results


def export_stix(indicators: list) -> dict:
    """indicators: ORM Indicator objects."""
    rev = {v: k for k, v in _STIX_OBJ_TYPE.items()}
    hash_name = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    objects = [{"type": "identity", "spec_version": "2.1", "id": "identity--5b0f1b8e-0b7e-4f4e-9c55-0a2c6f1f0e01",
                "created": now, "modified": now, "name": "OBSIDIAN NEXUS", "identity_class": "system"}]
    for ind in indicators:
        if ind.ioc_type in hash_name:
            pattern = f"[file:hashes.'{hash_name[ind.ioc_type]}' = '{ind.value}']"
        elif ind.ioc_type in rev:
            v = ind.value.replace("\\", "\\\\").replace("'", "\\'")
            pattern = f"[{rev[ind.ioc_type]}:value = '{v}']"
        elif ind.ioc_type == "cidr":
            pattern = f"[{'ipv6-addr' if ':' in ind.value else 'ipv4-addr'}:value = '{ind.value}']"
        else:
            continue
        obj = {"type": "indicator", "spec_version": "2.1",
               "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, ind.ioc_type + ':' + ind.value)}",
               "created": ind.created_at.strftime("%Y-%m-%dT%H:%M:%S.000Z") if ind.created_at else now, "modified": now,
               "created_by_ref": objects[0]["id"], "name": f"{ind.ioc_type}: {ind.value}"[:250],
               "description": ind.description or "", "pattern": pattern, "pattern_type": "stix",
               "valid_from": (ind.first_seen or datetime.now(UTC)).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
               "confidence": ind.confidence, "labels": list(ind.tags or []),
               "indicator_types": ["malicious-activity"] if ind.risk_score >= 65 else ["anomalous-activity"]}
        if ind.valid_until:
            obj["valid_until"] = ind.valid_until.strftime("%Y-%m-%dT%H:%M:%S.000Z")
        objects.append(obj)
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}


_MISP_TYPES = {"ip-src": "ipv4", "ip-dst": "ipv4", "ip": "ipv4", "domain": "domain", "hostname": "domain", "url": "url", "md5": "md5",
               "sha1": "sha1", "sha256": "sha256", "email-src": "email", "email-dst": "email", "link": "url"}


def import_misp(data: str | dict) -> list[dict]:
    doc = json.loads(data) if isinstance(data, str) else data
    events = doc if isinstance(doc, list) else [doc]
    out = []
    for item in events:
        ev = item.get("Event", item)
        tags = [t.get("name") for t in ev.get("Tag", []) if t.get("name")]
        actor = next((t.split("=", 1)[1].strip('"') for t in tags if t.startswith("misp-galaxy:threat-actor=")), "")
        mitre = [m.group(0) for t in tags for m in [re.search(r"T\d{4}(?:\.\d{3})?", t)] if m and "attack-pattern" in t]
        attrs = list(ev.get("Attribute", []))
        for obj in ev.get("Object", []):
            attrs.extend(obj.get("Attribute", []))
        for a in attrs:
            raw_type = a.get("type", "")
            values = [a.get("value", "")]
            if "|" in raw_type:  # e.g. domain|ip, filename|sha256
                parts, vparts = raw_type.split("|"), a.get("value", "").split("|")
                pairs = list(zip(parts, vparts, strict=False))  # MISP composite values may be malformed
            else:
                pairs = [(raw_type, values[0])]
            for t, v in pairs:
                if t not in _MISP_TYPES:
                    continue
                try:
                    typ, val = normalize(v, _MISP_TYPES[t] if _MISP_TYPES[t] != "ipv4" else None)
                except ValueError:
                    continue
                out.append({"type": typ, "value": val, "confidence": 75 if a.get("to_ids") else 40,
                            "description": a.get("comment") or ev.get("info", ""), "tags": tags,
                            "threat_actor": actor, "campaign": ev.get("info", "")[:128], "mitre_techniques": mitre})
    return out


def import_csv(text: str) -> list[dict]:
    reader = csv.DictReader(io.StringIO(text))
    out = []
    for row in reader:
        row = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
        value = row.get("value") or row.get("indicator") or row.get("ioc")
        if not value:
            continue
        try:
            typ, val = normalize(value, row.get("type") or None)
        except ValueError:
            continue
        out.append({"type": typ, "value": val, "confidence": int(row["confidence"]) if row.get("confidence", "").isdigit() else 50,
                    "description": row.get("description", ""), "tags": [t for t in row.get("tags", "").split(";") if t],
                    "threat_actor": row.get("threat_actor", ""), "malware_family": row.get("malware", "")})
    return out


def import_text(text: str) -> list[dict]:
    return [{**i, "confidence": 40, "description": "extracted from text"} for i in extract(text)]


def export_csv(indicators: list) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["type", "value", "risk_score", "severity", "confidence", "status", "tlp", "tags", "threat_actor",
                "malware_family", "first_seen", "last_seen", "valid_until", "sources"])
    for i in indicators:
        w.writerow(csvsafe.row([i.ioc_type, i.value, i.risk_score, i.severity, i.confidence, i.status, i.tlp, ";".join(i.tags or []),
                                i.threat_actor, i.malware_family, i.first_seen, i.last_seen, i.valid_until or "",
                                ";".join(i.sources or [])]))
    return buf.getvalue()
