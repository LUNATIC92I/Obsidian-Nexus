"""Connector lifecycle (configure, test, sync) and cross-module helpers (enrichment, CVE intel, webhooks)."""
from __future__ import annotations

import json
import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from onx.core.security import decrypt_secret, encrypt_secret
from onx.integrations.adapters import ADAPTERS
from onx.integrations.base import ConnectorError
from onx.models import CVE, Alert, Asset, Connector, Indicator, utcnow

log = logging.getLogger("onx.integrations")


def get_row(db: Session, key: str) -> Connector:
    if key not in ADAPTERS:
        raise KeyError(key)
    row = db.execute(select(Connector).where(Connector.name == key)).scalar_one_or_none()
    if row is None:
        row = Connector(name=key, status="not_configured" if ADAPTERS[key].fields else "configured")
        if ADAPTERS[key].level == "planned":
            row.status = "not_available"
        db.add(row)
        db.commit()
    return row


def secrets_of(row: Connector) -> dict:
    try:
        return json.loads(decrypt_secret(row.secrets_encrypted) or "{}")
    except json.JSONDecodeError:
        return {}


def configure(db: Session, key: str, values: dict, enabled: bool) -> Connector:
    a = ADAPTERS[key]
    row = get_row(db, key)
    cfg = dict(row.config)
    sec = secrets_of(row)
    for f in a.fields:
        if f.name in values and values[f.name] not in (None, ""):
            if f.secret:
                sec[f.name] = str(values[f.name])
            else:
                cfg[f.name] = str(values[f.name])
    missing = [f.label for f in a.fields if f.required and not (sec.get(f.name) if f.secret else cfg.get(f.name))]
    row.config, row.secrets_encrypted = cfg, encrypt_secret(json.dumps(sec))
    row.enabled = enabled and not missing and a.level != "planned"
    row.status = "not_available" if a.level == "planned" else ("not_configured" if missing else "configured")
    if not row.enabled and not missing and a.level != "planned":
        row.status = "disabled"
    row.last_error = f"missing: {', '.join(missing)}" if missing else ""
    db.commit()
    return row


def test(db: Session, key: str) -> dict:
    a = ADAPTERS[key]
    row = get_row(db, key)
    row.last_check = utcnow()
    try:
        res = a.test(row.config, secrets_of(row))
        row.status, row.last_error = "healthy", ""
    except (ConnectorError, KeyError) as e:
        res = {"ok": False, "error": str(e) if isinstance(e, ConnectorError) else f"missing configuration value {e}"}
        row.status, row.last_error = ("not_available" if a.level == "planned" else "error"), res["error"]
    db.commit()
    return res


def public(db: Session, key: str) -> dict:
    row = get_row(db, key)
    a = ADAPTERS[key]
    sec = secrets_of(row)
    return {**a.public(), "enabled": row.enabled, "status": row.status, "last_check": row.last_check, "last_error": row.last_error,
            "last_sync": row.last_sync, "sync_stats": row.sync_stats, "config": row.config,
            "secrets_set": sorted(k for k, v in sec.items() if v)}


def _enabled(db: Session, capability: str):
    for key, a in ADAPTERS.items():
        if capability in a.capabilities:
            row = db.execute(select(Connector).where(Connector.name == key)).scalar_one_or_none()
            if row is not None and row.enabled and row.status in {"configured", "healthy"}:
                yield key, a, row


def enrich_indicator(db: Session, ind: Indicator) -> dict:
    from onx.intelligence import ioc as iocmod
    from onx.intelligence.service import rescore
    providers, errors = [], {}
    enrichment = dict(ind.enrichment or {})
    enrichment["local"] = iocmod.local_analysis(ind.ioc_type, ind.value)
    for key, a, row in _enabled(db, "enrich"):
        try:
            r = a.enrich(row.config, secrets_of(row), ind.ioc_type, ind.value)
            if r is not None:
                enrichment[key] = {**r, "fetched_at": utcnow().isoformat()}
                providers.append(key)
        except ConnectorError as e:
            errors[key] = str(e)
    if ind.ioc_type in {"ipv4", "ipv6"}:
        from onx.integrations.geo import lookup
        g = lookup(ind.value)
        if g:
            ind.geo = g
        else:
            for p in providers:
                cc = enrichment[p].get("country")
                if cc:
                    ind.geo = {"country": cc, "source": p}
                    break
    ind.enrichment = enrichment
    rescore(ind)
    ind.history = [*(ind.history or []), {"ts": utcnow().isoformat(), "event": "enriched", "providers": providers}][-50:]
    db.commit()
    return {"providers": providers, "errors": errors}


def enrich_cve(db: Session, cve_id: str) -> dict:
    cve_id = cve_id.upper().strip()
    row = db.get(CVE, cve_id)
    if row is None:
        row = CVE(id=cve_id)
        db.add(row)
    used = []
    for key, a, conn in _enabled(db, "cve"):
        try:
            if key == "nvd":
                d = a.cve(conn.config, secrets_of(conn), cve_id)
                if d:
                    row.description, row.cvss_score, row.cvss_vector, row.cwe, row.references = d["description"], d["cvss_score"], d["cvss_vector"], d["cwe"], d["references"]
                    row.published = datetime.fromisoformat(d["published"]).replace(tzinfo=UTC) if d.get("published") else None
            elif key == "cisa_kev":
                row.known_exploited = cve_id in a.catalog()
            elif key == "epss":
                row.epss = a.score(cve_id)
            used.append(key)
        except ConnectorError as e:
            log.warning("CVE enrichment %s via %s failed: %s", cve_id, key, e)
    row.fetched_at = utcnow()
    row.source = ",".join(used) or row.source or "manual"
    db.commit()
    return {"cve": cve_id, "status": "enriched" if used else "no enabled CVE connector", "sources": used}


def send_webhook(db: Session, payload: dict) -> bool:
    row = db.execute(select(Connector).where(Connector.name == "webhook")).scalar_one_or_none()
    if not row or not row.enabled:
        return False
    from onx.integrations.base import http
    try:
        http("POST", row.config["url"], json=payload)
        return True
    except (ConnectorError, KeyError):
        return False


def upsert_assets(db: Session, key: str, items: list[dict]) -> int:
    """Create or refresh the assets a connector reports, matched by connector and vendor id (then by name).
    Owner, criticality and tags set by analysts are kept."""
    source = f"connector:{key}"
    known = {a.attributes.get("external_id") or a.name: a for a in db.execute(select(Asset).where(Asset.source == source)).scalars()}
    for it in items:
        ref = str(it.get("external_id") or it["name"])
        row = known.get(ref) or known.get(it["name"])
        if row is None:
            row = Asset(name=it["name"][:255], source=source, asset_type=it.get("asset_type", "host"))
            db.add(row)
            known[ref] = row
        row.hostname = it.get("hostname") or row.hostname
        row.ip = it.get("ip") or row.ip
        row.os = (it.get("os") or row.os or "")[:128]
        row.attributes = {**(row.attributes or {}), **(it.get("attributes") or {}), "external_id": ref, "synced_at": utcnow().isoformat()}
    db.commit()
    return len(items)


def sync(db: Session, key: str, hours: int = 24) -> dict:
    """Pull alerts / events / indicators from a connector into ONX."""
    a = ADAPTERS[key]
    row = get_row(db, key)
    if not row.enabled:
        raise ConnectorError("connector is disabled or not configured")
    since = (row.last_sync or utcnow() - timedelta(hours=hours))
    since = since if since.tzinfo else since.replace(tzinfo=UTC)
    cfg, sec = row.config, secrets_of(row)
    stats = {"alerts": 0, "events": 0, "indicators": 0, "assets": 0}
    from onx.soc.normalize import parse_ts
    if "pull_alerts" in a.capabilities:
        for al in a.pull_alerts(cfg, sec, since):
            if al.get("external_id") and db.execute(select(Alert.id).where(Alert.external_id == str(al["external_id"]))).first():
                continue
            db.add(Alert(title=str(al.get("title") or "external alert")[:500], description=str(al.get("description") or "")[:8000],
                         severity=al.get("severity", "medium"), source=f"connector:{key}", host=al.get("host"), user=al.get("user"),
                         mitre_techniques=[t for t in al.get("techniques", []) if t], external_id=str(al.get("external_id") or "") or None,
                         first_event_at=parse_ts(al.get("ts"))))
            stats["alerts"] += 1
        db.commit()
    if "pull_events" in a.capabilities:
        from onx.soc.service import ingest
        evs = a.pull_events(cfg, sec, since)
        for e in evs:
            e["ts"] = parse_ts(e.get("ts"))
        stats["events"] = ingest(db, evs)["ingested"] if evs else 0
    if "pull_indicators" in a.capabilities:
        from onx.intelligence.service import upsert
        items = a.pull_indicators(cfg, sec, since)
        stats["indicators"] = len(items)
        upsert(db, items, f"connector:{key}")
    if "pull_assets" in a.capabilities:
        stats["assets"] = upsert_assets(db, key, a.pull_assets(cfg, sec, since))
    row.last_sync, row.sync_stats, row.status = utcnow(), stats, "healthy"
    db.commit()
    return stats
