"""Tamper-evident audit log: every entry is chained to the previous one by SHA-256."""
from __future__ import annotations

import json
from datetime import UTC, datetime

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from onx.core.security import sha256_hex
from onx.core.tenancy import PLATFORM_TENANT, tenant_of
from onx.models import AuditLog, utcnow

GENESIS = "0" * 64
# Appends are serialized: two requests reading the same last hash would fork the chain, and the
# verification would then report tampering. The lock lasts until the caller's transaction ends.
APPEND_LOCK = 7_403_121


def _canonical(entry: AuditLog) -> bytes:
    ts = entry.ts
    if isinstance(ts, datetime):
        if ts.tzinfo is not None:
            ts = ts.astimezone(UTC)
        ts_s = ts.replace(tzinfo=None).isoformat(timespec="microseconds")
    else:
        ts_s = str(ts)
    body = {"ts": ts_s, "actor": entry.actor, "actor_type": entry.actor_type, "action": entry.action,
            "resource": entry.resource, "outcome": entry.outcome, "ip": entry.ip, "details": entry.details}
    if entry.tenant_id not in (None, PLATFORM_TENANT):  # entries written before tenants existed keep their hash
        body["tenant"] = entry.tenant_id
    return json.dumps(body, sort_keys=True, separators=(",", ":"), default=str).encode()


def record(db: Session, actor: str, action: str, resource: str = "", outcome: str = "success",
           details: dict | None = None, ip: str = "", actor_type: str = "user", commit: bool = True,
           tenant_id: int | None = None) -> AuditLog:
    """Appends to the one chain shared by all tenants; the entry belongs to `tenant_id` (default: the session's)."""
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": APPEND_LOCK})
    last = db.execute(select(AuditLog.hash).order_by(AuditLog.id.desc()).limit(1),
                      execution_options={"all_tenants": True}).scalar()
    entry = AuditLog(ts=utcnow(), actor=actor, actor_type=actor_type, action=action, resource=resource,
                     outcome=outcome, ip=ip, details=_jsonable(details or {}), prev_hash=last or GENESIS,
                     tenant_id=tenant_id or tenant_of(db))
    entry.hash = sha256_hex(entry.prev_hash.encode() + _canonical(entry))
    db.add(entry)
    if commit:
        db.commit()
    else:
        db.flush()
    return entry


def verify_chain(db: Session) -> dict:
    prev = GENESIS
    count = 0
    rows = db.execute(select(AuditLog).order_by(AuditLog.id), execution_options={"all_tenants": True}).scalars()
    for entry in rows:
        count += 1
        if entry.prev_hash != prev:
            return {"valid": False, "entries": count, "broken_at": entry.id, "reason": "prev_hash mismatch"}
        if sha256_hex(entry.prev_hash.encode() + _canonical(entry)) != entry.hash:
            return {"valid": False, "entries": count, "broken_at": entry.id, "reason": "content hash mismatch"}
        prev = entry.hash
    return {"valid": True, "entries": count, "head": prev}


def _jsonable(d: dict) -> dict:
    return json.loads(json.dumps(d, default=str))
