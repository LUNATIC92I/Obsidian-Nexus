"""Evidence intake, integrity verification and chain of custody."""
from __future__ import annotations

import json
import re

from sqlalchemy.orm import Session

from onx.core import audit
from onx.core.security import sha256_hex
from onx.core.storage import get_storage
from onx.forensics.analysis import analyze, hashes
from onx.models import CustodyEntry, Evidence, utcnow

MAX_EVIDENCE = 200 * 1024 * 1024


def _entry_hash(prev: str, e: CustodyEntry) -> str:
    ts = e.ts.replace(tzinfo=None).isoformat(timespec="seconds")
    body = json.dumps({"ts": ts, "actor": e.actor, "action": e.action, "note": e.note, "sha256": e.sha256_observed}, sort_keys=True)
    return sha256_hex((prev + body).encode())


def add_custody(db: Session, ev: Evidence, actor: str, action: str, note: str = "", observed: str | None = None) -> CustodyEntry:
    prev = ev.custody[-1].hash if ev.custody else "0" * 64
    entry = CustodyEntry(evidence_id=ev.id, ts=utcnow().replace(microsecond=0), actor=actor, action=action, note=note[:2000],
                         sha256_observed=observed or ev.sha256, prev_hash=prev, hash="")
    entry.hash = _entry_hash(prev, entry)
    db.add(entry)
    db.flush()
    db.refresh(ev)
    return entry


def intake(db: Session, data: bytes, name: str, actor: str, case_id: int | None = None, description: str = "",
           source_host: str = "", is_demo: bool = False, run_analysis: bool = True) -> Evidence:
    if len(data) > MAX_EVIDENCE:
        raise ValueError("evidence larger than 200 MiB must be registered by reference")
    h = hashes(data)
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", name)[-120:] or "evidence.bin"
    key = f"evidence/{h['sha256'][:2]}/{h['sha256']}/{safe}"
    store = get_storage()
    if not store.exists(key):
        store.put(key, data)
    ev = Evidence(case_id=case_id, name=name[:512], description=description, storage_key=key, size=len(data), md5=h["md5"],
                  sha1=h["sha1"], sha256=h["sha256"], collected_by=actor, source_host=source_host, is_demo=is_demo)
    db.add(ev)
    db.flush()
    add_custody(db, ev, actor, "collected", f"intake via ONX, original name '{name}'")
    if run_analysis:
        ev.analysis = analyze(data, name)
        add_custody(db, ev, "system", "analyzed", "automatic static analysis")
    db.commit()
    audit.record(db, actor, "evidence.collected", f"evidence:{ev.id}", details={"sha256": ev.sha256, "size": ev.size, "case_id": case_id})
    return ev


def verify(db: Session, ev: Evidence, actor: str) -> dict:
    data = get_storage().get(ev.storage_key)
    observed = hashes(data)["sha256"]
    intact = observed == ev.sha256
    prev = "0" * 64
    chain_ok = True
    for c in ev.custody:
        if c.prev_hash != prev or _entry_hash(prev, c) != c.hash:
            chain_ok = False
            break
        prev = c.hash
    add_custody(db, ev, actor, "verified", f"integrity {'OK' if intact else 'MISMATCH'}, custody chain {'OK' if chain_ok else 'BROKEN'}", observed)
    db.commit()
    audit.record(db, actor, "evidence.verified", f"evidence:{ev.id}", "success" if intact and chain_ok else "failure",
                 {"observed_sha256": observed})
    return {"evidence_id": ev.id, "expected_sha256": ev.sha256, "observed_sha256": observed, "content_intact": intact, "custody_chain_intact": chain_ok}


def read(db: Session, ev: Evidence, actor: str, purpose: str) -> bytes:
    data = get_storage().get(ev.storage_key)
    add_custody(db, ev, actor, "exported", purpose)
    db.commit()
    return data
