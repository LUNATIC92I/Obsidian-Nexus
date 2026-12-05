"""Operator commands, run in the API image: `python -m onx.manage <command>`.

  check-config     report what ONX_ENV=production would refuse, without starting the API
  migrate          apply database migrations (the API also does it at start unless ONX_AUTO_MIGRATE=false)
  reindex-events   rebuild the OpenSearch mirror from PostgreSQL (after a restore or an indexing outage)
  record-backup    note a completed backup (scripts/backup.sh calls it); exported as a metric for alerting
"""
from __future__ import annotations

import argparse
import os
import sys


def check_config() -> int:
    os.environ.setdefault("ONX_ENV", "production")
    from onx.config import Settings, production_problems
    env = os.environ["ONX_ENV"]
    s = Settings.__new__(Settings)  # read the settings without the start-up refusal, to list every problem
    for name, f in Settings.__dataclass_fields__.items():
        setattr(s, name, f.default_factory())  # type: ignore[misc]
    problems = production_problems(s)
    for p in problems:
        print(f"problem: {p}")
    print(f"{len(problems)} problem(s) for ONX_ENV=production" + ("" if env == "production" else f" (current ONX_ENV={env})"))
    return 1 if problems else 0


def migrate() -> int:
    from onx.db import migrate as run
    run()
    print("database schema is up to date")
    return 0


def reindex_events(batch: int, reset: bool = False) -> int:
    from sqlalchemy import select

    from onx.db import SessionLocal
    from onx.models import SecurityEvent
    from onx.soc import eventstore
    from onx.soc.service import EVENT_COLUMNS
    if not eventstore.enabled():
        print("OpenSearch is not configured (ONX_EVENT_STORE=opensearch and ONX_OPENSEARCH_URL)", file=sys.stderr)
        return 2
    if reset:  # events that are no longer in the database must leave the mirror too
        eventstore.drop_index()
        print("OpenSearch mirror removed")
    done, last = 0, 0
    cols = [SecurityEvent.id, SecurityEvent.tenant_id, *(getattr(SecurityEvent, c) for c in EVENT_COLUMNS if c != "raw")]
    with SessionLocal() as db:
        while True:
            rows = db.execute(select(*cols).where(SecurityEvent.id > last).order_by(SecurityEvent.id).limit(batch)).all()
            if not rows:
                break
            done += eventstore.index_events([dict(r._mapping) for r in rows], raise_errors=True)
            last = rows[-1].id
            print(f"indexed {done} events (up to id {last})", flush=True)
    print(f"done: {done} events in the OpenSearch mirror")
    return 0


def record_backup(location: str, size: int) -> int:
    from datetime import UTC, datetime

    from onx.core import audit
    from onx.core.control import put_setting
    from onx.core.observability import BACKUP_KEY
    from onx.db import SessionLocal
    ts = datetime.now(UTC).isoformat()
    with SessionLocal() as db:
        put_setting(db, BACKUP_KEY, {"ts": ts, "location": location, "bytes": size}, "system")
        audit.record(db, "system", "backup.completed", details={"location": location, "bytes": size}, actor_type="system")
    print(f"backup recorded at {ts}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m onx.manage", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check-config")
    sub.add_parser("migrate")
    r = sub.add_parser("reindex-events")
    r.add_argument("--batch", type=int, default=2000)
    r.add_argument("--reset", action="store_true", help="remove the mirror first (after a point-in-time recovery)")
    b = sub.add_parser("record-backup")
    b.add_argument("--location", required=True)
    b.add_argument("--bytes", type=int, default=0)
    a = ap.parse_args(argv)
    if a.cmd == "check-config":
        return check_config()
    if a.cmd == "migrate":
        return migrate()
    if a.cmd == "record-backup":
        return record_backup(a.location, a.bytes)
    return reindex_events(a.batch, a.reset)


if __name__ == "__main__":
    raise SystemExit(main())
