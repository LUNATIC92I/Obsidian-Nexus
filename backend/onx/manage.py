"""Operator commands, run in the API image: `python -m onx.manage <command>`.

  check-config     report what ONX_ENV=production would refuse, without starting the API
  migrate          apply database migrations (the API also does it at start unless ONX_AUTO_MIGRATE=false)
  reindex-events   rebuild the OpenSearch mirror from PostgreSQL (after a restore or an indexing outage)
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


def reindex_events(batch: int) -> int:
    from sqlalchemy import select

    from onx.db import SessionLocal
    from onx.models import SecurityEvent
    from onx.soc import eventstore
    from onx.soc.service import EVENT_COLUMNS
    if not eventstore.enabled():
        print("OpenSearch is not configured (ONX_EVENT_STORE=opensearch and ONX_OPENSEARCH_URL)", file=sys.stderr)
        return 2
    done, last = 0, 0
    cols = [SecurityEvent.id, *(getattr(SecurityEvent, c) for c in EVENT_COLUMNS if c != "raw")]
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


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m onx.manage", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check-config")
    sub.add_parser("migrate")
    r = sub.add_parser("reindex-events")
    r.add_argument("--batch", type=int, default=2000)
    a = ap.parse_args(argv)
    if a.cmd == "check-config":
        return check_config()
    if a.cmd == "migrate":
        return migrate()
    return reindex_events(a.batch)


if __name__ == "__main__":
    raise SystemExit(main())
