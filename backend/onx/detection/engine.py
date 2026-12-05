"""Detection rule execution: lab test bench, retro-hunt on stored events, streaming production rules."""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from onx.core.events import hub
from onx.core.tenancy import tenant_of
from onx.detection.sigma import SigmaError, evaluate, parse_rule, to_kql
from onx.models import Alert, DetectionRule, SecurityEvent, utcnow

EV_FIELDS = ["id", "ts", "source", "category", "action", "host", "user", "src_ip", "dst_ip", "dst_port", "domain", "url",
             "process_name", "command_line", "parent_process", "file_hash", "file_path", "severity", "raw", "is_demo"]


def event_dict(e: SecurityEvent) -> dict:
    return {f: getattr(e, f) for f in EV_FIELDS}


def validate(content: str) -> dict:
    try:
        rule = parse_rule(content)
        return {"valid": True, "title": rule.title, "level": rule.level, "mitre": rule.mitre, "kql": to_kql(rule)}
    except SigmaError as e:
        return {"valid": False, "error": str(e)}


def test_rule(content: str, events: list[dict], expected_match_ids: list | None = None) -> dict:
    """Evaluate a rule against supplied lab events (each needs an 'id'). Reports precision/recall when expectations given."""
    from onx.soc.normalize import parse_ts
    rule = parse_rule(content)
    prepared = []
    for i, e in enumerate(events):
        ev = dict(e)
        ev.setdefault("id", i + 1)
        ev["ts"] = parse_ts(ev.get("ts"))
        prepared.append(ev)
    matches = evaluate(rule, prepared)
    hit_ids = sorted({i for m in matches for i in m["event_ids"]}, key=str)
    out = {"matches": matches, "matched_event_ids": hit_ids, "events_tested": len(prepared)}
    if expected_match_ids is not None:
        exp = set(map(str, expected_match_ids))
        got = set(map(str, hit_ids))
        tp, fp, fn = len(exp & got), len(got - exp), len(exp - got)
        out.update({"true_positives": tp, "false_positives": fp, "false_negatives": fn,
                    "precision": round(tp / (tp + fp), 3) if tp + fp else None,
                    "recall": round(tp / (tp + fn), 3) if tp + fn else None, "passed": fp == 0 and fn == 0})
    return out


def run_rule_on_store(db: Session, rule_row: DetectionRule, days: int = 7, create_alerts: bool = False, limit: int = 50000) -> dict:
    rule = parse_rule(rule_row.content)
    since = utcnow() - timedelta(days=days)
    evs = db.execute(select(SecurityEvent).where(SecurityEvent.ts >= since).order_by(SecurityEvent.ts).limit(limit)).scalars().all()
    matches = evaluate(rule, [event_dict(e) for e in evs])
    alerts = _raise_alerts(db, rule_row, matches, {e.id: e for e in evs}) if create_alerts else 0
    rule_row.last_test = {"ts": utcnow().isoformat(), "mode": "retro", "days": days, "events": len(evs), "matches": len(matches)}
    rule_row.hit_count += len(matches)
    db.commit()
    return {"events_scanned": len(evs), "matches": matches[:500], "match_count": len(matches), "alerts_created": alerts}


def _raise_alerts(db: Session, rule_row: DetectionRule, matches: list[dict], by_id: dict) -> int:
    created = 0
    for m in matches:
        evs = [by_id[i] for i in m["event_ids"] if i in by_id]
        if not evs:
            continue
        first = evs[0]
        key = f"rule:{rule_row.id}:{first.host or m.get('group') or first.src_ip}"
        existing = db.execute(select(Alert).where(Alert.dedup_key == key, Alert.status.in_(["new", "triaged", "in_progress"]))).scalar_one_or_none()
        if existing:
            existing.event_ids = list(dict.fromkeys([*existing.event_ids, *m["event_ids"]]))[-500:]
            continue
        db.add(Alert(title=rule_row.title, description=rule_row.description or f"Detection rule #{rule_row.id} matched",
                     severity=rule_row.severity, source="detection_rule", rule_id=rule_row.id, host=first.host, user=first.user,
                     mitre_techniques=rule_row.mitre_techniques or [], event_ids=m["event_ids"][:500], first_event_at=first.ts,
                     dedup_key=key, is_demo=all(e.is_demo for e in evs)))
        db.flush()
        created += 1
    return created


def run_production_rules(db: Session, event_ids: list[int]) -> dict:
    """Streaming evaluation of production rules on newly ingested events (single-event and windowed rules)."""
    rules = db.execute(select(DetectionRule).where(DetectionRule.status == "production")).scalars().all()
    if not rules or not event_ids:
        return {"rules": len(rules), "alerts": 0}
    new_evs = db.execute(select(SecurityEvent).where(SecurityEvent.id.in_(event_ids))).scalars().all()
    total = 0
    for r in rules:
        try:
            rule = parse_rule(r.content)
        except SigmaError:
            continue
        pool = new_evs
        if "|" in rule.condition:  # aggregation: include recent context window
            lo = min(e.ts for e in new_evs) - timedelta(hours=1)
            pool = db.execute(select(SecurityEvent).where(SecurityEvent.ts >= lo).limit(50000)).scalars().all()
        matches = evaluate(rule, [event_dict(e) for e in pool])
        if matches:
            r.hit_count += len(matches)
            total += _raise_alerts(db, r, matches, {e.id: e for e in pool})
    db.commit()
    if total:
        hub.publish("alerts", {"created": total, "source": "detection_rule"}, tenant=tenant_of(db))
    return {"rules": len(rules), "alerts": total}
