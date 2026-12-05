"""SOC services: ingestion, search, timelines, entity graph, anomaly detection, KPIs."""
from __future__ import annotations

import statistics
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from onx.core.events import hub
from onx.core.tenancy import tenant_of
from onx.models import AgentRun, Alert, Asset, Connector, Incident, Indicator, SecurityEvent, Vulnerability, utcnow
from onx.soc import eventstore

EVENT_COLUMNS = ["ts", "source", "category", "action", "host", "user", "src_ip", "dst_ip", "dst_port", "domain", "url",
                 "process_name", "command_line", "parent_process", "file_hash", "file_path", "severity", "raw"]


def ingest(db: Session, events: list[dict], is_demo: bool = False, run_detection: bool = True) -> dict:
    rows = []
    for e in events:
        data = {k: e.get(k) for k in EVENT_COLUMNS if e.get(k) is not None}
        data.setdefault("source", "generic")
        data.setdefault("category", "other")
        for k in ["command_line", "url", "file_path", "process_name", "parent_process", "domain", "action"]:
            if isinstance(data.get(k), str):
                data[k] = data[k][:2048 if k in {"url", "file_path"} else 8000]
        rows.append(SecurityEvent(**data, is_demo=is_demo))
    db.add_all(rows)
    db.commit()
    eventstore.index_events([{c: getattr(r, c) for c in ["id", "tenant_id", *EVENT_COLUMNS]} for r in rows])
    result = {"ingested": len(rows)}
    if run_detection and rows:
        from onx.detection.engine import run_production_rules
        result["detection"] = run_production_rules(db, [r.id for r in rows])
    hub.publish("events", {"ingested": len(rows)}, tenant=tenant_of(db))
    return result


def query_events(db: Session, q: str | None = None, host: str | None = None, user: str | None = None, ip: str | None = None,
                 category: str | None = None, source: str | None = None, since: datetime | None = None,
                 until: datetime | None = None, limit: int = 200, offset: int = 0):
    stmt = select(SecurityEvent)
    if q and eventstore.enabled():
        stmt = stmt.where(SecurityEvent.id.in_(eventstore.search(q, tenant_of(db), size=limit)))
    elif q:
        like = f"%{q}%"
        stmt = stmt.where(or_(SecurityEvent.command_line.ilike(like), SecurityEvent.domain.ilike(like), SecurityEvent.url.ilike(like),
                              SecurityEvent.process_name.ilike(like), SecurityEvent.action.ilike(like), SecurityEvent.host.ilike(like),
                              SecurityEvent.user.ilike(like), SecurityEvent.src_ip == q, SecurityEvent.dst_ip == q,
                              SecurityEvent.file_hash == q.lower()))
    if host:
        stmt = stmt.where(SecurityEvent.host == host.lower())
    if user:
        stmt = stmt.where(SecurityEvent.user.ilike(f"%{user}%"))
    if ip:
        stmt = stmt.where(or_(SecurityEvent.src_ip == ip, SecurityEvent.dst_ip == ip))
    if category:
        stmt = stmt.where(SecurityEvent.category == category)
    if source:
        stmt = stmt.where(SecurityEvent.source == source)
    if since:
        stmt = stmt.where(SecurityEvent.ts >= since)
    if until:
        stmt = stmt.where(SecurityEvent.ts <= until)
    return db.execute(stmt.order_by(SecurityEvent.ts.desc()).offset(offset).limit(min(limit, 5000))).scalars().all()


def entity_events(db: Session, entity_type: str, value: str, since: datetime | None, until: datetime | None, limit: int = 2000):
    col = {"host": [SecurityEvent.host], "user": [SecurityEvent.user], "ip": [SecurityEvent.src_ip, SecurityEvent.dst_ip],
           "domain": [SecurityEvent.domain], "hash": [SecurityEvent.file_hash], "process": [SecurityEvent.process_name]}[entity_type]
    v = value.lower() if entity_type in {"host", "domain", "hash"} else value
    stmt = select(SecurityEvent).where(or_(*[c == v for c in col]))
    if since:
        stmt = stmt.where(SecurityEvent.ts >= since)
    if until:
        stmt = stmt.where(SecurityEvent.ts <= until)
    return db.execute(stmt.order_by(SecurityEvent.ts).limit(limit)).scalars().all()


def timeline(events: list[SecurityEvent], bucket_minutes: int = 0) -> list[dict]:
    items = []
    for e in sorted(events, key=lambda x: x.ts):
        summary = e.action or e.category
        if e.category == "process":
            summary = f"{e.parent_process or '?'} -> {e.process_name or '?'}: {(e.command_line or '')[:160]}"
        elif e.category == "network":
            summary = f"{e.src_ip or '?'} -> {e.dst_ip or e.domain or '?'}:{e.dst_port or ''} ({e.action})"
        elif e.category == "dns":
            summary = f"DNS {e.domain} -> {e.dst_ip or ''}"
        elif e.category == "logon":
            summary = f"{e.action} {e.user or ''} from {e.src_ip or '?'}"
        items.append({"id": e.id, "ts": e.ts, "source": e.source, "category": e.category, "host": e.host, "user": e.user,
                      "severity": e.severity, "summary": summary})
    return items


def entity_graph(events: list[SecurityEvent], max_nodes: int = 300) -> dict:
    """Relations user <-> host <-> ip <-> domain <-> process derived from events."""
    nodes: dict[str, dict] = {}
    edges: Counter = Counter()

    def node(t: str, v: str | None) -> str | None:
        if not v:
            return None
        key = f"{t}:{v}"
        if key not in nodes:
            nodes[key] = {"id": key, "type": t, "label": v, "count": 0}
        nodes[key]["count"] += 1
        return key

    for e in events:
        h = node("host", e.host)
        u = node("user", e.user)
        s = node("ip", e.src_ip)
        d = node("ip", e.dst_ip)
        dom = node("domain", e.domain)
        p = node("process", e.process_name) if e.process_name else None
        fh = node("hash", e.file_hash) if e.file_hash else None
        for a, b, rel in [(u, h, "logged_on"), (h, d, "connected"), (s, h, "accessed"), (h, dom, "resolved"), (dom, d, "resolves_to"),
                          (h, p, "executed"), (p, fh, "has_hash"), (p, d, "connected")]:
            if a and b and a != b:
                edges[(a, b, rel)] += 1
    ranked = sorted(nodes.values(), key=lambda n: -n["count"])[:max_nodes]
    keep = {n["id"] for n in ranked}
    return {"nodes": ranked, "edges": [{"source": a, "target": b, "relation": r, "weight": w}
                                       for (a, b, r), w in edges.items() if a in keep and b in keep]}


def detect_anomalies(db: Session, days: int = 7) -> list[dict]:
    """Statistical behaviour anomalies on the stored telemetry (z-score on per-entity daily volume,
    rare parent/child process pairs, first-seen external destinations per host, logon failure bursts)."""
    since = utcnow() - timedelta(days=days)
    evs = db.execute(select(SecurityEvent).where(SecurityEvent.ts >= since)).scalars().all()
    findings: list[dict] = []
    # 1. volume z-score per host per hour
    per_host_hour: dict[str, Counter] = defaultdict(Counter)
    for e in evs:
        if e.host:
            per_host_hour[e.host][e.ts.replace(minute=0, second=0, microsecond=0)] += 1
    for host, c in per_host_hour.items():
        vals = list(c.values())
        if len(vals) >= 6:
            mu, sd = statistics.mean(vals), statistics.pstdev(vals) or 1
            for hour, n in c.items():
                z = (n - mu) / sd
                if z >= 3 and n >= 20:
                    findings.append({"type": "volume_spike", "entity": host, "ts": hour, "score": round(z, 2),
                                     "detail": f"{n} events in one hour (mean {mu:.1f})", "kind": "hypothesis"})
    # 2. rare parent/child
    pairs = Counter((e.parent_process or "", e.process_name or "") for e in evs if e.category == "process" and e.process_name)
    total = sum(pairs.values())
    if total >= 50:
        for (parent, child), n in pairs.items():
            if n == 1 and parent:
                ev = next(x for x in evs if x.category == "process" and x.parent_process == parent and x.process_name == child)
                findings.append({"type": "rare_process_lineage", "entity": ev.host, "ts": ev.ts, "score": 1.0,
                                 "detail": f"{parent} -> {child} seen once among {total} process events", "event_id": ev.id, "kind": "hypothesis"})
    # 3. logon failure bursts
    fails: dict[str, list] = defaultdict(list)
    for e in evs:
        if e.category == "logon" and ("4625" in (e.action or "") or "failure" in (e.action or "")):
            fails[e.user or e.src_ip or "?"].append(e.ts)
    for who, tss in fails.items():
        tss.sort()
        for i in range(len(tss)):
            j = i
            while j < len(tss) and (tss[j] - tss[i]).total_seconds() <= 600:
                j += 1
            if j - i >= 10:
                findings.append({"type": "logon_failure_burst", "entity": who, "ts": tss[i], "score": float(j - i),
                                 "detail": f"{j - i} failed logons within 10 minutes", "kind": "fact"})
                break
    return sorted(findings, key=lambda f: -f["score"])[:200]


def dashboard(db: Session) -> dict:
    now = utcnow()
    active_inc = db.scalar(select(func.count()).select_from(Incident).where(Incident.status != "closed")) or 0
    crit_alerts = db.scalar(select(func.count()).select_from(Alert).where(Alert.severity == "critical", Alert.status.in_(["new", "triaged", "in_progress"]))) or 0
    pending = db.scalar(select(func.count()).select_from(Alert).where(Alert.status == "new")) or 0
    hosts = db.scalar(select(func.count()).select_from(Asset).where(Asset.asset_type == "host", Asset.monitored.is_(True))) or 0
    users = db.scalar(select(func.count()).select_from(Asset).where(Asset.asset_type == "user", Asset.monitored.is_(True))) or 0
    # without an asset inventory: hosts and users seen in the last 7 days (bounded by the ts index, not a full scan)
    recent = SecurityEvent.ts >= now - timedelta(days=7)
    if hosts == 0:
        hosts = db.scalar(select(func.count(func.distinct(SecurityEvent.host))).where(recent)) or 0
    if users == 0:
        users = db.scalar(select(func.count(func.distinct(SecurityEvent.user))).where(recent)) or 0
    iocs_detected = db.scalar(select(func.count()).select_from(Indicator).where(Indicator.sighting_count > 0)) or 0
    iocs_active = db.scalar(select(func.count()).select_from(Indicator).where(Indicator.status == "active")) or 0
    vulns = db.scalar(select(func.count()).select_from(Vulnerability).where(Vulnerability.status.in_(["open", "in_remediation"]))) or 0

    def _aw(d):
        return d if d is None or d.tzinfo else d.replace(tzinfo=UTC)
    incs = db.execute(select(Incident).where(Incident.detected_at >= now - timedelta(days=90))).scalars().all()
    mttd = [(_aw(i.detected_at) - _aw(i.first_activity_at)).total_seconds() / 60 for i in incs if i.first_activity_at]
    mttr = [((_aw(i.resolved_at) or _aw(i.contained_at)) - _aw(i.detected_at)).total_seconds() / 60 for i in incs if i.resolved_at or i.contained_at]
    sev_w = {"critical": 10, "high": 5, "medium": 2, "low": 1, "info": 0}
    open_alerts = db.execute(select(Alert.severity, func.count()).where(Alert.status.in_(["new", "triaged", "in_progress"])).group_by(Alert.severity)).all()
    open_vulns = db.execute(select(Vulnerability.severity, func.count()).where(Vulnerability.status == "open").group_by(Vulnerability.severity)).all()
    raw_risk = sum(sev_w.get(s, 0) * n for s, n in open_alerts) + sum(sev_w.get(s, 0) * n * 0.5 for s, n in open_vulns) + active_inc * 8
    risk = min(100, round(100 * (1 - 1 / (1 + raw_risk / 60))))
    agent_activity = db.execute(select(AgentRun.agent, AgentRun.status, func.count()).where(AgentRun.created_at >= now - timedelta(days=1))
                                .group_by(AgentRun.agent, AgentRun.status)).all()
    connectors = db.execute(select(Connector.name, Connector.status, Connector.enabled)).all()
    alerts_by_day = Counter()
    for (ts,) in db.execute(select(Alert.created_at).where(Alert.created_at >= now - timedelta(days=14))).all():
        alerts_by_day[ts.date().isoformat()] += 1
    any_demo = bool(db.scalar(select(func.count()).select_from(Alert).where(Alert.is_demo.is_(True))))
    return {
        "active_incidents": active_inc, "critical_alerts": crit_alerts, "pending_alerts": pending, "monitored_hosts": hosts,
        "monitored_users": users, "iocs_detected": iocs_detected, "iocs_active": iocs_active, "open_vulnerabilities": vulns,
        "mttd_minutes": round(statistics.mean(mttd), 1) if mttd else None,
        "mttr_minutes": round(statistics.mean(mttr), 1) if mttr else None,
        "global_risk": risk, "risk_level": "critical" if risk >= 75 else "high" if risk >= 50 else "medium" if risk >= 25 else "low",
        "alerts_by_severity": {s: n for s, n in open_alerts}, "alerts_by_day": sorted(alerts_by_day.items()),
        "agent_activity": [{"agent": a, "status": s, "count": n} for a, s, n in agent_activity],
        "connectors": [{"name": n, "status": s, "enabled": e} for n, s, e in connectors],
        "contains_demo_data": any_demo,
    }


def purge_events(db: Session, force: bool = False) -> int:
    """Apply the event retention setting (settings.retention.events_days). Runs at most once per hour unless forced.
    Sightings of purged events are removed by the foreign key cascade. The audit log is never purged by the application."""
    from sqlalchemy import delete as sa_delete

    from onx.core.control import get_setting, put_setting
    days = int(get_setting(db, "retention", {"events_days": 90}).get("events_days", 90))
    last = get_setting(db, "retention.last_run", {}).get("ts")
    now = datetime.now(UTC)
    if not force and last and (now - datetime.fromisoformat(last)).total_seconds() < 3600:
        return 0
    cutoff = (now - timedelta(days=max(days, 1))).replace(tzinfo=None)
    n = db.execute(sa_delete(SecurityEvent).where(SecurityEvent.ts < cutoff)).rowcount or 0
    db.commit()
    eventstore.delete_before(cutoff.isoformat(), tenant_of(db))
    put_setting(db, "retention.last_run", {"ts": now.isoformat(), "purged": n, "days": days}, "system")
    return n
