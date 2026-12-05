"""Events, SOC dashboard, alerts, incidents, cases (investigations), network/cloud views, global map."""
from __future__ import annotations

import ipaddress
from collections import Counter
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from onx.api.common import get_or_404, parse_dt, to_dict
from onx.api.deps import Principal, require
from onx.core import audit
from onx.core.tenancy import session_for
from onx.db import get_db
from onx.models import Alert, Asset, Case, Incident, Indicator, SecurityEvent, utcnow
from onx.soc import normalize as norm
from onx.soc.service import dashboard, detect_anomalies, entity_events, entity_graph, ingest, query_events, timeline

router = APIRouter(tags=["soc"])
MAX_INGEST = 25 * 1024 * 1024
INCIDENT_FLOW = {"open": {"investigating", "closed"}, "investigating": {"contained", "closed", "open"}, "contained": {"eradicated", "investigating"},
                 "eradicated": {"recovered"}, "recovered": {"closed"}, "closed": {"open"}}


def _ev(e: SecurityEvent, raw: bool = False) -> dict:
    return to_dict(e, set() if raw else {"raw"})


@router.post("/events/ingest")
async def ingest_events(request: Request, fmt: str | None = Query(None, pattern="^(onx|sysmon|windows|defender|sentinel|cloudtrail|zeek|cef)$"),
                        p: Principal = Depends(require("soc:write"))):
    # The body is read on the event loop (it arrives in chunks, stopped past the limit); parsing and the database work
    # run in the thread pool. An async endpoint that used a session here would block the loop while waiting for a pooled
    # connection held by threads that need the loop: under load every request stalled.
    chunks, size = [], 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > MAX_INGEST:
            raise HTTPException(413, "payload too large; split into batches")
        chunks.append(chunk)
    return await run_in_threadpool(_ingest, b"".join(chunks), fmt, p)


def _ingest(body: bytes, fmt: str | None, p: Principal) -> dict:
    try:
        evs = norm.parse_payload(body, fmt)
    except (ValueError, KeyError) as e:
        raise HTTPException(422, f"could not parse events: {e}") from e
    with session_for(p.tenant_id) as db:
        res = ingest(db, evs)
        audit.record(db, p.name, "events.ingested", details={"count": res["ingested"], "format": fmt}, ip=p.ip)
    return res


@router.get("/events")
def events(p: Principal = Depends(require("soc:read")), db: Session = Depends(get_db), q: str | None = None, host: str | None = None,
           user: str | None = None, ip: str | None = None, category: str | None = None, source: str | None = None,
           since: str | None = None, until: str | None = None, limit: int = Query(200, le=5000), offset: int = 0):
    return [_ev(e) for e in query_events(db, q, host, user, ip, category, source, parse_dt(since), parse_dt(until), limit, offset)]


@router.get("/events/{eid}")
def event(eid: int, p: Principal = Depends(require("soc:read")), db: Session = Depends(get_db)):
    return _ev(get_or_404(db, SecurityEvent, eid), raw=True)


@router.get("/investigate/timeline")
def inv_timeline(entity_type: str = Query(..., pattern="^(host|user|ip|domain|hash|process)$"), value: str = Query(..., max_length=512),
                 since: str | None = None, until: str | None = None, p: Principal = Depends(require("soc:read")), db: Session = Depends(get_db)):
    evs = entity_events(db, entity_type, value, parse_dt(since), parse_dt(until))
    return {"entity": {"type": entity_type, "value": value}, "timeline": timeline(evs), "graph": entity_graph(evs)}


@router.get("/investigate/graph")
def inv_graph(hours: int = Query(24, ge=1, le=720), host: str | None = None, p: Principal = Depends(require("soc:read")), db: Session = Depends(get_db)):
    evs = query_events(db, host=host, since=utcnow() - timedelta(hours=hours), limit=5000)
    return entity_graph(evs)


@router.get("/investigate/anomalies")
def anomalies(days: int = Query(7, ge=1, le=90), p: Principal = Depends(require("soc:read")), db: Session = Depends(get_db)):
    return detect_anomalies(db, days)


@router.get("/soc/dashboard")
def soc_dashboard(p: Principal = Depends(require("soc:read")), db: Session = Depends(get_db)):
    return dashboard(db)


# ------------------------------------------------------------------------------- alerts
class AlertPatch(BaseModel):
    status: str | None = Field(None, pattern="^(new|triaged|in_progress|closed|false_positive)$")
    assigned_to: str | None = None
    severity: str | None = Field(None, pattern="^(info|low|medium|high|critical)$")


class AlertIn(BaseModel):
    title: str = Field(min_length=3, max_length=500)
    severity: str = Field(pattern="^(info|low|medium|high|critical)$")
    description: str = ""
    host: str | None = None
    user: str | None = None
    mitre_techniques: list[str] = []


@router.get("/alerts")
def alerts(p: Principal = Depends(require("soc:read")), db: Session = Depends(get_db), status: str | None = None, severity: str | None = None,
           source: str | None = None, q: str | None = None, limit: int = Query(200, le=2000), offset: int = 0):
    stmt = select(Alert)
    if status:
        stmt = stmt.where(Alert.status.in_(status.split(",")))
    if severity:
        stmt = stmt.where(Alert.severity.in_(severity.split(",")))
    if source:
        stmt = stmt.where(Alert.source.ilike(f"{source}%"))
    if q:
        stmt = stmt.where(or_(Alert.title.ilike(f"%{q}%"), Alert.host.ilike(f"%{q}%"), Alert.user.ilike(f"%{q}%")))
    return [to_dict(a) for a in db.execute(stmt.order_by(Alert.id.desc()).offset(offset).limit(limit)).scalars()]


@router.post("/alerts", status_code=201)
def create_alert(body: AlertIn, p: Principal = Depends(require("soc:write")), db: Session = Depends(get_db)):
    a = Alert(**body.model_dump(), source="manual")
    db.add(a)
    db.commit()
    audit.record(db, p.name, "alert.created", f"alert:{a.id}", ip=p.ip)
    return to_dict(a)


@router.get("/alerts/{aid}")
def alert(aid: int, p: Principal = Depends(require("soc:read")), db: Session = Depends(get_db)):
    a = get_or_404(db, Alert, aid)
    evs = db.execute(select(SecurityEvent).where(SecurityEvent.id.in_(a.event_ids[:200]))).scalars().all()
    inds = db.execute(select(Indicator).where(Indicator.id.in_(a.indicator_ids))).scalars().all()
    from onx.hunting.mitre import technique
    return {**to_dict(a), "events": [_ev(e) for e in evs], "indicators": [to_dict(i, {"history"}) for i in inds],
            "techniques": [technique(t) for t in a.mitre_techniques]}


@router.patch("/alerts/{aid}")
def patch_alert(aid: int, body: AlertPatch, p: Principal = Depends(require("soc:write")), db: Session = Depends(get_db)):
    a = get_or_404(db, Alert, aid)
    ch = body.model_dump(exclude_none=True)
    for k, v in ch.items():
        setattr(a, k, v)
    if ch.get("status") in {"triaged", "in_progress"} and not a.acknowledged_at:
        a.acknowledged_at = utcnow()
    db.commit()
    audit.record(db, p.name, "alert.updated", f"alert:{aid}", details=ch, ip=p.ip)
    return to_dict(a)


class EscalateIn(BaseModel):
    alert_ids: list[int] = Field(min_length=1)
    title: str | None = None
    incident_id: int | None = None


@router.post("/alerts/escalate")
def escalate(body: EscalateIn, p: Principal = Depends(require("incidents:write")), db: Session = Depends(get_db)):
    als = db.execute(select(Alert).where(Alert.id.in_(body.alert_ids))).scalars().all()
    if not als:
        raise HTTPException(404, "no alerts")
    sev_rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    if body.incident_id:
        inc = get_or_404(db, Incident, body.incident_id)
    else:
        top = max(als, key=lambda a: sev_rank.get(a.severity, 0))
        inc = Incident(title=body.title or top.title, severity=top.severity, description="\n".join(f"- {a.title}" for a in als),
                       mitre_techniques=sorted({t for a in als for t in a.mitre_techniques}),
                       affected_assets=sorted({x for a in als for x in [a.host, a.user] if x}),
                       first_activity_at=min((a.first_event_at or a.created_at) for a in als), assigned_to=p.name,
                       is_demo=all(a.is_demo for a in als))
        db.add(inc)
        db.flush()
    for a in als:
        a.incident_id, a.status = inc.id, "in_progress"
        a.acknowledged_at = a.acknowledged_at or utcnow()
    db.commit()
    audit.record(db, p.name, "incident.escalated", f"incident:{inc.id}", details={"alerts": body.alert_ids}, ip=p.ip)
    return to_dict(inc)


# ------------------------------------------------------------------------------- incidents
class IncidentIn(BaseModel):
    title: str = Field(min_length=3, max_length=500)
    severity: str = Field(pattern="^(low|medium|high|critical)$")
    description: str = ""
    category: str = "unknown"
    assigned_to: str | None = None
    first_activity_at: str | None = None


class IncidentPatch(BaseModel):
    status: str | None = None
    severity: str | None = Field(None, pattern="^(low|medium|high|critical)$")
    assigned_to: str | None = None
    category: str | None = None
    description: str | None = None


class NoteIn(BaseModel):
    text: str = Field(min_length=1, max_length=8000)
    kind: str = Field("note", pattern="^(note|fact|hypothesis|action)$")


class TaskIn(BaseModel):
    title: str = Field(min_length=1, max_length=500)
    done: bool = False


@router.get("/incidents")
def incidents(p: Principal = Depends(require("incidents:read")), db: Session = Depends(get_db), status: str | None = None, limit: int = 200):
    stmt = select(Incident)
    if status:
        stmt = stmt.where(Incident.status.in_(status.split(",")))
    return [{**to_dict(i), "alert_count": len(i.alerts)} for i in db.execute(stmt.order_by(Incident.id.desc()).limit(min(limit, 1000))).scalars()]


@router.post("/incidents", status_code=201)
def create_incident(body: IncidentIn, p: Principal = Depends(require("incidents:write")), db: Session = Depends(get_db)):
    data = body.model_dump()
    data["first_activity_at"] = parse_dt(data.pop("first_activity_at"))
    inc = Incident(**data)
    db.add(inc)
    db.commit()
    audit.record(db, p.name, "incident.created", f"incident:{inc.id}", ip=p.ip)
    return to_dict(inc)


@router.get("/incidents/{iid}")
def incident(iid: int, p: Principal = Depends(require("incidents:read")), db: Session = Depends(get_db)):
    inc = get_or_404(db, Incident, iid)
    ev_ids = [e for a in inc.alerts for e in a.event_ids][:2000]
    evs = db.execute(select(SecurityEvent).where(SecurityEvent.id.in_(ev_ids))).scalars().all()
    from onx.hunting.mitre import technique
    return {**to_dict(inc), "alerts": [to_dict(a) for a in inc.alerts], "timeline": timeline(evs), "graph": entity_graph(evs),
            "techniques": [technique(t) for t in inc.mitre_techniques], "allowed_transitions": sorted(INCIDENT_FLOW.get(inc.status, []))}


@router.patch("/incidents/{iid}")
def patch_incident(iid: int, body: IncidentPatch, p: Principal = Depends(require("incidents:write")), db: Session = Depends(get_db)):
    inc = get_or_404(db, Incident, iid)
    ch = body.model_dump(exclude_none=True)
    if "status" in ch and ch["status"] != inc.status:
        if ch["status"] not in INCIDENT_FLOW.get(inc.status, set()):
            raise HTTPException(409, f"transition {inc.status} -> {ch['status']} not allowed")
        now = utcnow()
        if ch["status"] == "contained":
            inc.contained_at = now
        if ch["status"] == "closed":
            inc.resolved_at = now
        inc.notes = [*inc.notes, {"ts": now.isoformat(), "by": p.name, "kind": "action", "text": f"status {inc.status} -> {ch['status']}"}]
    for k, v in ch.items():
        setattr(inc, k, v)
    db.commit()
    audit.record(db, p.name, "incident.updated", f"incident:{iid}", details=ch, ip=p.ip)
    return to_dict(inc)


@router.post("/incidents/{iid}/notes")
def add_note(iid: int, body: NoteIn, p: Principal = Depends(require("incidents:write")), db: Session = Depends(get_db)):
    inc = get_or_404(db, Incident, iid)
    inc.notes = [*inc.notes, {"ts": utcnow().isoformat(), "by": p.name, "kind": body.kind, "text": body.text}]
    db.commit()
    return inc.notes


@router.post("/incidents/{iid}/tasks")
def add_task(iid: int, body: TaskIn, p: Principal = Depends(require("incidents:write")), db: Session = Depends(get_db)):
    inc = get_or_404(db, Incident, iid)
    inc.tasks = [*inc.tasks, {"id": len(inc.tasks) + 1, "title": body.title, "done": body.done, "by": p.name, "ts": utcnow().isoformat()}]
    db.commit()
    return inc.tasks


@router.patch("/incidents/{iid}/tasks/{tid}")
def toggle_task(iid: int, tid: int, body: TaskIn, p: Principal = Depends(require("incidents:write")), db: Session = Depends(get_db)):
    inc = get_or_404(db, Incident, iid)
    inc.tasks = [{**t, "done": body.done, "title": body.title} if t["id"] == tid else t for t in inc.tasks]
    db.commit()
    return inc.tasks


@router.post("/incidents/{iid}/push/{connector}")
def push_incident(iid: int, connector: str, p: Principal = Depends(require("integrations:execute")), db: Session = Depends(get_db)):
    from onx.integrations.adapters import ADAPTERS
    from onx.integrations.base import ConnectorError
    from onx.integrations.service import get_row, secrets_of
    inc = get_or_404(db, Incident, iid)
    a = ADAPTERS.get(connector)
    if not a or "push_case" not in a.capabilities:
        raise HTTPException(422, "connector cannot receive cases")
    row = get_row(db, connector)
    if not row.enabled:
        raise HTTPException(409, "connector not enabled")
    try:
        r = a.push_case(row.config, secrets_of(row), {"title": inc.title, "description": inc.description, "severity": inc.severity,
                                                      "techniques": inc.mitre_techniques})
    except ConnectorError as e:
        raise HTTPException(502, str(e)) from e
    inc.notes = [*inc.notes, {"ts": utcnow().isoformat(), "by": p.name, "kind": "action", "text": f"pushed to {connector}: {r}"}]
    db.commit()
    audit.record(db, p.name, "incident.pushed", f"incident:{iid}", details={"connector": connector, **r}, ip=p.ip)
    return r


# ------------------------------------------------------------------------------- cases (investigation dossiers)
class CaseIn(BaseModel):
    title: str = Field(min_length=3, max_length=500)
    summary: str = ""
    kind: str = Field("investigation", pattern="^(investigation|forensics|hunt)$")
    entities: list[dict] = []
    time_from: str | None = None
    time_to: str | None = None


class FindingIn(BaseModel):
    text: str = Field(min_length=1, max_length=8000)
    kind: str = Field(pattern="^(fact|hypothesis)$")
    confidence: int = Field(50, ge=0, le=100)
    refs: list[str] = []


@router.get("/cases")
def cases(p: Principal = Depends(require("soc:read")), db: Session = Depends(get_db)):
    return [to_dict(c) for c in db.execute(select(Case).order_by(Case.id.desc()).limit(500)).scalars()]


@router.post("/cases", status_code=201)
def create_case(body: CaseIn, p: Principal = Depends(require("soc:write")), db: Session = Depends(get_db)):
    c = Case(title=body.title, summary=body.summary, kind=body.kind, entities=body.entities, owner=p.name,
             time_from=parse_dt(body.time_from), time_to=parse_dt(body.time_to))
    db.add(c)
    db.commit()
    audit.record(db, p.name, "case.created", f"case:{c.id}", ip=p.ip)
    return to_dict(c)


@router.get("/cases/{cid}")
def case(cid: int, p: Principal = Depends(require("soc:read")), db: Session = Depends(get_db)):
    c = get_or_404(db, Case, cid)
    evs: list[SecurityEvent] = list(db.execute(select(SecurityEvent).where(SecurityEvent.id.in_(c.event_ids[:5000]))).scalars())
    for ent in c.entities[:20]:
        if ent.get("type") in {"host", "user", "ip", "domain", "hash", "process"}:
            evs.extend(entity_events(db, ent["type"], ent["value"], c.time_from, c.time_to, 1000))
    uniq = {e.id: e for e in evs}
    from onx.models import Evidence
    ev_items = db.execute(select(Evidence).where(Evidence.case_id == cid)).scalars().all()
    return {**to_dict(c), "timeline": timeline(list(uniq.values())), "graph": entity_graph(list(uniq.values())),
            "evidence": [to_dict(e, {"analysis"}) for e in ev_items]}


@router.post("/cases/{cid}/entities")
def case_entity(cid: int, body: dict, p: Principal = Depends(require("soc:write")), db: Session = Depends(get_db)):
    c = get_or_404(db, Case, cid)
    if body.get("type") not in {"host", "user", "ip", "domain", "hash", "process"} or not body.get("value"):
        raise HTTPException(422, "type and value required")
    c.entities = [*c.entities, {"type": body["type"], "value": str(body["value"])[:512]}]
    db.commit()
    return c.entities


@router.post("/cases/{cid}/findings")
def case_finding(cid: int, body: FindingIn, p: Principal = Depends(require("soc:write")), db: Session = Depends(get_db)):
    c = get_or_404(db, Case, cid)
    c.findings = [*c.findings, {**body.model_dump(), "by": p.name, "ts": utcnow().isoformat()}]
    db.commit()
    return c.findings


@router.post("/cases/{cid}/events")
def case_events(cid: int, body: dict, p: Principal = Depends(require("soc:write")), db: Session = Depends(get_db)):
    c = get_or_404(db, Case, cid)
    ids = [int(x) for x in body.get("event_ids", [])][:5000]
    c.event_ids = list(dict.fromkeys([*c.event_ids, *ids]))
    db.commit()
    return {"count": len(c.event_ids)}


# ------------------------------------------------------------------------------- network / cloud / map
_INTERNAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]


def _is_external(ip: str) -> bool:
    """Outside the organisation's internal address space (RFC 1918, CGNAT, ULA, loopback, link-local).
    Documentation ranges (RFC 5737), used by demo data, count as external so the demo reflects real behaviour."""
    a = ipaddress.ip_address(ip)
    if a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified:
        return False
    return not any(a in n for n in _INTERNAL_NETS if n.version == a.version)


@router.get("/network/summary")
def network_summary(hours: int = Query(24, ge=1, le=720), p: Principal = Depends(require("network:read")), db: Session = Depends(get_db)):
    since = utcnow() - timedelta(hours=hours)
    evs = db.execute(select(SecurityEvent).where(SecurityEvent.ts >= since, SecurityEvent.category.in_(["network", "dns"])).limit(50000)).scalars().all()
    ext, internal_pairs, ports, dns = Counter(), Counter(), Counter(), Counter()
    for e in evs:
        if e.dst_port:
            ports[e.dst_port] += 1
        if e.category == "dns" and e.domain:
            dns[e.domain] += 1
        try:
            if e.dst_ip and _is_external(e.dst_ip):
                ext[e.dst_ip] += 1
            elif e.dst_ip:
                internal_pairs[f"{e.host or e.src_ip} -> {e.dst_ip}"] += 1
        except ValueError:
            pass
    known = {i.value: i for i in db.execute(select(Indicator).where(Indicator.value.in_(list(ext)[:5000]))).scalars()}
    return {"events": len(evs), "top_ports": ports.most_common(20), "top_dns": dns.most_common(20),
            "external_destinations": [{"ip": ip, "count": n, "ioc": bool(known.get(ip)), "risk": known[ip].risk_score if ip in known else None}
                                      for ip, n in ext.most_common(50)],
            "internal_flows": internal_pairs.most_common(30)}


@router.get("/cloud/summary")
def cloud_summary(days: int = Query(7, ge=1, le=90), p: Principal = Depends(require("cloud:read")), db: Session = Depends(get_db)):
    since = utcnow() - timedelta(days=days)
    evs = db.execute(select(SecurityEvent).where(SecurityEvent.ts >= since, SecurityEvent.category == "cloud").limit(50000)).scalars().all()
    assets = db.execute(select(Asset).where(Asset.cloud_provider.is_not(None))).scalars().all()
    return {"events": len(evs), "by_action": Counter(e.action for e in evs).most_common(25), "by_principal": Counter(e.user for e in evs).most_common(15),
            "errors": sum(e.severity == "low" for e in evs), "assets": [to_dict(a) for a in assets]}


@router.get("/map/points")
def map_points(hours: int = Query(168, ge=1, le=8760), severity: str | None = None, type: str | None = None, country: str | None = None,
               p: Principal = Depends(require("intel:read")), db: Session = Depends(get_db)):
    """Geolocated indicators and the internal telemetry that touched them. Only geolocated records are returned."""
    since = utcnow() - timedelta(hours=hours)
    stmt = select(Indicator).where(Indicator.last_seen >= since)
    if severity:
        stmt = stmt.where(Indicator.severity.in_(severity.split(",")))
    if type:
        stmt = stmt.where(Indicator.ioc_type.in_(type.split(",")))
    out = []
    for i in db.execute(stmt.limit(5000)).scalars():
        g = i.geo or {}
        if g.get("lat") is None or (country and g.get("country") != country):
            continue
        out.append({"id": i.id, "value": i.value, "type": i.ioc_type, "severity": i.severity, "risk": i.risk_score, "lat": g["lat"], "lon": g["lon"],
                    "country": g.get("country"), "city": g.get("city"), "sightings": i.sighting_count, "actor": i.threat_actor,
                    "last_seen": i.last_seen, "is_demo": i.is_demo, "geo_source": g.get("source")})
    home = db.execute(select(func.count()).select_from(Indicator)).scalar()
    return {"points": out, "total_indicators": home, "geolocated": len(out),
            "demo_points": sum(1 for x in out if x["is_demo"]),
            "countries": Counter(x["country"] for x in out).most_common(30)}
