"""Threat hunting and detection engineering."""
from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from onx.api.common import get_or_404, to_dict
from onx.api.deps import Principal, require
from onx.core import audit
from onx.db import get_db
from onx.detection.engine import event_dict, run_rule_on_store, test_rule, validate
from onx.detection.sigma import SigmaError, parse_rule
from onx.hunting import mitre
from onx.hunting.analytics import ANALYTICS, hunt_kql, run, suspicious_hosts
from onx.models import DetectionRule, Hunt, SecurityEvent, utcnow

router = APIRouter(tags=["hunting & detection"])


@router.get("/hunting/analytics")
def analytics(p: Principal = Depends(require("hunting:read"))):
    return [{k: v for k, v in a.items() if k != "fn"} | {"techniques_detail": [mitre.technique(t) for t in a["techniques"]]} for a in ANALYTICS.values()]


class HuntRun(BaseModel):
    analytics: list[str] | None = None
    days: int = Field(7, ge=1, le=90)
    host: str | None = None


@router.post("/hunting/run")
def hunt_run(body: HuntRun, p: Principal = Depends(require("hunting:execute")), db: Session = Depends(get_db)):
    stmt = select(SecurityEvent).where(SecurityEvent.ts >= utcnow() - timedelta(days=body.days))
    if body.host:
        stmt = stmt.where(SecurityEvent.host == body.host.lower())
    evs = [event_dict(e) for e in db.execute(stmt.order_by(SecurityEvent.ts).limit(100000)).scalars()]
    findings = run(evs, body.analytics)
    audit.record(db, p.name, "hunting.run", details={"analytics": body.analytics, "days": body.days, "findings": len(findings)}, ip=p.ip)
    return {"events": len(evs), "findings": findings, "suspicious_hosts": suspicious_hosts(findings),
            "kql": hunt_kql(body.analytics or list(ANALYTICS)), "coverage": mitre.coverage([t for f in findings for t in f["technique_ids"]])}


class HuntIn(BaseModel):
    name: str = Field(min_length=3, max_length=255)
    hypothesis: str = Field(min_length=5)
    analytics: list[str] = []
    mitre_techniques: list[str] = []
    days: int = Field(7, ge=1, le=90)


@router.get("/hunts")
def hunts(p: Principal = Depends(require("hunting:read")), db: Session = Depends(get_db)):
    return [to_dict(h) for h in db.execute(select(Hunt).order_by(Hunt.id.desc())).scalars()]


@router.post("/hunts", status_code=201)
def create_hunt(body: HuntIn, p: Principal = Depends(require("hunting:write")), db: Session = Depends(get_db)):
    unknown = [a for a in body.analytics if a not in ANALYTICS]
    if unknown:
        raise HTTPException(422, f"unknown analytics {unknown}")
    techs = body.mitre_techniques or sorted({t for a in body.analytics for t in ANALYTICS[a]["techniques"]})
    h = Hunt(name=body.name, hypothesis=body.hypothesis, analytics=body.analytics, mitre_techniques=techs, owner=p.name,
             time_from=utcnow() - timedelta(days=body.days), time_to=None, kql=hunt_kql(body.analytics))
    db.add(h)
    db.commit()
    return to_dict(h)


@router.post("/hunts/{hid}/execute")
def execute_hunt(hid: int, p: Principal = Depends(require("hunting:execute")), db: Session = Depends(get_db)):
    h = get_or_404(db, Hunt, hid)
    stmt = select(SecurityEvent).where(SecurityEvent.ts >= (h.time_from or utcnow() - timedelta(days=7)))
    if h.time_to:
        stmt = stmt.where(SecurityEvent.ts <= h.time_to)
    evs = [event_dict(e) for e in db.execute(stmt.limit(100000)).scalars()]
    findings = run(evs, h.analytics or None)
    import json
    h.results = json.loads(json.dumps({"ran_at": utcnow(), "events": len(evs), "findings": findings, "suspicious_hosts": suspicious_hosts(findings)}, default=str))
    h.status = "completed"
    db.commit()
    audit.record(db, p.name, "hunt.executed", f"hunt:{hid}", details={"findings": len(findings)}, ip=p.ip)
    return to_dict(h)


class HuntConclusion(BaseModel):
    conclusion: str
    status: str = Field("closed", pattern="^(draft|completed|closed|escalated)$")


@router.patch("/hunts/{hid}")
def conclude_hunt(hid: int, body: HuntConclusion, p: Principal = Depends(require("hunting:write")), db: Session = Depends(get_db)):
    h = get_or_404(db, Hunt, hid)
    h.conclusion, h.status = body.conclusion, body.status
    db.commit()
    return to_dict(h)


@router.get("/mitre/techniques")
def techniques(p: Principal = Depends(require("hunting:read"))):
    return {"tactics": mitre.TACTICS, "techniques": [mitre.technique(t) for t in mitre.TECHNIQUES]}


@router.get("/mitre/coverage")
def coverage(p: Principal = Depends(require("detection:read")), db: Session = Depends(get_db)):
    rules = db.execute(select(DetectionRule).where(DetectionRule.status.in_(["test", "production"]))).scalars().all()
    rule_t = [t for r in rules for t in r.mitre_techniques]
    analytic_t = [t for a in ANALYTICS.values() for t in a["techniques"]]
    return {"rules": mitre.coverage(rule_t), "analytics": mitre.coverage(analytic_t), "tactics": mitre.TACTICS,
            "names": {t: mitre.technique(t)["name"] for t in set(rule_t + analytic_t)}}


# ------------------------------------------------------------------------------ detection rules
class RuleIn(BaseModel):
    content: str = Field(min_length=10, max_length=200_000)
    status: str = Field("draft", pattern="^(draft|test|production|disabled)$")
    description: str = ""


class RuleTestIn(BaseModel):
    content: str | None = None
    events: list[dict] = Field(default_factory=list, max_length=20000)
    expected_match_ids: list | None = None


def _rule_fields(content: str) -> dict:
    try:
        r = parse_rule(content)
    except SigmaError as e:
        raise HTTPException(422, str(e)) from e
    return {"title": r.title[:255], "severity": r.level if r.level in {"low", "medium", "high", "critical", "informational"} else "medium",
            "mitre_techniques": r.mitre, "tags": r.tags}


@router.get("/detection/rules")
def rules(p: Principal = Depends(require("detection:read")), db: Session = Depends(get_db)):
    return [to_dict(r) for r in db.execute(select(DetectionRule).order_by(DetectionRule.id.desc())).scalars()]


@router.post("/detection/rules", status_code=201)
def create_rule(body: RuleIn, p: Principal = Depends(require("detection:write")), db: Session = Depends(get_db)):
    if body.status == "production":
        raise HTTPException(422, "new rules start in draft/test; promote after a passing test")
    f = _rule_fields(body.content)
    r = DetectionRule(content=body.content, status=body.status, description=body.description, author=p.name, **f)
    db.add(r)
    db.commit()
    audit.record(db, p.name, "detection.rule_created", f"rule:{r.id}", ip=p.ip)
    return to_dict(r)


@router.get("/detection/rules/{rid}")
def get_rule(rid: int, p: Principal = Depends(require("detection:read")), db: Session = Depends(get_db)):
    r = get_or_404(db, DetectionRule, rid)
    return {**to_dict(r), "validation": validate(r.content)}


@router.put("/detection/rules/{rid}")
def update_rule(rid: int, body: RuleIn, p: Principal = Depends(require("detection:write")), db: Session = Depends(get_db)):
    r = get_or_404(db, DetectionRule, rid)
    f = _rule_fields(body.content)
    if body.status == "production" and r.status != "production":
        from onx.core.rbac import has_permission
        if not has_permission(p.permissions, "detection:approve"):
            raise HTTPException(403, "promotion to production requires detection:approve")
        if body.content != r.content or not (r.last_test or {}).get("passed"):
            raise HTTPException(409, "rule must pass a lab test (with expected results) before production")
    if body.content != r.content:
        r.version += 1
        r.last_test = {}
    r.content, r.status, r.description = body.content, body.status, body.description
    for k, v in f.items():
        setattr(r, k, v)
    db.commit()
    audit.record(db, p.name, "detection.rule_updated", f"rule:{rid}", details={"status": body.status, "version": r.version}, ip=p.ip)
    return to_dict(r)


@router.delete("/detection/rules/{rid}")
def delete_rule(rid: int, p: Principal = Depends(require("detection:write")), db: Session = Depends(get_db)):
    r = get_or_404(db, DetectionRule, rid)
    r.status = "disabled"
    db.commit()
    return {"ok": True}


@router.post("/detection/validate")
def validate_rule(body: RuleIn, p: Principal = Depends(require("detection:read"))):
    return validate(body.content)


@router.post("/detection/test")
def test_adhoc(body: RuleTestIn, p: Principal = Depends(require("detection:execute"))):
    if not body.content:
        raise HTTPException(422, "content required")
    try:
        return test_rule(body.content, body.events, body.expected_match_ids)
    except SigmaError as e:
        raise HTTPException(422, str(e)) from e


@router.post("/detection/rules/{rid}/test")
def test_saved(rid: int, body: RuleTestIn, p: Principal = Depends(require("detection:execute")), db: Session = Depends(get_db)):
    r = get_or_404(db, DetectionRule, rid)
    events = body.events
    expected = body.expected_match_ids
    if not events:
        from onx.demo.lab import lab_events_for_rule
        events, expected = lab_events_for_rule(r)
    try:
        res = test_rule(r.content, events, expected)
    except SigmaError as e:
        raise HTTPException(422, str(e)) from e
    r.last_test = {"ts": utcnow().isoformat(), "mode": "lab" if not body.events else "custom", "events": res["events_tested"],
                   "matches": len(res["matched_event_ids"]), "passed": res.get("passed"), "precision": res.get("precision"),
                   "recall": res.get("recall")}
    db.commit()
    return res


@router.post("/detection/rules/{rid}/retro")
def retro(rid: int, days: int = Query(7, ge=1, le=90), create_alerts: bool = False, p: Principal = Depends(require("detection:execute")),
          db: Session = Depends(get_db)):
    r = get_or_404(db, DetectionRule, rid)
    try:
        res = run_rule_on_store(db, r, days, create_alerts)
    except SigmaError as e:
        raise HTTPException(422, str(e)) from e
    audit.record(db, p.name, "detection.retro_hunt", f"rule:{rid}", details={"matches": res["match_count"]}, ip=p.ip)
    return res
