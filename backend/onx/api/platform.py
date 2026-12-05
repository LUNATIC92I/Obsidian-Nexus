"""Agents, missions, forensics, malware, automation, reports, integrations."""
from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from onx.agents.engine import AGENTS, AgentDenied, run_agent
from onx.agents.orchestrator import TEMPLATES, agents_catalog, plan_mission
from onx.api.common import get_or_404, to_dict
from onx.api.deps import Principal, require
from onx.automation.engine import ACTIONS, TRIGGERS, start_run, validate_graph
from onx.core import audit
from onx.core.jobs import enqueue
from onx.db import get_db
from onx.models import AgentRun, Evidence, Mission, MissionFact, Report, Workflow, WorkflowRun

router = APIRouter(tags=["platform"])


# ------------------------------------------------------------------------------ agents
@router.get("/agents")
def agents(p: Principal = Depends(require("agents:read"))):
    return agents_catalog()


class AgentRunIn(BaseModel):
    action: str
    params: dict = {}
    background: bool = True


@router.post("/agents/{key}/run")
def agent_run(key: str, body: AgentRunIn, p: Principal = Depends(require("agents:execute")), db: Session = Depends(get_db)):
    if key not in AGENTS or body.action not in AGENTS[key].actions:
        raise HTTPException(404, "unknown agent or action")
    if body.background:
        job = enqueue("agent.run", {"agent": key, "action": body.action, "params": body.params, "user": p.name}, p.name, tenant_id=p.tenant_id)
        return {"job_id": job, "status": "queued"}
    try:
        run = run_agent(db, key, body.action, body.params, p.name, p.permissions)
    except AgentDenied as e:
        raise HTTPException(403, str(e)) from e
    return to_dict(run)


@router.get("/agents/runs")
def agent_runs(p: Principal = Depends(require("agents:read")), db: Session = Depends(get_db), agent: str | None = None, limit: int = 100):
    stmt = select(AgentRun)
    if agent:
        stmt = stmt.where(AgentRun.agent == agent)
    return [to_dict(r, {"output"}) for r in db.execute(stmt.order_by(AgentRun.id.desc()).limit(min(limit, 500))).scalars()]


@router.get("/agents/runs/{rid}")
def agent_run_get(rid: int, p: Principal = Depends(require("agents:read")), db: Session = Depends(get_db)):
    return to_dict(get_or_404(db, AgentRun, rid))


# ------------------------------------------------------------------------------ missions
class MissionIn(BaseModel):
    name: str = Field(min_length=3, max_length=255)
    objective: str = Field(min_length=3)
    mission_type: str
    engagement_id: int | None = None
    autonomy: str = Field("supervised", pattern="^(assisted|supervised|autonomous)$")
    inputs: dict = {}
    token_budget: int = Field(60000, ge=0, le=2_000_000)


@router.get("/missions/templates")
def templates(p: Principal = Depends(require("missions:read"))):
    return {k: [{"seq": i + 1, "title": t[0], "agent": t[1], "action": t[2], "depends_on": t[4], "impact": t[5]} for i, t in enumerate(v)]
            for k, v in TEMPLATES.items()}


@router.get("/missions")
def missions(p: Principal = Depends(require("missions:read")), db: Session = Depends(get_db)):
    return [{**to_dict(m), "tasks_total": len(m.tasks), "tasks_done": sum(t.status == "done" for t in m.tasks)}
            for m in db.execute(select(Mission).order_by(Mission.id.desc()).limit(300)).scalars()]


@router.post("/missions", status_code=201)
def create_mission(body: MissionIn, p: Principal = Depends(require("missions:write")), db: Session = Depends(get_db)):
    if body.mission_type == "pentest":
        from onx.core.rbac import has_permission
        if not has_permission(p.permissions, "pentest:execute"):
            raise HTTPException(403, "pentest missions require pentest:execute")
    m = Mission(**body.model_dump(), created_by=p.name)
    db.add(m)
    db.flush()
    try:
        plan_mission(db, m)
    except ValueError as e:
        db.rollback()
        raise HTTPException(422, str(e)) from e
    audit.record(db, p.name, "mission.planned", f"mission:{m.id}", details={"type": m.mission_type, "autonomy": m.autonomy}, ip=p.ip)
    return {**to_dict(m), "tasks": [to_dict(t) for t in m.tasks]}


@router.get("/missions/{mid}")
def mission(mid: int, p: Principal = Depends(require("missions:read")), db: Session = Depends(get_db)):
    m = get_or_404(db, Mission, mid)
    facts = db.execute(select(MissionFact).where(MissionFact.mission_id == mid).order_by(MissionFact.id)).scalars().all()
    runs = db.execute(select(AgentRun).where(AgentRun.mission_id == mid).order_by(AgentRun.id)).scalars().all()
    return {**to_dict(m), "tasks": [to_dict(t) for t in m.tasks], "facts": [to_dict(f) for f in facts], "runs": [to_dict(r) for r in runs]}


class MissionAction(BaseModel):
    action: str = Field(pattern="^(start|pause|resume|cancel|retry_failed)$")


@router.post("/missions/{mid}/action")
def mission_action(mid: int, body: MissionAction, p: Principal = Depends(require("missions:execute")), db: Session = Depends(get_db)):
    m = get_or_404(db, Mission, mid)
    if body.action in {"start", "resume"}:
        if m.status in {"completed", "cancelled"}:
            raise HTTPException(409, f"mission is {m.status}")
        if m.status == "paused":
            m.status = "running"
            db.commit()
        enqueue("mission.step", {"mission_id": mid}, p.name, priority=4, tenant_id=p.tenant_id)
    elif body.action == "pause":
        m.status = "paused"
    elif body.action == "cancel":
        m.status = "cancelled"
        for t in m.tasks:
            if t.status in {"pending", "awaiting_approval"}:
                t.status = "skipped"
    elif body.action == "retry_failed":
        for t in m.tasks:
            if t.status in {"failed", "skipped", "blocked"}:
                t.status, t.attempts, t.error = "pending", 0, ""
        m.status = "running"
        db.commit()
        enqueue("mission.step", {"mission_id": mid}, p.name, priority=4, tenant_id=p.tenant_id)
    db.commit()
    audit.record(db, p.name, f"mission.{body.action}", f"mission:{mid}", ip=p.ip)
    return to_dict(m)


# ------------------------------------------------------------------------------ forensics & malware
@router.post("/forensics/evidence", status_code=201)
def upload_evidence(file: UploadFile = File(...), case_id: int | None = Form(None), description: str = Form(""),
                          source_host: str = Form(""), p: Principal = Depends(require("forensics:write")), db: Session = Depends(get_db)):
    from onx.forensics.service import MAX_EVIDENCE, intake
    data = file.file.read(MAX_EVIDENCE + 1)
    try:
        ev = intake(db, data, file.filename or "upload.bin", p.name, case_id, description, source_host)
    except ValueError as e:
        raise HTTPException(413, str(e)) from e
    return _evidence_out(ev)


def _evidence_out(ev: Evidence) -> dict:
    return {**to_dict(ev), "custody": [to_dict(c) for c in ev.custody]}


@router.get("/forensics/evidence")
def evidence_list(p: Principal = Depends(require("forensics:read")), db: Session = Depends(get_db), case_id: int | None = None):
    stmt = select(Evidence)
    if case_id:
        stmt = stmt.where(Evidence.case_id == case_id)
    return [{**to_dict(e, {"analysis"}), "verdict": (e.analysis or {}).get("verdict"), "score": (e.analysis or {}).get("score"),
             "custody_entries": len(e.custody)} for e in db.execute(stmt.order_by(Evidence.id.desc())).scalars()]


@router.get("/forensics/evidence/{eid}")
def evidence(eid: int, p: Principal = Depends(require("forensics:read")), db: Session = Depends(get_db)):
    return _evidence_out(get_or_404(db, Evidence, eid))


@router.post("/forensics/evidence/{eid}/verify")
def evidence_verify(eid: int, p: Principal = Depends(require("forensics:execute")), db: Session = Depends(get_db)):
    from onx.forensics.service import verify
    return verify(db, get_or_404(db, Evidence, eid), p.name)


@router.post("/forensics/evidence/{eid}/analyze")
def evidence_analyze(eid: int, p: Principal = Depends(require("malware:execute")), db: Session = Depends(get_db)):
    from onx.forensics.analysis import analyze
    from onx.forensics.service import add_custody, read
    ev = get_or_404(db, Evidence, eid)
    ev.analysis = analyze(read(db, ev, p.name, "static analysis"), ev.name)
    add_custody(db, ev, p.name, "analyzed", f"verdict {ev.analysis['verdict']}")
    db.commit()
    return _evidence_out(ev)


class PurposeIn(BaseModel):
    purpose: str = Field(min_length=5, max_length=500)


@router.post("/forensics/evidence/{eid}/download")
def evidence_download(eid: int, body: PurposeIn, p: Principal = Depends(require("forensics:execute")), db: Session = Depends(get_db)):
    from onx.forensics.service import read
    ev = get_or_404(db, Evidence, eid)
    data = read(db, ev, p.name, body.purpose)
    audit.record(db, p.name, "evidence.exported", f"evidence:{eid}", details={"purpose": body.purpose}, ip=p.ip)
    return Response(data, media_type="application/octet-stream",
                    headers={"Content-Disposition": f"attachment; filename=evidence-{ev.id}-{ev.sha256[:12]}.bin", "X-Content-SHA256": ev.sha256})


@router.post("/malware/analyze")
def malware_analyze(file: UploadFile = File(...), import_iocs: bool = Form(False), p: Principal = Depends(require("malware:execute")),
                          db: Session = Depends(get_db)):
    """Store the sample as evidence (write-once, hashed, custody) and run static triage."""
    from onx.forensics.service import MAX_EVIDENCE, intake
    data = file.file.read(MAX_EVIDENCE + 1)
    try:
        ev = intake(db, data, file.filename or "sample.bin", p.name, None, "malware sample submitted for analysis")
    except ValueError as e:
        raise HTTPException(413, str(e)) from e
    imported = None
    if import_iocs and ev.analysis.get("iocs"):
        from onx.core.rbac import has_permission
        from onx.intelligence.service import upsert
        if has_permission(p.permissions, "intel:write"):
            imported = upsert(db, [{**i, "confidence": 45, "description": f"extracted from sample {ev.sha256}"} for i in ev.analysis["iocs"]],
                              f"malware:{ev.sha256[:12]}", actor=p.name)
    return {**_evidence_out(ev), "iocs_imported": imported}


# ------------------------------------------------------------------------------ automation
class WorkflowIn(BaseModel):
    name: str = Field(min_length=3, max_length=255)
    description: str = ""
    trigger: dict = {"type": "manual"}
    graph: dict
    enabled: bool = False


@router.get("/automation/catalog")
def wf_catalog(p: Principal = Depends(require("automation:read"))):
    return {"triggers": TRIGGERS, "actions": [{k: v for k, v in a.items() if k != "fn"} for a in ACTIONS.values()],
            "node_types": ["trigger", "condition", "action", "approval", "end"],
            "operators": ["==", "!=", ">=", ">", "<=", "<", "contains", "in", "exists", "not_exists"]}


@router.get("/automation/workflows")
def workflows(p: Principal = Depends(require("automation:read")), db: Session = Depends(get_db)):
    return [to_dict(w) for w in db.execute(select(Workflow).order_by(Workflow.id)).scalars()]


@router.post("/automation/workflows", status_code=201)
def create_workflow(body: WorkflowIn, p: Principal = Depends(require("automation:write")), db: Session = Depends(get_db)):
    errs = validate_graph(body.graph)
    if errs:
        raise HTTPException(422, "; ".join(errs))
    if body.trigger.get("type") not in TRIGGERS:
        raise HTTPException(422, "unknown trigger")
    w = Workflow(**body.model_dump(), created_by=p.name)
    db.add(w)
    db.commit()
    audit.record(db, p.name, "workflow.created", f"workflow:{w.id}", ip=p.ip)
    return to_dict(w)


@router.put("/automation/workflows/{wid}")
def update_workflow(wid: int, body: WorkflowIn, p: Principal = Depends(require("automation:write")), db: Session = Depends(get_db)):
    w = get_or_404(db, Workflow, wid)
    errs = validate_graph(body.graph)
    if errs:
        raise HTTPException(422, "; ".join(errs))
    if body.enabled and not w.enabled:
        from onx.core.rbac import has_permission
        if not has_permission(p.permissions, "automation:approve"):
            raise HTTPException(403, "enabling automatic execution requires automation:approve")
    for k, v in body.model_dump().items():
        setattr(w, k, v)
    w.version += 1
    db.commit()
    audit.record(db, p.name, "workflow.updated", f"workflow:{wid}", details={"enabled": w.enabled, "version": w.version}, ip=p.ip)
    return to_dict(w)


@router.delete("/automation/workflows/{wid}")
def delete_workflow(wid: int, p: Principal = Depends(require("automation:write")), db: Session = Depends(get_db)):
    db.delete(get_or_404(db, Workflow, wid))
    db.commit()
    return {"ok": True}


@router.post("/automation/workflows/{wid}/run")
def run_workflow(wid: int, payload: dict, p: Principal = Depends(require("automation:execute")), db: Session = Depends(get_db)):
    w = get_or_404(db, Workflow, wid)
    try:
        run = start_run(db, w, payload, p.name)
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    return to_dict(run)


@router.get("/automation/runs")
def wf_runs(p: Principal = Depends(require("automation:read")), db: Session = Depends(get_db), workflow_id: int | None = None):
    stmt = select(WorkflowRun)
    if workflow_id:
        stmt = stmt.where(WorkflowRun.workflow_id == workflow_id)
    return [to_dict(r) for r in db.execute(stmt.order_by(WorkflowRun.id.desc()).limit(200)).scalars()]


# ------------------------------------------------------------------------------ reports
class ReportIn(BaseModel):
    report_type: str
    params: dict = {}


@router.get("/reports/types")
def report_types(p: Principal = Depends(require("reports:read"))):
    from onx.reports.generator import REPORT_TYPES
    return REPORT_TYPES


@router.post("/reports", status_code=201)
def create_report(body: ReportIn, p: Principal = Depends(require("reports:write")), db: Session = Depends(get_db)):
    from onx.reports.generator import build_report
    try:
        r = build_report(db, body.report_type, body.params, p.name)
    except (ValueError, KeyError) as e:
        raise HTTPException(422, str(e)) from e
    return to_dict(r, {"content"}) | {"summary": r.content.get("summary")}


@router.get("/reports")
def reports(p: Principal = Depends(require("reports:read")), db: Session = Depends(get_db)):
    return [to_dict(r, {"content"}) | {"summary": r.content.get("summary"), "contains_demo_data": r.content.get("contains_demo_data")}
            for r in db.execute(select(Report).order_by(Report.id.desc()).limit(500)).scalars()]


@router.get("/reports/{rid}")
def report(rid: int, p: Principal = Depends(require("reports:read")), db: Session = Depends(get_db)):
    return to_dict(get_or_404(db, Report, rid))


@router.get("/reports/{rid}/export")
def export_report(rid: int, fmt: str = Query("pdf", pattern="^(pdf|docx|csv|json|html)$"), p: Principal = Depends(require("reports:read")),
                  db: Session = Depends(get_db)):
    from onx.reports.exporters import export
    r = get_or_404(db, Report, rid)
    data, mime, digest = export(r, fmt)
    r.sha256 = digest if fmt == "pdf" else r.sha256
    db.commit()
    audit.record(db, p.name, "report.exported", f"report:{rid}", details={"format": fmt, "sha256": digest}, ip=p.ip)
    return Response(data, media_type=mime, headers={"Content-Disposition": f"attachment; filename=onx-report-{rid}.{fmt}", "X-Content-SHA256": digest})


# ------------------------------------------------------------------------------ integrations
@router.get("/integrations")
def integrations(p: Principal = Depends(require("integrations:read")), db: Session = Depends(get_db)):
    from onx.integrations.adapters import ADAPTERS
    from onx.integrations.service import public
    return [public(db, k) for k in ADAPTERS]


class ConnIn(BaseModel):
    values: dict = {}
    enabled: bool = True


@router.put("/integrations/{key}")
def configure(key: str, body: ConnIn, p: Principal = Depends(require("integrations:admin")), db: Session = Depends(get_db)):
    from onx.integrations.adapters import ADAPTERS
    from onx.integrations.service import configure as conf
    from onx.integrations.service import public
    if key not in ADAPTERS:
        raise HTTPException(404, "unknown connector")
    conf(db, key, body.values, body.enabled)
    audit.record(db, p.name, "integration.configured", f"connector:{key}", details={"enabled": body.enabled, "fields": sorted(body.values)}, ip=p.ip)
    return public(db, key)


@router.post("/integrations/{key}/test")
def test_conn(key: str, p: Principal = Depends(require("integrations:execute")), db: Session = Depends(get_db)):
    from onx.integrations.adapters import ADAPTERS
    from onx.integrations.service import test
    if key not in ADAPTERS:
        raise HTTPException(404, "unknown connector")
    r = test(db, key)
    audit.record(db, p.name, "integration.tested", f"connector:{key}", "success" if r.get("ok") else "failure", ip=p.ip)
    return r


@router.post("/integrations/{key}/sync", status_code=202)
def sync_conn(key: str, p: Principal = Depends(require("integrations:execute")), db: Session = Depends(get_db)):
    from onx.integrations.adapters import ADAPTERS
    if key not in ADAPTERS:
        raise HTTPException(404, "unknown connector")
    return {"job_id": enqueue("connector.sync", {"key": key}, p.name, tenant_id=p.tenant_id)}


class QueryIn(BaseModel):
    query: str = Field(min_length=1, max_length=20000)


@router.post("/integrations/{key}/query")
def query_conn(key: str, body: QueryIn, p: Principal = Depends(require("hunting:execute")), db: Session = Depends(get_db)):
    from onx.integrations.adapters import ADAPTERS
    from onx.integrations.base import ConnectorError
    from onx.integrations.service import get_row, secrets_of
    a = ADAPTERS.get(key)
    if not a or "query" not in a.capabilities:
        raise HTTPException(422, "connector does not support queries")
    row = get_row(db, key)
    if not row.enabled:
        raise HTTPException(409, "connector not enabled")
    try:
        rows = a.query(row.config, secrets_of(row), body.query)
    except ConnectorError as e:
        raise HTTPException(502, str(e)) from e
    audit.record(db, p.name, "integration.query", f"connector:{key}", details={"query": body.query[:500], "rows": len(rows)}, ip=p.ip)
    return {"rows": rows[:5000], "count": len(rows)}
