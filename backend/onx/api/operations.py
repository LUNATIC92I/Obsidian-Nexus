"""Assets, engagements (scope/ROE), pentest workspace, vulnerabilities, tools."""
from __future__ import annotations

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from onx.api.common import get_or_404, parse_dt, to_dict
from onx.api.deps import Principal, require
from onx.core import audit
from onx.core.rbac import has_permission
from onx.core.scope import IMPACT_LEVELS, ScopeError, check_operation, normalize_target
from onx.db import get_db
from onx.models import CVE, Asset, Engagement, ToolExecution, Vulnerability, utcnow
from onx.pentest import parsers, planner
from onx.tools.gateway import Actor, GatewayRefused, request_execution
from onx.tools.registry import TOOLS
from onx.vulnerability import cvss
from onx.vulnerability.service import refresh_risk, remediation_dashboard, set_status, set_verification, upsert_findings

router = APIRouter(tags=["operations"])


# ------------------------------------------------------------------------------ assets
class AssetIn(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    asset_type: str = Field("host", pattern="^(host|user|domain|application|cloud_resource|network)$")
    hostname: str | None = Field(None, max_length=255)
    ip: str | None = Field(None, max_length=64)
    os: str = Field("", max_length=128)
    owner: str = Field("", max_length=128)
    criticality: int = Field(3, ge=1, le=5)
    internet_exposed: bool = False
    environment: str = Field("production", max_length=32)
    tags: list[str] = Field([], max_length=50)
    cloud_provider: str | None = Field(None, max_length=32)


@router.get("/assets")
def assets(p: Principal = Depends(require("assets:read")), db: Session = Depends(get_db), type: str | None = None):
    stmt = select(Asset)
    if type:
        stmt = stmt.where(Asset.asset_type == type)
    return [to_dict(a) for a in db.execute(stmt.order_by(Asset.criticality.desc(), Asset.name)).scalars()]


@router.post("/assets", status_code=201)
def create_asset(body: AssetIn, p: Principal = Depends(require("assets:write")), db: Session = Depends(get_db)):
    a = Asset(**body.model_dump())
    if a.hostname:
        a.hostname = a.hostname.lower()
    db.add(a)
    db.commit()
    audit.record(db, p.name, "asset.created", f"asset:{a.id}", ip=p.ip)
    return to_dict(a)


@router.put("/assets/{aid}")
def update_asset(aid: int, body: AssetIn, p: Principal = Depends(require("assets:write")), db: Session = Depends(get_db)):
    a = get_or_404(db, Asset, aid)
    for k, v in body.model_dump().items():
        setattr(a, k, v)
    db.commit()
    return to_dict(a)


@router.delete("/assets/{aid}")
def delete_asset(aid: int, p: Principal = Depends(require("assets:write")), db: Session = Depends(get_db)):
    db.delete(get_or_404(db, Asset, aid))
    db.commit()
    audit.record(db, p.name, "asset.deleted", f"asset:{aid}", ip=p.ip)
    return {"ok": True}


# ------------------------------------------------------------------------------ engagements
class EngagementIn(BaseModel):
    name: str = Field(min_length=3, max_length=255)
    client: str = ""
    kind: str = Field("pentest", pattern="^(pentest|assessment|lab|red_team)$")
    in_scope: list[str] = Field(min_length=1, max_length=500)
    out_of_scope: list[str] = []
    allowed_tools: list[str] = []
    max_impact: str = Field("medium", pattern="^(low|medium|high|critical)$")
    starts_at: str | None = None
    ends_at: str | None = None
    authorization_reference: str = ""
    authorized_by: str = ""
    rules_of_engagement: str = ""
    rate_limit_rps: int = Field(10, ge=1, le=1000)


def _check_scope_entries(entries: list[str]) -> None:
    for e in entries:
        v = e[2:] if e.startswith("*.") else e
        try:
            normalize_target(v)
        except ScopeError as err:
            raise HTTPException(422, f"invalid scope entry '{e}': {err}") from err


@router.get("/engagements")
def engagements(p: Principal = Depends(require("engagements:read")), db: Session = Depends(get_db)):
    return [to_dict(e, {"attack_tree"}) for e in db.execute(select(Engagement).order_by(Engagement.id.desc())).scalars()]


@router.post("/engagements", status_code=201)
def create_engagement(body: EngagementIn, p: Principal = Depends(require("engagements:write")), db: Session = Depends(get_db)):
    _check_scope_entries(body.in_scope + body.out_of_scope)
    unknown = [t for t in body.allowed_tools if t not in TOOLS]
    if unknown:
        raise HTTPException(422, f"unknown tools {unknown}")
    data = body.model_dump()
    data["starts_at"], data["ends_at"] = parse_dt(data["starts_at"]), parse_dt(data["ends_at"])
    e = Engagement(**data, created_by=p.name, status="draft")
    db.add(e)
    db.commit()
    audit.record(db, p.name, "engagement.created", f"engagement:{e.id}", details={"scope": body.in_scope}, ip=p.ip)
    return to_dict(e)


@router.get("/engagements/{eid}")
def engagement(eid: int, p: Principal = Depends(require("engagements:read")), db: Session = Depends(get_db)):
    e = get_or_404(db, Engagement, eid)
    execs = db.execute(select(ToolExecution).where(ToolExecution.engagement_id == eid).order_by(ToolExecution.id.desc()).limit(200)).scalars().all()
    vulns = db.execute(select(Vulnerability).where(Vulnerability.engagement_id == eid)).scalars().all()
    return {**to_dict(e), "executions": [to_dict(x, {"stdout", "stderr", "parsed"}) for x in execs],
            "findings": planner.prioritise([to_dict(v) for v in vulns])}


@router.put("/engagements/{eid}")
def update_engagement(eid: int, body: EngagementIn, p: Principal = Depends(require("engagements:write")), db: Session = Depends(get_db)):
    e = get_or_404(db, Engagement, eid)
    _check_scope_entries(body.in_scope + body.out_of_scope)
    data = body.model_dump()
    data["starts_at"], data["ends_at"] = parse_dt(data["starts_at"]), parse_dt(data["ends_at"])
    scope_changed = data["in_scope"] != e.in_scope or data["max_impact"] != e.max_impact or data["out_of_scope"] != e.out_of_scope
    for k, v in data.items():
        setattr(e, k, v)
    if scope_changed:  # any scope change invalidates the approval
        e.approved_by, e.approved_at, e.status = None, None, "draft"
    db.commit()
    audit.record(db, p.name, "engagement.updated", f"engagement:{eid}", details={"scope_changed": scope_changed}, ip=p.ip)
    return to_dict(e)


@router.post("/engagements/{eid}/approve")
def approve_engagement(eid: int, p: Principal = Depends(require("engagements:approve")), db: Session = Depends(get_db)):
    e = get_or_404(db, Engagement, eid)
    if e.created_by == p.name:
        raise HTTPException(403, "scope must be approved by someone other than its author")
    if not e.authorization_reference:
        raise HTTPException(409, "a written authorisation reference is required")
    e.approved_by, e.approved_at = p.name, utcnow()
    db.commit()
    audit.record(db, p.name, "engagement.approved", f"engagement:{eid}", details={"scope": e.in_scope, "max_impact": e.max_impact}, ip=p.ip)
    return to_dict(e)


class StatusIn(BaseModel):
    status: str = Field(pattern="^(draft|active|paused|closed)$")


@router.post("/engagements/{eid}/status")
def engagement_status(eid: int, body: StatusIn, p: Principal = Depends(require("engagements:write")), db: Session = Depends(get_db)):
    e = get_or_404(db, Engagement, eid)
    if body.status == "active" and not e.approved_by:
        raise HTTPException(409, "engagement must be approved before activation")
    e.status = body.status
    db.commit()
    audit.record(db, p.name, "engagement.status", f"engagement:{eid}", details={"status": body.status}, ip=p.ip)
    return to_dict(e)


class ScopeCheckIn(BaseModel):
    target: str
    tool: str = "nmap"
    impact: str = Field("low", pattern="^(low|medium|high|critical)$")


@router.post("/engagements/{eid}/scope-check")
def scope_check(eid: int, body: ScopeCheckIn, p: Principal = Depends(require("engagements:read")), db: Session = Depends(get_db)):
    d = check_operation(get_or_404(db, Engagement, eid), body.target, body.tool, body.impact)
    return {"allowed": d.allowed, "reasons": d.reasons, "requires_approval": d.requires_approval, "normalized_target": d.normalized_target}


# ------------------------------------------------------------------------------ pentest workspace
@router.post("/pentest/{eid}/ptt")
def build_ptt(eid: int, p: Principal = Depends(require("pentest:write")), db: Session = Depends(get_db)):
    e = get_or_404(db, Engagement, eid)
    execs = db.execute(select(ToolExecution).where(ToolExecution.engagement_id == eid, ToolExecution.status == "succeeded")).scalars().all()
    surface = planner.attack_surface({"hosts": [h for x in execs if x.tool == "nmap" for h in x.parsed.get("hosts", [])]},
                                     {"services": [s for x in execs if x.tool == "httpx" for s in x.parsed.get("services", [])]},
                                     {"subdomains": [s for x in execs if x.tool in {"subfinder", "amass"} for s in x.parsed.get("subdomains", [])]})
    e.attack_tree = planner.build_ptt(e.name, e.in_scope, surface if surface["hosts"] else None)
    db.commit()
    return {"tree": e.attack_tree, "attack_surface": surface, "next_actions": planner.next_actions(e.attack_tree)}


@router.get("/pentest/{eid}/ptt")
def get_ptt(eid: int, p: Principal = Depends(require("pentest:read")), db: Session = Depends(get_db)):
    e = get_or_404(db, Engagement, eid)
    return {"tree": e.attack_tree, "next_actions": planner.next_actions(e.attack_tree) if e.attack_tree else []}


class NodeIn(BaseModel):
    status: str | None = Field(None, pattern="^(todo|in_progress|done|blocked|not_applicable)$")
    notes: str | None = None
    epistemic: str | None = Field(None, pattern="^(fact|hypothesis|confirmed)$")


@router.patch("/pentest/{eid}/ptt/{node_id}")
def update_ptt(eid: int, node_id: str, body: NodeIn, p: Principal = Depends(require("pentest:write")), db: Session = Depends(get_db)):
    e = get_or_404(db, Engagement, eid)
    import copy
    tree = copy.deepcopy(e.attack_tree)
    if not planner.update_node(tree, node_id, **body.model_dump(exclude_none=True)):
        raise HTTPException(404, "node not found")
    e.attack_tree = tree
    db.commit()
    return {"tree": tree, "next_actions": planner.next_actions(tree)}


MAX_TOOL_OUTPUT = 30 * 1024 * 1024


def _read_upload(file: UploadFile) -> str:
    data = file.file.read(MAX_TOOL_OUTPUT + 1)  # refused rather than silently cut, which would lose findings
    if len(data) > MAX_TOOL_OUTPUT:
        raise HTTPException(413, "file too large (30 MiB maximum)")
    return data.decode("utf-8", "replace")


@router.post("/pentest/parse")
def parse_output(tool: str = Query(..., pattern="^(nmap|nuclei|httpx|subfinder|amass|zap)$"), engagement_id: int | None = None,
                       import_findings: bool = True, file: UploadFile = File(...), p: Principal = Depends(require("pentest:write")),
                       db: Session = Depends(get_db)):
    raw = _read_upload(file)
    try:
        parsed = parsers.parse(tool, raw)
    except Exception as e:
        raise HTTPException(422, f"could not parse {tool} output: {e}") from e
    result = {"parsed": parsed}
    if tool == "nmap":
        result["attack_surface"] = planner.attack_surface(parsed)
    if import_findings and parsed.get("findings"):
        result["import"] = upsert_findings(db, parsed["findings"], tool, p.name, engagement_id)
    audit.record(db, p.name, "pentest.output_parsed", details={"tool": tool, "engagement_id": engagement_id}, ip=p.ip)
    return result


# ------------------------------------------------------------------------------ vulnerabilities
class VulnIn(BaseModel):
    title: str = Field(min_length=3, max_length=500)
    host: str = ""
    port: int | None = Field(None, ge=0, le=65535)
    service: str = ""
    cve_id: str | None = Field(None, pattern=r"^CVE-\d{4}-\d{4,}$")
    cvss_vector: str | None = None
    severity: str | None = Field(None, pattern="^(info|low|medium|high|critical)$")
    description: str = ""
    remediation: str = ""
    verification: str = Field("to_verify", pattern="^(hypothesis|to_verify)$")
    engagement_id: int | None = None


class VulnPatch(BaseModel):
    status: str | None = Field(None, pattern="^(open|in_remediation|remediated|accepted|false_positive)$")
    verification: str | None = Field(None, pattern="^(hypothesis|to_verify|confirmed|false_positive)$")
    evidence: list[dict] | None = None
    note: str = ""
    remediation: str | None = None


@router.get("/vulns")
def vulns(p: Principal = Depends(require("vulns:read")), db: Session = Depends(get_db), status: str | None = None, severity: str | None = None,
          host: str | None = None, engagement_id: int | None = None, limit: int = Query(500, le=5000)):
    stmt = select(Vulnerability)
    if status:
        stmt = stmt.where(Vulnerability.status.in_(status.split(",")))
    if severity:
        stmt = stmt.where(Vulnerability.severity.in_(severity.split(",")))
    if host:
        stmt = stmt.where(Vulnerability.host == host)
    if engagement_id:
        stmt = stmt.where(Vulnerability.engagement_id == engagement_id)
    return [to_dict(v) for v in db.execute(stmt.order_by(Vulnerability.risk_score.desc()).limit(limit)).scalars()]


@router.post("/vulns", status_code=201)
def create_vuln(body: VulnIn, p: Principal = Depends(require("vulns:write")), db: Session = Depends(get_db)):
    f = body.model_dump()
    if f["cvss_vector"]:
        try:
            f["cvss_score"] = cvss.base_score(f["cvss_vector"])
        except ValueError as e:
            raise HTTPException(422, str(e)) from e
    if not f["severity"]:
        f["severity"] = cvss.severity(f.get("cvss_score"))
    eid = f.pop("engagement_id")
    res = upsert_findings(db, [f], "manual", p.name, eid)
    return res


@router.get("/vulns/dashboard")
def vuln_dashboard(p: Principal = Depends(require("vulns:read")), db: Session = Depends(get_db)):
    return remediation_dashboard(db)


@router.get("/vulns/{vid}")
def vuln(vid: int, p: Principal = Depends(require("vulns:read")), db: Session = Depends(get_db)):
    v = get_or_404(db, Vulnerability, vid)
    cve = db.get(CVE, v.cve_id) if v.cve_id else None
    asset = db.get(Asset, v.asset_id) if v.asset_id else None
    return {**to_dict(v), "cve": to_dict(cve) if cve else None, "asset": to_dict(asset) if asset else None}


@router.patch("/vulns/{vid}")
def patch_vuln(vid: int, body: VulnPatch, p: Principal = Depends(require("vulns:write")), db: Session = Depends(get_db)):
    v = get_or_404(db, Vulnerability, vid)
    try:
        if body.verification:
            set_verification(v, body.verification, p.name, body.evidence)
        if body.status:
            if body.status == "accepted" and not has_permission(p.permissions, "vulns:approve"):
                raise HTTPException(403, "risk acceptance requires vulns:approve")
            set_status(v, body.status, p.name, body.note)
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    if body.remediation is not None:
        v.remediation = body.remediation
    refresh_risk(db, v)
    db.commit()
    audit.record(db, p.name, "vuln.updated", f"vuln:{vid}", details=body.model_dump(exclude_none=True, exclude={"evidence"}), ip=p.ip)
    return to_dict(v)


@router.post("/vulns/import")
def import_scan(scanner: str = Query(..., pattern="^(nuclei|zap)$"), engagement_id: int | None = None, file: UploadFile = File(...),
                      p: Principal = Depends(require("vulns:write")), db: Session = Depends(get_db)):
    raw = _read_upload(file)
    try:
        parsed = parsers.parse(scanner, raw)
    except Exception as e:
        raise HTTPException(422, f"could not parse: {e}") from e
    res = upsert_findings(db, parsed["findings"], scanner, p.name, engagement_id)
    audit.record(db, p.name, "vuln.imported", details={"scanner": scanner, **res}, ip=p.ip)
    return res


@router.post("/vulns/cve/{cve_id}/enrich")
def cve_enrich(cve_id: str, p: Principal = Depends(require("vulns:write")), db: Session = Depends(get_db)):
    from onx.integrations.service import enrich_cve
    r = enrich_cve(db, cve_id)
    for v in db.execute(select(Vulnerability).where(Vulnerability.cve_id == cve_id.upper())).scalars():
        refresh_risk(db, v)
    db.commit()
    return {**r, "cve": to_dict(db.get(CVE, cve_id.upper()))}


class CvssIn(BaseModel):
    vector: str


@router.post("/vulns/cvss")
def cvss_calc(body: CvssIn, p: Principal = Depends(require("vulns:read"))):
    try:
        s = cvss.base_score(body.vector)
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    return {"vector": body.vector, "base_score": s, "severity": cvss.severity(s)}


# ------------------------------------------------------------------------------ tools
@router.get("/tools")
def tools(p: Principal = Depends(require("tools:read")), db: Session = Depends(get_db)):
    import shutil

    from onx.config import get_settings
    from onx.tools.gateway import connector, hexstrike_delegate
    s = get_settings()
    pentagi = connector(db, "pentagi") is not None

    def runs_on(t) -> dict:
        if t.executor == "pentagi":
            return {"runs_on": "pentagi", "ready": pentagi}
        return {"runs_on": "hexstrike" if hexstrike_delegate(db, t.key) else s.sandbox, "ready": s.sandbox != "disabled" or bool(hexstrike_delegate(db, t.key))}
    return {"sandbox": {"mode": s.sandbox, "docker_cli": shutil.which("docker") is not None},
            "tools": [{**t.schema(), **runs_on(t), "local_binary": bool(t.binary) and shutil.which(t.binary) is not None} for t in TOOLS.values()],
            "impact_levels": IMPACT_LEVELS}


class ExecIn(BaseModel):
    tool: str
    params: dict
    engagement_id: int


@router.post("/tools/execute", status_code=202)
def execute(body: ExecIn, p: Principal = Depends(require("tools:execute")), db: Session = Depends(get_db)):
    try:
        exe = request_execution(db, Actor(p.name, p.permissions), body.tool, body.params, body.engagement_id)
    except GatewayRefused as e:
        raise HTTPException(403, {"reason": e.reason, "execution_id": e.execution_id}) from e
    return to_dict(exe)


@router.get("/tools/executions")
def executions(p: Principal = Depends(require("tools:read")), db: Session = Depends(get_db), engagement_id: int | None = None, limit: int = 200):
    stmt = select(ToolExecution)
    if engagement_id:
        stmt = stmt.where(ToolExecution.engagement_id == engagement_id)
    return [to_dict(x, {"stdout", "stderr", "parsed"}) for x in db.execute(stmt.order_by(ToolExecution.id.desc()).limit(min(limit, 1000))).scalars()]


@router.get("/tools/executions/{xid}")
def execution(xid: int, p: Principal = Depends(require("tools:read")), db: Session = Depends(get_db)):
    return to_dict(get_or_404(db, ToolExecution, xid))


@router.post("/tools/executions/{xid}/cancel")
def cancel(xid: int, p: Principal = Depends(require("tools:execute")), db: Session = Depends(get_db)):
    x = get_or_404(db, ToolExecution, xid)
    if x.status not in {"queued", "awaiting_approval"}:
        raise HTTPException(409, f"cannot cancel an execution in state {x.status}")
    x.status = "cancelled"
    db.commit()
    audit.record(db, p.name, "tool.cancelled", f"tool_execution:{xid}", ip=p.ip)
    return to_dict(x)
