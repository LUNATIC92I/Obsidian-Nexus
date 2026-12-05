"""ToolGateway: the single entry point for any tool execution, by humans, agents, missions or workflows.

Order of checks: tool exists -> params valid -> kill switch (automated actors) -> actor permission ->
agent tool allow-list -> engagement ROE/scope -> approval (impact >= high or ROE requirement) -> queue.
"""
from __future__ import annotations

import time
from dataclasses import dataclass

from sqlalchemy.orm import Session

from onx.core import audit
from onx.core.approvals import request_approval
from onx.core.control import kill_switch_engaged
from onx.core.events import hub
from onx.core.rbac import has_permission
from onx.core.scope import check_operation, impact_rank
from onx.models import Engagement, ToolExecution, utcnow
from onx.tools.registry import TOOLS, ToolParamError, validate_params


@dataclass
class Actor:
    name: str
    permissions: set[str]
    actor_type: str = "user"  # user | agent | workflow
    allowed_tools: set[str] | None = None
    agent_run_id: int | None = None


class GatewayRefused(Exception):
    def __init__(self, reason: str, execution_id: int | None = None):
        super().__init__(reason)
        self.reason = reason
        self.execution_id = execution_id


def effective_impact(tool_key: str, params: dict) -> str:
    impact = TOOLS[tool_key].impact
    if tool_key == "nuclei" and params.get("include_intrusive"):
        impact = "high"
    if tool_key == "nmap" and params.get("profile") == "safe_scripts":
        impact = "medium"
    return impact


def request_execution(db: Session, actor: Actor, tool_key: str, params: dict, engagement_id: int | None) -> ToolExecution:
    tool = TOOLS.get(tool_key)
    if tool is None:
        raise GatewayRefused(f"unknown tool {tool_key}")
    try:
        clean = validate_params(tool, params)
    except ToolParamError as e:
        raise GatewayRefused(str(e)) from e
    impact = effective_impact(tool_key, clean)
    target = clean.get("target", "")
    exe = ToolExecution(tool=tool_key, params=clean, argv=tool.build(clean), target=target, engagement_id=engagement_id,
                        requested_by=actor.name, actor_type=actor.actor_type, agent_run_id=actor.agent_run_id, impact=impact)
    db.add(exe)

    def refuse(reason: str):
        exe.status, exe.block_reason = "blocked", reason
        db.commit()
        audit.record(db, actor.name, "tool.blocked", f"tool_execution:{exe.id}", "denied",
                     {"tool": tool_key, "target": target, "reason": reason}, actor_type=actor.actor_type)
        hub.publish("tools", {"id": exe.id, "status": "blocked", "reason": reason}, tenant=exe.tenant_id)
        raise GatewayRefused(reason, exe.id)

    if actor.actor_type != "user" and kill_switch_engaged(db):
        refuse("emergency stop is engaged: automated executions are suspended")
    if not has_permission(actor.permissions, "tools:execute"):
        refuse("actor lacks tools:execute permission")
    if actor.allowed_tools is not None and tool_key not in actor.allowed_tools:
        refuse(f"tool {tool_key} is not in this agent's allow-list")
    eng = db.get(Engagement, engagement_id) if engagement_id else None
    decision = check_operation(eng, target, tool_key, impact)
    if not decision.allowed:
        refuse("; ".join(decision.reasons))
    if tool.executor == "pentagi" and connector(db, "pentagi") is None:
        refuse("the PentAGI connector is not configured and enabled for this organisation")
    if decision.requires_approval or impact_rank(impact) >= impact_rank("high") or tool.executor != "sandbox":
        exe.status = "awaiting_approval"
        db.commit()
        ap = request_approval(db, "tool_execution", f"tool_execution:{exe.id}",
                              f"{tool.name} on {target} (impact {impact}) requested by {actor.name}", impact,
                              {"execution_id": exe.id, "argv": exe.argv, "engagement_id": engagement_id}, actor.name)
        exe.approval_id = ap.id
        db.commit()
        return exe
    exe.status = "queued"
    db.commit()
    audit.record(db, actor.name, "tool.queued", f"tool_execution:{exe.id}", details={"tool": tool_key, "argv": exe.argv,
                 "engagement_id": engagement_id}, actor_type=actor.actor_type)
    from onx.core.jobs import enqueue
    enqueue("tool.execute", {"execution_id": exe.id}, actor.name, priority=3, tenant_id=exe.tenant_id)
    return exe


def connector(db: Session, key: str):
    """(adapter, config, secrets) of this organisation's connector when it is enabled and usable, else None."""
    from sqlalchemy import select

    from onx.integrations.adapters import ADAPTERS
    from onx.integrations.service import secrets_of
    from onx.models import Connector
    row = db.execute(select(Connector).where(Connector.name == key)).scalar_one_or_none()
    if row is None or not row.enabled or row.status not in {"configured", "healthy"}:
        return None
    return ADAPTERS[key], dict(row.config), secrets_of(row)


def hexstrike_delegate(db: Session, tool_key: str):
    from onx.integrations.adapters import HexStrike
    conn = connector(db, "hexstrike") if tool_key in HexStrike.SUPPORTED else None
    if conn is None or str(conn[1].get("delegate", "false")).lower() != "true":
        return None
    return conn


PENTAGI_POLL_SECONDS = 20
_clock = time.monotonic


def flow_brief(eng: Engagement, exe: ToolExecution) -> str:
    """The task given to PentAGI: the objective framed by the engagement's authorisation, scope and rules."""
    return "\n".join([
        f"Authorised security assessment for engagement \"{eng.name}\" (authorisation reference: {eng.authorization_reference or 'n/a'}, "
        f"authorised by: {eng.authorized_by or 'n/a'}).",
        f"Objective: {exe.params['objective']}",
        f"Target: {exe.target}",
        f"In scope: {', '.join(eng.in_scope) or exe.target}",
        f"Out of scope (never touch): {', '.join(eng.out_of_scope) or 'anything not listed in scope'}",
        f"Maximum impact allowed: {eng.max_impact}. Rules of engagement: {eng.rules_of_engagement or 'none beyond the above'}",
        "Constraints: act only on the target and the in-scope items above; do not interact with any other system; no denial of service, "
        "no destruction or modification of data, no persistence, no lateral movement outside the scope; stop and report when a step "
        "would leave the scope. Report every finding with its evidence.",
    ])


def _run_pentagi(db: Session, exe: ToolExecution, eng: Engagement) -> None:
    conn = connector(db, "pentagi")
    if conn is None:
        raise RuntimeError("the PentAGI connector is not configured and enabled for this organisation")
    a, c, s = conn
    flow = a.create_flow(c, s, flow_brief(eng, exe))
    fid = str(flow["id"])
    exe.parsed, exe.sandbox = {"flow_id": fid, "status": flow.get("status")}, "pentagi"
    db.commit()
    audit.record(db, exe.requested_by, "tool.delegated", f"tool_execution:{exe.id}", details={"executor": "pentagi", "flow_id": fid},
                 actor_type=exe.actor_type)
    deadline = _clock() + int(exe.params.get("max_minutes", 30)) * 60
    stop_reason = None
    while True:
        status = a.flow_status(c, s, fid)
        if status in a.FINAL:
            break
        db.expire_all()  # see engagement and emergency-stop changes made since the flow started
        decision = check_operation(db.get(Engagement, eng.id), exe.target, exe.tool, exe.impact)
        if kill_switch_engaged(db):
            stop_reason = "emergency stop engaged"
        elif not decision.allowed:
            stop_reason = "engagement no longer allows it: " + "; ".join(decision.reasons)
        elif _clock() >= deadline:
            stop_reason = f"time limit of {exe.params.get('max_minutes', 30)} minutes reached"
        if stop_reason:
            a.stop_flow(c, s, fid)
            status = "stopped"
            break
        time.sleep(PENTAGI_POLL_SECONDS)
    tasks = [{"title": t.get("title"), "status": t.get("status"), "result": (t.get("result") or "")[:20000],
              "subtasks": [{"title": x.get("title"), "status": x.get("status"), "result": (x.get("result") or "")[:5000]}
                           for x in (t.get("subtasks") or [])]} for t in a.tasks(c, s, fid)]
    exe.parsed = {"flow_id": fid, "status": status, "stop_reason": stop_reason, "tasks": tasks}
    exe.stdout = "\n\n".join(f"## {t['title']} [{t['status']}]\n{t['result']}" for t in tasks)[:2_000_000]
    exe.exit_code = 0 if status in {"finished", "waiting"} else 1
    exe.sandbox = "pentagi"
    exe.status = "succeeded" if exe.exit_code == 0 else ("cancelled" if stop_reason else "failed")
    if stop_reason:
        exe.block_reason = stop_reason


def run_succeeded(tool, res, parsed: dict) -> bool:
    """A run succeeds only when the tool exited normally and its result could be read: a crash, a missing report or
    unparseable output is a failure, never an empty success."""
    if res.exit_code not in tool.ok_exit_codes:
        return False
    if parsed.get("parse_error"):
        return False
    return not (tool.needs_output_dir and "report.json" not in res.artifacts)


def on_approval(db: Session, execution_id: int, approved: bool) -> None:
    exe = db.get(ToolExecution, execution_id)
    if exe is None or exe.status != "awaiting_approval":
        return
    if not approved:
        exe.status = "rejected"
        db.commit()
        return
    exe.status = "queued"
    db.commit()
    from onx.core.jobs import enqueue
    enqueue("tool.execute", {"execution_id": exe.id}, "approval", priority=3, tenant_id=exe.tenant_id)


def _run_argv(db: Session, exe: ToolExecution, tool) -> None:
    """Run the ONX-built argv in the sandbox, or through HexStrike when the organisation delegates this tool to it."""
    from onx.config import get_settings
    from onx.pentest.parsers import PARSERS
    from onx.tools import sandbox
    delegate = hexstrike_delegate(db, exe.tool)
    if delegate is not None:
        a, c, s = delegate
        audit.record(db, exe.requested_by, "tool.delegated", f"tool_execution:{exe.id}", details={"executor": "hexstrike"},
                     actor_type=exe.actor_type)
        r = a.run_tool(c, s, exe.tool, exe.argv, exe.target, min(get_settings().tool_timeout_seconds, 3600))
        res = sandbox.ExecResult(r["exit_code"], r["stdout"][:sandbox.MAX_OUTPUT], r["stderr"][:sandbox.MAX_OUTPUT // 4],
                                 r["duration_s"], "hexstrike", {})
    else:
        res = sandbox.run(tool, exe.argv)
    exe.exit_code, exe.stdout, exe.stderr, exe.sandbox = res.exit_code, res.stdout, res.stderr, res.sandbox
    output = res.artifacts.get("report.json", "" if tool.needs_output_dir else res.stdout)
    if tool.parser and tool.parser in PARSERS and output.strip():
        try:
            extra = {"domain": exe.target} if tool.parser in ("subfinder", "amass") else {}
            exe.parsed = PARSERS[tool.parser](output, **extra)
        except Exception as pe:  # recorded; the run is marked failed
            exe.parsed = {"parse_error": str(pe)}
    exe.status = "succeeded" if run_succeeded(tool, res, exe.parsed) else "failed"


def execute(db: Session, execution_id: int) -> ToolExecution:
    """Runs inside a job worker. Re-validates scope at execution time (time windows, status changes)."""
    exe = db.get(ToolExecution, execution_id)
    if exe is None or exe.status != "queued":
        return exe
    tool = TOOLS[exe.tool]
    eng = db.get(Engagement, exe.engagement_id) if exe.engagement_id else None
    decision = check_operation(eng, exe.target, exe.tool, exe.impact)
    if not decision.allowed:
        exe.status, exe.block_reason = "blocked", "re-check failed: " + "; ".join(decision.reasons)
        db.commit()
        return exe
    if exe.actor_type != "user" and kill_switch_engaged(db):
        exe.status, exe.block_reason = "cancelled", "emergency stop engaged"
        db.commit()
        return exe
    exe.status, exe.started_at = "running", utcnow()
    db.commit()
    hub.publish("tools", {"id": exe.id, "status": "running", "tool": exe.tool}, tenant=exe.tenant_id)
    audit.record(db, exe.requested_by, "tool.started", f"tool_execution:{exe.id}", details={"argv": exe.argv}, actor_type=exe.actor_type)
    try:
        if tool.executor == "pentagi":
            _run_pentagi(db, exe, eng)
        else:
            _run_argv(db, exe, tool)
    except Exception as e:
        exe.status, exe.stderr = "failed", str(e)
    exe.finished_at = utcnow()
    db.commit()
    if exe.parsed.get("findings"):
        from onx.vulnerability.service import upsert_findings
        upsert_findings(db, exe.parsed["findings"], exe.tool, exe.requested_by, exe.engagement_id)
    audit.record(db, exe.requested_by, "tool.finished", f"tool_execution:{exe.id}", "success" if exe.status == "succeeded" else "failure",
                 {"exit_code": exe.exit_code, "status": exe.status}, actor_type=exe.actor_type)
    hub.publish("tools", {"id": exe.id, "status": exe.status, "tool": exe.tool}, tenant=exe.tenant_id)
    return exe
