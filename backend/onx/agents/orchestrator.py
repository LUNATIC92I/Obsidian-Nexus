"""Mission orchestrator (PentAGI-style, supervised).

plan -> decompose into tasks -> assign to agents -> controlled execution (dependency order) -> blackboard facts ->
cross analysis -> report. Approval gates: `assisted` missions need approval before every task; any task flagged
high impact always needs approval; active (tool) tasks need an active, approved engagement.
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from onx.agents.engine import AGENTS, AgentDenied, run_agent
from onx.core import audit
from onx.core.approvals import request_approval
from onx.core.control import kill_switch_engaged
from onx.core.events import hub
from onx.core.rbac import permissions_for
from onx.models import Mission, MissionFact, MissionTask, User, utcnow

# (title, agent, action, params, depends_on(seq list), impact)
TEMPLATES: dict[str, list[tuple]] = {
    "threat_intel": [("Extract and import IOCs", "threat_intel", "ingest_report", {"text": "$text"}, [], "low"),
                     ("Enrich top indicators", "threat_intel", "enrich", {"limit": 10}, [1], "low"),
                     ("Correlate with telemetry", "threat_intel", "correlate", {"days": 30}, [1], "low"),
                     ("Generate KQL hunting queries", "threat_intel", "generate_kql", {"platform": "defender"}, [1], "low"),
                     ("Threat intelligence report", "report_generation", "generate", {"report_type": "threat_intel"}, [2, 3, 4], "low")],
    "soc_triage": [("Correlate IOCs with recent events", "threat_intel", "correlate", {"days": 7}, [], "low"),
                   ("Triage new alerts and propose incidents", "soc_analyst", "triage", {"create_incidents": True, "min_severity": "high"}, [1], "medium"),
                   ("SOC daily report", "report_generation", "generate", {"report_type": "soc_daily"}, [2], "low")],
    "hunt": [("Run hunting analytics", "threat_hunter", "hunt", {"days": "$days"}, [], "low"),
             ("Network behaviour analysis", "network_security", "analyze", {"days": "$days"}, [], "low"),
             ("Cloud audit review", "cloud_security", "review", {"days": "$days"}, [], "low"),
             ("Threat hunting report", "report_generation", "generate", {"report_type": "threat_hunting"}, [1, 2, 3], "low")],
    "vuln_assessment": [("Prioritise vulnerabilities with context", "vuln_assessment", "prioritize", {}, [], "low"),
                        ("Vulnerability assessment report", "report_generation", "generate", {"report_type": "vulnerability_assessment"}, [1], "low")],
    "pentest": [("Passive and low-impact reconnaissance", "pentest_planning", "recon", {}, [], "medium"),
                ("Build Pentesting Task Tree", "pentest_planning", "plan", {}, [1], "low"),
                ("Web fingerprint and safe template scan", "web_security", "scan", {"targets": "$web_targets"}, [2], "high"),
                ("Prioritise findings", "vuln_assessment", "prioritize", {"enrich_cves": True}, [3], "low"),
                ("Penetration testing report", "report_generation", "generate", {"report_type": "pentest", "params": {"engagement_id": "$engagement_id"}}, [4], "low")],
    "forensics": [("Build host timeline", "forensics", "host_timeline", {"value": "$host", "days": "$days"}, [], "low"),
                  ("Verify evidence integrity", "forensics", "verify_evidence", {}, [], "low"),
                  ("Digital forensics report", "report_generation", "generate", {"report_type": "forensics", "params": {"host": "$host"}}, [1, 2], "low")],
}
ACTIVE_TYPES = {"pentest"}


def _subst(v, inputs: dict):
    if isinstance(v, str) and v.startswith("$"):
        return inputs.get(v[1:])
    if isinstance(v, dict):
        return {k: _subst(x, inputs) for k, x in v.items()}
    if isinstance(v, list):
        return [_subst(x, inputs) for x in v]
    return v


def plan_mission(db: Session, mission: Mission) -> Mission:
    tpl = TEMPLATES.get(mission.mission_type)
    if tpl is None:
        raise ValueError(f"unknown mission type {mission.mission_type}")
    if mission.mission_type in ACTIVE_TYPES and not mission.engagement_id:
        raise ValueError("active missions require an engagement (authorised scope)")
    inputs = {"days": 7, **mission.inputs, "engagement_id": mission.engagement_id}
    for t in list(mission.tasks):
        db.delete(t)
    db.flush()
    plan = []
    for seq, (title, agent, act, params, deps, impact) in enumerate(tpl, start=1):
        p = _subst(params, inputs)
        if agent in {"pentest_planning", "web_security"}:
            p["engagement_id"] = mission.engagement_id
        mission.tasks.append(MissionTask(seq=seq, title=title, agent=agent, action=act, params={**p, "_impact": impact}, depends_on=deps))
        plan.append({"seq": seq, "title": title, "agent": agent, "action": act, "depends_on": deps, "impact": impact})
    mission.plan = plan
    mission.status = "planned"
    db.commit()
    return mission


def _launcher_permissions(db: Session, username: str) -> set[str]:
    u = db.execute(select(User).where(User.username == username)).scalar_one_or_none()
    return permissions_for(u.role, u.extra_permissions) if u and u.is_active else set()


def step_mission(db: Session, mission_id: int) -> Mission:
    """Advance a mission as far as possible. Idempotent; safe to call again after approvals or restarts."""
    m = db.get(Mission, mission_id)
    if m is None or m.status in {"completed", "failed", "cancelled", "paused"}:
        return m
    if kill_switch_engaged(db):
        m.status = "paused"
        m.summary = "paused by emergency stop"
        db.commit()
        return m
    if m.started_at is None:
        m.started_at = utcnow()
    m.status = "running"
    db.commit()
    perms = _launcher_permissions(db, m.created_by)
    progressed = True
    while progressed:
        progressed = False
        done = {t.seq for t in m.tasks if t.status in {"done", "skipped"}}
        failed = {t.seq for t in m.tasks if t.status in {"failed", "blocked"}}
        for t in m.tasks:
            if t.status != "pending":
                continue
            if any(d in failed for d in t.depends_on):
                t.status, t.error = "skipped", "dependency failed"
                progressed = True
                continue
            if not all(d in done for d in t.depends_on):
                continue
            impact = t.params.get("_impact", "low")
            if (m.autonomy == "assisted" or impact in {"high", "critical"}) and t.approval_id is None:
                ap = request_approval(db, "mission_task", f"mission_task:{t.id}", f"Mission '{m.name}' task {t.seq}: {t.title} ({t.agent})",
                                      impact, {"mission_id": m.id, "task_id": t.id}, m.created_by)
                t.approval_id, t.status = ap.id, "awaiting_approval"
                db.commit()
                continue
            if m.tokens_used >= m.token_budget:
                t.status, t.error = "blocked", "mission token budget exhausted"
                db.commit()
                continue
            _run_task(db, m, t, perms)
            progressed = True
    db.refresh(m)
    states = {t.status for t in m.tasks}
    if "awaiting_approval" in states:
        m.status = "awaiting_approval"
    elif states <= {"done", "skipped", "failed", "blocked"}:
        m.status = "completed" if "done" in states and not states & {"failed", "blocked"} else "failed" if "done" not in states else "completed"
        m.finished_at = utcnow()
        m.summary = cross_analysis(db, m)
    db.commit()
    hub.publish("missions", {"id": m.id, "status": m.status}, tenant=m.tenant_id)
    return m


def _run_task(db: Session, m: Mission, t: MissionTask, perms: set[str]) -> None:
    t.status, t.started_at, t.attempts = "running", utcnow(), t.attempts + 1
    db.commit()
    params = {k: v for k, v in t.params.items() if not k.startswith("_")}
    try:
        run = run_agent(db, t.agent, t.action, params, m.created_by, perms, m.id, t.id, m.engagement_id)
        m = db.get(Mission, m.id)
        t = db.get(MissionTask, t.id)
        m.tokens_used += run.tokens_used
        if run.status == "succeeded":
            t.status, t.result = "done", {"agent_run_id": run.id, "output_keys": list(run.output)[:20]}
        else:
            t.error = run.error
            t.status = "pending" if t.attempts < t.max_attempts and run.status == "failed" else "failed"
    except AgentDenied as e:
        t.status, t.error = "blocked", str(e)
    t.finished_at = utcnow()
    db.commit()


def on_task_approval(db: Session, task_id: int, approved: bool) -> None:
    t = db.get(MissionTask, task_id)
    if t is None or t.status != "awaiting_approval":
        return
    t.status = "pending" if approved else "skipped"
    if not approved:
        t.error = "rejected by approver"
    db.commit()


def recover_interrupted(db: Session) -> int:
    """Called at startup: tasks left 'running' by a crash are re-queued (resume capability)."""
    n = 0
    for t in db.execute(select(MissionTask).where(MissionTask.status == "running")).scalars():
        t.status, t.error = "pending", "recovered after interruption"
        n += 1
    db.commit()
    return n


def cross_analysis(db: Session, m: Mission) -> str:
    facts = db.execute(select(MissionFact).where(MissionFact.mission_id == m.id)).scalars().all()
    lines = [f"Mission '{m.name}' ({m.mission_type}) finished with status {m.status}."]
    lines.append(f"Tasks: {sum(t.status == 'done' for t in m.tasks)} done, {sum(t.status in {'failed', 'blocked'} for t in m.tasks)} failed/blocked, "
                 f"{sum(t.status == 'skipped' for t in m.tasks)} skipped.")
    for f in facts:
        lines.append(f"[{f.kind}] {f.agent}.{f.key}: {str(f.value)[:300]}")
    for t in m.tasks:
        if t.error:
            lines.append(f"Task {t.seq} '{t.title}': {t.error[:200]}")
    audit.record(db, "system", "mission.finished", f"mission:{m.id}", details={"status": m.status}, actor_type="system", commit=False)
    return "\n".join(lines)


def agents_catalog() -> list[dict]:
    return [a.public() for a in AGENTS.values()]
