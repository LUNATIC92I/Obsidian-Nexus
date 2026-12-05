"""Workflow engine: executes React Flow graphs made of trigger / condition / action / approval / end nodes."""
from __future__ import annotations

import json
from collections.abc import Callable
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from onx.core import audit
from onx.core.approvals import request_approval
from onx.core.control import get_setting, kill_switch_engaged, put_setting
from onx.core.events import hub
from onx.core.tenancy import tenant_of
from onx.models import Alert, Incident, Vulnerability, Workflow, WorkflowRun, utcnow

ACTIONS: dict[str, dict] = {}
TRIGGERS = ["manual", "alert_created", "ioc_sighting", "vulnerability_created", "incident_created"]
MAX_STEPS = 100


def wf_action(key: str, label: str, params: dict[str, str], description: str = ""):
    def deco(fn: Callable[[Session, dict, dict], dict]):
        ACTIONS[key] = {"key": key, "label": label, "params": params, "description": description, "fn": fn}
        return fn
    return deco


def _get(ctx: dict, path: str):
    cur = ctx
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list) and part.isdigit():
            cur = cur[int(part)] if int(part) < len(cur) else None
        else:
            return None
    return cur


def _render(v, ctx: dict):
    if isinstance(v, str) and v.startswith("{{") and v.endswith("}}"):
        return _get(ctx, v[2:-2].strip())
    if isinstance(v, dict):
        return {k: _render(x, ctx) for k, x in v.items()}
    return v


def eval_condition(cond: dict, ctx: dict) -> bool:
    a = _get(ctx, cond.get("field", ""))
    op, b = cond.get("op", "=="), cond.get("value")
    sev = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    if op in {">=", ">", "<=", "<"} and isinstance(a, str) and a in sev and str(b) in sev:
        a, b = sev[a], sev[str(b)]
    try:
        return {"==": lambda: str(a) == str(b), "!=": lambda: str(a) != str(b), ">=": lambda: float(a) >= float(b),
                ">": lambda: float(a) > float(b), "<=": lambda: float(a) <= float(b), "<": lambda: float(a) < float(b),
                "contains": lambda: str(b).lower() in str(a).lower(), "in": lambda: str(a) in [x.strip() for x in str(b).split(",")],
                "exists": lambda: a not in (None, "", [], {}), "not_exists": lambda: a in (None, "", [], {})}[op]()
    except (TypeError, ValueError, KeyError):
        return False


def validate_graph(graph: dict) -> list[str]:
    errs = []
    nodes = {n["id"]: n for n in graph.get("nodes", [])}
    triggers = [n for n in nodes.values() if n.get("type") == "trigger"]
    if len(triggers) != 1:
        errs.append("exactly one trigger node is required")
    for e in graph.get("edges", []):
        if e.get("source") not in nodes or e.get("target") not in nodes:
            errs.append(f"edge {e.get('id')} references unknown node")
    for n in nodes.values():
        if n.get("type") == "action" and (n.get("data") or {}).get("action") not in ACTIONS:
            errs.append(f"node {n['id']}: unknown action {(n.get('data') or {}).get('action')}")
        if n.get("type") not in {"trigger", "condition", "action", "approval", "end"}:
            errs.append(f"node {n['id']}: unknown type {n.get('type')}")
    return errs


def start_run(db: Session, wf: Workflow, payload: dict, started_by: str) -> WorkflowRun:
    errs = validate_graph(wf.graph)
    if errs:
        raise ValueError("; ".join(errs))
    trig = next(n for n in wf.graph["nodes"] if n["type"] == "trigger")
    run = WorkflowRun(workflow_id=wf.id, trigger_payload=payload, context={"trigger": payload}, current_node=trig["id"], started_by=started_by)
    db.add(run)
    db.commit()
    audit.record(db, started_by, "workflow.started", f"workflow_run:{run.id}", details={"workflow": wf.name})
    return advance(db, run.id, from_node=trig["id"])


def _next(graph: dict, node_id: str, handle: str | None = None) -> list[str]:
    return [e["target"] for e in graph.get("edges", []) if e["source"] == node_id and (handle is None or e.get("sourceHandle") in (handle, None))]


def advance(db: Session, run_id: int, from_node: str | None = None) -> WorkflowRun:
    run = db.get(WorkflowRun, run_id)
    wf = db.get(Workflow, run.workflow_id)
    graph = wf.graph
    nodes = {n["id"]: n for n in graph["nodes"]}
    queue = _next(graph, from_node or run.current_node)
    steps = 0
    ctx = dict(run.context)
    log = list(run.log)
    while queue:
        if kill_switch_engaged(db):
            run.status = "cancelled"
            log.append({"ts": utcnow().isoformat(), "node": None, "msg": "stopped by emergency stop"})
            break
        steps += 1
        if steps > MAX_STEPS:
            run.status = "failed"
            log.append({"ts": utcnow().isoformat(), "msg": "step limit exceeded (possible loop)"})
            break
        nid = queue.pop(0)
        node = nodes[nid]
        data = node.get("data") or {}
        t = node["type"]
        run.current_node = nid
        if t == "condition":
            ok = eval_condition(data, ctx)
            log.append({"ts": utcnow().isoformat(), "node": nid, "type": t, "result": ok})
            queue.extend(_next(graph, nid, "true" if ok else "false"))
        elif t == "action":
            spec = ACTIONS[data["action"]]
            params = _render(data.get("params") or {}, ctx)
            try:
                result = spec["fn"](db, params, ctx)
                ctx[nid] = json.loads(json.dumps(result, default=str))
                log.append({"ts": utcnow().isoformat(), "node": nid, "type": t, "action": data["action"], "ok": True})
                queue.extend(_next(graph, nid))
            except Exception as e:
                db.rollback()
                run = db.get(WorkflowRun, run_id)
                log.append({"ts": utcnow().isoformat(), "node": nid, "type": t, "action": data["action"], "ok": False, "error": str(e)[:500]})
                if data.get("continue_on_error"):
                    queue.extend(_next(graph, nid))
                else:
                    run.status = "failed"
                    break
        elif t == "approval":
            ap = request_approval(db, "workflow_step", f"workflow_run:{run.id}:{nid}", data.get("message") or f"Workflow '{wf.name}' requires approval",
                                  data.get("impact", "high"), {"run_id": run.id, "node": nid}, run.started_by if run.started_by != "system" else f"workflow:{wf.id}")
            run.approval_id, run.status = ap.id, "awaiting_approval"
            log.append({"ts": utcnow().isoformat(), "node": nid, "type": t, "approval_id": ap.id})
            run.context, run.log = ctx, log
            db.commit()
            return run
        elif t == "end":
            log.append({"ts": utcnow().isoformat(), "node": nid, "type": "end"})
    else:
        if run.status in {"running", "awaiting_approval"}:
            run.status = "succeeded"
    run.context, run.log = ctx, log
    db.commit()
    hub.publish("workflows", {"run_id": run.id, "status": run.status}, tenant=run.tenant_id)
    return run


def on_approval(db: Session, run_id: int, node_id: str, approved: bool) -> None:
    run = db.get(WorkflowRun, run_id)
    if run is None or run.status != "awaiting_approval":
        return
    if not approved:
        run.status = "cancelled"
        run.log = [*run.log, {"ts": utcnow().isoformat(), "node": node_id, "msg": "rejected"}]
        db.commit()
        return
    run.status = "running"
    db.commit()
    advance(db, run_id, from_node=node_id)


def dispatch_pending_triggers(db: Session) -> int:
    """Poll for new domain events since the last checkpoint and start matching enabled workflows."""
    state = get_setting(db, "automation.checkpoint", {"alert": 0, "vuln": 0, "incident": 0})
    wfs = db.execute(select(Workflow).where(Workflow.enabled.is_(True))).scalars().all()
    started = 0
    sources = [("alert_created", Alert, "alert"), ("ioc_sighting", Alert, "alert"), ("vulnerability_created", Vulnerability, "vuln"),
               ("incident_created", Incident, "incident")]
    new_state = dict(state)
    for trig, model, key in sources:
        rows = db.execute(select(model).where(model.id > state.get(key, 0)).order_by(model.id).limit(200)).scalars().all()
        for obj in rows:
            new_state[key] = max(new_state.get(key, 0), obj.id)
            if trig == "ioc_sighting" and getattr(obj, "source", "") != "ioc_match":
                continue
            payload = {c.name: getattr(obj, c.name) for c in model.__table__.columns}
            payload = json.loads(json.dumps(payload, default=str))
            for wf in wfs:
                if (wf.trigger or {}).get("type") != trig:
                    continue
                flt = (wf.trigger or {}).get("filter") or {}
                if all(eval_condition({"field": k, "op": ">=" if k == "severity" else "==", "value": v}, payload) for k, v in flt.items()):
                    try:
                        start_run(db, wf, payload, f"workflow:{wf.id}")
                        started += 1
                    except ValueError:
                        continue
    if new_state != state:
        put_setting(db, "automation.checkpoint", new_state, "system")
    return started


# ------------------------------------------------------------------------------------------ actions
def _wf_permissions() -> set[str]:
    from onx.core.rbac import ROLES
    return set(ROLES["analyst"])  # workflows act with analyst-level rights; no tool execution


@wf_action("extract_iocs", "Extract IOCs from text", {"text": "string"})
def _a_extract(db, p, ctx):
    from onx.intelligence.ioc import extract
    return {"iocs": extract(str(p.get("text") or ""))}


@wf_action("enrich_alert_iocs", "Enrich IOCs of an alert", {"alert_id": "int"})
def _a_enrich(db, p, ctx):
    from onx.integrations.service import enrich_indicator
    from onx.models import Indicator
    a = db.get(Alert, int(p["alert_id"]))
    out = []
    for iid in (a.indicator_ids if a else []):
        ind = db.get(Indicator, iid)
        if ind:
            out.append({"value": ind.value, **enrich_indicator(db, ind), "risk_score": ind.risk_score})
    return {"enriched": out, "max_risk": max([o["risk_score"] for o in out], default=0)}


@wf_action("correlate_iocs", "Correlate IOCs with events", {"days": "int"})
def _a_corr(db, p, ctx):
    from onx.intelligence.service import correlate
    return correlate(db, utcnow() - timedelta(days=int(p.get("days") or 7)))


@wf_action("create_incident", "Create incident", {"title": "string", "severity": "string", "alert_id": "int", "description": "string"})
def _a_incident(db, p, ctx):
    inc = Incident(title=str(p.get("title") or "Automated incident")[:500], severity=p.get("severity") or "medium",
                   description=str(p.get("description") or "Created by workflow"))
    a = db.get(Alert, int(p["alert_id"])) if p.get("alert_id") else None
    if a:
        inc.mitre_techniques, inc.affected_assets, inc.first_activity_at = a.mitre_techniques, [x for x in [a.host, a.user] if x], a.first_event_at
    db.add(inc)
    db.flush()
    if a:
        a.incident_id, a.status = inc.id, "in_progress"
    db.commit()
    return {"incident_id": inc.id}


@wf_action("collect_host_events", "Collect host events", {"host": "string", "hours": "int"})
def _a_collect(db, p, ctx):
    from onx.soc.service import entity_events, timeline
    evs = entity_events(db, "host", str(p["host"]), utcnow() - timedelta(hours=int(p.get("hours") or 24)), None)
    return {"count": len(evs), "timeline": timeline(evs)[-100:]}


@wf_action("run_agent", "Run agent action", {"agent": "string", "action": "string", "params": "json"})
def _a_agent(db, p, ctx):
    from onx.agents.engine import run_agent
    if p["agent"] in {"web_security", "pentest_planning"}:
        raise PermissionError("workflows cannot launch active-testing agents")
    run = run_agent(db, p["agent"], p["action"], p.get("params") or {}, "workflow", _wf_permissions())
    return {"agent_run_id": run.id, "status": run.status, "output": run.output}


@wf_action("enrich_cve", "Enrich CVE (NVD, KEV, EPSS)", {"cve_id": "string"})
def _a_cve(db, p, ctx):
    from onx.integrations.service import enrich_cve
    return enrich_cve(db, str(p["cve_id"]))


@wf_action("remediation_plan", "Generate remediation plan", {"vulnerability_id": "int"})
def _a_plan(db, p, ctx):
    from onx.vulnerability.service import refresh_risk
    v = db.get(Vulnerability, int(p["vulnerability_id"]))
    refresh_risk(db, v)
    db.commit()
    from onx.vulnerability.service import SLA_DAYS
    steps = [f"Validate the finding on {v.host}:{v.port or ''} (current status: {v.verification})",
             v.remediation or "Apply vendor patch or configuration fix", f"Target SLA: {SLA_DAYS.get(v.severity, 90)} days for {v.severity}",
             "Rescan to confirm remediation and close the ticket"]
    if v.risk_factors.get("internet_exposed"):
        steps.insert(1, "Restrict external exposure (WAF / firewall) as interim mitigation")
    return {"vulnerability_id": v.id, "risk_score": v.risk_score, "factors": v.risk_factors, "plan": steps}


@wf_action("add_incident_note", "Add note to incident", {"incident_id": "int", "text": "string"})
def _a_note(db, p, ctx):
    inc = db.get(Incident, int(p["incident_id"]))
    inc.notes = [*inc.notes, {"ts": utcnow().isoformat(), "by": "workflow", "text": str(p.get("text"))[:4000]}]
    db.commit()
    return {"ok": True}


@wf_action("notify", "Notify (in-app + optional webhook connector)", {"message": "string", "channel": "string"})
def _a_notify(db, p, ctx):
    hub.publish("notifications", {"message": str(p.get("message"))[:1000], "channel": p.get("channel") or "soc"}, tenant=tenant_of(db))
    from onx.integrations.service import send_webhook
    delivered = send_webhook(db, {"text": str(p.get("message"))[:1000]})
    return {"delivered_in_app": True, "webhook": delivered}


@wf_action("generate_report", "Generate report", {"report_type": "string"})
def _a_report(db, p, ctx):
    from onx.reports.generator import build_report
    r = build_report(db, p.get("report_type") or "soc_daily", {}, "workflow")
    return {"report_id": r.id}


@wf_action("set_alert_status", "Set alert status", {"alert_id": "int", "status": "string"})
def _a_status(db, p, ctx):
    a = db.get(Alert, int(p["alert_id"]))
    if p["status"] not in {"new", "triaged", "in_progress", "closed", "false_positive"}:
        raise ValueError("invalid status")
    a.status = p["status"]
    db.commit()
    return {"ok": True}
