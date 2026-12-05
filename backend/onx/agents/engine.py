"""NEXUS AGENT ENGINE: specialised agents with their own permissions, tool allow-lists, limits and traces.

An agent run executes with permissions = agent.permissions ∩ launcher.permissions, so an agent can never
do more than the person (or mission owner) who launched it. Every step is recorded in AgentRun.steps.
"""
from __future__ import annotations

import json
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from onx.config import get_settings
from onx.core import audit
from onx.core.control import kill_switch_engaged
from onx.core.events import hub
from onx.core.rbac import has_permission
from onx.llm.providers import SYSTEM_PROMPT, LLMError, get_provider
from onx.models import AgentRun, Alert, Incident, Indicator, MissionFact, SecurityEvent, Vulnerability, utcnow


class AgentDenied(Exception):
    pass


@dataclass
class AgentContext:
    db: Session
    run: AgentRun
    permissions: set[str]
    launcher: str
    mission_id: int | None = None
    engagement_id: int | None = None
    max_steps: int = 50
    token_budget: int = 20000
    tokens_used: int = 0

    def step(self, kind: str, message: str, data: dict | None = None) -> None:
        if len(self.run.steps) >= self.max_steps:
            raise AgentDenied("step limit reached")
        if kill_switch_engaged(self.db):
            raise AgentDenied("emergency stop engaged")
        self.run.steps = [*self.run.steps, {"ts": utcnow().isoformat(), "kind": kind, "message": message,
                                            "data": json.loads(json.dumps(data or {}, default=str))}]
        self.db.commit()
        hub.publish("agents", {"run_id": self.run.id, "agent": self.run.agent, "step": kind, "message": message}, tenant=self.run.tenant_id)

    def require(self, perm: str) -> None:
        if not has_permission(self.permissions, perm):
            self.step("denied", f"missing permission {perm}")
            raise AgentDenied(f"agent run lacks permission {perm}")

    def fact(self, key: str, value: dict, kind: str = "fact", confidence: int = 70) -> None:
        if self.mission_id:
            self.db.add(MissionFact(mission_id=self.mission_id, agent=self.run.agent, kind=kind, key=key,
                                    value=json.loads(json.dumps(value, default=str)), confidence=confidence))
            self.db.commit()

    def llm_commentary(self, title: str, payload: dict, max_tokens: int = 600) -> str | None:
        provider = get_provider()
        if not provider.available():
            return None
        if self.tokens_used + max_tokens * 2 > self.token_budget:
            self.step("limit", "LLM token budget exhausted; commentary skipped")
            return None
        prompt = f"{title}\n\nStructured results (JSON):\n{json.dumps(payload, default=str)[:12000]}"
        try:
            c = provider.complete(SYSTEM_PROMPT, prompt, max_tokens)
        except (LLMError, Exception) as e:
            self.step("llm_error", f"model call failed: {e}")
            return None
        self.tokens_used += c.tokens
        self.run.tokens_used += c.tokens
        self.run.llm_provider = f"{c.provider}:{c.model}"
        self.step("llm", "model-generated commentary (not verified fact)", {"tokens": c.tokens})
        return c.text


@dataclass
class AgentDef:
    key: str
    name: str
    description: str
    permissions: set[str]
    allowed_tools: set[str]
    actions: dict[str, Callable[[AgentContext, dict], dict]] = field(default_factory=dict)
    max_steps: int = 50
    max_runtime_s: int = 900

    def public(self) -> dict:
        return {"key": self.key, "name": self.name, "description": self.description, "permissions": sorted(self.permissions),
                "allowed_tools": sorted(self.allowed_tools), "actions": sorted(self.actions), "max_steps": self.max_steps,
                "max_runtime_s": self.max_runtime_s}


AGENTS: dict[str, AgentDef] = {}


def register(agent: AgentDef) -> AgentDef:
    AGENTS[agent.key] = agent
    return agent


def action(agent_key: str, name: str):
    def deco(fn):
        AGENTS[agent_key].actions[name] = fn
        return fn
    return deco


def run_agent(db: Session, agent_key: str, action_name: str, params: dict, launcher: str, launcher_permissions: set[str],
              mission_id: int | None = None, task_id: int | None = None, engagement_id: int | None = None) -> AgentRun:
    agent = AGENTS.get(agent_key)
    if agent is None or action_name not in agent.actions:
        raise AgentDenied(f"unknown agent/action {agent_key}.{action_name}")
    if kill_switch_engaged(db):
        raise AgentDenied("emergency stop engaged: agents are suspended")
    if not has_permission(launcher_permissions, "agents:execute"):
        raise AgentDenied("launcher lacks agents:execute")
    run = AgentRun(agent=agent_key, action=action_name, params=json.loads(json.dumps(params, default=str)), launched_by=launcher,
                   mission_id=mission_id, task_id=task_id, steps=[])
    db.add(run)
    db.commit()
    effective = agent.permissions & launcher_permissions
    ctx = AgentContext(db, run, effective, launcher, mission_id, engagement_id, agent.max_steps,
                       min(get_settings().llm_max_tokens_per_run, 20000))
    audit.record(db, f"agent:{agent_key}", "agent.started", f"agent_run:{run.id}", details={"action": action_name, "launched_by": launcher},
                 actor_type="agent")
    t0 = time.time()
    try:
        ctx.step("start", f"{agent.name} executing {action_name}", {"params": params, "effective_permissions": sorted(effective)})
        run.output = json.loads(json.dumps(agent.actions[action_name](ctx, params) or {}, default=str))
        run.status = "succeeded"
        ctx.step("done", "completed")
    except AgentDenied as e:
        run.status, run.error = "denied", str(e)
    except Exception as e:
        db.rollback()
        run = db.get(AgentRun, run.id)
        run.status, run.error = "failed", f"{type(e).__name__}: {e}"
    run.duration_ms = int((time.time() - t0) * 1000)
    db.commit()
    audit.record(db, f"agent:{agent_key}", "agent.finished", f"agent_run:{run.id}", "success" if run.status == "succeeded" else "failure",
                 {"status": run.status, "error": run.error[:500]}, actor_type="agent")
    hub.publish("agents", {"run_id": run.id, "agent": agent_key, "status": run.status}, tenant=run.tenant_id)
    return run


# =============================================================================== agent definitions
def _p(*perms: str) -> set[str]:
    return set(perms)


register(AgentDef("threat_intel", "Threat Intelligence Agent", "Extracts, enriches, scores and correlates IOCs; produces KQL.",
                  _p("intel:read", "intel:write", "intel:execute", "soc:read", "integrations:execute"), set()))
register(AgentDef("soc_analyst", "SOC Analyst Agent", "Triages alerts, groups related alerts into incident proposals.",
                  _p("soc:read", "soc:write", "incidents:read", "incidents:write", "intel:read"), set()))
register(AgentDef("threat_hunter", "Threat Hunting Agent", "Runs hunting analytics and ranks suspicious machines.",
                  _p("hunting:read", "hunting:execute", "soc:read", "intel:read"), set()))
register(AgentDef("vuln_assessment", "Vulnerability Assessment Agent", "Prioritises vulnerabilities with context and CVE intel.",
                  _p("vulns:read", "vulns:write", "assets:read", "integrations:execute"), set()))
register(AgentDef("network_security", "Network Security Agent", "Analyses network telemetry: talkers, rare ports, beaconing.",
                  _p("network:read", "soc:read", "hunting:execute", "intel:read"), set()))
register(AgentDef("web_security", "Web Security Agent", "Fingerprints and scans in-scope web targets through the tool gateway.",
                  _p("pentest:read", "pentest:execute", "tools:execute", "vulns:write"), {"httpx", "nuclei", "zap_baseline", "sslscan"}))
register(AgentDef("cloud_security", "Cloud Security Agent", "Reviews cloud audit telemetry for risky changes.",
                  _p("cloud:read", "soc:read"), set()))
register(AgentDef("forensics", "Digital Forensics Agent", "Builds host timelines and verifies evidence integrity.",
                  _p("forensics:read", "forensics:write", "forensics:execute", "soc:read"), set()))
register(AgentDef("malware_analysis", "Malware Analysis Agent", "Static triage of evidence files, IOC extraction, AI-artefact detection.",
                  _p("malware:read", "malware:execute", "forensics:read", "intel:write"), set()))
register(AgentDef("pentest_planning", "Pentest Planning Agent", "Builds the Pentesting Task Tree, proposes next steps within ROE.",
                  _p("pentest:read", "pentest:write", "engagements:read", "tools:execute"), {"nmap", "subfinder", "amass", "httpx"}))
register(AgentDef("report_generation", "Report Generation Agent", "Generates professional reports from platform data.",
                  _p("reports:read", "reports:write", "soc:read", "intel:read", "vulns:read", "hunting:read", "incidents:read",
                     "forensics:read", "pentest:read"), set()))
register(AgentDef("detection_engineer", "Detection Engineering Agent",
                  "Proposes draft Sigma rules for the behaviours of a threat profile (ARTEX), tests them and reports coverage gaps.",
                  _p("detection:read", "detection:write", "detection:execute", "soc:read", "intel:read"), set(), max_steps=80))


def _events(db: Session, days: int, limit: int = 50000) -> list[dict]:
    from onx.detection.engine import event_dict
    since = utcnow() - timedelta(days=days)
    return [event_dict(e) for e in db.execute(select(SecurityEvent).where(SecurityEvent.ts >= since).order_by(SecurityEvent.ts).limit(limit)).scalars()]


# ------------------------------------------------------------------------------- threat intel
@action("threat_intel", "ingest_report")
def _ti_ingest(ctx: AgentContext, p: dict) -> dict:
    ctx.require("intel:write")
    from onx.intelligence.formats import import_text
    from onx.intelligence.service import upsert
    items = import_text(p.get("text", ""))
    ctx.step("parse", f"extracted {len(items)} indicators from text", {"sample": items[:10]})
    res = upsert(ctx.db, items, p.get("source", "agent:threat_intel"), actor=ctx.launcher)
    ctx.fact("iocs_extracted", {"count": len(items), "values": [i["value"] for i in items][:100]})
    return {"extracted": len(items), **res}


@action("threat_intel", "correlate")
def _ti_correlate(ctx: AgentContext, p: dict) -> dict:
    ctx.require("intel:execute")
    from onx.intelligence.service import correlate
    res = correlate(ctx.db, utcnow() - timedelta(days=int(p.get("days", 30))))
    ctx.step("correlate", "IOC / telemetry correlation complete", res)
    ctx.fact("ioc_correlation", res)
    return res


@action("threat_intel", "enrich")
def _ti_enrich(ctx: AgentContext, p: dict) -> dict:
    ctx.require("integrations:execute")
    from onx.integrations.service import enrich_indicator
    ids = p.get("indicator_ids") or [i.id for i in ctx.db.execute(select(Indicator).where(Indicator.status == "active")
                                                                     .order_by(Indicator.risk_score.desc()).limit(int(p.get("limit", 10)))).scalars()]
    out = []
    for i in ids:
        ind = ctx.db.get(Indicator, i)
        if ind:
            r = enrich_indicator(ctx.db, ind)
            ctx.step("enrich", f"{ind.ioc_type} {ind.value}: {', '.join(r.get('providers', [])) or 'no configured provider'}")
            out.append({"id": i, "value": ind.value, "risk_score": ind.risk_score, **r})
    return {"enriched": out}


@action("threat_intel", "generate_kql")
def _ti_kql(ctx: AgentContext, p: dict) -> dict:
    ctx.require("intel:read")
    from onx.intelligence.kql import iocs_to_kql
    rows = ctx.db.execute(select(Indicator).where(Indicator.status == "active", Indicator.risk_score >= int(p.get("min_score", 40)))
                          .limit(500)).scalars().all()
    q = iocs_to_kql([{"type": r.ioc_type, "value": r.value} for r in rows], p.get("platform", "defender"), p.get("lookback", "7d"))
    ctx.step("kql", f"generated {len(q)} queries from {len(rows)} indicators")
    return {"queries": q, "indicator_count": len(rows)}


# ------------------------------------------------------------------------------- SOC analyst
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


@action("soc_analyst", "triage")
def _soc_triage(ctx: AgentContext, p: dict) -> dict:
    ctx.require("soc:write")
    alerts = ctx.db.execute(select(Alert).where(Alert.status == "new").order_by(Alert.created_at).limit(int(p.get("limit", 200)))).scalars().all()
    groups: dict[str, list[Alert]] = {}
    for a in alerts:
        key = a.host or a.user or "unattributed"
        groups.setdefault(key, []).append(a)
    proposals = []
    for entity, items in groups.items():
        tech = sorted({t for a in items for t in a.mitre_techniques})
        top = max(items, key=lambda a: SEV_RANK.get(a.severity, 0))
        score = sum(SEV_RANK.get(a.severity, 0) for a in items) + len(tech) * 2
        for a in items:
            a.status = "triaged"
        proposal = {"entity": entity, "alert_ids": [a.id for a in items], "techniques": tech, "severity": top.severity,
                    "score": score, "kind": "fact" if len(items) > 1 or top.severity in {"high", "critical"} else "hypothesis",
                    "rationale": f"{len(items)} alert(s) on {entity}; techniques {', '.join(tech) or 'n/a'}"}
        proposals.append(proposal)
        ctx.step("group", proposal["rationale"], {"alerts": proposal["alert_ids"]})
    ctx.db.commit()
    proposals.sort(key=lambda x: -x["score"])
    created = []
    if p.get("create_incidents"):
        for prop in proposals:
            if SEV_RANK.get(prop["severity"], 0) >= SEV_RANK[p.get("min_severity", "high")]:
                inc = Incident(title=f"Suspicious activity on {prop['entity']}", severity=prop["severity"], description=prop["rationale"],
                               mitre_techniques=prop["techniques"], affected_assets=[prop["entity"]],
                               first_activity_at=min((ctx.db.get(Alert, i).first_event_at or utcnow()) for i in prop["alert_ids"]),
                               notes=[{"ts": utcnow().isoformat(), "by": "agent:soc_analyst", "text": "Created from triage grouping"}])
                ctx.db.add(inc)
                ctx.db.flush()
                for i in prop["alert_ids"]:
                    ctx.db.get(Alert, i).incident_id = inc.id
                created.append(inc.id)
        ctx.db.commit()
        ctx.step("incidents", f"created {len(created)} incident(s)", {"ids": created})
    ctx.fact("triage", {"groups": len(proposals), "incidents_created": created})
    summary = ctx.llm_commentary("Summarise this SOC triage for the shift lead", {"proposals": proposals[:20]})
    return {"triaged": len(alerts), "proposals": proposals, "incidents_created": created, "model_commentary": summary}


# ------------------------------------------------------------------------------- hunter
@action("threat_hunter", "hunt")
def _hunt(ctx: AgentContext, p: dict) -> dict:
    ctx.require("hunting:execute")
    from onx.hunting.analytics import run, suspicious_hosts
    evs = _events(ctx.db, int(p.get("days", 7)))
    ctx.step("collect", f"loaded {len(evs)} events")
    findings = run(evs, p.get("analytics"))
    for f in findings[:30]:
        ctx.step("finding", f"[{f['kind']}] {f['title']}: {f['detail']}", {"techniques": f["technique_ids"], "host": f.get("host")})
    hosts = suspicious_hosts(findings)
    ctx.fact("hunt_findings", {"count": len(findings), "top_hosts": hosts[:5]}, "hypothesis", 60)
    summary = ctx.llm_commentary("Write a threat hunting summary", {"findings": findings[:40], "hosts": hosts[:10]})
    return {"events": len(evs), "findings": findings, "suspicious_hosts": hosts, "model_commentary": summary}


# ------------------------------------------------------------------------------- vuln
@action("vuln_assessment", "prioritize")
def _vprio(ctx: AgentContext, p: dict) -> dict:
    ctx.require("vulns:write")
    from onx.vulnerability.service import refresh_risk
    vulns = ctx.db.execute(select(Vulnerability).where(Vulnerability.status.in_(["open", "in_remediation"]))).scalars().all()
    if p.get("enrich_cves", True) and has_permission(ctx.permissions, "integrations:execute"):
        from onx.integrations.service import enrich_cve
        for cid in sorted({v.cve_id for v in vulns if v.cve_id})[: int(p.get("max_cves", 20))]:
            r = enrich_cve(ctx.db, cid)
            ctx.step("cve", f"{cid}: {r.get('status')}")
    for v in vulns:
        refresh_risk(ctx.db, v)
    ctx.db.commit()
    ranked = sorted(vulns, key=lambda v: -v.risk_score)
    top = [{"id": v.id, "title": v.title, "host": v.host, "risk": v.risk_score, "factors": v.risk_factors, "verification": v.verification}
           for v in ranked[:25]]
    ctx.step("rank", f"ranked {len(vulns)} open vulnerabilities")
    ctx.fact("vuln_priorities", {"top": top[:10]})
    plan = [{"priority": i + 1, "vulnerability_id": t["id"], "action": f"Remediate '{t['title']}' on {t['host']}",
             "rationale": ", ".join(f"{k}={v}" for k, v in t["factors"].items()),
             "note": "verify before remediation" if t["verification"] != "confirmed" else "confirmed finding"} for i, t in enumerate(top)]
    return {"count": len(vulns), "top": top, "remediation_plan": plan}


# ------------------------------------------------------------------------------- network
@action("network_security", "analyze")
def _net(ctx: AgentContext, p: dict) -> dict:
    ctx.require("network:read")
    import ipaddress

    from onx.hunting.analytics import run
    evs = [e for e in _events(ctx.db, int(p.get("days", 7))) if e["category"] in {"network", "dns"}]
    talkers = Counter(e.get("host") or e.get("src_ip") for e in evs)
    ports = Counter(e.get("dst_port") for e in evs if e.get("dst_port"))
    external = Counter()
    for e in evs:
        try:
            if e.get("dst_ip") and ipaddress.ip_address(e["dst_ip"]).is_global:
                external[e["dst_ip"]] += 1
        except ValueError:
            pass
    rare_ports = [{"port": pt, "count": n} for pt, n in ports.items() if n <= 2 and pt not in {80, 443, 53, 123}]
    findings = run(evs, ["beaconing", "dns_tunneling", "dga_domains"])
    ctx.step("stats", f"{len(evs)} network events, {len(external)} external destinations, {len(findings)} findings")
    ctx.fact("network_findings", {"count": len(findings)}, "hypothesis")
    return {"events": len(evs), "top_talkers": talkers.most_common(15), "top_ports": ports.most_common(15),
            "top_external_destinations": external.most_common(20), "rare_ports": rare_ports[:30], "findings": findings}


# ------------------------------------------------------------------------------- web security (active, gateway)
@action("web_security", "scan")
def _web(ctx: AgentContext, p: dict) -> dict:
    ctx.require("pentest:execute")
    from onx.tools.gateway import Actor, GatewayRefused, request_execution
    agent = AGENTS["web_security"]
    actor = Actor(f"agent:web_security({ctx.launcher})", ctx.permissions, "agent", agent.allowed_tools, ctx.run.id)
    out = []
    for t in p.get("targets", []):
        for tool, params in [("httpx", {"target": t}), ("nuclei", {"target": t, "severity": p.get("severity", "medium,high,critical")})]:
            try:
                exe = request_execution(ctx.db, actor, tool, params, p.get("engagement_id") or ctx.engagement_id)
                ctx.step("tool", f"{tool} on {t}: {exe.status}", {"execution_id": exe.id})
                out.append({"tool": tool, "target": t, "execution_id": exe.id, "status": exe.status})
            except GatewayRefused as e:
                ctx.step("blocked", f"{tool} on {t} refused: {e.reason}")
                out.append({"tool": tool, "target": t, "status": "blocked", "reason": e.reason})
    return {"executions": out}


# ------------------------------------------------------------------------------- cloud
CLOUD_RULES = [
    ("ConsoleLogin", "root", "Root account console login", "high", "T1078"),
    ("StopLogging", None, "CloudTrail logging stopped", "critical", "T1562.001"), ("DeleteTrail", None, "CloudTrail deleted", "critical", "T1562.001"),
    ("PutBucketPolicy", None, "S3 bucket policy changed", "medium", "T1098"), ("PutBucketAcl", None, "S3 bucket ACL changed", "medium", "T1098"),
    ("CreateAccessKey", None, "Access key created", "medium", "T1098"), ("AttachUserPolicy", None, "Policy attached to user", "medium", "T1098"),
    ("CreateUser", None, "IAM user created", "medium", "T1136"), ("AuthorizeSecurityGroupIngress", None, "Security group ingress opened", "medium", "T1133"),
    ("DisableKey", None, "KMS key disabled", "high", "T1485"), ("GetSecretValue", None, "Secret read", "low", "T1552"),
]


@action("cloud_security", "review")
def _cloud(ctx: AgentContext, p: dict) -> dict:
    ctx.require("cloud:read")
    evs = [e for e in _events(ctx.db, int(p.get("days", 7))) if e["category"] == "cloud"]
    findings = []
    for e in evs:
        act = e.get("action") or ""
        for name, user_marker, title, sev, tid in CLOUD_RULES:
            if act.endswith(":" + name) and (user_marker is None or user_marker in (e.get("user") or "").lower()):
                findings.append({"title": title, "severity": sev, "technique": tid, "user": e.get("user"), "src_ip": e.get("src_ip"),
                                 "ts": e["ts"], "event_id": e["id"], "kind": "fact"})
    fails = Counter(e.get("user") for e in evs if (e.get("action") or "").endswith("ConsoleLogin") and e.get("severity") == "low")
    for u, n in fails.items():
        if n >= 5:
            findings.append({"title": f"{n} failed console logins", "severity": "medium", "technique": "T1110", "user": u, "kind": "hypothesis"})
    ctx.step("review", f"{len(evs)} cloud events, {len(findings)} findings")
    return {"events": len(evs), "findings": findings}


# ------------------------------------------------------------------------------- forensics
@action("forensics", "host_timeline")
def _ftimeline(ctx: AgentContext, p: dict) -> dict:
    ctx.require("forensics:read")
    from datetime import datetime

    from onx.soc.service import entity_events, timeline
    since = datetime.fromisoformat(p["since"]) if p.get("since") else utcnow() - timedelta(days=int(p.get("days", 3)))
    evs = entity_events(ctx.db, p.get("entity_type", "host"), p["value"], since, None)
    tl = timeline(evs)
    ctx.step("timeline", f"{len(tl)} entries for {p['value']}")
    ctx.fact("timeline", {"entity": p["value"], "entries": len(tl)})
    return {"entity": p["value"], "timeline": tl}


@action("forensics", "verify_evidence")
def _fverify(ctx: AgentContext, p: dict) -> dict:
    ctx.require("forensics:execute")
    from onx.forensics.service import verify
    from onx.models import Evidence
    out = []
    ids = p.get("evidence_ids") or [e.id for e in ctx.db.execute(select(Evidence)).scalars()]
    for i in ids:
        ev = ctx.db.get(Evidence, i)
        if ev:
            r = verify(ctx.db, ev, f"agent:forensics({ctx.launcher})")
            ctx.step("verify", f"evidence {i}: content {'OK' if r['content_intact'] else 'MISMATCH'}")
            out.append(r)
    return {"results": out}


# ------------------------------------------------------------------------------- malware
@action("malware_analysis", "triage_evidence")
def _mal(ctx: AgentContext, p: dict) -> dict:
    ctx.require("malware:execute")
    from onx.forensics.analysis import analyze
    from onx.forensics.service import add_custody, read
    from onx.models import Evidence
    ev = ctx.db.get(Evidence, int(p["evidence_id"]))
    if ev is None:
        raise ValueError("evidence not found")
    data = read(ctx.db, ev, f"agent:malware_analysis({ctx.launcher})", "static triage")
    result = analyze(data, ev.name)
    ev.analysis = result
    add_custody(ctx.db, ev, f"agent:malware_analysis({ctx.launcher})", "analyzed", f"verdict {result['verdict']}")
    ctx.db.commit()
    ctx.step("analysis", f"verdict {result['verdict']} (score {result['score']})", {"reasons": result["reasons"]})
    if p.get("import_iocs") and result["iocs"] and has_permission(ctx.permissions, "intel:write"):
        from onx.intelligence.service import upsert
        r = upsert(ctx.db, [{**i, "confidence": 45, "description": f"extracted from evidence {ev.sha256}"} for i in result["iocs"]],
                   f"malware:{ev.sha256[:12]}", actor=ctx.launcher)
        ctx.step("iocs", f"imported IOCs: {r}")
    ctx.fact("malware_verdict", {"sha256": ev.sha256, "verdict": result["verdict"], "score": result["score"]}, "hypothesis", result["score"])
    return {k: result[k] for k in ["sha256", "verdict", "score", "reasons", "iocs", "ai_artifacts", "type", "pe"]}


# ------------------------------------------------------------------------------- pentest planning
@action("pentest_planning", "plan")
def _plan(ctx: AgentContext, p: dict) -> dict:
    ctx.require("pentest:write")
    from onx.models import Engagement, ToolExecution
    from onx.pentest.planner import attack_surface, build_ptt, next_actions
    eng = ctx.db.get(Engagement, int(p.get("engagement_id") or ctx.engagement_id or 0))
    if eng is None:
        raise ValueError("engagement required")
    execs = ctx.db.execute(select(ToolExecution).where(ToolExecution.engagement_id == eng.id, ToolExecution.status == "succeeded")).scalars().all()
    nmap = {"hosts": [h for e in execs if e.tool == "nmap" for h in e.parsed.get("hosts", [])]}
    httpx_ = {"services": [s for e in execs if e.tool == "httpx" for s in e.parsed.get("services", [])]}
    subs = {"subdomains": [s for e in execs if e.tool in {"subfinder", "amass"} for s in e.parsed.get("subdomains", [])]}
    surface = attack_surface(nmap, httpx_, subs)
    tree = build_ptt(eng.name, eng.in_scope, surface if surface["hosts"] else None)
    eng.attack_tree = tree
    ctx.db.commit()
    nxt = next_actions(tree)
    ctx.step("ptt", f"task tree built: {surface['summary']}", {"next": [n["title"] for n in nxt]})
    ctx.fact("attack_surface", surface["summary"])
    commentary = ctx.llm_commentary("Propose test priorities strictly within this authorised scope", {"surface": surface, "next": nxt,
                                    "rules_of_engagement": eng.rules_of_engagement})
    return {"attack_surface": surface, "next_actions": nxt, "model_commentary": commentary}


@action("pentest_planning", "recon")
def _recon(ctx: AgentContext, p: dict) -> dict:
    ctx.require("pentest:read")
    from onx.models import Engagement
    from onx.tools.gateway import Actor, GatewayRefused, request_execution
    eng = ctx.db.get(Engagement, int(p.get("engagement_id") or ctx.engagement_id or 0))
    if eng is None:
        raise ValueError("engagement required")
    actor = Actor(f"agent:pentest_planning({ctx.launcher})", ctx.permissions, "agent", AGENTS["pentest_planning"].allowed_tools, ctx.run.id)
    out = []
    for t in eng.in_scope[: int(p.get("max_targets", 10))]:
        tool, params = ("subfinder", {"target": t[2:]}) if t.startswith("*.") else ("nmap", {"target": t, "profile": "top100"})
        try:
            exe = request_execution(ctx.db, actor, tool, params, eng.id)
            out.append({"tool": tool, "target": t, "execution_id": exe.id, "status": exe.status})
            ctx.step("tool", f"{tool} {t}: {exe.status}")
        except GatewayRefused as e:
            out.append({"tool": tool, "target": t, "status": "blocked", "reason": e.reason})
            ctx.step("blocked", f"{tool} {t}: {e.reason}")
    return {"executions": out}


# ------------------------------------------------------------------------------- reports
@action("report_generation", "generate")
def _report(ctx: AgentContext, p: dict) -> dict:
    ctx.require("reports:write")
    from onx.reports.generator import build_report
    rep = build_report(ctx.db, p.get("report_type", "soc_daily"), p.get("params", {}), f"agent:report_generation({ctx.launcher})")
    commentary = ctx.llm_commentary("Write an executive summary for this report", rep.content.get("summary", {}))
    if commentary:
        rep.content = {**rep.content, "model_commentary": {"text": commentary, "note": "model-generated, review before distribution"}}
        ctx.db.commit()
    ctx.step("report", f"report #{rep.id} generated")
    return {"report_id": rep.id, "title": rep.title}


# ------------------------------------------------------------------------------- detection engineering
LLM_RULE_PROMPT = """You write Sigma detection rules for the ONX platform. Threat profile: ARTEX, an agentic AI penetration
testing framework abused by threat actors (source: {source}). ATT&CK techniques in the report: {techniques}.
Rules already proposed (do not repeat them): {existing}.
ONX events have these fields: {fields}. Sigma field names map as: Image->process_name, ParentImage->parent_process,
CommandLine->command_line, TargetFilename->file_path, User->user, Computer->host, SourceIp->src_ip, QueryName->domain,
c-uri->url, ActionType->action; other fields are read from the raw record. Logsource categories: process_creation,
file_event, network_connection, dns_query, authentication, ps_script. Supported: modifiers contains, startswith, endswith,
re, all, cidr; conditions with and/or/not, 1 of/all of; aggregation "| count(field) by field > N" with detection.timeframe.
Propose at most {n} additional rules for ARTEX behaviour that the existing rules miss. Only use behaviour stated in the
report or standard detections of the listed techniques; never invent indicators (addresses, hashes, domains).
Answer with JSON only: a list of objects with keys "sigma" (the YAML rule, tags with attack.tXXXX ids), "rationale",
"positives" and "negatives" (lists of sample ONX events, each with an "id", "ts" ISO time and "category")."""


def _parse_llm_rules(text: str) -> list[dict]:
    start, end = text.find("["), text.rfind("]")
    if start < 0 or end <= start:
        return []
    try:
        data = json.loads(text[start:end + 1])
    except ValueError:
        return []
    return [d for d in data if isinstance(d, dict)] if isinstance(data, list) else []


def _sigma_id_of(content: str) -> str | None:
    from onx.demo.lab import _sigma_id
    return _sigma_id(content)


def _save_rule(ctx: AgentContext, content: str, description: str, extra_tags: list[str]):
    from onx.detection.sigma import parse_rule
    from onx.models import DetectionRule
    r = parse_rule(content)
    row = DetectionRule(title=r.title[:255], description=description, content=content, status="draft",
                        severity=r.level if r.level in {"low", "medium", "high", "critical", "informational"} else "medium",
                        mitre_techniques=r.mitre, tags=sorted({*r.tags, "artex", "proposed-by-agent", *extra_tags}),
                        author=f"agent:detection_engineer({ctx.launcher})"[:128], last_test={})
    ctx.db.add(row)
    ctx.db.flush()
    return row


@action("detection_engineer", "propose_artex")
def _propose_artex(ctx: AgentContext, p: dict) -> dict:
    """Propose draft detection rules for ARTEX behaviour. Rules are saved as drafts: a person runs the lab test and a
    holder of detection:approve promotes them; the agent never enables a rule."""
    ctx.require("detection:read")
    from onx.demo.lab import _HIDDEN, LAB_EVENTS
    from onx.detection import artex
    from onx.detection.engine import EV_FIELDS, test_rule, validate
    from onx.detection.sigma import parse_rule
    from onx.models import DetectionRule

    days = max(1, min(int(p.get("days", 7)), 90))
    save = bool(p.get("save", True))
    if save:
        ctx.require("detection:write")
    ctx.step("source", f"behaviour profile: {artex.SOURCE['publisher']}, {artex.SOURCE['published']}", artex.SOURCE)

    rules = ctx.db.execute(select(DetectionRule)).scalars().all()
    existing_ids = {sid for r in rules if (sid := _sigma_id_of(r.content or ""))}
    active = [r for r in rules if r.status in {"test", "production"}]
    covered_before = sorted({t for r in active for t in (r.mitre_techniques or []) if t in artex.ALL_TECHNIQUES})
    ctx.step("coverage", f"{len(covered_before)}/{len(artex.ALL_TECHNIQUES)} ARTEX techniques covered by active rules",
             {"covered": covered_before})

    evs = _events(ctx.db, days)
    by_cat = Counter(e["category"] for e in evs)
    ctx.step("telemetry", f"{len(evs)} stored events over {days} day(s)", {"categories": dict(by_cat)})
    lab = [{k: v for k, v in e.items() if k not in _HIDDEN} for e in LAB_EVENTS]

    def check(content: str, pos: list[dict], neg: list[dict]) -> dict:
        v = validate(content)
        if not v.get("valid"):
            return {"passed": False, "error": v.get("error", "invalid rule")}
        res = artex.check_samples(content, pos, neg)
        try:
            lab_fp = test_rule(content, lab)["matched_event_ids"]
            store = test_rule(content, evs)["matched_event_ids"] if evs else []
        except Exception as e:
            return {"passed": False, "error": f"{type(e).__name__}: {e}"}
        return {**res, "passed": res["passed"] and not lab_fp, "lab_false_positives": lab_fp, "stored_matches": len(store)}

    proposed, skipped, rejected = [], [], []
    for prop in artex.proposals():
        if prop.sigma_id in existing_ids:
            skipped.append({"sigma_id": prop.sigma_id, "reason": "already in the rule set"})
            continue
        res = check(prop.sigma, prop.positives, prop.negatives)
        telemetry = prop.category is None or by_cat.get(prop.category, 0) > 0
        entry = {"sigma_id": prop.sigma_id, "title": prop.title, "level": prop.level, "techniques": prop.techniques,
                 "basis": prop.basis, "why": prop.why, "telemetry_needed": prop.telemetry, "telemetry_present": telemetry,
                 "false_positives": prop.false_positives, "sample_test": {k: res.get(k) for k in ("passed", "missed", "false_hits", "lab_false_positives", "error")},
                 "lab_false_positives": res.get("lab_false_positives", []), "stored_matches": res.get("stored_matches", 0),
                 "origin": "profile"}
        if not res["passed"]:
            rejected.append(entry)
            ctx.step("rejected", f"{prop.sigma_id} failed its checks", entry["sample_test"])
            continue
        if save:
            desc = (f"{prop.why}\n\nBasis: {'stated in the report' if prop.basis == 'report' else 'standard detection of a technique the report names'}. "
                    f"Telemetry: {prop.telemetry}. Known false positives: {prop.false_positives}. "
                    f"Proposed by the detection engineering agent; review, run the lab test, then promote.")
            entry["rule_id"] = _save_rule(ctx, prop.sigma, desc, []).id
        proposed.append(entry)
        note = "" if telemetry else " (no matching telemetry stored yet)"
        if entry["stored_matches"]:
            note += f"; {entry['stored_matches']} stored event(s) match: review them"
        ctx.step("proposed", f"{prop.sigma_id} {prop.title}{note}", {"techniques": prop.techniques, "basis": prop.basis})

    # model proposals: only kept when they parse, cite an ARTEX technique and pass their own samples and the lab set
    llm_out = {"requested": False}
    if p.get("use_llm", True):
        provider = get_provider()
        n = max(0, min(int(p.get("max_llm_rules", 3)), 5))
        if not provider.available():
            llm_out = {"requested": True, "available": False, "note": "no model provider configured; profile rules only"}
        elif n and ctx.tokens_used + 3000 <= ctx.token_budget:
            prompt = LLM_RULE_PROMPT.format(source=artex.SOURCE["url"], techniques=", ".join(artex.ALL_TECHNIQUES),
                                            existing=", ".join(sorted({*existing_ids, *(x["sigma_id"] for x in proposed)})),
                                            fields=", ".join(EV_FIELDS), n=n)
            kept, dropped = [], []
            try:
                c = provider.complete(SYSTEM_PROMPT, prompt, 3000)
                ctx.tokens_used += c.tokens
                ctx.run.tokens_used += c.tokens
                ctx.run.llm_provider = f"{c.provider}:{c.model}"
                ctx.step("llm", "model proposed rules (model-generated, verified below)", {"tokens": c.tokens})
                for item in _parse_llm_rules(c.text)[:n]:
                    content = str(item.get("sigma") or "")
                    pos = [e for e in item.get("positives") or [] if isinstance(e, dict) and "id" in e]
                    neg = [e for e in item.get("negatives") or [] if isinstance(e, dict) and "id" in e]
                    for e in [*pos, *neg]:
                        e["id"] = f"llm-{e['id']}"
                    res = check(content, pos, neg)
                    try:
                        techniques = parse_rule(content).mitre
                    except Exception:
                        techniques = []
                    title = validate(content).get("title") or "(unparsed)"
                    if res["passed"] and not artex.mentions_artex(techniques):
                        res = {**res, "passed": False, "error": "cites no ATT&CK technique from the ARTEX report"}
                    rec = {"title": title, "techniques": techniques, "rationale": str(item.get("rationale") or "")[:1000],
                           "origin": "model-generated", "sample_test": {k: res.get(k) for k in ("passed", "missed", "false_hits", "lab_false_positives", "error")},
                           "stored_matches": res.get("stored_matches", 0)}
                    if not res["passed"]:
                        dropped.append(rec)
                        ctx.step("rejected", f"model rule '{title}' failed its checks", rec["sample_test"])
                        continue
                    if save:
                        rec["rule_id"] = _save_rule(ctx, content, f"Model-generated proposal, not verified by a person. {rec['rationale']}",
                                                    ["model-generated"]).id
                    kept.append(rec)
                    ctx.step("proposed", f"model rule '{title}' passed its own samples", {"techniques": techniques})
            except (LLMError, Exception) as e:
                ctx.step("llm_error", f"model call failed: {e}")
            llm_out = {"requested": True, "available": True, "kept": kept, "dropped": dropped}
        else:
            llm_out = {"requested": True, "available": True, "note": "token budget too small; skipped"}
    if save:
        ctx.db.commit()

    pattern = "%artex%"
    ioc_count = ctx.db.execute(select(func.count()).select_from(Indicator).where(
        Indicator.threat_actor.ilike(pattern) | Indicator.campaign.ilike(pattern) | Indicator.malware_family.ilike(pattern))).scalar_one()
    new_cov = {t for x in [*proposed, *(llm_out.get("kept") or [])] for t in x["techniques"] if t in artex.ALL_TECHNIQUES}
    covered_after = sorted(set(covered_before) | new_cov)
    uncovered = [t for t in artex.ALL_TECHNIQUES if t not in covered_after and t.split(".")[0] not in {c.split(".")[0] for c in covered_after}]
    report = {"source": artex.SOURCE, "saved_as": "draft" if save else "not saved",
              "proposed": proposed, "skipped": skipped, "rejected": rejected, "model": llm_out,
              "coverage": {"techniques": len(artex.ALL_TECHNIQUES), "before": covered_before, "with_proposals": covered_after,
                           "uncovered": uncovered},
              "gaps": artex.GAPS, "artex_indicators": ioc_count,
              "next_steps": "Review each draft, run its lab test (Detection > rule > Test), tune exclusions, then promote with detection:approve."}
    ctx.fact("artex_detection_proposals", {"proposed": len(proposed), "uncovered": uncovered})
    ctx.step("summary", f"{len(proposed)} rule(s) proposed, {len(skipped)} already present, {len(rejected)} rejected; "
                        f"{len(covered_after)}/{len(artex.ALL_TECHNIQUES)} techniques covered with the proposals")
    return report
