"""Report builder: assembles report content from live platform data (no placeholders)."""
from __future__ import annotations

from collections import Counter
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from onx.core import audit
from onx.models import (AgentRun, Alert, Case, Engagement, Evidence, Hunt, Incident, Indicator, IndicatorSighting, Report,
                        SecurityEvent, Vulnerability, utcnow)

REPORT_TYPES = {
    "soc_daily": "SOC Daily Report", "threat_hunting": "Threat Hunting Report", "threat_intel": "Threat Intelligence Report",
    "vulnerability_assessment": "Vulnerability Assessment", "pentest": "Penetration Testing Report",
    "incident_response": "Incident Response Report", "forensics": "Digital Forensics Report", "executive": "Executive Security Report",
}


def _iso(d):
    return d.isoformat() if d else None


def _alert_row(a: Alert) -> dict:
    return {"id": a.id, "title": a.title, "severity": a.severity, "status": a.status, "host": a.host, "user": a.user,
            "source": a.source, "techniques": a.mitre_techniques, "created_at": _iso(a.created_at), "demo": a.is_demo}


def _vuln_row(v: Vulnerability) -> dict:
    return {"id": v.id, "title": v.title, "host": v.host, "port": v.port, "severity": v.severity, "cvss": v.cvss_score, "cve": v.cve_id,
            "risk_score": v.risk_score, "verification": v.verification, "status": v.status, "owasp": v.owasp,
            "remediation": v.remediation, "evidence": v.evidence[:3], "demo": v.is_demo}


def build_report(db: Session, report_type: str, params: dict, actor: str) -> Report:
    if report_type not in REPORT_TYPES:
        raise ValueError(f"unknown report type {report_type}")
    now = utcnow()
    days = int(params.get("days", 1 if report_type == "soc_daily" else 30))
    since = now - timedelta(days=days)
    sections: list[dict] = []
    summary: dict = {}
    recs: list[str] = []
    any_demo = False

    if report_type in {"soc_daily", "executive"}:
        from onx.soc.service import dashboard
        kpi = dashboard(db)
        any_demo |= kpi["contains_demo_data"]
        alerts = db.execute(select(Alert).where(Alert.created_at >= since).order_by(Alert.created_at.desc())).scalars().all()
        incs = db.execute(select(Incident).where(Incident.status != "closed")).scalars().all()
        summary = {k: kpi[k] for k in ["active_incidents", "critical_alerts", "pending_alerts", "iocs_detected", "open_vulnerabilities",
                                       "mttd_minutes", "mttr_minutes", "global_risk", "risk_level"]}
        summary["alerts_period"] = len(alerts)
        sections.append({"title": "Key indicators", "type": "kv", "data": summary})
        sections.append({"title": "Alerts by severity", "type": "kv", "data": dict(Counter(a.severity for a in alerts))})
        sections.append({"title": "Open incidents", "type": "table", "data": [{"id": i.id, "title": i.title, "severity": i.severity,
                         "status": i.status, "assigned_to": i.assigned_to, "detected_at": _iso(i.detected_at)} for i in incs]})
        sections.append({"title": "Alerts", "type": "table", "data": [_alert_row(a) for a in alerts[:200]]})
        if kpi["critical_alerts"]:
            recs.append("Assign and acknowledge all open critical alerts before end of shift.")
        if kpi["pending_alerts"] > 20:
            recs.append("Alert backlog above 20: run the SOC triage mission or tune noisy rules.")
        if report_type == "executive":
            vulns = db.execute(select(Vulnerability).where(Vulnerability.status == "open")).scalars().all()
            sections.append({"title": "Top risks", "type": "table", "data": [_vuln_row(v) for v in sorted(vulns, key=lambda v: -v.risk_score)[:10]]})
            recs.append(f"Global risk level is {kpi['risk_level']} ({kpi['global_risk']}/100).")

    elif report_type == "threat_intel":
        inds = db.execute(select(Indicator).where(Indicator.last_seen >= since).order_by(Indicator.risk_score.desc())).scalars().all()
        any_demo |= any(i.is_demo for i in inds)
        sight = db.execute(select(IndicatorSighting).where(IndicatorSighting.ts >= since)).scalars().all()
        summary = {"indicators": len(inds), "high_or_critical": sum(i.severity in {"high", "critical"} for i in inds),
                   "sightings": len(sight), "expired": sum(i.status == "expired" for i in inds)}
        sections.append({"title": "Summary", "type": "kv", "data": summary})
        sections.append({"title": "Threat actors", "type": "kv", "data": dict(Counter(i.threat_actor for i in inds if i.threat_actor).most_common(15))})
        sections.append({"title": "Indicators", "type": "table", "data": [{"type": i.ioc_type, "value": i.value, "risk": i.risk_score,
                         "severity": i.severity, "confidence": i.confidence, "sightings": i.sighting_count, "sources": ", ".join(i.sources),
                         "valid_until": _iso(i.valid_until), "actor": i.threat_actor} for i in inds[:300]]})
        from onx.intelligence.kql import iocs_to_kql
        q = iocs_to_kql([{"type": i.ioc_type, "value": i.value} for i in inds if i.severity in {"high", "critical"}][:200])
        sections.append({"title": "Hunting queries (KQL)", "type": "code", "data": q})
        if summary["sightings"]:
            recs.append("Indicators were sighted in internal telemetry: open investigations for the affected hosts.")
        recs.append("Push high-confidence indicators to blocking controls after review.")

    elif report_type == "threat_hunting":
        hunts = db.execute(select(Hunt).where(Hunt.updated_at >= since)).scalars().all()
        runs = db.execute(select(AgentRun).where(AgentRun.agent == "threat_hunter", AgentRun.created_at >= since, AgentRun.status == "succeeded")
                          .order_by(AgentRun.id.desc())).scalars().all()
        findings = [f for h in hunts for f in (h.results or {}).get("findings", [])] or (runs[0].output.get("findings", []) if runs else [])
        any_demo |= any(h.is_demo for h in hunts)
        summary = {"hunts": len(hunts), "findings": len(findings), "facts": sum(f.get("kind") == "fact" for f in findings),
                   "hypotheses": sum(f.get("kind") == "hypothesis" for f in findings)}
        sections.append({"title": "Summary", "type": "kv", "data": summary})
        sections.append({"title": "Hunts", "type": "table", "data": [{"name": h.name, "hypothesis": h.hypothesis, "status": h.status,
                         "conclusion": h.conclusion, "techniques": h.mitre_techniques} for h in hunts]})
        sections.append({"title": "Findings", "type": "table", "data": [{"analytic": f.get("title"), "kind": f.get("kind"), "confidence": f.get("confidence"),
                         "host": f.get("host"), "user": f.get("user"), "ts": str(f.get("ts")), "techniques": f.get("technique_ids"),
                         "detail": f.get("detail")} for f in findings[:300]]})
        recs.append("Validate hypotheses with host forensics before escalating to incidents.")

    elif report_type in {"vulnerability_assessment", "pentest"}:
        stmt = select(Vulnerability)
        eng = None
        if report_type == "pentest" and params.get("engagement_id"):
            eng = db.get(Engagement, int(params["engagement_id"]))
            stmt = stmt.where(Vulnerability.engagement_id == int(params["engagement_id"]))
        vulns = db.execute(stmt.order_by(Vulnerability.risk_score.desc())).scalars().all()
        any_demo |= any(v.is_demo for v in vulns) or bool(eng and eng.is_demo)
        summary = {"total": len(vulns), "by_severity": dict(Counter(v.severity for v in vulns)),
                   "confirmed": sum(v.verification == "confirmed" for v in vulns), "unverified": sum(v.verification in {"to_verify", "hypothesis"} for v in vulns)}
        if eng:
            sections.append({"title": "Scope and rules of engagement", "type": "kv", "data": {"engagement": eng.name, "client": eng.client,
                             "in_scope": ", ".join(eng.in_scope), "out_of_scope": ", ".join(eng.out_of_scope), "authorisation": eng.authorization_reference,
                             "window": f"{_iso(eng.starts_at)} to {_iso(eng.ends_at)}", "max_impact": eng.max_impact}})
        sections.append({"title": "Summary", "type": "kv", "data": {**summary, "by_severity": str(summary["by_severity"])}})
        sections.append({"title": "Findings", "type": "table", "data": [_vuln_row(v) for v in vulns[:500]]})
        sections.append({"title": "Verification statement", "type": "text", "data":
                         "Findings marked 'to_verify' or 'hypothesis' originate from automated scanners or inference and have NOT been "
                         "confirmed. Only findings marked 'confirmed' have attached evidence validated by a tester."})
        recs.extend(f"[{v.severity.upper()}] {v.title} on {v.host}: {v.remediation or 'apply vendor fix'}" for v in vulns[:10] if v.status == "open")

    elif report_type == "incident_response":
        inc = db.get(Incident, int(params["incident_id"])) if params.get("incident_id") else None
        incs = [inc] if inc else db.execute(select(Incident).where(Incident.detected_at >= since)).scalars().all()
        for i in incs:
            any_demo |= i.is_demo
            sections.append({"title": f"Incident #{i.id}: {i.title}", "type": "kv", "data": {"severity": i.severity, "status": i.status,
                             "category": i.category, "detected_at": _iso(i.detected_at), "first_activity_at": _iso(i.first_activity_at),
                             "contained_at": _iso(i.contained_at), "resolved_at": _iso(i.resolved_at), "techniques": ", ".join(i.mitre_techniques),
                             "affected_assets": ", ".join(map(str, i.affected_assets))}})
            sections.append({"title": f"Incident #{i.id} alerts", "type": "table", "data": [_alert_row(a) for a in i.alerts]})
            sections.append({"title": f"Incident #{i.id} notes", "type": "table", "data": i.notes})
        summary = {"incidents": len(incs)}

    elif report_type == "forensics":
        cases = db.execute(select(Case).where(Case.kind.in_(["forensics", "investigation"]))).scalars().all()
        evid = db.execute(select(Evidence).order_by(Evidence.id)).scalars().all()
        any_demo |= any(e.is_demo for e in evid)
        summary = {"cases": len(cases), "evidence_items": len(evid)}
        sections.append({"title": "Evidence register", "type": "table", "data": [{"id": e.id, "name": e.name, "sha256": e.sha256, "size": e.size,
                         "collected_by": e.collected_by, "collected_at": _iso(e.collected_at), "verdict": (e.analysis or {}).get("verdict"),
                         "custody_entries": len(e.custody)} for e in evid]})
        for e in evid[:50]:
            sections.append({"title": f"Chain of custody: {e.name}", "type": "table", "data": [{"ts": _iso(c.ts), "actor": c.actor, "action": c.action,
                             "note": c.note, "sha256_observed": c.sha256_observed, "entry_hash": c.hash[:16]} for c in e.custody]})
        if params.get("host"):
            from onx.soc.service import entity_events, timeline
            tl = timeline(entity_events(db, "host", params["host"], since, None))
            sections.append({"title": f"Timeline for {params['host']}", "type": "table", "data": [{**t, "ts": _iso(t["ts"])} for t in tl[-500:]]})
        recs.append("Verify evidence integrity before any transfer; keep originals write-once.")

    content = {"type": report_type, "generated_at": now.isoformat(), "period": {"from": since.isoformat(), "to": now.isoformat()},
               "summary": summary, "sections": sections, "recommendations": recs, "contains_demo_data": any_demo,
               "confidence_note": "Every finding states whether it is an observed fact or a hypothesis and its confidence where applicable."}
    rep = Report(title=f"{REPORT_TYPES[report_type]} {now:%Y-%m-%d %H:%M} UTC", report_type=report_type, params=params, content=content,
                 created_by=actor, is_demo=any_demo)
    db.add(rep)
    db.commit()
    audit.record(db, actor, "report.generated", f"report:{rep.id}", details={"type": report_type})
    return rep
