"""Built-in content library: Sigma rules and workflow templates (not demo data; installed on first start)."""
from __future__ import annotations

import logging

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from onx.models import DetectionRule, Workflow

log = logging.getLogger(__name__)

SIGMA_RULES = [
    """title: Encoded PowerShell command line
id: onx-0001
status: test
description: PowerShell launched with a base64 encoded command, excluding the SCCM client.
logsource: {category: process_creation, product: windows}
detection:
  sel_img:
    Image|endswith: '\\powershell.exe'
  sel_cmd:
    CommandLine|contains: [' -enc ', ' -EncodedCommand ', ' -e ']
  filter_sccm:
    ParentImage|endswith: '\\ccmexec.exe'
  condition: all of sel_* and not filter_sccm
level: high
tags: [attack.execution, attack.t1059.001, attack.t1027]
""",
    """title: Office application spawning a shell
id: onx-0002
status: test
logsource: {category: process_creation, product: windows}
detection:
  parent:
    ParentImage|endswith: ['\\winword.exe', '\\excel.exe', '\\powerpnt.exe', '\\outlook.exe']
  child:
    Image|endswith: ['\\cmd.exe', '\\powershell.exe', '\\wscript.exe', '\\cscript.exe', '\\mshta.exe']
  condition: parent and child
level: high
tags: [attack.initial_access, attack.t1566.001, attack.t1204]
""",
    """title: LSASS memory dump
id: onx-0003
status: test
logsource: {category: process_creation, product: windows}
detection:
  comsvcs:
    CommandLine|contains|all: ['comsvcs', 'MiniDump']
  procdump:
    CommandLine|contains|all: ['-ma', 'lsass']
  condition: 1 of them
level: critical
tags: [attack.credential_access, attack.t1003.001]
""",
    """title: Shadow copy deletion
id: onx-0004
status: test
logsource: {category: process_creation, product: windows}
detection:
  vss:
    CommandLine|contains|all: ['vssadmin', 'delete', 'shadows']
  wmic:
    CommandLine|contains|all: ['shadowcopy', 'delete']
  condition: vss or wmic
level: critical
tags: [attack.impact, attack.t1490]
""",
    """title: Security event log cleared
id: onx-0005
status: test
logsource: {category: process_creation, product: windows}
detection:
  sel:
    CommandLine|contains: ['wevtutil cl', 'Clear-EventLog']
  condition: sel
level: high
tags: [attack.defense_evasion, attack.t1070.001]
""",
    """title: Password spraying from a single source
id: onx-0006
status: test
logsource: {category: authentication, product: windows}
detection:
  failed:
    action|contains: '4625'
  timeframe: 30m
  condition: failed | count(user) by src_ip > 7
level: high
tags: [attack.credential_access, attack.t1110.003]
""",
    """title: Certutil or mshta remote payload retrieval
id: onx-0007
status: test
logsource: {category: process_creation, product: windows}
detection:
  certutil:
    Image|endswith: '\\certutil.exe'
    CommandLine|contains: ['urlcache', '-decode']
  mshta:
    Image|endswith: '\\mshta.exe'
    CommandLine|contains: ['http', 'javascript:']
  condition: certutil or mshta
level: high
tags: [attack.defense_evasion, attack.t1218.005, attack.t1105]
""",
    """title: Scheduled task created from user-writable path
id: onx-0008
status: test
logsource: {category: process_creation, product: windows}
detection:
  sel:
    Image|endswith: '\\schtasks.exe'
    CommandLine|contains: '/create'
  path:
    CommandLine|contains: ['\\AppData\\', '\\Temp\\', '\\Users\\Public\\']
  condition: sel and path
level: medium
tags: [attack.persistence, attack.t1053.005]
""",
]


def _flow(nodes: list[dict], edges: list[tuple]) -> dict:
    return {"nodes": [{**n, "position": {"x": 80 + i * 240, "y": 120 + (60 if n.get("type") == "condition" else 0)}} for i, n in enumerate(nodes)],
            "edges": [{"id": f"e{i}", "source": a, "target": b, **({"sourceHandle": h} if h else {})} for i, (a, b, h) in enumerate(edges)]}


WORKFLOWS = [
    ("IOC sighting to incident", "IOC detected, enrichment, correlation, incident creation.", {"type": "ioc_sighting", "filter": {"severity": "high"}},
     _flow([{"id": "t", "type": "trigger", "data": {"label": "IOC sighting"}},
            {"id": "enrich", "type": "action", "data": {"action": "enrich_alert_iocs", "params": {"alert_id": "{{trigger.id}}"}, "continue_on_error": True}},
            {"id": "corr", "type": "action", "data": {"action": "correlate_iocs", "params": {"days": 7}}},
            {"id": "cond", "type": "condition", "data": {"field": "trigger.severity", "op": ">=", "value": "high"}},
            {"id": "inc", "type": "action", "data": {"action": "create_incident", "params": {"title": "{{trigger.title}}", "severity": "{{trigger.severity}}", "alert_id": "{{trigger.id}}"}}},
            {"id": "notify", "type": "action", "data": {"action": "notify", "params": {"message": "{{trigger.title}}", "channel": "soc"}}}],
           [("t", "enrich", None), ("enrich", "corr", None), ("corr", "cond", None), ("cond", "inc", "true"), ("inc", "notify", None)])),
    ("Suspicious machine investigation", "Suspicious host, event collection, analysis, notification.", {"type": "alert_created", "filter": {"severity": "high"}},
     _flow([{"id": "t", "type": "trigger", "data": {"label": "High alert"}},
            {"id": "has_host", "type": "condition", "data": {"field": "trigger.host", "op": "exists"}},
            {"id": "collect", "type": "action", "data": {"action": "collect_host_events", "params": {"host": "{{trigger.host}}", "hours": 24}}},
            {"id": "hunt", "type": "action", "data": {"action": "run_agent", "params": {"agent": "threat_hunter", "action": "hunt", "params": {"days": 1}}}},
            {"id": "notify", "type": "action", "data": {"action": "notify", "params": {"message": "Investigation completed for {{trigger.host}}"}}}],
           [("t", "has_host", None), ("has_host", "collect", "true"), ("collect", "hunt", None), ("hunt", "notify", None)])),
    ("Vulnerability to remediation plan", "Vulnerability detected, CVE enrichment, risk evaluation, remediation plan.",
     {"type": "vulnerability_created", "filter": {"severity": "high"}},
     _flow([{"id": "t", "type": "trigger", "data": {"label": "New vulnerability"}},
            {"id": "has_cve", "type": "condition", "data": {"field": "trigger.cve_id", "op": "exists"}},
            {"id": "cve", "type": "action", "data": {"action": "enrich_cve", "params": {"cve_id": "{{trigger.cve_id}}"}, "continue_on_error": True}},
            {"id": "plan", "type": "action", "data": {"action": "remediation_plan", "params": {"vulnerability_id": "{{trigger.id}}"}}}],
           [("t", "has_cve", None), ("has_cve", "cve", "true"), ("has_cve", "plan", "false"), ("cve", "plan", None)])),
    ("Suspicious activity report with approval", "Investigation and report, gated by a human approval.", {"type": "manual"},
     _flow([{"id": "t", "type": "trigger", "data": {"label": "Manual"}},
            {"id": "corr", "type": "action", "data": {"action": "correlate_iocs", "params": {"days": 3}}},
            {"id": "approve", "type": "approval", "data": {"message": "Generate and distribute the threat hunting report?", "impact": "medium"}},
            {"id": "report", "type": "action", "data": {"action": "generate_report", "params": {"report_type": "threat_hunting"}}},
            {"id": "end", "type": "end", "data": {}}],
           [("t", "corr", None), ("corr", "approve", None), ("approve", "report", None), ("report", "end", None)])),
]


def install(db: Session) -> None:
    from onx.detection.sigma import parse_rule
    if not db.scalar(select(func.count()).select_from(DetectionRule)):
        for content in SIGMA_RULES:
            r = parse_rule(content)
            db.add(DetectionRule(title=r.title, content=content, severity=r.level, status="test", mitre_techniques=r.mitre, tags=r.tags,
                                 author="ONX library", description=str(r.raw.get("description", ""))))
        db.flush()
        # record a lab test for each bundled rule, so the console shows measured precision and recall from the start
        from onx.demo.lab import run_lab_test
        from onx.detection.sigma import SigmaError
        for row in db.execute(select(DetectionRule).where(DetectionRule.author == "ONX library")).scalars():
            try:
                run_lab_test(row)
            except SigmaError as e:
                log.warning("lab test of library rule %s failed: %s", row.title, e)
    if not db.scalar(select(func.count()).select_from(Workflow)):
        for name, desc, trig, graph in WORKFLOWS:
            db.add(Workflow(name=name, description=desc, trigger=trig, graph=graph, enabled=False, created_by="ONX library"))
    db.commit()
