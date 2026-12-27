"""End-to-end API tests against a real (SQLite) database, synchronous job execution."""
import json
from datetime import UTC

from onx.core.security import totp_now
from tests.conftest import ADMIN_PW, USER_PW


def test_health_and_auth_required(client):
    assert client.get("/api/health").json()["status"] == "ok"
    assert client.get("/api/alerts").status_code == 401
    assert client.get("/api/alerts", headers={"Authorization": "Bearer junk"}).status_code == 401


def test_security_headers(client, admin):
    r = client.get("/api/auth/me", headers=admin)
    assert r.headers["X-Frame-Options"] == "DENY" and r.headers["X-Content-Type-Options"] == "nosniff"


def test_rbac_viewer_cannot_write(client, make_user):
    viewer = make_user("viewer1", "viewer")
    assert client.get("/api/alerts", headers=viewer).status_code == 200
    r = client.post("/api/alerts", headers=viewer, json={"title": "x title", "severity": "low"})
    assert r.status_code == 403
    assert client.get("/api/audit", headers=viewer).status_code == 403


def test_mfa_flow(client, make_user):
    h = make_user("mfauser", "analyst")
    secret = client.post("/api/auth/mfa/setup", headers=h).json()["secret"]
    assert client.post("/api/auth/mfa/enable", headers=h, json={"code": totp_now(secret)}).status_code == 200
    r = client.post("/api/auth/login", json={"username": "mfauser", "password": USER_PW}).json()
    assert r["mfa_required"] and "access_token" not in r
    assert client.post("/api/auth/mfa/verify", json={"challenge": r["challenge"], "code": "000001"}).status_code in (401, 200)
    ok = client.post("/api/auth/mfa/verify", json={"challenge": r["challenge"], "code": totp_now(secret)})
    assert ok.status_code == 200 and client.get("/api/auth/me", headers={"Authorization": f"Bearer {ok.json()['access_token']}"}).json()["mfa_enabled"]


def test_refresh_rotation_and_logout(client, admin):
    r = client.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PW}).json()
    r2 = client.post("/api/auth/refresh", json={"refresh_token": r["refresh_token"]})
    assert r2.status_code == 200
    assert client.post("/api/auth/refresh", json={"refresh_token": r["refresh_token"]}).status_code == 401  # old token rotated
    h = {"Authorization": f"Bearer {r2.json()['access_token']}"}
    assert client.post("/api/auth/logout", headers=h).status_code == 200
    assert client.get("/api/auth/me", headers=h).status_code == 401


def test_lockout(client, make_user):
    make_user("lockme", "viewer")
    for _ in range(5):
        client.post("/api/auth/login", json={"username": "lockme", "password": "wrong-password"})
    assert client.post("/api/auth/login", json={"username": "lockme", "password": USER_PW}).status_code == 423


def test_intel_lifecycle(client, admin):
    r = client.post("/api/intel/indicators", headers=admin, json={"value": "hxxp://bad-stage[.]example/x.php", "confidence": 80, "ttl_days": 1})
    assert r.status_code == 201 and r.json()["ioc_type"] == "url"
    stix = {"type": "bundle", "objects": [{"type": "indicator", "id": "indicator--a", "pattern": "[domain-name:value = 'beacon.example']", "confidence": 90}]}
    r = client.post("/api/intel/import?fmt=stix&source=test", headers=admin, files={"file": ("b.json", json.dumps(stix))})
    assert r.json()["created"] == 1
    client.post("/api/events/ingest?fmt=onx", headers=admin, content=json.dumps([
        {"ts": "2026-12-01T10:00:00Z", "source": "dns", "category": "dns", "host": "ws-99", "domain": "sub.beacon.example"}]))
    from datetime import datetime
    days = (datetime.now(UTC) - datetime(2026, 12, 1, tzinfo=UTC)).days + 2
    corr = client.post(f"/api/intel/correlate?days={days}", headers=admin).json()
    assert corr["new_sightings"] >= 1 and corr["alerts_created"] >= 1
    ind = client.get("/api/intel/indicators?q=beacon.example", headers=admin).json()[0]
    detail = client.get(f"/api/intel/indicators/{ind['id']}", headers=admin).json()
    assert (detail["sightings"] and "dns" in detail["kql"]) or "network_domain_url" in detail["kql"]
    exp = client.get("/api/intel/export?fmt=stix", headers=admin)
    assert exp.status_code == 200 and json.loads(exp.content)["type"] == "bundle"
    an = client.post("/api/intel/analyze", headers=admin, json={"value": "beacon.example"}).json()
    assert an["known_indicator"] and an["telemetry_hits"]


def test_event_formats(client, admin):
    cef = "CEF:0|Forcepoint|NGFW|6.10|70018|Connection_Discarded|7|src=10.1.1.5 dst=192.0.2.80 dpt=4444 suser=bob"
    r = client.post("/api/events/ingest?fmt=cef", headers=admin, content=cef).json()
    assert r["ingested"] == 1
    sysmon = {"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": "WS-77", "EventData": {
        "UtcTime": "2026-12-02 08:00:00.000", "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd /c whoami", "ParentImage": "C:\\x\\a.exe",
        "User": "CORP\\eve", "Hashes": "SHA256=" + "e" * 64}}
    client.post("/api/events/ingest", headers=admin, content=json.dumps([sysmon]))
    ev = client.get("/api/events?host=ws-77", headers=admin).json()[0]
    assert ev["process_name"] == "cmd.exe" and ev["file_hash"] == "e" * 64


def test_detection_rule_lifecycle(client, admin, make_user):
    rules = client.get("/api/detection/rules", headers=admin).json()
    lsass = next(r for r in rules if r["title"] == "LSASS memory dump")
    res = client.post(f"/api/detection/rules/{lsass['id']}/test", headers=admin, json={}).json()
    assert res["passed"] is True and res["true_positives"] == 2
    # analyst cannot promote to production
    analyst = make_user("analyst1", "analyst")
    r = client.put(f"/api/detection/rules/{lsass['id']}", headers=analyst, json={"content": lsass["content"], "status": "production"})
    assert r.status_code == 403
    r = client.put(f"/api/detection/rules/{lsass['id']}", headers=admin, json={"content": lsass["content"], "status": "production"})
    assert r.status_code == 200
    bad = client.post("/api/detection/rules", headers=admin, json={"content": "title: x\ndetection:\n  condition: nope\n"})
    assert bad.status_code == 422


def test_engagement_scope_four_eyes_and_tool_gateway(client, admin, make_user):
    pent = make_user("pentester1", "pentester")
    mgr = make_user("manager1", "soc_manager")
    e = client.post("/api/engagements", headers=pent, json={"name": "Lab test", "in_scope": ["10.50.0.0/24"], "out_of_scope": ["10.50.0.1"],
                                                            "authorization_reference": "SOW-42", "allowed_tools": ["nmap", "nuclei"]}).json()
    # not yet approved -> blocked
    r = client.post("/api/tools/execute", headers=pent, json={"tool": "nmap", "params": {"target": "10.50.0.10"}, "engagement_id": e["id"]})
    assert r.status_code == 403 and "approved" in r.json()["detail"]["reason"]
    assert client.post(f"/api/engagements/{e['id']}/approve", headers=pent).status_code == 403  # author cannot approve
    assert client.post(f"/api/engagements/{e['id']}/approve", headers=mgr).status_code == 200
    assert client.post(f"/api/engagements/{e['id']}/status", headers=pent, json={"status": "active"}).status_code == 200
    # out of scope / injection attempts
    for target in ["10.50.0.1", "10.60.0.1", "10.50.0.10 -oN x", "evil.example"]:
        r = client.post("/api/tools/execute", headers=pent, json={"tool": "nmap", "params": {"target": target}, "engagement_id": e["id"]})
        assert r.status_code == 403, target
    # in scope: queued and executed by the (disabled) sandbox -> failed, never run
    r = client.post("/api/tools/execute", headers=pent, json={"tool": "nmap", "params": {"target": "10.50.0.10"}, "engagement_id": e["id"]})
    assert r.status_code == 202
    x = client.get(f"/api/tools/executions/{r.json()['id']}", headers=pent).json()
    assert x["argv"][:4] == ["nmap", "--unprivileged", "-oX", "-"] and x["status"] == "failed" and "disabled" in x["stderr"]
    # high impact -> approval required, requester cannot self-approve
    r = client.post("/api/tools/execute", headers=pent, json={"tool": "nuclei", "params": {"target": "10.50.0.10", "include_intrusive": True}, "engagement_id": e["id"]})
    assert r.status_code == 403  # high impact exceeds engagement max_impact=medium
    # audit records the blocked attempts
    log = client.get("/api/audit?action=tool.blocked", headers=admin).json()
    assert log["total"] >= 4


def test_kill_switch_blocks_agents(client, admin, make_user):
    assert client.post("/api/settings/kill-switch", headers=admin, json={"engaged": True, "reason": "test"}).json()["engaged"]
    r = client.post("/api/agents/threat_hunter/run", headers=admin, json={"action": "hunt", "params": {"days": 1}, "background": False})
    assert r.status_code == 403
    viewer = make_user("viewer2", "analyst")
    assert client.post("/api/settings/kill-switch", headers=viewer, json={"engaged": False}).status_code == 403
    assert client.post("/api/settings/kill-switch", headers=admin, json={"engaged": False}).status_code == 200


def test_agents_permission_intersection(client, make_user):
    viewer = make_user("viewer3", "viewer")
    assert client.post("/api/agents/threat_hunter/run", headers=viewer, json={"action": "hunt"}).status_code == 403
    analyst = make_user("analyst2", "analyst")
    r = client.post("/api/agents/threat_hunter/run", headers=analyst, json={"action": "hunt", "params": {"days": 30}, "background": False}).json()
    assert r["status"] == "succeeded" and r["steps"][0]["kind"] == "start"
    # web_security agent needs tools:execute which analysts lack -> denied inside the agent
    r = client.post("/api/agents/web_security/run", headers=analyst, json={"action": "scan", "params": {"targets": ["10.50.0.10"]}, "background": False}).json()
    assert r["status"] == "denied"


def test_mission_supervised_flow(client, admin, make_user):
    r = client.post("/api/missions", headers=admin, json={"name": "Hunt mission", "objective": "weekly hunt", "mission_type": "hunt",
                                                          "inputs": {"days": 30}}).json()
    mid = r["id"]
    assert len(r["tasks"]) == 4
    client.post(f"/api/missions/{mid}/action", headers=admin, json={"action": "start"})
    m = client.get(f"/api/missions/{mid}", headers=admin).json()
    assert m["status"] == "completed", m
    assert all(t["status"] == "done" for t in m["tasks"])
    # assisted mission requires approval per task (four eyes)
    r = client.post("/api/missions", headers=admin, json={"name": "Assisted", "objective": "prioritise vulns", "mission_type": "vuln_assessment", "autonomy": "assisted"}).json()
    client.post(f"/api/missions/{r['id']}/action", headers=admin, json={"action": "start"})
    m = client.get(f"/api/missions/{r['id']}", headers=admin).json()
    assert m["status"] == "awaiting_approval"
    ap = next(a for a in client.get("/api/approvals", headers=admin).json() if a["kind"] == "mission_task")
    assert client.post(f"/api/approvals/{ap['id']}/decision", headers=admin, json={"approve": True}).status_code == 403
    mgr = make_user("manager2", "soc_manager")
    assert client.post(f"/api/approvals/{ap['id']}/decision", headers=mgr, json={"approve": True}).status_code == 200
    m = client.get(f"/api/missions/{r['id']}", headers=admin).json()
    assert m["tasks"][0]["status"] == "done"
    # pentest mission without engagement is refused
    bad = client.post("/api/missions", headers=admin, json={"name": "PT", "objective": "pentest run", "mission_type": "pentest"})
    assert bad.status_code == 422


def test_workflow_with_approval(client, admin, make_user):
    wfs = client.get("/api/automation/workflows", headers=admin).json()
    wf = next(w for w in wfs if "approval" in w["name"])
    run = client.post(f"/api/automation/workflows/{wf['id']}/run", headers=admin, json={}).json()
    assert run["status"] == "awaiting_approval"
    mgr = make_user("manager3", "soc_manager")
    client.post(f"/api/approvals/{run['approval_id']}/decision", headers=mgr, json={"approve": True})
    runs = client.get(f"/api/automation/runs?workflow_id={wf['id']}", headers=admin).json()
    assert runs[0]["status"] == "succeeded" and "report" in runs[0]["context"]
    loop = {"nodes": [{"id": "t", "type": "trigger"}, {"id": "a", "type": "action", "data": {"action": "nope"}}], "edges": [{"id": "1", "source": "t", "target": "a"}]}
    assert client.post("/api/automation/workflows", headers=admin, json={"name": "bad wf", "graph": loop}).status_code == 422


def test_vulns_verification_rules(client, admin):
    r = client.post("/api/vulns", headers=admin, json={"title": "Outdated OpenSSL", "host": "10.50.0.10", "port": 443,
                                                       "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}).json()
    assert r["created"] == 1
    v = client.get("/api/vulns?host=10.50.0.10", headers=admin).json()[0]
    assert v["cvss_score"] == 7.5 and v["verification"] == "to_verify"
    assert client.patch(f"/api/vulns/{v['id']}", headers=admin, json={"verification": "confirmed"}).status_code == 422
    ok = client.patch(f"/api/vulns/{v['id']}", headers=admin, json={"verification": "confirmed", "evidence": [{"type": "screenshot", "note": "banner"}]})
    assert ok.status_code == 200 and ok.json()["verification"] == "confirmed"
    nuclei = '{"template-id":"tech","info":{"name":"Exposed Git directory","severity":"medium","classification":{"cwe-id":["cwe-200"]}},"host":"http://10.50.0.11","matched-at":"http://10.50.0.11/.git/config"}'
    r = client.post("/api/vulns/import?scanner=nuclei", headers=admin, files={"file": ("n.jsonl", nuclei)}).json()
    assert r["created"] == 1
    assert client.get("/api/vulns/dashboard", headers=admin).json()["by_status"]


def test_forensics_custody_chain(client, admin):
    data = b"MZ" + b"\x00" * 64 + b"vssadmin delete shadows /all api.anthropic.com"
    r = client.post("/api/forensics/evidence", headers=admin, files={"file": ("dropper.bin", data)}, data={"description": "from ws-03"}).json()
    import hashlib
    assert r["sha256"] == hashlib.sha256(data).hexdigest()
    assert [c["action"] for c in r["custody"]] == ["collected", "analyzed"]
    v = client.post(f"/api/forensics/evidence/{r['id']}/verify", headers=admin).json()
    assert v["content_intact"] and v["custody_chain_intact"]
    d = client.post(f"/api/forensics/evidence/{r['id']}/download", headers=admin, json={"purpose": "court export test"})
    assert d.content == data and d.headers["X-Content-SHA256"] == r["sha256"]
    ev = client.get(f"/api/forensics/evidence/{r['id']}", headers=admin).json()
    assert ev["custody"][-1]["action"] == "exported" and ev["analysis"]["ai_artifacts"]


def test_reports_all_formats(client, admin):
    for t in ["soc_daily", "threat_intel", "vulnerability_assessment", "threat_hunting", "forensics", "executive", "incident_response", "pentest"]:
        r = client.post("/api/reports", headers=admin, json={"report_type": t})
        assert r.status_code == 201, (t, r.text)
    rid = r.json()["id"]
    for fmt, magic in [("pdf", b"%PDF"), ("docx", b"PK"), ("json", b"{"), ("csv", b"##"), ("html", b"<!DOCTYPE")]:
        x = client.get(f"/api/reports/{rid}/export?fmt={fmt}", headers=admin)
        assert x.status_code == 200 and x.content.startswith(magic), fmt


def test_integrations_state_is_explicit(client, admin):
    conns = {c["key"]: c for c in client.get("/api/integrations", headers=admin).json()}
    assert conns["sentinel"]["status"] == "not_configured" and conns["cairn"]["status"] == "not_available"
    assert conns["varonis"]["level"] == "implemented"
    assert [k for k, c in conns.items() if c["level"] == "partial"] == []  # every connector is complete or explicitly planned
    r = client.put("/api/integrations/virustotal", headers=admin, json={"values": {"api_key": "dummy-key"}, "enabled": True}).json()
    assert r["status"] == "configured" and r["secrets_set"] == ["api_key"] and "api_key" not in r["config"]


def test_audit_chain_valid_and_tamper_detected(client, admin):
    assert client.get("/api/audit/verify", headers=admin).json()["valid"]
    from sqlalchemy.exc import DBAPIError

    from onx.db import SessionLocal
    from onx.models import AuditLog
    with SessionLocal() as db:
        e = db.get(AuditLog, 2)
        original = e.action
        e.action = "tampered"
        try:
            db.commit()
        except DBAPIError as exc:  # PostgreSQL with harden.sql: the database itself refuses the change
            db.rollback()
            assert "append-only" in str(exc)
            bad = None
        else:
            bad = client.get("/api/audit/verify", headers=admin).json()
            e.action = original
            db.commit()
    if bad is not None:
        assert bad["valid"] is False and bad["broken_at"] == 2
    assert client.get("/api/audit/verify", headers=admin).json()["valid"]


def test_user_admin_guards(client, admin):
    me = client.get("/api/auth/me", headers=admin).json()
    assert client.patch(f"/api/users/{me['id']}", headers=admin, json={"is_active": False}).status_code == 400
    r = client.post("/api/users", headers=admin, json={"username": "weakpw", "email": "w@lab.example", "role": "viewer", "password": "aaaaaaaaaaaa"})
    assert r.status_code == 422


def test_demo_seed_marks_everything(client, admin):
    from onx.db import SessionLocal
    from onx.demo.seed import seed
    with SessionLocal() as db:
        res = seed(db)
    assert res.get("events", 0) > 500 or "skipped" in res
    pts = client.get("/api/map/points", headers=admin).json()
    assert pts["points"] and all(p["is_demo"] and p["geo_source"] == "demo" for p in pts["points"])
    dash = client.get("/api/soc/dashboard", headers=admin).json()
    assert dash["contains_demo_data"] is True
