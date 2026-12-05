"""Vendor connectors against recorded API shapes (no network): Cortex, Mimecast, Cisco FMC, Forcepoint DLP, Varonis SaaS,
HexStrike and PentAGI. The delegated executors are exercised end to end through the ToolGateway."""
import json
import shlex
from datetime import UTC, datetime

import httpx
import pytest

from onx.integrations import base
from onx.integrations.adapters import ADAPTERS, HexStrike
from onx.tools import gateway
from onx.tools.registry import TOOLS, validate_params

SINCE = datetime(2026, 11, 1, tzinfo=UTC)


class Vendor:
    """Stands in for httpx.request: routes (method, path) to a handler returning (status, json[, headers])."""

    def __init__(self, routes: dict):
        self.routes, self.calls = routes, []

    def __call__(self, method, url, **kw):
        u = httpx.URL(url)
        self.calls.append((method, u.path, kw))
        out = self.routes[(method, u.path)](kw)
        status, body, headers = (*out, {})[:3] if isinstance(out, tuple) else (200, out, {})
        return httpx.Response(status, json=body, headers=headers, request=httpx.Request(method, url))

    def bodies(self, path):
        return [kw.get("json") for _, p, kw in self.calls if p == path]


@pytest.fixture
def vendor(monkeypatch):
    def install(routes):
        v = Vendor(routes)
        monkeypatch.setattr(base.httpx, "request", v)
        return v
    return install


# ---------------------------------------------------------------------------------------------------------- Cortex
def test_cortex_runs_analyzers_and_keeps_the_worst_verdict(vendor):
    reports = {"j1": {"status": "Success", "report": {"summary": {"taxonomies": [
                   {"level": "suspicious", "namespace": "VT", "predicate": "GetReport", "value": "3/70"}]}}},
               "j2": {"status": "Success", "report": {"summary": {"taxonomies": [
                   {"level": "malicious", "namespace": "Abuse", "predicate": "Score", "value": "100"}]}}}}
    jobs = iter(["j1", "j2"])
    v = vendor({("GET", "/api/analyzer/type/ip"): lambda kw: [{"id": "vt", "name": "VirusTotal_GetReport_3_1"}, {"id": "ab", "name": "AbuseIPDB_1_0"}],
                ("POST", "/api/analyzer/vt/run"): lambda kw: {"id": next(jobs)},
                ("POST", "/api/analyzer/ab/run"): lambda kw: {"id": next(jobs)},
                ("GET", "/api/job/j1/waitreport"): lambda kw: reports["j1"],
                ("GET", "/api/job/j2/waitreport"): lambda kw: reports["j2"]})
    r = ADAPTERS["cortex"].enrich({"url": "https://cortex.lab"}, {"api_key": "k"}, "ipv4", "203.0.113.9")
    assert r["verdict"] == "malicious" and r["malicious_score"] == 100
    assert [a["analyzer"] for a in r["analyzers"]] == ["VirusTotal_GetReport_3_1", "AbuseIPDB_1_0"]
    assert v.bodies("/api/analyzer/vt/run") == [{"data": "203.0.113.9", "dataType": "ip", "tlp": 2, "pap": 2}]
    wait = next(kw for _, p, kw in v.calls if p == "/api/job/j1/waitreport")
    assert wait["params"] == {"atMost": "60seconds"} and wait["headers"]["Authorization"] == "Bearer k"


def test_cortex_failed_or_informational_reports_do_not_score(vendor):
    vendor({("POST", "/api/analyzer/x/run"): lambda kw: {"id": "j"},
            ("GET", "/api/job/j/waitreport"): lambda kw: {"status": "Failure", "report": {"errorMessage": "quota exceeded"}}})
    r = ADAPTERS["cortex"].enrich({"url": "https://c", "analyzer_default": "x"}, {"api_key": "k"}, "domain", "example.org")
    assert r["verdict"] == "none" and "malicious_score" not in r and r["analyzers"][0]["error"] == "quota exceeded"
    assert ADAPTERS["cortex"].enrich({"url": "https://c"}, {"api_key": "k"}, "cidr", "10.0.0.0/8") is None


# ---------------------------------------------------------------------------------------------------------- Mimecast
def test_mimecast_pages_through_three_log_types(vendor):
    pages = {"": {"meta": {"pagination": {"next": "p2"}}, "data": [{"clickLogs": [
                 {"date": "2026-11-02T10:00:00+0000", "userEmailAddress": "ana@corp.example", "url": "https://bad.example/x", "scanResult": "malicious",
                  "messageId": "<m1>", "action": "block"},
                 {"date": "2026-11-02T10:01:00+0000", "userEmailAddress": "bo@corp.example", "url": "https://ok.example", "scanResult": "clean"}]}]},
             "p2": {"meta": {"pagination": {}}, "data": [{"clickLogs": [
                 {"date": "2026-11-02T11:00:00+0000", "userEmailAddress": "cy@corp.example", "url": "https://bad2.example", "scanResult": "malicious",
                  "messageId": "<m2>"}]}]}}
    v = vendor({("POST", "/oauth/token"): lambda kw: {"access_token": "t"},
                ("POST", "/api/ttp/url/get-logs"): lambda kw: pages[kw["json"]["meta"]["pagination"]["pageToken"]],
                ("POST", "/api/ttp/attachment/get-logs"): lambda kw: {"meta": {"pagination": {}}, "data": [{"attachmentLogs": [
                    {"date": "2026-11-02T12:00:00+0000", "recipientAddress": "ana@corp.example", "fileName": "inv.xlsm", "fileHash": "ab" * 32,
                     "result": "malicious", "messageId": "<m3>"},
                    {"date": "2026-11-02T12:05:00+0000", "recipientAddress": "bo@corp.example", "fileName": "a.pdf", "result": "safe"}]}]},
                ("POST", "/api/ttp/impersonation/get-logs"): lambda kw: {"meta": {"pagination": {}}, "data": [{"impersonationLogs": [
                    {"id": "imp-1", "eventTime": "2026-11-02T13:00:00+0000", "recipientAddress": "cfo@corp.example", "senderAddress": "ceo@corp-example.net",
                     "hits": 3, "taggedMalicious": True, "identifiers": ["similar_internal_domain"]}]}]}})
    alerts = ADAPTERS["mimecast"].pull_alerts({"client_id": "id"}, {"client_secret": "s"}, SINCE)
    assert [a["external_id"].split(":")[1] for a in alerts] == ["url", "url", "att", "imp"]
    assert {a["user"] for a in alerts} == {"ana@corp.example", "cy@corp.example", "cfo@corp.example"}
    first = v.bodies("/api/ttp/url/get-logs")[0]
    assert first["data"][0]["from"] == "2026-11-01T00:00:00Z" and first["data"][0]["oldestFirst"] is True
    assert [b["meta"]["pagination"]["pageToken"] for b in v.bodies("/api/ttp/url/get-logs")] == ["", "p2"]


def test_mimecast_reports_api_failures(vendor):
    vendor({("POST", "/oauth/token"): lambda kw: {"access_token": "t"},
            ("POST", "/api/ttp/url/get-logs"): lambda kw: {"meta": {}, "data": [], "fail": [{"errors": [{"code": "err_xx", "message": "Insufficient permissions"}]}]}})
    with pytest.raises(base.ConnectorError, match="Insufficient permissions"):
        ADAPTERS["mimecast"].pull_alerts({"client_id": "id", "log_types": "url"}, {"client_secret": "s"}, SINCE)


# ---------------------------------------------------------------------------------------------------------- Cisco FMC
FMC_DEVICES = [{"id": "d-1", "name": "ftd-edge-1", "hostName": "10.9.0.1", "model": "Cisco Firepower 2130", "sw_version": "7.4.1",
                "healthStatus": "green", "accessPolicy": {"name": "Edge"}},
               {"id": "d-2", "name": "ftd-dc-1", "hostName": "10.9.0.2", "model": "Cisco Secure Firewall 3110", "sw_version": "7.6.0"}]


def fmc_routes():
    return {("POST", "/api/fmc_platform/v1/auth/generatetoken"): lambda kw: (204, None, {"X-auth-access-token": "tok", "DOMAIN_UUID": "dom"}),
            ("GET", "/api/fmc_config/v1/domain/dom/devices/devicerecords"): lambda kw: {
                "items": FMC_DEVICES[kw["params"]["offset"]:kw["params"]["offset"] + 1], "paging": {"count": len(FMC_DEVICES)}}}


def test_fmc_device_inventory_becomes_assets(client, admin, vendor):
    v = vendor(fmc_routes())
    r = client.put("/api/integrations/cisco_ftd", headers=admin, json={"values": {"url": "https://fmc.lab", "username": "api", "password": "p"},
                                                                        "enabled": True})
    assert r.status_code == 200 and r.json()["status"] == "configured", r.text
    assert client.post("/api/integrations/cisco_ftd/test", headers=admin).json()["domain_uuid"] == "dom"
    assert client.post("/api/integrations/cisco_ftd/sync", headers=admin).status_code == 202
    assert client.post("/api/integrations/cisco_ftd/sync", headers=admin).status_code == 202  # second sync updates, never duplicates
    assets = [a for a in client.get("/api/assets", headers=admin).json() if a["source"] == "connector:cisco_ftd"]
    assert sorted(a["name"] for a in assets) == ["ftd-dc-1", "ftd-edge-1"]
    edge = next(a for a in assets if a["name"] == "ftd-edge-1")
    assert edge["asset_type"] == "network" and edge["attributes"]["fmc_access_policy"] == "Edge"
    tok_header = next(kw for _, p, kw in v.calls if p.endswith("devicerecords"))["headers"]
    assert tok_header == {"X-auth-access-token": "tok"}


# ---------------------------------------------------------------------------------------------------------- Forcepoint DLP
def test_forcepoint_dlp_incidents(vendor):
    incident = {"id": 4711, "severity": "HIGH", "action": "AUDITED", "status": "NEW", "channel": "EMAIL", "policies": "PCI DSS",
                "source": {"login_name": "corp\\ana", "host_name": "ws-12", "email_address": "ana@corp.example"},
                "destination": "x@gmail.com", "event_time": "02/11/2026 10:00:00", "file_name": "cards.xlsx", "maximum_matches": 42}
    v = vendor({("POST", "/dlp/rest/v1/auth/refresh-token"): lambda kw: {"refresh_token": "R", "access_token": "A0"},
                ("POST", "/dlp/rest/v1/auth/access-token"): lambda kw: {"access_token": "A1", "access_expires_in": 900},
                ("POST", "/dlp/rest/v1/incidents/"): lambda kw: {"incidents": [incident], "total_count": 1, "total_returned": 1}})
    out = ADAPTERS["forcepoint"].pull_alerts({"url": "https://dlp.lab:9443"}, {"username": "app", "password": "pw"}, SINCE)
    assert out[0]["external_id"] == "forcepoint:4711" and out[0]["severity"] == "high" and out[0]["user"] == "corp\\ana"
    assert out[0]["techniques"] == ["T1048"] and "PCI DSS" in out[0]["title"]
    hdr = {p: kw["headers"] for _, p, kw in v.calls}
    assert hdr["/dlp/rest/v1/auth/refresh-token"] == {"username": "app", "password": "pw"}
    assert hdr["/dlp/rest/v1/auth/access-token"] == {"refresh-token": "Bearer R"}
    assert hdr["/dlp/rest/v1/incidents/"] == {"Authorization": "Bearer A1"}
    body = v.bodies("/dlp/rest/v1/incidents/")[0]
    assert body["type"] == "INCIDENTS" and body["from_date"] == "01/11/2026 00:00:00"


def test_forcepoint_420_means_no_incident(vendor):
    vendor({("POST", "/dlp/rest/v1/auth/refresh-token"): lambda kw: {"refresh_token": "R"},
            ("POST", "/dlp/rest/v1/auth/access-token"): lambda kw: {"access_token": "A1"},
            ("POST", "/dlp/rest/v1/incidents/"): lambda kw: (420, {"message": "no incidents"})})
    assert ADAPTERS["forcepoint"].pull_alerts({"url": "https://dlp"}, {"username": "a", "password": "b"}, SINCE) == []


# ---------------------------------------------------------------------------------------------------------- Varonis SaaS
def test_varonis_alert_search(vendor):
    polls = iter([(206, {}), (200, {"columns": ["Alert.ID", "Alert.Rule.Name", "Alert.Rule.Severity.Name", "Alert.TimeUTC", "Alert.User.SamAccountName",
                                                "Alert.Device.HostName"],
                                    "rows": [["A-1", "Mass delete on sensitive share", "High", "2026-11-02T09:00:00", "ana", "fs-01"]]})])
    v = vendor({("POST", "/api/authentication/api_keys/token"): lambda kw: {"access_token": "T", "token_type": "Bearer", "expires_in": 600},
                ("POST", "/app/dataquery/api/search/v2/search"): lambda kw: [{"location": "search/abc/result"}],
                ("GET", "/app/dataquery/api/search/search/abc/result"): lambda kw: next(polls)})
    out = ADAPTERS["varonis"].pull_alerts({"url": "https://corp.varonis.io", "poll_interval": "0"}, {"api_key": "K"}, SINCE)
    assert out == [{"external_id": "varonis:A-1", "title": "Varonis: Mass delete on sensitive share", "severity": "high", "user": "ana",
                    "host": "fs-01", "ts": "2026-11-02T09:00:00", "description": out[0]["description"]}]
    tok = next(kw for _, p, kw in v.calls if p.endswith("/token"))
    assert tok["headers"] == {"x-api-key": "K"} and tok["data"] == {"grant_type": "varonis_custom"}
    search = v.bodies("/app/dataquery/api/search/v2/search")[0]
    assert search["query"]["entityName"] == "Alert"
    assert search["query"]["filter"]["filters"][0]["values"][0]["Alert.TimeUTC"] == "2026-11-01T00:00:00"
    assert next(kw for _, p, kw in v.calls if p.endswith("abc/result"))["headers"] == {"authorization": "Bearer T"}


# ---------------------------------------------------------------------------------------------------------- HexStrike
def hexstrike_command(path: str, b: dict) -> str:
    """The shell command HexStrike assembles from a request (mirrors its route handlers)."""
    if path.endswith("/nmap"):
        cmd = f"nmap {b['scan_type']}" + (f" -p {b['ports']}" if b["ports"] else "") + f" {b['additional_args']} {b['target']}"
    elif path.endswith("/nuclei"):
        cmd = f"nuclei -u {b['target']}" + f" {b['additional_args']}"
    elif path.endswith("/subfinder"):
        cmd = f"subfinder -d {b['domain']}" + (" -silent" if b["silent"] else "") + (f" {b['additional_args']}" if b["additional_args"] else "")
    else:
        cmd = f"amass {b['mode']} -d {b['domain']}" + f" {b['additional_args']}"
    return cmd


@pytest.mark.parametrize("tool,params", [
    ("nmap", {"target": "10.50.0.10", "profile": "safe_scripts", "ports": "22,80,443"}),
    ("nmap", {"target": "10.50.0.0/28", "profile": "top1000"}),
    ("nuclei", {"target": "https://app.lab.example/a?b=1", "tags": "cve,exposure"}),  # "?" is a shell glob: quoted
    ("subfinder", {"target": "lab.example", "all_sources": True}),
    ("amass", {"target": "lab.example", "timeout_minutes": 5}),
])
def test_hexstrike_receives_exactly_the_onx_argv(tool, params):
    clean = validate_params(TOOLS[tool], params)
    argv = TOOLS[tool].build(clean)
    path, body = HexStrike.request_for(tool, argv, clean["target"])
    assert body.get("use_recovery", False) is False
    got = shlex.split(hexstrike_command(path, body))
    expected = [a for i, a in enumerate(argv) if not (a == "-ud" or (i and argv[i - 1] == "-ud"))]
    if tool == "subfinder":  # HexStrike puts -silent after the domain
        assert sorted(got) == sorted(expected)
    elif tool in ("nuclei", "amass"):
        assert got[0] == tool and sorted(got) == sorted(expected)
    else:
        assert got == expected


def test_shell_metacharacters_never_reach_hexstrike():
    from onx.tools.registry import ToolParamError
    for target in ["10.50.0.10;id", "lab.example$(id)", "https://a.example/?x=1&y=2", "a.example `id`", "10.50.0.10 -oN /tmp/x"]:
        with pytest.raises(ToolParamError):
            validate_params(TOOLS["nmap"], {"target": target})


NMAP_XML = """<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.50.0.10" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6"/></port></ports></host></nmaprun>"""


@pytest.fixture(scope="module")
def lab(client, make_user):
    pent, mgr = make_user("pentester-conn", "pentester"), make_user("manager-conn", "soc_manager")
    e = client.post("/api/engagements", headers=pent, json={
        "name": "Connector lab", "in_scope": ["10.50.0.0/24"], "out_of_scope": ["10.50.0.1"], "authorization_reference": "SOW-77",
        "allowed_tools": ["nmap", "pentagi_flow"], "max_impact": "high", "rules_of_engagement": "Lab only, office hours"}).json()
    assert client.post(f"/api/engagements/{e['id']}/approve", headers=mgr).status_code == 200
    assert client.post(f"/api/engagements/{e['id']}/status", headers=pent, json={"status": "active"}).status_code == 200
    return {"pent": pent, "mgr": mgr, "eid": e["id"]}


def test_tools_run_through_hexstrike_once_delegated(client, admin, lab, vendor):
    v = vendor({("POST", "/api/tools/nmap"): lambda kw: {"stdout": NMAP_XML, "stderr": "", "return_code": 0, "success": True,
                                                         "timed_out": False, "execution_time": 3.2}})
    run = {"tool": "nmap", "params": {"target": "10.50.0.10", "profile": "service"}, "engagement_id": lab["eid"]}
    client.put("/api/integrations/hexstrike", headers=admin, json={"values": {"url": "http://hexstrike.lab:8888", "delegate": "true"}, "enabled": True})
    try:
        assert next(t for t in client.get("/api/tools", headers=lab["pent"]).json()["tools"] if t["key"] == "nmap")["runs_on"] == "hexstrike"
        r = client.post("/api/tools/execute", headers=lab["pent"], json=run)
        assert r.status_code == 202, r.text
        x = client.get(f"/api/tools/executions/{r.json()['id']}", headers=lab["pent"]).json()
        assert x["status"] == "succeeded" and x["sandbox"] == "hexstrike" and x["parsed"]["hosts"][0]["ports"][0]["port"] == 22
        assert v.bodies("/api/tools/nmap")[0]["target"] == "10.50.0.10"
        # scope is still enforced before anything reaches HexStrike
        assert client.post("/api/tools/execute", headers=lab["pent"], json={**run, "params": {"target": "10.50.0.1"}}).status_code == 403
        assert len(v.calls) == 1
    finally:
        client.put("/api/integrations/hexstrike", headers=admin, json={"values": {"delegate": "false"}, "enabled": False})
    r = client.post("/api/tools/execute", headers=lab["pent"], json=run)
    assert client.get(f"/api/tools/executions/{r.json()['id']}", headers=lab["pent"]).json()["sandbox"] != "hexstrike"


# ---------------------------------------------------------------------------------------------------------- PentAGI
class FakePentAGI:
    def __init__(self, statuses):
        self.statuses, self.inputs, self.stopped = list(statuses), [], []

    def __call__(self, kw):
        q, var = kw["json"]["query"], kw["json"]["variables"]
        assert kw["headers"] == {"Authorization": "Bearer PT"}
        if "createFlow" in q:
            self.inputs.append((var["p"], var["i"]))
            return {"data": {"createFlow": {"id": "17", "title": "t", "status": "created"}}}
        if "stopFlow" in q:
            self.stopped.append(var["f"])
            return {"data": {"stopFlow": "success"}}
        if "tasks(" in q:
            return {"data": {"tasks": [{"id": "1", "title": "Recon", "status": "finished", "result": "22/tcp OpenSSH 9.6",
                                        "subtasks": [{"id": "2", "title": "nmap", "status": "finished", "result": "done"}]}]}}
        if "flow(" in q:
            return {"data": {"flow": {"status": self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]}}}
        return {"data": {"providers": [{"name": "openai-lab", "type": "openai"}]}}


def start_flow(client, lab, **params):
    r = client.post("/api/tools/execute", headers=lab["pent"], json={
        "tool": "pentagi_flow", "params": {"target": "10.50.0.20", "objective": "Assess SSH exposure", **params}, "engagement_id": lab["eid"]})
    assert r.status_code == 202, r.text
    x = r.json()
    assert x["status"] == "awaiting_approval"  # always a human decision first
    return x


def test_pentagi_flow_needs_the_connector_and_approval(client, admin, lab, vendor, monkeypatch):
    run = {"tool": "pentagi_flow", "params": {"target": "10.50.0.20", "objective": "x"}, "engagement_id": lab["eid"]}
    r = client.post("/api/tools/execute", headers=lab["pent"], json=run)
    assert r.status_code == 403 and "PentAGI connector" in r.json()["detail"]["reason"]
    fake = FakePentAGI(["running", "finished"])
    vendor({("POST", "/api/v1/graphql"): fake})
    monkeypatch.setattr(gateway, "PENTAGI_POLL_SECONDS", 0)
    client.put("/api/integrations/pentagi", headers=admin, json={"values": {"url": "https://pentagi.lab", "api_token": "PT", "provider": "openai-lab"},
                                                                  "enabled": True})
    assert client.post("/api/integrations/pentagi/test", headers=admin).json()["providers"] == ["openai-lab"]
    assert client.post("/api/tools/execute", headers=lab["pent"], json={**run, "params": {"target": "10.50.0.1", "objective": "x"}}).status_code == 403
    x = start_flow(client, lab)
    assert fake.inputs == []  # nothing sent before approval
    assert client.post(f"/api/approvals/{x['approval_id']}/decision", headers=lab["pent"], json={"approve": True}).status_code == 403
    assert client.post(f"/api/approvals/{x['approval_id']}/decision", headers=lab["mgr"], json={"approve": True}).status_code == 200
    done = client.get(f"/api/tools/executions/{x['id']}", headers=lab["pent"]).json()
    assert done["status"] == "succeeded" and done["sandbox"] == "pentagi" and done["parsed"]["flow_id"] == "17"
    assert done["parsed"]["tasks"][0]["result"] == "22/tcp OpenSSH 9.6"
    provider, brief = fake.inputs[0]
    assert provider == "openai-lab" and "Target: 10.50.0.20" in brief and "SOW-77" in brief and "10.50.0.1" in brief
    assert "Lab only, office hours" in brief


def test_pentagi_flow_is_stopped_by_the_emergency_stop(client, admin, lab, vendor, monkeypatch):
    fake = FakePentAGI(["running"])
    vendor({("POST", "/api/v1/graphql"): fake})
    monkeypatch.setattr(gateway, "PENTAGI_POLL_SECONDS", 0)
    client.put("/api/integrations/pentagi", headers=admin, json={"values": {"url": "https://pentagi.lab", "api_token": "PT", "provider": "openai-lab"},
                                                                  "enabled": True})
    x = start_flow(client, lab)
    client.post("/api/settings/kill-switch", headers=admin, json={"engaged": True, "reason": "drill"})
    try:
        client.post(f"/api/approvals/{x['approval_id']}/decision", headers=lab["mgr"], json={"approve": True})
    finally:
        client.post("/api/settings/kill-switch", headers=admin, json={"engaged": False, "reason": "end"})
    done = client.get(f"/api/tools/executions/{x['id']}", headers=lab["pent"]).json()
    assert fake.stopped == ["17"] and done["status"] == "cancelled" and done["block_reason"] == "emergency stop engaged"


def test_pentagi_flow_stops_at_its_time_limit(client, admin, lab, vendor, monkeypatch):
    fake = FakePentAGI(["running"])
    vendor({("POST", "/api/v1/graphql"): fake})
    monkeypatch.setattr(gateway, "PENTAGI_POLL_SECONDS", 0)
    clock = iter(range(0, 100_000, 400))
    monkeypatch.setattr(gateway, "_clock", lambda: float(next(clock)))
    client.put("/api/integrations/pentagi", headers=admin, json={"values": {"url": "https://pentagi.lab", "api_token": "PT", "provider": "openai-lab"},
                                                                  "enabled": True})
    x = start_flow(client, lab, max_minutes=5)
    client.post(f"/api/approvals/{x['approval_id']}/decision", headers=lab["mgr"], json={"approve": True})
    done = client.get(f"/api/tools/executions/{x['id']}", headers=lab["pent"]).json()
    assert fake.stopped == ["17"] and done["status"] == "cancelled" and "time limit" in done["block_reason"]


def test_no_connector_is_left_partial():
    levels = {a.key: a.level for a in ADAPTERS.values()}
    assert "partial" not in levels.values() and levels["cairn"] == "planned"
    assert json.dumps([a.public() for a in ADAPTERS.values()])  # serialisable for the Integrations Hub
