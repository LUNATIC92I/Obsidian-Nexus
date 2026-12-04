"""Backend behaviour the UI depends on: retention, lab ground truth, network classification, mission counters."""
import json
import os
from datetime import timedelta

import pytest

from onx.api.soc import _is_external
from onx.db import SessionLocal
from onx.demo.lab import lab_events_for_rule
from onx.demo.library import SIGMA_RULES
from onx.detection import sigma
from onx.detection.engine import test_rule as run_lab_test
from onx.models import SecurityEvent, utcnow
from onx.soc.service import purge_events


def test_library_rules_pass_lab_ground_truth():
    class R:  # minimal stand-in for a DetectionRule row
        pass
    for content in SIGMA_RULES:
        parsed = sigma.parse_rule(content)
        r = R()
        r.mitre_techniques, r.content = parsed.mitre, content
        events, expected = lab_events_for_rule(r)
        res = run_lab_test(content, events, expected)
        assert res["passed"], (parsed.title, res)


def test_external_address_classification():
    assert _is_external("198.51.100.21")  # documentation range, used by demo data
    assert _is_external("8.8.8.8")
    assert not _is_external("10.1.2.3")
    assert not _is_external("192.168.1.1")
    assert not _is_external("127.0.0.1")
    assert not _is_external("fd00::1")


def test_event_retention_purges_old_events(client, admin):
    with SessionLocal() as db:
        db.add(SecurityEvent(ts=utcnow() - timedelta(days=400), source="test", category="process", host="old-host"))
        db.add(SecurityEvent(ts=utcnow(), source="test", category="process", host="new-host"))
        db.commit()
    r = client.put("/api/settings", json={"retention": {"events_days": 30}}, headers=admin)
    assert r.status_code == 200
    assert client.put("/api/settings", json={"retention": {"events_days": 1}}, headers=admin).status_code == 422
    with SessionLocal() as db:
        n = purge_events(db, force=True)
        assert n >= 1
        hosts = {e.host for e in db.query(SecurityEvent).all()}
    assert "old-host" not in hosts and "new-host" in hosts
    s = client.get("/api/settings", headers=admin).json()
    assert s["retention"]["events_days"] == 30 and s["retention"]["last_run"]["purged"] >= 1


def test_mission_list_counters(client, admin):
    r = client.post("/api/missions", json={"name": "count test", "objective": "triage alerts", "mission_type": "soc_triage"}, headers=admin)
    assert r.status_code in (200, 201)
    row = next(m for m in client.get("/api/missions", headers=admin).json() if m["id"] == r.json()["id"])
    assert row["tasks_total"] == len(row["plan"]) and row["tasks_done"] == 0


def test_nmap_explicit_ports_replace_top_ports():
    from onx.tools.registry import TOOLS, validate_params
    t = TOOLS["nmap"]
    argv = t.build(validate_params(t, {"target": "192.0.2.10", "ports": "80,443"}))
    assert "--top-ports" not in argv and argv[argv.index("-p") + 1] == "80,443" and argv[-2:] == ["--", "192.0.2.10"]
    assert "--top-ports" in t.build(validate_params(t, {"target": "192.0.2.10"}))


def test_docker_sandbox_command(monkeypatch):
    """The docker run command keeps its isolation flags and joins the configured network."""
    import dataclasses
    import subprocess

    from onx.tools import sandbox
    from onx.tools.registry import TOOLS

    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"] = cmd
        return subprocess.CompletedProcess(cmd, 0, b"<nmaprun/>", b"")

    base = sandbox.get_settings()
    for network in ("onx-scan", None):
        monkeypatch.setattr(sandbox, "get_settings", lambda n=network: dataclasses.replace(base, sandbox="docker", sandbox_network=n))
        monkeypatch.setattr(sandbox.shutil, "which", lambda _: "/usr/local/bin/docker")
        monkeypatch.setattr(sandbox.subprocess, "run", fake_run)
        sandbox.run(TOOLS["nmap"], ["nmap", "-sT", "--", "192.0.2.10"])
        cmd = seen["cmd"]
        for flag in ("--rm", "--read-only", "--cap-drop", "--pids-limit", "--memory"):
            assert flag in cmd
        assert ("--network" in cmd) == (network is not None)
        if network:
            assert cmd[cmd.index("--network") + 1] == network
        assert cmd[-4:] == ["instrumentisto/nmap:latest", "-sT", "--", "192.0.2.10"]


def test_forced_password_change_is_enforced(client, admin):
    from starlette.websockets import WebSocketDisconnect

    from tests.conftest import login
    r = client.post("/api/users", headers=admin, json={"username": "newhire", "email": "newhire@lab.example", "role": "analyst",
                                                        "password": "Initial!Passw0rd-77"})
    assert r.status_code == 201
    h = login(client, "newhire", "Initial!Passw0rd-77")
    assert client.get("/api/auth/me", headers=h).json()["must_change_password"] is True
    blocked = client.get("/api/alerts", headers=h)
    assert blocked.status_code == 403 and "password change required" in blocked.text
    with client.websocket_connect("/api/ws") as ws:
        ws.send_json({"token": h["Authorization"].split()[1]})
        with pytest.raises(WebSocketDisconnect) as closed:
            ws.receive_json()
        assert closed.value.code == 4403
    same = client.post("/api/auth/password", headers=h, json={"current_password": "Initial!Passw0rd-77", "new_password": "Initial!Passw0rd-77"})
    assert same.status_code == 422
    ok = client.post("/api/auth/password", headers=h, json={"current_password": "Initial!Passw0rd-77", "new_password": "Changed!Passw0rd-78"})
    assert ok.status_code == 200
    h2 = login(client, "newhire", "Changed!Passw0rd-78")
    assert client.get("/api/alerts", headers=h2).status_code == 200


def test_live_topics_follow_permissions():
    import asyncio

    from onx.core.events import EventHub
    from onx.core.rbac import permissions_for

    async def run():
        hub = EventHub()
        hub._redis_checked = True  # in-process delivery for this test
        hub.bind_loop(asyncio.get_running_loop())
        viewer = hub.subscribe(permissions_for("viewer", []))
        admin_q = hub.subscribe(permissions_for("admin", []))
        for topic in ("system", "alerts", "approvals", "tools", "agents", "unknown_topic"):
            hub.publish(topic, {"x": 1})
        await asyncio.sleep(0)

        def topics(q):
            out = []
            while not q.empty():
                out.append(json.loads(q.get_nowait())["topic"])
            return out
        return topics(viewer), topics(admin_q)

    viewer, admin_topics = asyncio.run(run())
    assert viewer == ["system", "alerts"]
    assert admin_topics == ["system", "alerts", "approvals", "tools", "agents"]


@pytest.mark.skipif(not os.environ.get("ONX_TEST_REDIS_URL"), reason="needs ONX_TEST_REDIS_URL")
def test_events_cross_processes_through_redis(monkeypatch):
    """A publisher without an event loop (a worker) reaches subscribers of another hub (the API) through Redis."""
    import asyncio
    import dataclasses

    from onx.core import events
    from onx.core.rbac import permissions_for

    base = events.get_settings()
    monkeypatch.setattr(events, "get_settings", lambda: dataclasses.replace(base, redis_url=os.environ["ONX_TEST_REDIS_URL"]))

    async def run():
        api = events.EventHub()
        api.bind_loop(asyncio.get_running_loop())
        q = api.subscribe(permissions_for("admin", []))
        api.start_relay()
        await asyncio.sleep(0.5)
        worker = events.EventHub()  # no loop bound: like a Dramatiq process
        worker.publish("missions", {"id": 42, "status": "completed"})
        try:
            msg = await asyncio.wait_for(q.get(), timeout=5)
        finally:
            api.stop_relay()
        return json.loads(msg)

    msg = asyncio.run(run())
    assert msg["topic"] == "missions" and msg["data"] == {"id": 42, "status": "completed"}


def test_ip_with_port_matches_ip_scope():
    from onx.core.scope import normalize_target, target_in_scope
    assert normalize_target("192.0.2.10:443") == ("ip", "192.0.2.10")
    assert target_in_scope("192.0.2.10:443", ["192.0.2.0/24"], []).allowed
    assert not target_in_scope("192.0.2.10:443", ["198.51.100.0/24"], []).allowed
    assert not target_in_scope("192.0.2.10:443", ["192.0.2.0/24"], ["192.0.2.10"]).allowed
    with pytest.raises(Exception, match="invalid port"):
        normalize_target("lab.example:70000")


def test_tool_run_status_requires_a_real_result():
    from onx.tools.gateway import run_succeeded
    from onx.tools.registry import TOOLS
    from onx.tools.sandbox import ExecResult

    def res(code, artifacts=None):
        return ExecResult(code, "", "", 1.0, "docker", artifacts or {})
    zap, nmap = TOOLS["zap_baseline"], TOOLS["nmap"]
    assert run_succeeded(zap, res(2, {"report.json": "{}"}), {"findings": []})  # warnings found, report written
    assert not run_succeeded(zap, res(1), {})  # crashed before writing its report
    assert not run_succeeded(zap, res(3, {"report.json": "{}"}), {})
    assert run_succeeded(nmap, res(0), {"hosts": []})
    assert not run_succeeded(nmap, res(1), {})
    assert not run_succeeded(nmap, res(0), {"parse_error": "bad xml"})


def test_library_rules_are_lab_tested_at_install(client, admin):
    rules = client.get("/api/detection/rules", headers=admin).json()
    library = [r for r in rules if r.get("author") == "ONX library"]
    assert library
    for r in library:
        assert r["last_test"]["mode"] == "lab", r["title"]
        assert r["last_test"]["passed"] is True, r["title"]
        assert r["last_test"]["precision"] == 1.0 and r["last_test"]["recall"] == 1.0


def test_tool_networks_and_template_volume(monkeypatch):
    """Scan tools join the scan network; passive recon tools join the recon network; nuclei mounts its templates read-only."""
    import dataclasses
    import subprocess

    from onx.tools import sandbox
    from onx.tools.registry import NUCLEI_TEMPLATES_VOLUME, TOOLS, validate_params

    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"] = cmd
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    base = sandbox.get_settings()
    monkeypatch.setattr(sandbox.shutil, "which", lambda _: "/usr/local/bin/docker")
    monkeypatch.setattr(sandbox.subprocess, "run", fake_run)

    def command(key, params, recon):
        monkeypatch.setattr(sandbox, "get_settings", lambda: dataclasses.replace(
            base, sandbox="docker", sandbox_network="onx-scan", sandbox_recon_network=recon))
        tool = TOOLS[key]
        sandbox.run(tool, tool.build(validate_params(tool, params)))
        cmd = seen["cmd"]
        return cmd, cmd[cmd.index("--network") + 1]

    cmd, net = command("nuclei", {"target": "http://192.0.2.10/"}, "onx-recon")
    assert net == "onx-scan"
    assert f"{NUCLEI_TEMPLATES_VOLUME}:/root/nuclei-templates:ro" in cmd
    assert cmd[cmd.index("-ud") + 1] == "/root/nuclei-templates"
    assert "/root/.config:rw,size=512m,mode=1777" in cmd
    for key in ("subfinder", "amass"):
        assert command(key, {"target": "example.com"}, "onx-recon")[1] == "onx-recon"
        assert command(key, {"target": "example.com"}, None)[1] == "onx-scan"  # falls back to the scan network
    assert command("httpx", {"target": "http://192.0.2.10/"}, "onx-recon")[1] == "onx-scan"


def test_subdomain_parser_formats():
    from onx.pentest.parsers import parse_subdomains

    sub = parse_subdomains("a.example.com\nB.Example.com.\n{\"host\":\"c.example.com\",\"source\":\"crtsh\"}\n[INF] banner\n", "example.com")
    assert sub["subdomains"] == ["a.example.com", "b.example.com", "c.example.com"]
    amass = parse_subdomains(
        "www.example.com (FQDN) --> a_record --> 192.0.2.7 (IPAddress)\n"
        "example.com (FQDN) --> ns_record --> ns1.provider.example.net (FQDN)\n"
        "192.0.2.0/24 (Netblock) --> contains --> 192.0.2.7 (IPAddress)\n", "example.com")
    assert amass["subdomains"] == ["example.com", "www.example.com"]
    assert amass["related_hosts"] == ["ns1.provider.example.net"]


def test_attack_surface_keeps_postgresql_distinct():
    from onx.pentest.planner import attack_surface

    nmap = {"hosts": [{"ip": "192.0.2.5", "hostnames": [], "os": "", "ports": [
        {"port": 5432, "protocol": "tcp", "service": "postgresql", "product": "PostgreSQL DB", "version": "16.2", "cpe": []},
        {"port": 3306, "protocol": "tcp", "service": "mysql", "product": "MySQL", "version": "8.0", "cpe": []}]}]}
    surface = attack_surface(nmap)
    hosts = surface["hosts"] if isinstance(surface, dict) and "hosts" in surface else surface
    services = {s["port"]: s["service"] for h in (hosts.values() if isinstance(hosts, dict) else hosts) for s in h["services"]}
    assert services == {5432: "postgresql", 3306: "mysql"}
