"""Backend behaviour the UI depends on: retention, lab ground truth, network classification, mission counters."""
from datetime import timedelta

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
