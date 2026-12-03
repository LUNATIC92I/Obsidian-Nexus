from datetime import datetime, timedelta, timezone

import pytest

from onx.core.scope import check_operation, target_in_scope
from onx.core.security import hash_password, password_policy_errors, totp_now, verify_password, verify_totp
from onx.detection.sigma import SigmaError, evaluate, parse_rule, to_kql
from onx.forensics.analysis import analyze
from onx.hunting.analytics import run
from onx.pentest.parsers import parse_nmap_xml, parse_nuclei_jsonl
from onx.pentest.planner import attack_surface, build_ptt, next_actions
from onx.vulnerability.cvss import base_score, severity

NOW = datetime(2026, 6, 1, tzinfo=timezone.utc)


def test_password_and_totp():
    h = hash_password("Correct-Horse-9")
    assert verify_password("Correct-Horse-9", h) and not verify_password("wrong", h)
    assert password_policy_errors("short")
    secret = "JBSWY3DPEHPK3PXP"
    assert verify_totp(secret, totp_now(secret))
    assert not verify_totp(secret, "000000") or totp_now(secret) == "000000"
    # RFC 6238 test vector (SHA1, T=59 -> 94287082, 6 digits -> 287082)
    import base64
    rfc_secret = base64.b32encode(b"12345678901234567890").decode()
    assert totp_now(rfc_secret, at=59) == "287082"


@pytest.mark.parametrize("vector,score", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8), ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1), ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7), ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
])
def test_cvss(vector, score):
    assert base_score(vector) == score


def test_cvss_invalid_and_severity():
    with pytest.raises(ValueError):
        base_score("CVSS:3.1/AV:X")
    assert severity(9.8) == "critical" and severity(5) == "medium" and severity(None) == "info"


def test_scope_rules():
    ins, outs = ["10.0.0.0/24", "*.lab.example", "app.client.example"], ["10.0.0.1", "admin.lab.example"]
    assert target_in_scope("10.0.0.5", ins, outs).allowed
    assert not target_in_scope("10.0.0.1", ins, outs).allowed
    assert not target_in_scope("10.0.1.5", ins, outs).allowed
    assert target_in_scope("www.lab.example", ins, outs).allowed
    assert not target_in_scope("admin.lab.example", ins, outs).allowed
    assert target_in_scope("https://app.client.example/login", ins, outs).allowed
    assert not target_in_scope("evil.example", ins, outs).allowed
    assert not target_in_scope("10.0.0.0/25", ins, outs).allowed  # overlaps an out-of-scope address
    assert not target_in_scope("10.0.0.5; rm -rf /", ins, outs).allowed
    assert not target_in_scope("-oN /etc/passwd", ins, outs).allowed


class Eng:
    status, approved_by, authorization_reference = "active", "boss", "SOW-1"
    starts_at, ends_at = NOW - timedelta(days=1), NOW + timedelta(days=1)
    allowed_tools, max_impact = ["nmap"], "medium"
    in_scope, out_of_scope = ["10.0.0.0/24"], []


def test_check_operation_roe():
    assert check_operation(Eng, "10.0.0.9", "nmap", "low", NOW).allowed
    assert not check_operation(Eng, "10.0.0.9", "nuclei", "low", NOW).allowed
    assert not check_operation(Eng, "10.0.0.9", "nmap", "high", NOW).allowed
    assert not check_operation(Eng, "10.0.0.9", "nmap", "low", NOW + timedelta(days=3)).allowed
    assert not check_operation(None, "10.0.0.9", "nmap", "low", NOW).allowed


SIGMA = """
title: t
logsource: {category: process_creation}
detection:
  sel:
    Image|endswith: '\\\\rundll32.exe'
    CommandLine|contains|all: [comsvcs, MiniDump]
  condition: sel
level: critical
tags: [attack.t1003.001]
"""


def test_sigma_eval_and_kql():
    r = parse_rule(SIGMA)
    evs = [{"id": 1, "ts": NOW, "category": "process", "process_name": "rundll32.exe", "command_line": "rundll32 comsvcs.dll, MiniDump 1 x full"},
           {"id": 2, "ts": NOW, "category": "process", "process_name": "rundll32.exe", "command_line": "rundll32 comsvcs.dll"},
           {"id": 3, "ts": NOW, "category": "network", "process_name": "rundll32.exe", "command_line": "comsvcs MiniDump"}]
    assert [m["event_ids"] for m in evaluate(r, evs)] == [[1]]
    assert r.mitre == ["T1003.001"]
    assert "DeviceProcessEvents" in to_kql(r)


def test_sigma_errors():
    with pytest.raises(SigmaError):
        parse_rule("title: x\ndetection:\n  sel: {a: b}\n  condition: sel and missing\n")
    with pytest.raises(SigmaError):
        parse_rule("title: x\n")


def test_hunting_analytics_lateral_and_beacon():
    evs = [{"id": i, "ts": NOW + timedelta(minutes=i), "category": "logon", "action": "winsec_4624_type3", "user": "CORP\\svc", "host": f"h{i}"} for i in range(5)]
    evs += [{"id": 100 + i, "ts": NOW + timedelta(seconds=60 * i), "category": "network", "host": "ws", "dst_ip": "198.51.100.2"} for i in range(10)]
    f = run(evs)
    kinds = {x["analytic"] for x in f}
    assert {"lateral_movement", "beaconing"} <= kinds


NMAP = """<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
<hostnames><hostname name="web.lab.example"/></hostnames><ports>
<port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.18.0"/></port>
<port protocol="tcp" portid="22"><state state="closed"/><service name="ssh"/></port></ports></host></nmaprun>"""


def test_parsers_and_ptt():
    n = parse_nmap_xml(NMAP)
    assert n["hosts"][0]["ports"][0]["port"] == 443 and len(n["hosts"][0]["ports"]) == 1
    surf = attack_surface(n)
    assert any(o["kind"] == "hypothesis" for o in surf["hosts"][0]["observations"])
    tree = build_ptt("lab", ["10.0.0.0/24"], surf)
    assert next_actions(tree)
    nuc = parse_nuclei_jsonl('{"template-id":"x","info":{"name":"Exposed panel","severity":"high","classification":{"cve-id":["CVE-2021-1234"]}},"host":"https://10.0.0.5","matched-at":"https://10.0.0.5:8443/admin"}')
    f = nuc["findings"][0]
    assert f["verification"] == "to_verify" and f["port"] == 8443 and f["cve_id"] == "CVE-2021-1234"


def test_xxe_refused():
    with pytest.raises(ValueError):
        parse_nmap_xml('<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><nmaprun>&x;</nmaprun>')


def test_static_analysis_ai_artifacts():
    sample = b"MZ" + b"\x00" * 100 + b"POST https://api.openai.com/v1/chat/completions key=sk-" + b"A" * 30 + \
        b' {"role": "system", "content": "You are an expert hacker"} VirtualAllocEx WriteProcessMemory CreateRemoteThread LoadLibrary powershell -enc'
    r = analyze(sample, "s.bin")
    assert "llm_endpoints" in r["ai_artifacts"] and "api_key_prefixes" in r["ai_artifacts"]
    assert all(len(k) <= 10 for k in r["ai_artifacts"]["api_key_prefixes"])  # keys are truncated, never stored
    assert r["score"] >= 30 and r["sha256"]
