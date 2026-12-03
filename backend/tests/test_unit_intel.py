import json

import pytest

from onx.intelligence import formats, ioc
from onx.intelligence.kql import iocs_to_kql


@pytest.mark.parametrize("value,expected", [
    ("8.8.8.8", "ipv4"), ("2001:db8::1", "ipv6"), ("10.0.0.0/8", "cidr"), ("evil.example", "domain"),
    ("hxxps://bad[.]example/x", "url"), ("44d88612fea8a8f36de82e1278abb02f", "md5"),
    ("3395856ce81f2b7382dee72602f798b642f14140", "sha1"), ("a" * 64, "sha256"), ("x@phish.example", "email"),
    ("payload.exe", None), ("not an ioc", None),
])
def test_detect_type(value, expected):
    assert ioc.detect_type(value) == expected


def test_extract_defanged_and_dedup():
    text = "C2 hxxp://c2[.]example/gate.php and 203.0.113.5, hash 44D88612FEA8A8F36DE82E1278ABB02F; dropper.exe; c2.example"
    got = {(i["type"], i["value"]) for i in ioc.extract(text)}
    assert ("url", "http://c2.example/gate.php") in got
    assert ("ipv4", "203.0.113.5") in got
    assert ("md5", "44d88612fea8a8f36de82e1278abb02f") in got
    assert ("domain", "c2.example") in got
    assert not any(v == "dropper.exe" for _, v in got)


def test_dga_heuristic_and_score_explainable():
    a = ioc.analyze_domain("x7qz9kd2mfh1q8.xyz")
    b = ioc.analyze_domain("microsoft.com")
    assert a["dga_likelihood"] > b["dga_likelihood"]
    assert a["suspicious_tld"]
    s_private = ioc.risk_score("ipv4", "10.1.1.1", 80, ["a"], {})
    s_public = ioc.risk_score("ipv4", "8.8.4.4", 80, ["a"], {})
    assert s_private < s_public


def test_stix_roundtrip():
    bundle = {"type": "bundle", "objects": [
        {"type": "indicator", "id": "indicator--1", "pattern": "[ipv4-addr:value = '198.51.100.7'] OR [domain-name:value = 'bad.example']",
         "pattern_type": "stix", "confidence": 80, "valid_until": "2030-01-01T00:00:00Z"},
        {"type": "indicator", "id": "indicator--2", "pattern": "[file:hashes.'SHA-256' = '" + "b" * 64 + "']"},
        {"type": "malware", "id": "malware--1", "name": "DemoRAT"},
        {"type": "relationship", "relationship_type": "indicates", "source_ref": "indicator--1", "target_ref": "malware--1"},
    ]}
    items = formats.import_stix(json.dumps(bundle))
    vals = {(i["type"], i["value"]) for i in items}
    assert vals == {("ipv4", "198.51.100.7"), ("domain", "bad.example"), ("sha256", "b" * 64)}
    assert next(i for i in items if i["value"] == "bad.example")["malware_family"] == "DemoRAT"


def test_misp_import_composite_types():
    ev = {"Event": {"info": "Demo campaign", "Tag": [{"name": 'misp-galaxy:threat-actor="DEMO"'}],
                    "Attribute": [{"type": "domain|ip", "value": "bad.example|192.0.2.9", "to_ids": True},
                                  {"type": "filename|sha256", "value": "x.exe|" + "c" * 64}]}}
    items = formats.import_misp(ev)
    assert {i["value"] for i in items} == {"bad.example", "192.0.2.9", "c" * 64}
    assert items[0]["threat_actor"] == "DEMO"


def test_kql_escaping_and_tables():
    q = iocs_to_kql([{"type": "domain", "value": 'a"b.example'}, {"type": "sha256", "value": "d" * 64}, {"type": "ipv4", "value": "192.0.2.1"}])
    assert "DeviceNetworkEvents" in q["network_ip"]
    assert '\\"' in q["network_domain_url"]
    assert "SHA256" in q["file_sha256"]
    s = iocs_to_kql([{"type": "domain", "value": "bad.example"}], platform="sentinel")
    assert "DnsEvents" in s["dns"]
