"""Detection engineering agent: ARTEX rule proposals."""
import json

from onx.agents import engine
from onx.demo.lab import LAB_EVENTS
from onx.detection import artex
from onx.detection.engine import test_rule as run_rule
from onx.detection.engine import validate
from onx.llm.providers import Completion


def test_profile_rules_are_valid_and_pass_their_samples():
    props = artex.proposals()
    assert len({p.sigma_id for p in props}) == len(props)
    lab = [{k: v for k, v in e.items() if k not in ("labels", "expect")} for e in LAB_EVENTS]
    for p in props:
        v = validate(p.sigma)
        assert v["valid"], (p.sigma_id, v)
        assert set(v["mitre"]) == set(p.techniques), p.sigma_id
        assert all(t in artex.ALL_TECHNIQUES for t in p.techniques), p.sigma_id
        assert p.positives and p.negatives and p.basis in {"report", "attack"}
        res = artex.check_samples(p.sigma, p.positives, p.negatives)
        assert res["passed"], (p.sigma_id, res)
        assert run_rule(p.sigma, lab)["matched_event_ids"] == [], p.sigma_id


def test_check_samples_reports_misses_and_false_hits():
    p = artex.by_id("onx-artex-006")
    assert not artex.check_samples(p.sigma, p.negatives, p.positives)["passed"]
    assert not artex.check_samples("title: x\ndetection: {condition: nope | count(", p.positives, [])["passed"]


def _run(client, headers, params):
    r = client.post("/api/agents/detection_engineer/run", headers=headers,
                    json={"action": "propose_artex", "params": params, "background": False})
    assert r.status_code == 200, r.text
    return r.json()


def test_agent_proposes_drafts_that_need_human_promotion(client, admin, make_user):
    viewer = make_user("artex_viewer", "viewer")
    assert client.post("/api/agents/detection_engineer/run", headers=viewer, json={"action": "propose_artex"}).status_code == 403

    analyst = make_user("artex_analyst", "analyst")
    run = _run(client, analyst, {"days": 30})
    assert run["status"] == "succeeded", run
    out = run["output"]
    assert out["saved_as"] == "draft" and len(out["proposed"]) == len(artex.proposals()) and not out["rejected"]
    assert out["model"] == {"requested": True, "available": False, "note": "no model provider configured; profile rules only"}
    assert out["gaps"] and out["source"]["url"].startswith("https://")
    assert len(out["coverage"]["with_proposals"]) > len(out["coverage"]["before"])

    rules = {r["id"]: r for r in client.get("/api/detection/rules", headers=analyst).json()}
    ids = [p["rule_id"] for p in out["proposed"]]
    for rid in ids:
        r = rules[rid]
        assert r["status"] == "draft" and "proposed-by-agent" in r["tags"] and "artex" in r["tags"]
        assert r["author"].startswith("agent:detection_engineer(") and not r["last_test"]

    # a second run proposes nothing new
    again = _run(client, analyst, {"days": 30})["output"]
    assert not again["proposed"] and len(again["skipped"]) == len(ids)

    # the lab test uses the rule's labelled samples; promotion still needs detection:approve
    rid = ids[0]
    t = client.post(f"/api/detection/rules/{rid}/test", headers=analyst, json={}).json()
    assert t["passed"], t
    rule = client.get(f"/api/detection/rules/{rid}", headers=analyst).json()
    body = {"content": rule["content"], "status": "production", "description": rule["description"]}
    assert client.put(f"/api/detection/rules/{rid}", headers=analyst, json=body).status_code == 403
    assert client.put(f"/api/detection/rules/{rid}", headers=admin, json=body).status_code == 200


class FakeModel:
    def __init__(self, text):
        self.text = text

    def available(self):
        return True

    def complete(self, system, prompt, max_tokens=800):
        assert "ARTEX" in prompt and "never invent indicators" in prompt
        return Completion(self.text, 900, "fake", "fake-model")


GOOD = """title: Python spawning an interactive shell
id: llm-0001
logsource: {category: process_creation}
detection:
  sel:
    Image: python3
    CommandLine|contains: 'pty.spawn'
  condition: sel
level: medium
tags: [attack.t1059]
"""
OFF_PROFILE = GOOD.replace("llm-0001", "llm-0002").replace("attack.t1059", "attack.t1486").replace("Python spawning", "Ransom")
LAB_HIT = GOOD.replace("llm-0001", "llm-0004").replace("Image: python3", "Image: certutil.exe").replace("'pty.spawn'", "'urlcache'")
NOISY = GOOD.replace("llm-0001", "llm-0003").replace("CommandLine|contains: 'pty.spawn'", "CommandLine|contains: 'zzz'")


def test_model_rules_are_kept_only_when_they_pass(client, make_user, monkeypatch):
    pos = [{"id": "p1", "ts": "2026-11-20T03:00:00Z", "category": "process", "process_name": "python3",
            "command_line": "python3 -c 'import pty; pty.spawn(\"/bin/bash\")'"}]
    neg = [{"id": "n1", "ts": "2026-11-20T03:00:00Z", "category": "process", "process_name": "python3", "command_line": "python3 manage.py migrate"}]
    items = [{"sigma": GOOD, "rationale": "ARTEX workers upgrade shells", "positives": pos, "negatives": neg},
             {"sigma": OFF_PROFILE, "rationale": "x", "positives": pos, "negatives": neg},
             {"sigma": NOISY, "rationale": "misses its own positive", "positives": pos, "negatives": neg},
             {"sigma": LAB_HIT, "rationale": "fires on a benign lab event", "positives": [{**pos[0], "id": "p2", "process_name": "certutil.exe",
                                                                                          "command_line": "certutil -urlcache -f http://x/a"}],
              "negatives": neg}]
    monkeypatch.setattr(engine, "get_provider", lambda: FakeModel("Here you go:\n" + json.dumps(items)))
    analyst = make_user("artex_analyst2", "analyst")
    out = _run(client, analyst, {"days": 1, "max_llm_rules": 4})["output"]
    model = out["model"]
    assert [k["title"] for k in model["kept"]] == ["Python spawning an interactive shell"]
    assert len(model["dropped"]) == 3
    assert model["dropped"][2]["sample_test"]["lab_false_positives"]
    rule = client.get(f"/api/detection/rules/{model['kept'][0]['rule_id']}", headers=analyst).json()
    assert rule["status"] == "draft" and "model-generated" in rule["tags"]
    assert rule["description"].startswith("Model-generated proposal")


def test_save_false_writes_nothing(client, make_user):
    analyst = make_user("artex_analyst3", "analyst")
    before = len(client.get("/api/detection/rules", headers=analyst).json())
    out = _run(client, analyst, {"save": False, "use_llm": False})["output"]
    assert out["saved_as"] == "not saved"
    assert len(client.get("/api/detection/rules", headers=analyst).json()) == before


def test_agent_output_with_dates_is_stored(client, admin, monkeypatch):
    # hunting findings carry datetimes; storing the run output must not fail on them
    from datetime import UTC, datetime
    monkeypatch.setitem(engine.AGENTS["threat_hunter"].actions, "dated", lambda ctx, p: {"first_seen": datetime(2026, 11, 20, tzinfo=UTC)})
    r = client.post("/api/agents/threat_hunter/run", headers=admin, json={"action": "dated", "background": False}).json()
    assert r["status"] == "succeeded", r
    assert r["output"]["first_seen"].startswith("2026-11-20")
