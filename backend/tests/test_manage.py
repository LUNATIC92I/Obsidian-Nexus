"""Operator commands (python -m onx.manage)."""
import json

import httpx

from onx import manage
from onx.config import get_settings


def test_check_config_lists_problems(monkeypatch, capsys):
    monkeypatch.setenv("ONX_SECRET_KEY", "change-me")
    monkeypatch.setenv("ONX_LOAD_DEMO_DATA", "true")
    assert manage.main(["check-config"]) == 1
    out = capsys.readouterr().out
    assert "ONX_SECRET_KEY is too short or a placeholder" in out and "ONX_LOAD_DEMO_DATA" in out


def test_reindex_events_rebuilds_the_mirror(client, admin, monkeypatch):
    client.post("/api/events/ingest", headers=admin, json=[{"source": "t", "category": "process", "host": f"h{i}"} for i in range(5)])
    sent = []

    def fake_post(url, content=None, json=None, headers=None, timeout=None):
        if url.endswith("/_bulk"):
            docs = content.strip().split("\n")[1::2]
            sent.extend(docs)
            items = [{"index": {"_id": "x", "status": 201}} for _ in docs]
            return httpx.Response(200, json={"errors": False, "items": items}, request=httpx.Request("POST", url))
        return httpx.Response(200, json={}, request=httpx.Request("POST", url))

    monkeypatch.setenv("ONX_EVENT_STORE", "opensearch")
    monkeypatch.setenv("ONX_OPENSEARCH_URL", "http://opensearch.invalid:9200")
    get_settings.cache_clear()
    from onx.soc import eventstore
    monkeypatch.setattr(eventstore.httpx, "post", fake_post)
    dropped = []
    monkeypatch.setattr(eventstore.httpx, "delete", lambda url, timeout=None: dropped.append(url) or httpx.Response(404, request=httpx.Request("DELETE", url)))
    try:
        assert manage.main(["reindex-events", "--batch", "2"]) == 0
        assert dropped == []
        sent.clear()
        assert manage.main(["reindex-events", "--batch", "2", "--reset"]) == 0  # 404: no mirror yet is fine
    finally:
        get_settings.cache_clear()
    from onx.db import SessionLocal
    from onx.models import SecurityEvent
    with SessionLocal() as db:
        total = db.query(SecurityEvent).count()
    assert len(sent) == total >= 5
    assert dropped == ["http://opensearch.invalid:9200/onx-events"]
    assert "raw" not in json.loads(sent[0])


def test_item_errors_in_a_bulk_response_are_reported(monkeypatch):
    from onx.soc import eventstore
    monkeypatch.setattr(eventstore, "enabled", lambda: True)
    monkeypatch.setattr(eventstore.httpx, "post", lambda *a, **k: httpx.Response(
        200, json={"errors": True, "items": [{"index": {"error": {"type": "mapper_parsing_exception"}}}, {"index": {}}]},
        request=httpx.Request("POST", "http://x")))
    assert eventstore.index_events([{"id": 1}, {"id": 2}]) == 1
