"""Request ids, access log lines, readiness and the Prometheus endpoint."""
import json
import logging

from onx.config import get_settings
from onx.core.observability import JsonFormatter


def test_request_id_is_kept_or_generated(client):
    r = client.get("/api/health", headers={"X-Request-ID": "edge-abc.123"})
    assert r.headers["x-request-id"] == "edge-abc.123"
    r = client.get("/api/health", headers={"X-Request-ID": "bad id\nwith newline"})
    assert len(r.headers["x-request-id"]) == 32


def test_access_log_line_has_route_template_and_no_query(client, admin, caplog):
    with caplog.at_level(logging.INFO, logger="onx.access"):
        client.get("/api/alerts/999999?q=secret-term", headers=admin)
    rec = [r for r in caplog.records if r.name == "onx.access"][-1]
    line = json.loads(JsonFormatter().format(rec))
    assert line["route"] == "/api/alerts/{aid}" and line["status"] == 404
    assert "secret-term" not in json.dumps(line) and line["request_id"]


def test_readiness_checks_the_database(client):
    r = client.get("/api/ready")
    assert r.status_code == 200 and r.json()["checks"]["database"] == "ok"


def test_metrics_need_the_token(client, admin, monkeypatch):
    assert client.get("/api/metrics").status_code == 404  # disabled without a token
    monkeypatch.setenv("ONX_METRICS_TOKEN", "m" * 12 + "etrics-token-0123")
    get_settings.cache_clear()
    try:
        assert client.get("/api/metrics").status_code == 401
        assert client.get("/api/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 401
        client.get("/api/alerts", headers=admin)
        body = client.get("/api/metrics", headers={"Authorization": "Bearer " + "m" * 12 + "etrics-token-0123"}).text
    finally:
        monkeypatch.delenv("ONX_METRICS_TOKEN")
        get_settings.cache_clear()
    assert 'onx_http_requests_total{method="GET",route="/api/alerts",status="200"}' in body
    assert 'onx_http_request_duration_seconds_bucket{method="GET",route="/api/alerts",le="+Inf"}' in body
    assert "# TYPE onx_jobs gauge" in body and "onx_jobs_oldest_queued_seconds" in body
