"""Operational telemetry: one JSON log line per request, request ids, and Prometheus metrics.

Metrics are kept in this process (the API runs one process per container) and exposed in the Prometheus text format
on /api/metrics, which needs ONX_METRICS_TOKEN as a bearer token. Business gauges (queue depth, open alerts, ...) are
read from the database at scrape time, so they are the same whichever API replica is scraped.
"""
from __future__ import annotations

import json
import logging
import re
import threading
import time
import uuid
from collections import defaultdict
from datetime import UTC

from sqlalchemy import func, select

BUCKETS = (0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)
_REQUEST_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


class JsonFormatter(logging.Formatter):
    """One JSON object per line: what log collectors (Loki, OpenSearch, Cloud Logging) parse without rules."""

    def format(self, record: logging.LogRecord) -> str:
        out = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created)) + f".{int(record.msecs):03d}Z",
               "level": record.levelname.lower(), "logger": record.name, "msg": record.getMessage(),
               **getattr(record, "fields", {})}
        if record.exc_info:
            out["exc"] = self.formatException(record.exc_info)
        return json.dumps(out, default=str)


class TextFormatter(logging.Formatter):
    def __init__(self) -> None:
        super().__init__("%(asctime)s %(levelname)s %(name)s %(message)s")

    def format(self, record: logging.LogRecord) -> str:
        fields = getattr(record, "fields", None)
        line = super().format(record)
        return line + "".join(f" {k}={v}" for k, v in fields.items()) if fields else line


def configure_logging(fmt: str, level: str = "INFO") -> None:
    root = logging.getLogger()
    root.handlers.clear()
    h = logging.StreamHandler()
    h.setFormatter(JsonFormatter() if fmt == "json" else TextFormatter())
    root.addHandler(h)
    root.setLevel(level.upper())
    # uvicorn's own access log would duplicate the request lines written here
    logging.getLogger("uvicorn.access").disabled = True
    for name in ("uvicorn", "uvicorn.error"):
        logging.getLogger(name).handlers.clear()
        logging.getLogger(name).propagate = True


def request_id(incoming: str | None) -> str:
    """Keeps a well-formed id set by the reverse proxy, so one request can be followed across logs."""
    return incoming if incoming and _REQUEST_ID.match(incoming) else uuid.uuid4().hex


class Metrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.requests: dict[tuple[str, str, str], int] = defaultdict(int)
        self.hist: dict[tuple[str, str], list] = {}
        self.ws_clients = 0
        self.rejected_total = 0
        self.started = time.time()

    def observe(self, method: str, route: str, status: int, seconds: float) -> None:
        key = (method, route)
        with self._lock:
            self.requests[(method, route, str(status))] += 1
            h = self.hist.get(key)
            if h is None:
                h = self.hist[key] = [[0] * len(BUCKETS), 0, 0.0]  # bucket counts, count, sum
            for i, b in enumerate(BUCKETS):
                if seconds <= b:
                    h[0][i] += 1
            h[1] += 1
            h[2] += seconds

    def rejected(self) -> None:
        with self._lock:
            self.rejected_total += 1

    def ws(self, delta: int) -> None:
        with self._lock:
            self.ws_clients += delta

    def render(self, db=None) -> str:
        lines: list[str] = []

        def esc(v: str) -> str:
            return v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")

        with self._lock:
            lines += ["# HELP onx_http_requests_total HTTP requests by route template and status.",
                      "# TYPE onx_http_requests_total counter"]
            for (m, r, s), n in sorted(self.requests.items()):
                lines.append(f'onx_http_requests_total{{method="{m}",route="{esc(r)}",status="{s}"}} {n}')
            lines += ["# HELP onx_http_request_duration_seconds Request duration by route template.",
                      "# TYPE onx_http_request_duration_seconds histogram"]
            for (m, r), (buckets, count, total) in sorted(self.hist.items()):
                lab = f'method="{m}",route="{esc(r)}"'
                for b, c in zip(BUCKETS, buckets, strict=True):
                    lines.append(f'onx_http_request_duration_seconds_bucket{{{lab},le="{b}"}} {c}')
                lines.append(f'onx_http_request_duration_seconds_bucket{{{lab},le="+Inf"}} {count}')
                lines.append(f"onx_http_request_duration_seconds_count{{{lab}}} {count}")
                lines.append(f"onx_http_request_duration_seconds_sum{{{lab}}} {total:.6f}")
            lines += ["# HELP onx_websocket_clients Live event stream connections to this process.",
                      "# TYPE onx_websocket_clients gauge", f"onx_websocket_clients {self.ws_clients}",
                      "# HELP onx_requests_rejected_total Requests refused with 503 after waiting for admission.",
                      "# TYPE onx_requests_rejected_total counter", f"onx_requests_rejected_total {self.rejected_total}",
                      "# HELP onx_process_start_time_seconds Start time of this API process.",
                      "# TYPE onx_process_start_time_seconds gauge", f"onx_process_start_time_seconds {self.started:.0f}"]
        if db is not None:
            lines += ["# HELP onx_dependency_up 1 when the service answers from this API process (database: implied by this scrape).",
                      "# TYPE onx_dependency_up gauge", 'onx_dependency_up{name="database"} 1']
            lines += [f'onx_dependency_up{{name="{k}"}} {int(v)}' for k, v in dependencies().items()]
            lines += _business(db, esc)
        return "\n".join(lines) + "\n"


def _business(db, esc) -> list[str]:
    from onx.models import Alert, Approval, Connector, Incident, Mission, TaskJob, ToolExecution
    out = []
    gauges = [
        ("onx_jobs", "Background jobs by status (queued jobs are the worker backlog).", TaskJob.status),
        ("onx_alerts", "Alerts by status.", Alert.status),
        ("onx_incidents", "Incidents by status.", Incident.status),
        ("onx_approvals", "Approval requests by status.", Approval.status),
        ("onx_tool_executions", "Sandboxed tool executions by status.", ToolExecution.status),
        ("onx_missions", "Autonomous missions by status.", Mission.status),
        ("onx_connectors", "Connectors by status.", Connector.status),
    ]
    for name, help_, col in gauges:
        out += [f"# HELP {name} {help_}", f"# TYPE {name} gauge"]
        for status, n in db.execute(select(col, func.count()).group_by(col)).all():
            out.append(f'{name}{{status="{esc(str(status))}"}} {n}')
    oldest = db.execute(select(func.min(TaskJob.created_at)).where(TaskJob.status == "queued")).scalar()
    age = 0.0
    if oldest is not None:
        from datetime import datetime
        ts = oldest if oldest.tzinfo else oldest.replace(tzinfo=UTC)
        age = max(0.0, (datetime.now(UTC) - ts).total_seconds())
    out += _security_and_backup(db)
    out += ["# HELP onx_jobs_oldest_queued_seconds Age of the oldest queued job (a stalled worker makes it grow).",
            "# TYPE onx_jobs_oldest_queued_seconds gauge", f"onx_jobs_oldest_queued_seconds {age:.0f}"]
    return out


metrics = Metrics()


def _security_and_backup(db) -> list[str]:
    from datetime import UTC, datetime, timedelta

    from onx.core.control import KILL_SWITCH_KEY, get_setting, kill_switch_engaged
    from onx.models import AuditLog, SystemSetting
    since = datetime.now(UTC) - timedelta(minutes=15)
    failed = db.execute(select(func.count()).select_from(AuditLog).where(
        AuditLog.ts >= since, AuditLog.action.like("auth.%"), AuditLog.outcome.in_(["failure", "denied"]))).scalar() or 0
    backup = get_setting(db, BACKUP_KEY, {})
    switches = db.execute(select(SystemSetting.value).where(SystemSetting.key == KILL_SWITCH_KEY)).scalars()
    tenants_stopped = sum(1 for v in switches if (v or {}).get("engaged"))
    out = ["# HELP onx_auth_failures_15m Refused sign-ins and second factors in the last 15 minutes (audit log).",
           "# TYPE onx_auth_failures_15m gauge", f"onx_auth_failures_15m {failed}",
           "# HELP onx_kill_switch_engaged 1 while the platform kill switch stops autonomous actions in every organisation.",
           "# TYPE onx_kill_switch_engaged gauge", f"onx_kill_switch_engaged {int(kill_switch_engaged(db))}",
           "# HELP onx_kill_switch_tenants Organisations whose own kill switch is engaged (the platform's included).",
           "# TYPE onx_kill_switch_tenants gauge", f"onx_kill_switch_tenants {tenants_stopped}"]
    if backup.get("ts"):
        out += ["# HELP onx_backup_last_success_timestamp_seconds End of the last complete backup (scripts/backup.sh).",
                "# TYPE onx_backup_last_success_timestamp_seconds gauge",
                f"onx_backup_last_success_timestamp_seconds {datetime.fromisoformat(backup['ts']).timestamp():.0f}",
                "# HELP onx_backup_last_size_bytes Size of the last complete backup.",
                "# TYPE onx_backup_last_size_bytes gauge", f"onx_backup_last_size_bytes {int(backup.get('bytes', 0))}"]
    return out


BACKUP_KEY = "operations.last_backup"


def dependencies() -> dict[str, bool]:
    """Each service the platform needs, checked with a short timeout (at most a few seconds per scrape)."""
    from onx.config import get_settings
    s = get_settings()
    out: dict[str, bool] = {}
    if s.redis_url:
        try:
            from onx.core import redisconn
            out["redis"] = bool(redisconn.client(s.redis_url, socket_timeout=2, socket_connect_timeout=2).ping())
        except Exception:
            out["redis"] = False
    from onx.soc import eventstore
    if eventstore.enabled():
        try:
            import httpx
            status = httpx.get(f"{s.opensearch_url}/_cluster/health", timeout=2).json().get("status")
            out["opensearch"] = status in ("green", "yellow")  # yellow: single node without replicas
        except Exception:
            out["opensearch"] = False
    try:
        from onx.core.storage import get_storage
        out["object_storage"] = bool(get_storage().healthy())
    except Exception:
        out["object_storage"] = False
    return out
