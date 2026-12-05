"""Asynchronous job queue.

Jobs are always persisted in `task_jobs`. Execution backend:
* `inline`   : background thread pool inside the API process (development, tests).
* `dramatiq` : Redis broker, executed by `onx-worker` (see onx/worker.py).
Handlers are registered with @job_handler("kind").
A job runs in the tenant that queued it: handlers receive it as payload["_tenant"] and open their session with
onx.core.tenancy.session_for().
"""
from __future__ import annotations

import logging
import traceback
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

from onx.config import get_settings
from onx.core.events import hub
from onx.db import SessionLocal
from onx.models import TaskJob, utcnow

log = logging.getLogger("onx.jobs")
HANDLERS: dict[str, Callable[[dict], dict]] = {}
_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="onx-job")
_sync_mode = False  # tests can force synchronous execution


def set_sync_mode(value: bool) -> None:
    global _sync_mode
    _sync_mode = value


def job_handler(kind: str):
    def deco(fn: Callable[[dict], dict]):
        HANDLERS[kind] = fn
        return fn
    return deco


def enqueue(kind: str, payload: dict, requested_by: str = "system", priority: int = 5, *, tenant_id: int) -> int:
    if kind not in HANDLERS:
        raise ValueError(f"unknown job kind {kind}")
    db = SessionLocal()
    try:
        job = TaskJob(kind=kind, payload=payload, requested_by=requested_by, priority=priority, tenant_id=tenant_id)
        db.add(job)
        db.commit()
        job_id = job.id
    finally:
        db.close()
    hub.publish("jobs", {"id": job_id, "kind": kind, "status": "queued"}, tenant=tenant_id)
    if _sync_mode:
        run_job(job_id)
    elif get_settings().queue_backend == "dramatiq":
        from onx.worker import execute_job  # lazy: requires redis
        execute_job.send_with_options(args=(job_id,), priority=priority)
    else:
        _pool.submit(run_job, job_id)
    return job_id


def run_job(job_id: int) -> None:
    db = SessionLocal()
    try:
        job = db.get(TaskJob, job_id)
        if job is None or job.status in {"cancelled", "succeeded"}:
            return
        job.status, job.started_at, job.attempts = "running", utcnow(), job.attempts + 1
        db.commit()
        hub.publish("jobs", {"id": job_id, "kind": job.kind, "status": "running"}, tenant=job.tenant_id)
        try:
            result = HANDLERS[job.kind]({**job.payload, "_tenant": job.tenant_id}) or {}
            job.status, job.result = "succeeded", result
        except Exception as exc:
            log.exception("job %s failed", job_id)
            job.status, job.error = "failed", f"{exc}\n{traceback.format_exc(limit=5)}"
        job.finished_at = utcnow()
        db.commit()
        hub.publish("jobs", {"id": job_id, "kind": job.kind, "status": job.status}, tenant=job.tenant_id)
    finally:
        db.close()
