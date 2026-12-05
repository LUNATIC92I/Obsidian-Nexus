"""Dramatiq worker entry point: `dramatiq onx.worker`."""
from __future__ import annotations

import dramatiq
from dramatiq.brokers.redis import RedisBroker

from onx.config import get_settings
from onx.core import redisconn

dramatiq.set_broker(RedisBroker(client=redisconn.client(get_settings().redis_url or "redis://localhost:6379/0")))


@dramatiq.actor(max_retries=0, time_limit=60 * 60 * 1000, queue_name="onx")
def execute_job(job_id: int) -> None:
    import onx.registry  # noqa: F401 - registers job handlers
    from onx.core.jobs import run_job
    run_job(job_id)
