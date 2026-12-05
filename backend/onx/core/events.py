"""Pub/sub hub that feeds WebSocket clients.

Without Redis, events are fanned out in process. With ONX_REDIS_URL, every process (API replicas, Dramatiq
workers) publishes to one Redis channel and each API process relays that channel to its own WebSocket clients,
so events produced by workers reach the console.

Each subscriber only receives topics its permissions allow (TOPIC_PERMISSIONS), and only messages of its own tenant;
unknown topics are not sent.
"""
from __future__ import annotations

import asyncio
import json
import logging
import threading
from datetime import UTC, datetime
from typing import Any

from onx.config import get_settings

log = logging.getLogger("onx.events")
CHANNEL = "onx:events"

# topic -> permission required to receive it (None: any authenticated user)
TOPIC_PERMISSIONS: dict[str, str | None] = {
    "system": None,
    "events": "soc:read", "alerts": "soc:read", "notifications": "soc:read",
    "intel": "intel:read", "vulns": "vulns:read",
    "agents": "agents:read", "missions": "missions:read", "workflows": "automation:read",
    "tools": "tools:read", "jobs": "overview:read", "approvals": "approvals:read",
}


def topic_allowed(topic: str, permissions: set[str]) -> bool:
    from onx.core.rbac import has_permission
    if topic not in TOPIC_PERMISSIONS:
        return False
    need = TOPIC_PERMISSIONS[topic]
    return need is None or has_permission(permissions, need)


class EventHub:
    def __init__(self) -> None:
        self._subscribers: dict[asyncio.Queue, tuple[set[str], int]] = {}
        self._loop: asyncio.AbstractEventLoop | None = None
        self._redis = None
        self._redis_checked = False
        self._listener: threading.Thread | None = None
        self._stop = threading.Event()

    # ---------------------------------------------------------------- subscribers (API process)
    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    def subscribe(self, permissions: set[str] | None = None, tenant: int = 1) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=500)
        self._subscribers[q] = (set(permissions or ()), int(tenant))
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        self._subscribers.pop(q, None)

    # ---------------------------------------------------------------- publishing (any process)
    def _client(self):
        if not self._redis_checked:
            self._redis_checked = True
            url = get_settings().redis_url
            if url:
                from onx.core import redisconn
                self._redis = redisconn.client(url, socket_timeout=2, socket_connect_timeout=2)
        return self._redis

    def publish(self, topic: str, data: Any, tenant: int | None = None) -> None:
        """Thread safe publish usable from sync code, in the API or in a worker. Delivered to subscribers of `tenant`
        only (the platform tenant when not given)."""
        tenant = int(tenant or 1)
        msg = json.dumps({"topic": topic, "tenant": tenant, "ts": datetime.now(UTC).isoformat(), "data": data}, default=str)
        r = self._client()
        if r is not None:
            try:
                r.publish(CHANNEL, msg)
                return
            except Exception as exc:
                log.warning("event publish to Redis failed (%s); delivering locally only", exc)
        self._deliver(topic, tenant, msg)

    def _deliver(self, topic: str, tenant: int, msg: str) -> None:
        loop = self._loop
        if loop is None or loop.is_closed():
            return
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            self._fanout(topic, tenant, msg)
        else:
            loop.call_soon_threadsafe(self._fanout, topic, tenant, msg)

    def _fanout(self, topic: str, tenant: int, msg: str) -> None:
        for q, (perms, sub_tenant) in list(self._subscribers.items()):
            if sub_tenant != tenant or not topic_allowed(topic, perms):
                continue
            try:
                q.put_nowait(msg)
            except asyncio.QueueFull:
                log.warning("dropping websocket message for slow subscriber")

    # ---------------------------------------------------------------- Redis relay (API process)
    def start_relay(self) -> None:
        """Relay the Redis channel to local subscribers. No-op without Redis."""
        if self._client() is None or self._listener is not None:
            return
        self._stop.clear()
        self._listener = threading.Thread(target=self._relay, daemon=True, name="onx-events-relay")
        self._listener.start()

    def stop_relay(self) -> None:
        self._stop.set()

    def _relay(self) -> None:
        from onx.core import redisconn
        backoff = 1.0
        while not self._stop.is_set():
            try:
                client = redisconn.client(get_settings().redis_url, socket_connect_timeout=5)
                ps = client.pubsub(ignore_subscribe_messages=True)
                ps.subscribe(CHANNEL)
                backoff = 1.0
                while not self._stop.is_set():
                    m = ps.get_message(timeout=1.0)
                    if not m or m.get("type") != "message":
                        continue
                    raw = m["data"].decode() if isinstance(m["data"], bytes) else str(m["data"])
                    try:
                        parsed = json.loads(raw)
                        topic, tenant = parsed.get("topic", ""), int(parsed["tenant"])
                    except (ValueError, KeyError, TypeError):
                        continue  # no tenant: deliver to nobody
                    self._deliver(topic, tenant, raw)
                ps.close()
            except Exception as exc:
                log.warning("event relay disconnected (%s); retrying in %.0fs", exc, backoff)
                self._stop.wait(backoff)
                backoff = min(backoff * 2, 30.0)


hub = EventHub()
