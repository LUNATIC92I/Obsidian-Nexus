"""Optional OpenSearch mirror for full-text search and large-scale analytics on events."""
from __future__ import annotations

import json
import logging

import httpx

from onx.config import get_settings

log = logging.getLogger("onx.eventstore")
INDEX = "onx-events"


def enabled() -> bool:
    s = get_settings()
    return s.event_store == "opensearch" and bool(s.opensearch_url)


def index_events(events: list[dict]) -> None:
    if not enabled() or not events:
        return
    lines = []
    for e in events:
        lines.append(json.dumps({"index": {"_index": INDEX, "_id": str(e["id"])}}))
        lines.append(json.dumps({k: v for k, v in e.items() if k != "raw"}, default=str))
    try:
        httpx.post(f"{get_settings().opensearch_url}/_bulk", content="\n".join(lines) + "\n",
                   headers={"Content-Type": "application/x-ndjson"}, timeout=10).raise_for_status()
    except httpx.HTTPError as exc:  # SQL remains the system of record
        log.warning("OpenSearch indexing failed: %s", exc)


def search(query: str, size: int = 200) -> list[int]:
    body = {"size": size, "query": {"simple_query_string": {"query": query}}, "_source": False}
    r = httpx.post(f"{get_settings().opensearch_url}/{INDEX}/_search", json=body, timeout=10)
    r.raise_for_status()
    return [int(h["_id"]) for h in r.json()["hits"]["hits"]]
