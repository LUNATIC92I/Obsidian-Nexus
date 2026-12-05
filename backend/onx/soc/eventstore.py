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


def index_events(events: list[dict], raise_errors: bool = False) -> int:
    """Bulk-indexes events; returns how many OpenSearch accepted. SQL remains the system of record: a failure is logged
    (events stay queryable by field, not by full-text search) and `python -m onx.manage reindex-events` repairs it."""
    if not enabled() or not events:
        return 0
    lines = []
    for e in events:
        lines.append(json.dumps({"index": {"_index": INDEX, "_id": str(e["id"])}}))
        lines.append(json.dumps({k: v for k, v in e.items() if k != "raw"}, default=str))
    try:
        r = httpx.post(f"{get_settings().opensearch_url}/_bulk", content="\n".join(lines) + "\n",
                       headers={"Content-Type": "application/x-ndjson"}, timeout=30)
        r.raise_for_status()
        body = r.json()
    except (httpx.HTTPError, ValueError) as exc:
        log.warning("OpenSearch indexing failed for %s events: %s", len(events), exc)
        if raise_errors:
            raise
        return 0
    failed = [i for i in body.get("items", []) if (i.get("index") or {}).get("error")]  # HTTP 200 can carry item errors
    if failed:
        log.warning("OpenSearch refused %s of %s events, first error: %s", len(failed), len(events), failed[0]["index"]["error"])
        if raise_errors:
            raise RuntimeError(f"OpenSearch refused {len(failed)} events")
    return len(events) - len(failed)


def drop_index() -> None:
    """Removes the whole mirror (before a full rebuild, after the database was restored to an earlier point)."""
    r = httpx.delete(f"{get_settings().opensearch_url}/{INDEX}", timeout=30)
    if r.status_code != 404:
        r.raise_for_status()


def _tenant_filter(tenant: int) -> dict:
    """Documents of one tenant. Events mirrored before tenants existed carry no tenant_id: they are the platform's."""
    term = {"term": {"tenant_id": tenant}}
    if tenant != 1:
        return term
    return {"bool": {"should": [term, {"bool": {"must_not": {"exists": {"field": "tenant_id"}}}}], "minimum_should_match": 1}}


def delete_before(cutoff_iso: str, tenant: int) -> None:
    """Retention: removes the tenant's mirrored events older than the cutoff, as the SQL purge does."""
    if not enabled():
        return
    query = {"bool": {"filter": [{"range": {"ts": {"lt": cutoff_iso}}}, _tenant_filter(tenant)]}}
    try:
        httpx.post(f"{get_settings().opensearch_url}/{INDEX}/_delete_by_query?conflicts=proceed&wait_for_completion=false",
                   json={"query": query}, timeout=30).raise_for_status()
    except httpx.HTTPError as exc:
        if getattr(getattr(exc, "response", None), "status_code", None) != 404:  # no index yet
            log.warning("OpenSearch retention purge failed: %s", exc)


def search(query: str, tenant: int, size: int = 200) -> list[int]:
    """Ids of the tenant's events matching a full-text query (the SQL query applies the tenant filter again)."""
    body = {"size": size, "_source": False,
            "query": {"bool": {"must": {"simple_query_string": {"query": query}}, "filter": _tenant_filter(tenant)}}}
    r = httpx.post(f"{get_settings().opensearch_url}/{INDEX}/_search", json=body, timeout=10)
    r.raise_for_status()
    return [int(h["_id"]) for h in r.json()["hits"]["hits"]]
