"""Connector framework. Each vendor integration is an independent adapter with an explicit implementation level:

* implemented : built against the vendor's documented API, unit-tested with recorded responses.
* partial     : core calls implemented (auth + main read endpoint); other features pending.
* ingest_only : no public pull API used; data arrives through syslog/CEF/webhook ingestion endpoints.
* planned     : extension point only; the Integrations Hub shows it as not available.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import httpx

TIMEOUT = httpx.Timeout(20.0, connect=10.0)


@dataclass
class Field:
    name: str
    label: str
    secret: bool = False
    required: bool = True
    default: str = ""
    help: str = ""


class ConnectorError(RuntimeError):
    pass


@dataclass
class Adapter:
    key: str
    name: str
    category: str  # threat_intel | siem | edr | identity | network | email | casb | soar | vuln_intel | offensive | notification
    level: str
    docs: str
    fields: list[Field] = field(default_factory=list)
    capabilities: list[str] = field(default_factory=list)  # enrich | pull_alerts | pull_indicators | query | push_case | pull_events | pull_assets | cve | notify | run_tool | run_flow
    notes: str = ""

    # config: non-secret values; secrets: decrypted secrets (never logged)
    def test(self, config: dict, secrets: dict) -> dict:
        raise ConnectorError("connection test not implemented for this adapter")

    def enrich(self, config: dict, secrets: dict, ioc_type: str, value: str) -> dict | None:
        return None

    def pull_alerts(self, config: dict, secrets: dict, since: datetime) -> list[dict]:
        return []

    def pull_indicators(self, config: dict, secrets: dict, since: datetime) -> list[dict]:
        return []

    def query(self, config: dict, secrets: dict, query: str) -> list[dict]:
        raise ConnectorError("query not supported")

    def push_case(self, config: dict, secrets: dict, case: dict) -> dict:
        raise ConnectorError("push not supported")

    def public(self) -> dict:
        return {"key": self.key, "name": self.name, "category": self.category, "level": self.level, "docs": self.docs,
                "capabilities": self.capabilities, "notes": self.notes,
                "fields": [{"name": f.name, "label": f.label, "secret": f.secret, "required": f.required, "default": f.default, "help": f.help}
                           for f in self.fields]}


def raw(method: str, url: str, **kw: Any) -> httpx.Response:
    """A request whose status the caller interprets (vendors that signal states with 2xx/3xx/4xx codes)."""
    kw.setdefault("timeout", TIMEOUT)
    try:
        return httpx.request(method, url, follow_redirects=False, **kw)
    except httpx.HTTPError as e:
        raise ConnectorError(f"network error: {e}") from e


def http(method: str, url: str, **kw: Any) -> httpx.Response:
    r = raw(method, url, **kw)
    if r.status_code == 401 or r.status_code == 403:
        raise ConnectorError(f"authentication refused (HTTP {r.status_code})")
    if r.status_code >= 400:
        raise ConnectorError(f"HTTP {r.status_code}: {r.text[:200]}")
    return r


def azure_token(tenant: str, client_id: str, secret: str, scope: str) -> str:
    r = http("POST", f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
             data={"grant_type": "client_credentials", "client_id": client_id, "client_secret": secret, "scope": scope})
    return r.json()["access_token"]
