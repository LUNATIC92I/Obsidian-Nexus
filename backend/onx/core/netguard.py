"""Outbound requests to URLs chosen by users (threat intel feeds): only public addresses, unless the host is listed in
ONX_FEED_PRIVATE_HOSTS (an internal MISP, for instance). Stops a feed URL being used to reach the platform's own services
(database, Redis, OpenSearch, object storage) or a cloud metadata endpoint from the server."""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

import httpx

from onx.config import get_settings


class BlockedDestination(ValueError):
    pass


def _private_hosts() -> set[str]:
    return {h.strip().lower() for h in (get_settings().feed_private_hosts or "").split(",") if h.strip()}


def check_url(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise BlockedDestination("only https URLs are allowed")
    host = parts.hostname.lower()
    if host in _private_hosts():
        return
    try:
        infos = socket.getaddrinfo(host, parts.port or 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise BlockedDestination(f"cannot resolve {host}") from e
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if not ip.is_global or ip.is_multicast:
            raise BlockedDestination(f"{host} resolves to a non-public address ({ip}); list it in ONX_FEED_PRIVATE_HOSTS if it is an internal feed server")


def fetch(url: str, max_bytes: int, timeout: float = 30) -> httpx.Response:
    """GET with the destination check, no redirects, and the body read in chunks up to max_bytes."""
    check_url(url)
    with httpx.Client(timeout=timeout, follow_redirects=False) as c, c.stream("GET", url) as r:
        r.raise_for_status()
        chunks, size = [], 0
        for chunk in r.iter_bytes():
            size += len(chunk)
            if size > max_bytes:
                raise BlockedDestination(f"feed larger than {max_bytes // (1024 * 1024)} MiB")
            chunks.append(chunk)
        return httpx.Response(r.status_code, headers=r.headers, content=b"".join(chunks), request=r.request)
