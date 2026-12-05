"""Redis connections for every component (queue broker, live events, rate limiter, SAML replay cache, readiness).

ONX_REDIS_URL accepts

* a single server: ``redis://[:password@]host:6379/0`` (or ``rediss://`` for TLS);
* Redis Sentinel, for high availability: ``redis+sentinel://[:password@]sentinel-1:26379,sentinel-2:26379/<master>/<db>``.
  The client asks the sentinels which server is the primary and follows it after a failover. The password is used for
  the Redis servers and, unless ``?sentinel_password=`` says otherwise, for the sentinels too.
"""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import parse_qs, unquote

from onx.config import get_settings

SENTINEL_SCHEMES = ("redis+sentinel://", "rediss+sentinel://")


@dataclass(frozen=True)
class SentinelTarget:
    hosts: tuple[tuple[str, int], ...]
    master: str
    db: int
    password: str | None
    sentinel_password: str | None
    username: str | None
    ssl: bool


def parse_sentinel(url: str) -> SentinelTarget:
    scheme, rest = url.split("://", 1)
    rest, _, query = rest.partition("?")
    creds, _, rest = rest.rpartition("@")
    hostpart, _, path = rest.partition("/")
    parts = [p for p in path.split("/") if p]
    if not parts:
        raise ValueError("Sentinel URL needs the master name: redis+sentinel://host:26379,host:26379/<master>/<db>")
    hosts = []
    for h in hostpart.split(","):
        host, _, port = h.strip().rpartition(":") if ":" in h else (h.strip(), "", "26379")
        if not host:
            raise ValueError(f"invalid sentinel address {h!r}")
        hosts.append((host.strip("[]"), int(port or 26379)))
    user, _, password = creds.partition(":") if creds else ("", "", "")
    q = parse_qs(query)
    password = unquote(password) or None
    return SentinelTarget(tuple(hosts), unquote(parts[0]), int(parts[1]) if len(parts) > 1 else 0, password,
                          unquote(q["sentinel_password"][0]) if "sentinel_password" in q else password, unquote(user) or None,
                          scheme.startswith("rediss"))


def is_configured() -> bool:
    return bool(get_settings().redis_url)


def client(url: str | None = None, **kw):
    """A client for the primary. Keyword arguments are connection options (socket_timeout, socket_connect_timeout)."""
    import redis
    url = url or get_settings().redis_url
    if not url:
        raise RuntimeError("ONX_REDIS_URL is not set")
    if not url.startswith(SENTINEL_SCHEMES):
        return redis.Redis.from_url(url, **kw)
    from redis.sentinel import Sentinel
    t = parse_sentinel(url)
    sentinel_kw = {k: v for k, v in kw.items() if k in ("socket_timeout", "socket_connect_timeout")}
    if t.sentinel_password:
        sentinel_kw["password"] = t.sentinel_password
    if t.ssl:
        sentinel_kw["ssl"] = True
    s = Sentinel(list(t.hosts), sentinel_kwargs=sentinel_kw, **({"ssl": True} if t.ssl else {}))
    return s.master_for(t.master, db=t.db, password=t.password, username=t.username, **kw)
