"""IP geolocation using a local MaxMind GeoLite2-City database (ONX_GEOIP_DB). No data leaves the platform."""
from __future__ import annotations

from functools import lru_cache

from onx.config import get_settings


@lru_cache(maxsize=1)
def _reader():
    path = get_settings().geoip_db
    if not path:
        return None
    try:
        import geoip2.database  # optional dependency
        return geoip2.database.Reader(path)
    except Exception:  # noqa: BLE001
        return None


def available() -> bool:
    return _reader() is not None


def lookup(ip: str) -> dict | None:
    r = _reader()
    if r is None:
        return None
    try:
        c = r.city(ip)
    except Exception:  # noqa: BLE001
        return None
    return {"country": c.country.iso_code, "country_name": c.country.name, "city": c.city.name,
            "lat": c.location.latitude, "lon": c.location.longitude, "source": "geolite2"}
