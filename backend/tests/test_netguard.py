"""Feed URLs cannot point the server at internal services."""
import socket

import httpx
import pytest

from onx.config import get_settings
from onx.core import netguard


@pytest.fixture
def resolve(monkeypatch):
    table = {}
    monkeypatch.setattr(netguard.socket, "getaddrinfo",
                        lambda host, port, proto=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (table[host], port))])
    return table


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.5", "172.30.80.4", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0"])  # noqa: S104
def test_internal_destinations_are_refused(resolve, ip):
    resolve["feed.example.org"] = ip
    with pytest.raises(netguard.BlockedDestination, match="non-public"):
        netguard.check_url("https://feed.example.org/iocs.txt")


def test_public_destination_and_listed_internal_host(resolve, monkeypatch):
    resolve["feed.example.org"] = "8.8.8.8"
    netguard.check_url("https://feed.example.org/iocs.txt")
    resolve["misp.corp.internal"] = "10.1.2.3"
    monkeypatch.setenv("ONX_FEED_PRIVATE_HOSTS", "misp.corp.internal")
    get_settings.cache_clear()
    try:
        netguard.check_url("https://misp.corp.internal/attributes/text/download/all")
    finally:
        get_settings.cache_clear()
    with pytest.raises(netguard.BlockedDestination, match="https"):
        netguard.check_url("http://feed.example.org/")


def test_feed_creation_and_pull_are_checked(client, admin, resolve, monkeypatch):
    resolve["redis.lab"] = "172.30.80.9"
    r = client.post("/api/intel/feeds", headers=admin, json={"name": "bad", "feed_type": "text", "url": "https://redis.lab/"})
    assert r.status_code == 422 and "non-public" in r.text
    resolve["feed.example.org"] = "8.8.8.8"
    fid = client.post("/api/intel/feeds", headers=admin, json={"name": "ok-feed", "feed_type": "text",
                                                                "url": "https://feed.example.org/x"}).json()["id"]
    resolve["feed.example.org"] = "127.0.0.1"  # the name now resolves inside: refused at pull time too
    res = client.post(f"/api/intel/feeds/{fid}/pull", headers=admin).json()
    assert "non-public" in res["result"]["error"]


def test_oversized_feed_is_cut_off(resolve, monkeypatch):
    resolve["feed.example.org"] = "8.8.8.8"
    big = httpx.MockTransport(lambda req: httpx.Response(200, content=b"x" * 5000))
    real = httpx.Client
    monkeypatch.setattr(netguard.httpx, "Client", lambda **kw: real(transport=big, **kw))
    with pytest.raises(netguard.BlockedDestination, match="larger"):
        netguard.fetch("https://feed.example.org/big", max_bytes=1024 * 1024 // 1024)
    assert netguard.fetch("https://feed.example.org/big", max_bytes=10_000).content == b"x" * 5000
