"""Per-tenant isolation: two organisations on one deployment never see or change each other's records."""
import json

import pytest
from conftest import USER_PW, first_login, login
from sqlalchemy import select

from onx.core.tenancy import PLATFORM_TENANT, TenantViolation, session_for
from onx.models import Asset, Indicator, Tenant

ACME_PW = "Acme!Admin-Passw0rd-1"


@pytest.fixture(scope="module")
def acme(client, admin):
    r = client.post("/api/tenants", headers=admin, json={"slug": "acme", "name": "Acme Corp", "admin_username": "acme-admin",
                                                          "admin_email": "admin@acme.example"})
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["administrator"]["username"] == "acme-admin" and body["users"] == 1
    h = first_login(client, "acme-admin", body["administrator"]["initial_password"], ACME_PW)
    return {"id": body["id"], "h": h}


def test_only_platform_administrators_manage_organisations(client, admin, acme, make_user):
    assert client.get("/api/tenants", headers=acme["h"]).status_code == 403  # an organisation's own administrator
    assert client.post("/api/tenants", headers=acme["h"], json={"slug": "evil", "name": "Evil", "admin_username": "evil1",
                                                                 "admin_email": "e@evil.example"}).status_code == 403
    analyst = make_user("tenancy-analyst", "analyst")
    assert client.get("/api/tenants", headers=analyst).status_code == 403
    slugs = {t["slug"] for t in client.get("/api/tenants", headers=admin).json()}
    assert {"platform", "acme"} <= slugs
    me = client.get("/api/auth/me", headers=acme["h"]).json()
    assert me["tenant"] == {"id": acme["id"], "slug": "acme", "name": "Acme Corp", "platform": False}
    # names are unique across organisations, since sign-in does not ask for the organisation
    r = client.post("/api/users", headers=acme["h"], json={"username": "admin", "email": "x@acme.example", "role": "viewer",
                                                           "password": "Viewer!Initial-0001"})
    assert r.status_code == 409


def test_records_are_invisible_across_organisations(client, admin, acme):
    a = client.post("/api/assets", headers=admin, json={"name": "platform-host"}).json()
    b = client.post("/api/assets", headers=acme["h"], json={"name": "acme-host"}).json()
    names_acme = {x["name"] for x in client.get("/api/assets", headers=acme["h"]).json()}
    names_platform = {x["name"] for x in client.get("/api/assets", headers=admin).json()}
    assert "acme-host" in names_acme and "platform-host" not in names_acme
    assert "platform-host" in names_platform and "acme-host" not in names_platform
    # direct access by id: as if the record did not exist
    assert client.put(f"/api/assets/{a['id']}", headers=acme["h"], json={"name": "stolen"}).status_code == 404
    assert client.delete(f"/api/assets/{a['id']}", headers=acme["h"]).status_code == 404
    assert client.delete(f"/api/assets/{b['id']}", headers=admin).status_code == 404
    with session_for(None) as db:
        assert db.get(Asset, a["id"]).name == "platform-host"


def test_events_alerts_and_search_stay_in_their_organisation(client, admin, acme):
    ev = [{"source": "sysmon", "category": "process", "host": "acme-ws-1", "process_name": "acme-only.exe",
           "command_line": "acme-only.exe --tenant-marker"}]
    assert client.post("/api/events/ingest?fmt=onx", headers=acme["h"], content=json.dumps(ev)).status_code == 200
    mine = client.get("/api/events", headers=acme["h"], params={"q": "tenant-marker"}).json()
    assert [e["host"] for e in mine] == ["acme-ws-1"]
    assert client.get("/api/events", headers=admin, params={"q": "tenant-marker"}).json() == []
    assert client.get(f"/api/events/{mine[0]['id']}", headers=admin).status_code == 404
    platform_alert = client.post("/api/alerts", headers=admin, json={"title": "platform alert", "severity": "high"}).json()
    assert client.get(f"/api/alerts/{platform_alert['id']}", headers=acme["h"]).status_code == 404
    assert all(x["title"] != "platform alert" for x in client.get("/api/alerts", headers=acme["h"]).json())


def test_the_same_indicator_and_connector_exist_once_per_organisation(client, admin, acme):
    for h in (admin, acme["h"]):
        r = client.post("/api/intel/indicators", headers=h, json={"value": "198.51.100.77", "confidence": 70})
        assert r.status_code == 201, r.text
    with session_for(None) as db:
        owners = sorted(db.execute(select(Indicator.tenant_id).where(Indicator.value == "198.51.100.77")).scalars())
    assert owners == sorted([PLATFORM_TENANT, acme["id"]])
    client.put("/api/integrations/virustotal", headers=admin, json={"values": {"api_key": "platform-key"}, "enabled": False})
    client.put("/api/integrations/virustotal", headers=acme["h"], json={"values": {"api_key": "acme-key"}, "enabled": True})

    def vt(h):
        return next(c for c in client.get("/api/integrations", headers=h).json() if c["key"] == "virustotal")
    assert vt(acme["h"])["enabled"] is True and vt(admin)["enabled"] is False


def test_users_and_audit_are_per_organisation(client, admin, acme):
    acme_users = {u["username"] for u in client.get("/api/users", headers=acme["h"]).json()}
    assert acme_users == {"acme-admin"}
    platform_admin_id = next(u["id"] for u in client.get("/api/users", headers=admin).json() if u["username"] == "admin")
    assert client.patch(f"/api/users/{platform_admin_id}", headers=acme["h"], json={"is_active": False}).status_code == 404
    page = client.get("/api/audit", headers=acme["h"], params={"limit": 1000}).json()
    entries = page["items"]
    assert page["total"] == len(entries)  # the count is filtered too
    # the platform administrator appears once: creating the organisation
    assert {e["actor"] for e in entries} <= {"acme-admin", "admin", "system"}
    assert [e["action"] for e in entries if e["actor"] == "admin"] == ["tenant.created"]
    # one chain for the deployment, still valid with entries of both organisations
    assert client.get("/api/audit/verify", headers=acme["h"]).json()["valid"] is True
    assert client.get("/api/audit/verify", headers=admin).json()["valid"] is True


def test_kill_switch_of_an_organisation_stops_only_that_organisation(client, admin, acme):
    run = {"action": "hunt", "params": {"days": 1}, "background": False}
    assert client.post("/api/settings/kill-switch", headers=acme["h"], json={"engaged": True, "reason": "acme drill"}).status_code == 200
    try:
        assert client.post("/api/agents/threat_hunter/run", headers=acme["h"], json=run).status_code == 403
        assert client.post("/api/agents/threat_hunter/run", headers=admin, json=run).status_code == 200
    finally:
        client.post("/api/settings/kill-switch", headers=acme["h"], json={"engaged": False, "reason": "end"})
    # the platform's switch stops every organisation
    client.post("/api/settings/kill-switch", headers=admin, json={"engaged": True, "reason": "platform drill"})
    try:
        assert client.post("/api/agents/threat_hunter/run", headers=acme["h"], json=run).status_code == 403
    finally:
        client.post("/api/settings/kill-switch", headers=admin, json={"engaged": False, "reason": "end"})


def test_jobs_run_in_the_organisation_that_queued_them(client, acme):
    r = client.post("/api/agents/threat_hunter/run", headers=acme["h"], json={"action": "hunt", "params": {"days": 1}})
    assert r.status_code == 200, r.text
    runs = client.get("/api/agents/runs", headers=acme["h"]).json()
    assert runs and all(x["agent"] for x in runs)
    with session_for(None) as db:
        from onx.models import AgentRun, TaskJob
        job = db.get(TaskJob, r.json()["job_id"])
        assert job.tenant_id == acme["id"] and job.status == "succeeded", job.error
        run = db.get(AgentRun, job.result["agent_run_id"])
        assert run.tenant_id == acme["id"]


def test_live_events_reach_only_their_organisation():
    import asyncio

    from onx.core.events import EventHub
    from onx.core.rbac import permissions_for

    async def scenario():
        hub = EventHub()
        hub._redis_checked, hub._redis = True, None  # local delivery; the Redis relay applies the same tenant filter
        hub.bind_loop(asyncio.get_running_loop())
        q1 = hub.subscribe(permissions_for("admin", []), 1)
        q2 = hub.subscribe(permissions_for("admin", []), 2)
        hub.publish("alerts", {"created": 1}, tenant=2)
        await asyncio.sleep(0)
        return q1.qsize(), q2.qsize()

    assert asyncio.run(scenario()) == (0, 1)


def test_bound_session_cannot_reach_or_write_other_tenants(acme):
    with session_for(None) as db:
        platform_asset = Asset(name="orm-guard", tenant_id=PLATFORM_TENANT)
        db.add(platform_asset)
        db.commit()
        pid = platform_asset.id
    with session_for(acme["id"]) as db:
        assert db.get(Asset, pid) is None
        assert db.execute(select(Asset).where(Asset.name == "orm-guard")).first() is None
        from sqlalchemy import update
        assert db.execute(update(Asset).where(Asset.id == pid).values(name="x")).rowcount == 0
        db.rollback()
        db.add(Asset(name="smuggled", tenant_id=PLATFORM_TENANT))
        with pytest.raises(TenantViolation):
            db.flush()
        db.rollback()
        new = Asset(name="auto-assigned")
        db.add(new)
        db.commit()
        assert new.tenant_id == acme["id"]


def test_disabled_organisation_is_signed_out(client, admin):
    r = client.post("/api/tenants", headers=admin, json={"slug": "short-lived", "name": "Short", "admin_username": "short-admin",
                                                          "admin_email": "a@short.example"}).json()
    h = first_login(client, "short-admin", r["administrator"]["initial_password"], USER_PW)
    assert client.get("/api/assets", headers=h).status_code == 200
    assert client.patch(f"/api/tenants/{r['id']}", headers=admin, json={"is_active": False}).json()["is_active"] is False
    assert client.get("/api/assets", headers=h).status_code == 401
    assert client.post("/api/auth/login", json={"username": "short-admin", "password": USER_PW}).status_code == 401
    assert client.patch(f"/api/tenants/{PLATFORM_TENANT}", headers=admin, json={"is_active": False}).status_code == 400
    client.patch(f"/api/tenants/{r['id']}", headers=admin, json={"is_active": True})
    assert login(client, "short-admin", USER_PW)
    with session_for(None) as db:
        assert db.get(Tenant, r["id"]).is_active
