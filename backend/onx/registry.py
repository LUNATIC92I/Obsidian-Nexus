"""Registers asynchronous job handlers (imported by the API process and by the Dramatiq worker).
Each handler works in the tenant that queued the job (payload["_tenant"])."""
from __future__ import annotations

from onx.core.jobs import job_handler
from onx.core.tenancy import session_for


@job_handler("tool.execute")
def _tool(payload: dict) -> dict:
    from onx.tools.gateway import execute
    with session_for(payload["_tenant"]) as db:
        exe = execute(db, payload["execution_id"])
        return {"status": exe.status if exe else "missing"}


@job_handler("mission.step")
def _mission(payload: dict) -> dict:
    from onx.agents.orchestrator import step_mission
    with session_for(payload["_tenant"]) as db:
        m = step_mission(db, payload["mission_id"])
        return {"status": m.status if m else "missing"}


@job_handler("agent.run")
def _agent(payload: dict) -> dict:
    from sqlalchemy import select

    from onx.agents.engine import run_agent
    from onx.core.rbac import permissions_for
    from onx.models import User
    with session_for(payload["_tenant"]) as db:
        u = db.execute(select(User).where(User.username == payload["user"])).scalar_one()
        run = run_agent(db, payload["agent"], payload["action"], payload.get("params", {}), u.username, permissions_for(u.role, u.extra_permissions))
        return {"agent_run_id": run.id, "status": run.status}


@job_handler("connector.sync")
def _sync(payload: dict) -> dict:
    from onx.integrations.service import sync
    with session_for(payload["_tenant"]) as db:
        return sync(db, payload["key"])


MAINTENANCE_LOCK = 7_403_120  # PostgreSQL advisory lock key (7_403_119 is the migration lock)


@job_handler("maintenance")
def _maint(payload: dict) -> dict:
    """Indicator expiry, automation triggers and event retention, once per active tenant (each with its own settings)."""
    from onx.automation.engine import dispatch_pending_triggers
    from onx.core.tenancy import active_tenant_ids
    from onx.db import exclusive
    from onx.intelligence.service import expire_indicators
    from onx.soc.service import purge_events
    # every API replica runs this cycle: one at a time, or two could start the same workflow for one new alert
    with exclusive(MAINTENANCE_LOCK) as mine:
        if not mine:
            return {"skipped": "another process is running maintenance"}
        with session_for(None) as sysdb:
            tenants = active_tenant_ids(sysdb)
        out = {"expired": 0, "workflows_started": 0, "events_purged": 0, "tenants": len(tenants)}
        for tid in tenants:
            with session_for(tid) as db:
                out["expired"] += expire_indicators(db)
                out["workflows_started"] += dispatch_pending_triggers(db)
                out["events_purged"] += purge_events(db)
        return out
