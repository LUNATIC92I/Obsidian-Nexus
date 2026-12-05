"""Emergency stop (kill switch) and runtime controls, persisted in settings."""
from __future__ import annotations

from sqlalchemy.orm import Session

from onx.core.tenancy import tenant_of
from onx.models import SystemSetting

KILL_SWITCH_KEY = "agents.kill_switch"


def get_setting(db: Session, key: str, default: dict | None = None, tenant_id: int | None = None) -> dict:
    """Settings belong to a tenant: the session's tenant (platform tenant for system sessions) unless given."""
    row = db.get(SystemSetting, (tenant_id or tenant_of(db), key))
    return dict(row.value) if row else dict(default or {})


def put_setting(db: Session, key: str, value: dict, actor: str) -> None:
    tid = tenant_of(db)
    row = db.get(SystemSetting, (tid, key))
    if row is None:
        row = SystemSetting(tenant_id=tid, key=key, value=value, updated_by=actor)
        db.add(row)
    else:
        row.value = value
        row.updated_by = actor
    db.commit()


def kill_switch_engaged(db: Session) -> bool:
    """Stops agents and tools of the session's tenant. The platform tenant's switch stops every tenant."""
    from onx.core.tenancy import PLATFORM_TENANT
    return bool(get_setting(db, KILL_SWITCH_KEY).get("engaged")
                or get_setting(db, KILL_SWITCH_KEY, tenant_id=PLATFORM_TENANT).get("engaged"))


def set_kill_switch(db: Session, engaged: bool, actor: str, reason: str = "") -> dict:
    value = {"engaged": engaged, "by": actor, "reason": reason}
    put_setting(db, KILL_SWITCH_KEY, value, actor)
    return value
