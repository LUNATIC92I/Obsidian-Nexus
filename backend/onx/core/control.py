"""Emergency stop (kill switch) and runtime controls, persisted in settings."""
from __future__ import annotations

from sqlalchemy.orm import Session

from onx.models import SystemSetting

KILL_SWITCH_KEY = "agents.kill_switch"


def get_setting(db: Session, key: str, default: dict | None = None) -> dict:
    row = db.get(SystemSetting, key)
    return dict(row.value) if row else dict(default or {})


def put_setting(db: Session, key: str, value: dict, actor: str) -> None:
    row = db.get(SystemSetting, key)
    if row is None:
        row = SystemSetting(key=key, value=value, updated_by=actor)
        db.add(row)
    else:
        row.value = value
        row.updated_by = actor
    db.commit()


def kill_switch_engaged(db: Session) -> bool:
    return bool(get_setting(db, KILL_SWITCH_KEY).get("engaged"))


def set_kill_switch(db: Session, engaged: bool, actor: str, reason: str = "") -> dict:
    value = {"engaged": engaged, "by": actor, "reason": reason}
    put_setting(db, KILL_SWITCH_KEY, value, actor)
    return value
