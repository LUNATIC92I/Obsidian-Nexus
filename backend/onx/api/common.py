from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import HTTPException
from sqlalchemy.orm import Session


def to_dict(obj: Any, exclude: set[str] | None = None) -> dict:
    exclude = exclude or set()
    return {c.name: getattr(obj, c.name) for c in obj.__table__.columns if c.name not in exclude}


def get_or_404(db: Session, model, ident):
    obj = db.get(model, ident)
    if obj is None:
        raise HTTPException(404, f"{model.__name__} {ident} not found")
    return obj


def parse_dt(v: str | None) -> datetime | None:
    if not v:
        return None
    try:
        from onx.soc.normalize import parse_ts
        return parse_ts(v)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(422, f"invalid datetime {v}") from e


def apply(obj: Any, data: dict, allowed: set[str]) -> None:
    for k, v in data.items():
        if k in allowed:
            setattr(obj, k, v)
