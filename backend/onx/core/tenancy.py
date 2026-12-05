"""Per-tenant isolation: one deployment serving several organisations.

Every tenant-owned table carries `tenant_id` (TenantMixin). A database session is bound to one tenant with
`bind(db, tenant_id)`: from then on

* every ORM query (SELECT, and ORM UPDATE / DELETE) on a tenant-owned entity is restricted to that tenant,
  including relationship loads and `db.get()`;
* new rows are assigned to that tenant;
* flushing a row of another tenant (loaded earlier, or created with an explicit other tenant_id) raises.

The API binds the session of every authenticated request to the caller's tenant (onx.api.deps), jobs run in the
tenant that queued them (onx.core.jobs), and the maintenance cycle runs once per tenant. A session that was never
bound is a system session: it sees every tenant (sign-in, token checks, migrations, metrics) and assigns new rows to
the platform tenant. Code that must read across tenants on a bound session passes the execution option
`all_tenants=True` (the audit chain, which is global).

Platform tenant: id 1. Its administrators manage the other tenants (onx.api.tenants).
"""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import ForeignKey, event
from sqlalchemy.orm import Mapped, Session, mapped_column, with_loader_criteria

PLATFORM_TENANT = 1
_KEY = "tenant_id"


class TenantViolation(RuntimeError):
    """A write crossed a tenant boundary. Always a programming error: never caught to carry on."""


class TenantMixin:
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id", ondelete="RESTRICT"), index=True)


def bind(db: Session, tenant_id: int) -> Session:
    current = db.info.get(_KEY)
    if current is not None and current != tenant_id:
        raise TenantViolation(f"session already bound to tenant {current}")
    db.info[_KEY] = int(tenant_id)
    return db


def bound(db: Session) -> int | None:
    return db.info.get(_KEY)


def tenant_of(db: Session) -> int:
    """The session's tenant; system sessions act for the platform tenant."""
    return db.info.get(_KEY) or PLATFORM_TENANT


@contextmanager
def session_for(tenant_id: int | None) -> Iterator[Session]:
    """A new session bound to `tenant_id` (unbound system session when None)."""
    from onx.db import SessionLocal
    db = SessionLocal()
    try:
        if tenant_id is not None:
            bind(db, tenant_id)
        yield db
    finally:
        db.close()


def active_tenant_ids(db: Session) -> list[int]:
    from sqlalchemy import select

    from onx.models import Tenant
    return list(db.execute(select(Tenant.id).where(Tenant.is_active.is_(True)).order_by(Tenant.id)).scalars())


@event.listens_for(Session, "do_orm_execute")
def _restrict(state) -> None:
    tid = state.session.info.get(_KEY)
    if tid is None or state.execution_options.get("all_tenants"):
        return
    if state.is_select or state.is_update or state.is_delete:
        state.statement = state.statement.options(
            with_loader_criteria(TenantMixin, lambda cls: cls.tenant_id == tid, include_aliases=True))


@event.listens_for(Session, "before_flush")
def _assign(session: Session, _ctx, _instances) -> None:
    tid = session.info.get(_KEY)
    for obj in session.new:
        if isinstance(obj, TenantMixin):
            if obj.tenant_id is None:
                obj.tenant_id = tid if tid is not None else PLATFORM_TENANT
            elif tid is not None and obj.tenant_id != tid:
                raise TenantViolation(f"{type(obj).__name__} of tenant {obj.tenant_id} added in tenant {tid}")
    if tid is None:
        return
    for obj in list(session.dirty) + list(session.deleted):
        if isinstance(obj, TenantMixin) and obj.tenant_id != tid:
            raise TenantViolation(f"{type(obj).__name__} of tenant {obj.tenant_id} changed in tenant {tid}")
