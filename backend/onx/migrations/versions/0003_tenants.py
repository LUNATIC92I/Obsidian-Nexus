"""tenants: per-tenant isolation; existing rows belong to the platform tenant (1)

Revision ID: 0003
Revises: 0002
"""
import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None

SCOPED = [
    "users", "audit_log", "approvals", "assets", "engagements", "intel_feeds", "indicators", "indicator_sightings",
    "security_events", "alerts", "incidents", "cases", "evidence", "custody_entries", "vulnerabilities",
    "detection_rules", "hunts", "tool_executions", "missions", "mission_tasks", "mission_facts", "agent_runs",
    "workflows", "workflow_runs", "reports", "connectors", "task_jobs",
]
# unnamed UNIQUE(name) of the baseline: PostgreSQL named them <table>_name_key; SQLite needs a naming convention
_UQ_NAME = {"uq": "uq_%(table_name)s_%(column_0_name)s"}


def _pg() -> bool:
    return op.get_bind().dialect.name == "postgresql"


def _drop_unique_name(table: str) -> None:
    if _pg():
        op.drop_constraint(f"{table}_name_key", table, type_="unique")
    else:
        with op.batch_alter_table(table, naming_convention=_UQ_NAME) as b:
            b.drop_constraint(f"uq_{table}_name", type_="unique")


def upgrade() -> None:
    op.create_table(
        "tenants",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("slug", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_by", sa.String(length=128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("slug"),
    )
    with op.batch_alter_table("tenants") as b:
        b.create_index("ix_tenants_created_at", ["created_at"])
    op.execute(sa.text("INSERT INTO tenants (id, slug, name, is_active, created_by, created_at, updated_at) "
                       "VALUES (1, 'platform', 'Platform', true, 'migration', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"))
    if _pg():
        op.execute(sa.text("SELECT setval(pg_get_serial_sequence('tenants', 'id'), 1)"))

    for table in SCOPED:
        with op.batch_alter_table(table) as b:
            b.add_column(sa.Column("tenant_id", sa.Integer(), nullable=False, server_default="1"))
            b.create_index(f"ix_{table}_tenant_id", ["tenant_id"])
            b.create_foreign_key(f"fk_{table}_tenant_id", "tenants", ["tenant_id"], ["id"], ondelete="RESTRICT")
        with op.batch_alter_table(table) as b:  # no default afterwards: every insert names its tenant
            b.alter_column("tenant_id", server_default=None, existing_type=sa.Integer(), existing_nullable=False)

    _drop_unique_name("intel_feeds")
    _drop_unique_name("connectors")
    with op.batch_alter_table("intel_feeds") as b:
        b.create_unique_constraint("uq_intel_feed_name", ["tenant_id", "name"])
    with op.batch_alter_table("connectors") as b:
        b.create_unique_constraint("uq_connector_name", ["tenant_id", "name"])
    with op.batch_alter_table("indicators") as b:
        b.drop_constraint("uq_indicator", type_="unique")
        b.create_unique_constraint("uq_indicator", ["tenant_id", "ioc_type", "value"])

    # settings: primary key (tenant_id, key)
    op.create_table(
        "settings_new",
        sa.Column("tenant_id", sa.Integer(), nullable=False),
        sa.Column("key", sa.String(length=128), nullable=False),
        sa.Column("value", sa.JSON(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_by", sa.String(length=128), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("tenant_id", "key"),
    )
    op.execute(sa.text("INSERT INTO settings_new (tenant_id, key, value, updated_at, updated_by) "
                       "SELECT 1, key, value, updated_at, updated_by FROM settings"))
    op.drop_table("settings")
    op.rename_table("settings_new", "settings")
    if _pg():
        op.execute(sa.text("ALTER TABLE settings RENAME CONSTRAINT settings_new_pkey TO settings_pkey"))
        op.execute(sa.text("ALTER TABLE settings RENAME CONSTRAINT settings_new_tenant_id_fkey TO settings_tenant_id_fkey"))


def downgrade() -> None:
    op.create_table(
        "settings_old",
        sa.Column("key", sa.String(length=128), nullable=False),
        sa.Column("value", sa.JSON(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_by", sa.String(length=128), nullable=False),
        sa.PrimaryKeyConstraint("key"),
    )
    op.execute(sa.text("INSERT INTO settings_old (key, value, updated_at, updated_by) "
                       "SELECT key, value, updated_at, updated_by FROM settings WHERE tenant_id = 1"))
    op.drop_table("settings")
    op.rename_table("settings_old", "settings")
    if _pg():
        op.execute(sa.text("ALTER TABLE settings RENAME CONSTRAINT settings_old_pkey TO settings_pkey"))

    with op.batch_alter_table("indicators") as b:
        b.drop_constraint("uq_indicator", type_="unique")
        b.create_unique_constraint("uq_indicator", ["ioc_type", "value"])
    for table, uq in (("intel_feeds", "uq_intel_feed_name"), ("connectors", "uq_connector_name")):
        with op.batch_alter_table(table) as b:
            b.drop_constraint(uq, type_="unique")
            b.create_unique_constraint(f"{table}_name_key" if _pg() else f"uq_{table}_name", ["name"])
    for table in SCOPED:
        with op.batch_alter_table(table) as b:
            b.drop_constraint(f"fk_{table}_tenant_id", type_="foreignkey")
            b.drop_index(f"ix_{table}_tenant_id")
            b.drop_column("tenant_id")
    with op.batch_alter_table("tenants") as b:
        b.drop_index("ix_tenants_created_at")
    op.drop_table("tenants")
