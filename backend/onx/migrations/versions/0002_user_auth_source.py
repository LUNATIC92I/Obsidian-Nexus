"""users: authentication source and external subject (OIDC single sign-on)

Revision ID: 0002
Revises: 0001
"""
import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("users") as batch:
        batch.add_column(sa.Column("auth_source", sa.String(length=16), nullable=False, server_default="local"))
        batch.add_column(sa.Column("external_subject", sa.String(length=512), nullable=True))
        batch.create_unique_constraint("uq_users_external_subject", ["external_subject"])


def downgrade() -> None:
    with op.batch_alter_table("users") as batch:
        batch.drop_constraint("uq_users_external_subject", type_="unique")
        batch.drop_column("external_subject")
        batch.drop_column("auth_source")
