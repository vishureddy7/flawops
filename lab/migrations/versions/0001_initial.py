"""Create tenant, user and project tables."""
from alembic import op
import sqlalchemy as sa

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("tenants", sa.Column("id", sa.String(50), primary_key=True),
                    sa.Column("name", sa.String(100), nullable=False))
    for table in ("users", "projects"):
        op.create_table(table, sa.Column("id", sa.Integer(), primary_key=True, autoincrement=False),
                        sa.Column("name", sa.String(100), nullable=False),
                        sa.Column("tenant_id", sa.String(50), sa.ForeignKey("tenants.id"), nullable=False))
        op.create_index(f"ix_{table}_tenant_id", table, ["tenant_id"])


def downgrade():
    for table in ("projects", "users"):
        op.drop_index(f"ix_{table}_tenant_id", table_name=table)
        op.drop_table(table)
    op.drop_table("tenants")
