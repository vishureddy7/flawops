"""Add project-scoped text documents."""
from alembic import op
import sqlalchemy as sa

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "documents",
        sa.Column("id", sa.Integer(), sa.Identity(), primary_key=True),
        sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("title", sa.String(150), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
    )
    op.create_index("ix_documents_project_id", "documents", ["project_id"])


def downgrade():
    op.drop_index("ix_documents_project_id", table_name="documents")
    op.drop_table("documents")
