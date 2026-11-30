"""Add login credentials and role without deleting existing users."""
from alembic import op
import sqlalchemy as sa

revision = '0002'
down_revision = '0001'
branch_labels = None
depends_on = None


def upgrade():
    # Existing users cannot authenticate until seeded with credentials.
    op.add_column('users', sa.Column('username', sa.String(64), nullable=True))
    op.add_column('users', sa.Column('password_hash', sa.String(255), nullable=True))
    op.add_column('users', sa.Column('role', sa.String(20), nullable=False, server_default='employee'))
    op.create_index('ix_users_username', 'users', ['username'], unique=True)


def downgrade():
    op.drop_index('ix_users_username', table_name='users')
    with op.batch_alter_table('users') as batch:
        batch.drop_column('role')
        batch.drop_column('password_hash')
        batch.drop_column('username')
