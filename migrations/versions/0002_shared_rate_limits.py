"""Add shared database-backed rate-limit buckets."""

from alembic import op

from models import rate_limit_buckets


revision = "0002_shared_rate_limits"
down_revision = "0001_sqlalchemy_schema"
branch_labels = None
depends_on = None


def upgrade():
    rate_limit_buckets.create(op.get_bind(), checkfirst=True)


def downgrade():
    rate_limit_buckets.drop(op.get_bind(), checkfirst=True)
