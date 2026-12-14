"""Hash and rotate API keys.

Roadmap: "Hash and rotate API keys; the current User.api_key storage model
still needs a migration and lifecycle redesign."

upgrade()
  1. Add user.api_key_hash (unique, indexed), user.api_key_prefix, and
     user.api_key_rotated_at.
  2. Backfill: for every row still holding a legacy plaintext api_key, store
     its SHA-256 digest in api_key_hash and a display-safe prefix, then NULL
     the plaintext column. After this migration the raw key exists nowhere
     at rest; existing keys keep working because lookups hash the provided
     header value.
  3. Drop the now-redundant plaintext index (the column itself is retained
     as an always-NULL legacy slot so rollback stays non-destructive).

downgrade() cannot recover plaintext keys (one-way by design); it restores
the previous columns and requires a fresh registration or manual rotation.
"""
import hashlib

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision = '20261215_hash_api_keys'
down_revision = '20261208_site_intel'
branch_labels = None
depends_on = None

_LEGACY_PREFIX_LEN = 12
_PREFIX = "sk_"


def _legacy_prefix(raw_key: str) -> str:
    """Display-safe prefix for a legacy UUID key."""
    value = (raw_key or "").strip()
    if not value:
        return ""
    if not value.startswith(_PREFIX):
        value = _PREFIX + value
    return value[:_LEGACY_PREFIX_LEN]


def upgrade() -> None:
    bind = op.get_bind()

    with op.batch_alter_table("user") as batch_op:
        batch_op.add_column(sa.Column("api_key_hash", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("api_key_prefix", sa.String(length=16), nullable=False, server_default=""))
        batch_op.add_column(sa.Column("api_key_rotated_at", sa.DateTime(timezone=True), nullable=True))

    user = sa.table(
        "user",
        sa.column("id", sa.Integer),
        sa.column("api_key", sa.String(36)),
        sa.column("api_key_hash", sa.String(64)),
        sa.column("api_key_prefix", sa.String(16)),
        sa.column("api_key_rotated_at", sa.DateTime(timezone=True)),
    )

    rows = bind.execute(
        sa.select(user.c.id, user.c.api_key).where(user.c.api_key.isnot(None))
    ).fetchall()
    for row in rows:
        raw_key = (row.api_key or "").strip()
        if not raw_key:
            continue
        bind.execute(
            user.update()
            .where(user.c.id == row.id)
            .values(
                api_key_hash=hashlib.sha256(raw_key.encode("utf-8")).hexdigest(),
                api_key_prefix=_legacy_prefix(raw_key),
                api_key_rotated_at=sa.func.now(),
                # Plaintext is unrecoverable from the digest by design.
                api_key=None,
            )
        )

    with op.batch_alter_table("user") as batch_op:
        batch_op.create_index(
            batch_op.f("ix_user_api_key_hash"), ["api_key_hash"], unique=True
        )


def downgrade() -> None:
    with op.batch_alter_table("user") as batch_op:
        batch_op.drop_index(batch_op.f("ix_user_api_key_hash"))
        batch_op.drop_column("api_key_rotated_at")
        batch_op.drop_column("api_key_prefix")
        batch_op.drop_column("api_key_hash")
