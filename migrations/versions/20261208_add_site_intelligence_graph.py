"""Persistent, owner-isolated site graph and scan-learning memory.

Revision ID: 20261208_site_intel
Revises: b7d2f9a4c1e6
Create Date: 2026-12-08
"""
from alembic import op
import sqlalchemy as sa


revision = "20261208_site_intel"
down_revision = "b7d2f9a4c1e6"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "site_profile",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("owner_id", sa.Integer(), nullable=False),
        sa.Column("profile_key", sa.String(length=64), nullable=False),
        sa.Column("canonical_origin", sa.String(length=512), nullable=False),
        sa.Column("scope_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("graph_fingerprint", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("graph_json", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("scan_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_scan_id", sa.String(length=36), nullable=True),
        sa.Column("last_scan_status", sa.String(length=20), nullable=True),
        sa.Column("last_scan_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["owner_id"], ["user.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["last_scan_id"], ["scan.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("owner_id", "profile_key", name="uq_site_profile_owner_key"),
    )
    op.create_index("ix_site_profile_owner_id", "site_profile", ["owner_id"], unique=False)
    op.create_index("ix_site_profile_origin", "site_profile", ["canonical_origin"], unique=False)

    op.create_table(
        "site_asset",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("profile_id", sa.Integer(), nullable=False),
        sa.Column("asset_key", sa.String(length=64), nullable=False),
        sa.Column("asset_type", sa.String(length=48), nullable=False),
        sa.Column("locator", sa.String(length=2048), nullable=False, server_default=""),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("state", sa.String(length=20), nullable=False, server_default="active"),
        sa.Column("attributes_json", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["profile_id"], ["site_profile.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("profile_id", "asset_key", name="uq_site_asset_profile_key"),
    )
    op.create_index("ix_site_asset_profile_id", "site_asset", ["profile_id"], unique=False)
    op.create_index("ix_site_asset_asset_type", "site_asset", ["asset_type"], unique=False)
    op.create_index("ix_site_asset_profile_type", "site_asset", ["profile_id", "asset_type"], unique=False)

    op.create_table(
        "site_relation",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("profile_id", sa.Integer(), nullable=False),
        sa.Column("relation_key", sa.String(length=64), nullable=False),
        sa.Column("source_asset_key", sa.String(length=64), nullable=False),
        sa.Column("target_asset_key", sa.String(length=64), nullable=False),
        sa.Column("relation_type", sa.String(length=48), nullable=False),
        sa.Column("attributes_json", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["profile_id"], ["site_profile.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("profile_id", "relation_key", name="uq_site_relation_profile_key"),
    )
    op.create_index("ix_site_relation_profile_id", "site_relation", ["profile_id"], unique=False)
    op.create_index("ix_site_relation_relation_type", "site_relation", ["relation_type"], unique=False)
    op.create_index("ix_site_relation_profile_type", "site_relation", ["profile_id", "relation_type"], unique=False)

    op.create_table(
        "site_test_memory",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("profile_id", sa.Integer(), nullable=False),
        sa.Column("memory_key", sa.String(length=64), nullable=False),
        sa.Column("memory_type", sa.String(length=32), nullable=False),
        sa.Column("module_name", sa.String(length=96), nullable=False, server_default=""),
        sa.Column("asset_key", sa.String(length=64), nullable=True),
        sa.Column("result_state", sa.String(length=32), nullable=False),
        sa.Column("target_fingerprint", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("evidence_fingerprint", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("observation_count", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("next_review_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_scan_id", sa.String(length=36), nullable=True),
        sa.Column("metadata_json", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["profile_id"], ["site_profile.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["last_scan_id"], ["scan.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("profile_id", "memory_key", name="uq_site_memory_profile_key"),
    )
    op.create_index("ix_site_test_memory_profile_id", "site_test_memory", ["profile_id"], unique=False)
    op.create_index("ix_site_memory_profile_module", "site_test_memory", ["profile_id", "module_name"], unique=False)
    op.create_index("ix_site_memory_review", "site_test_memory", ["profile_id", "next_review_at"], unique=False)


def downgrade():
    op.drop_index("ix_site_memory_review", table_name="site_test_memory")
    op.drop_index("ix_site_memory_profile_module", table_name="site_test_memory")
    op.drop_index("ix_site_test_memory_profile_id", table_name="site_test_memory")
    op.drop_table("site_test_memory")

    op.drop_index("ix_site_relation_profile_type", table_name="site_relation")
    op.drop_index("ix_site_relation_relation_type", table_name="site_relation")
    op.drop_index("ix_site_relation_profile_id", table_name="site_relation")
    op.drop_table("site_relation")

    op.drop_index("ix_site_asset_profile_type", table_name="site_asset")
    op.drop_index("ix_site_asset_asset_type", table_name="site_asset")
    op.drop_index("ix_site_asset_profile_id", table_name="site_asset")
    op.drop_table("site_asset")

    op.drop_index("ix_site_profile_origin", table_name="site_profile")
    op.drop_index("ix_site_profile_owner_id", table_name="site_profile")
    op.drop_table("site_profile")
