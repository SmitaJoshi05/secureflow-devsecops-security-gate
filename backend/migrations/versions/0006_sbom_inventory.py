"""Immutable normalized SBOM inventories.

Revision ID: 0006_sbom
Revises: 0005_gate
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006_sbom"
down_revision: str | Sequence[str] | None = "0005_gate"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "sboms",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("scan_id", sa.Uuid(), sa.ForeignKey("scan_runs.id"), nullable=False),
        sa.Column(
            "credential_id", sa.Uuid(), sa.ForeignKey("integration_credentials.id"), nullable=False
        ),
        sa.Column("format", sa.String(20), nullable=False),
        sa.Column("spec_version", sa.String(20), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("component_count", sa.Integer(), nullable=False),
        sa.Column("matched_count", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("scan_id", "format", name="uq_sbom_scan_format"),
    )
    op.create_table(
        "sbom_components",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("sbom_id", sa.Uuid(), sa.ForeignKey("sboms.id"), nullable=False),
        sa.Column("name", sa.String(512), nullable=False),
        sa.Column("version", sa.String(512), nullable=True),
        sa.Column("purl", sa.String(1024), nullable=True),
        sa.Column("licenses", sa.JSON(), nullable=False),
        sa.Column("matched_findings", sa.Integer(), nullable=False),
    )
    op.create_index("ix_sbom_components_sbom_id", "sbom_components", ["sbom_id"])


def downgrade() -> None:
    op.drop_index("ix_sbom_components_sbom_id", table_name="sbom_components")
    op.drop_table("sbom_components")
    op.drop_table("sboms")
