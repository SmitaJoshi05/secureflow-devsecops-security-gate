from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import (
    JSON,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class ScanRun(Base):
    __tablename__ = "scan_runs"
    __table_args__ = (
        UniqueConstraint("project_id", "client_run_id", name="uq_scan_project_run"),
        CheckConstraint("status IN ('complete','error')", name="ck_scan_status"),
        Index("ix_scan_project_created", "project_id", "created_at", "id"),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    project_id: Mapped[UUID] = mapped_column(ForeignKey("projects.id"))
    credential_id: Mapped[UUID] = mapped_column(ForeignKey("integration_credentials.id"))
    client_run_id: Mapped[UUID] = mapped_column(Uuid)
    bundle_sha256: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(20))
    commit_sha: Mapped[str | None] = mapped_column(String(64))
    branch: Mapped[str | None] = mapped_column(String(255))
    image_reference: Mapped[str | None] = mapped_column(String(512))
    archive_sha256: Mapped[str | None] = mapped_column(String(64))
    semgrep_rules_sha256: Mapped[str | None] = mapped_column(String(64))
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    executions: Mapped[list[dict[str, Any]]] = mapped_column(JSON)
    finding_count: Mapped[int] = mapped_column(Integer)


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("scan_id", "fingerprint", name="uq_finding_scan_fingerprint"),
        CheckConstraint(
            "severity IN ('critical','high','medium','low','info','unknown')",
            name="ck_finding_severity",
        ),
        CheckConstraint("occurrences >= 1", name="ck_finding_occurrences"),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    scan_id: Mapped[UUID] = mapped_column(ForeignKey("scan_runs.id"), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64))
    category: Mapped[str] = mapped_column(String(40))
    rule_id: Mapped[str] = mapped_column(String(256))
    severity: Mapped[str] = mapped_column(String(20))
    target: Mapped[str] = mapped_column(String(2048))
    line: Mapped[int | None] = mapped_column(Integer)
    package: Mapped[str | None] = mapped_column(String(512))
    installed_version: Mapped[str | None] = mapped_column(String(512))
    fixed_version: Mapped[str | None] = mapped_column(String(512))
    cvss: Mapped[float | None]
    occurrences: Mapped[int] = mapped_column(Integer, default=1)
