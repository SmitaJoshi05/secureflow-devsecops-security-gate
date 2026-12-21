from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import JSON, DateTime, ForeignKey, Integer, String, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class SBOM(Base):
    __tablename__ = "sboms"
    __table_args__ = (UniqueConstraint("scan_id", "format", name="uq_sbom_scan_format"),)
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    scan_id: Mapped[UUID] = mapped_column(ForeignKey("scan_runs.id"))
    credential_id: Mapped[UUID] = mapped_column(ForeignKey("integration_credentials.id"))
    format: Mapped[str] = mapped_column(String(20))
    spec_version: Mapped[str] = mapped_column(String(20))
    sha256: Mapped[str] = mapped_column(String(64))
    component_count: Mapped[int] = mapped_column(Integer)
    matched_count: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class Component(Base):
    __tablename__ = "sbom_components"
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    sbom_id: Mapped[UUID] = mapped_column(ForeignKey("sboms.id"), index=True)
    name: Mapped[str] = mapped_column(String(512))
    version: Mapped[str | None] = mapped_column(String(512))
    purl: Mapped[str | None] = mapped_column(String(1024))
    licenses: Mapped[list[str]] = mapped_column(JSON)
    matched_findings: Mapped[int] = mapped_column(Integer)
