from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.identity import Input
from app.schemas.scans import Branch, Commit, Digest, ImageRef


class SBOMUpload(Input):
    format: Literal["cyclonedx", "spdx"]
    sha256: Digest
    commit_sha: Commit
    branch: Branch
    archive_sha256: Digest | None = None
    image_reference: ImageRef | None = None
    document: str = Field(min_length=1, max_length=6990508)


class SBOMOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    scan_id: UUID
    format: str
    spec_version: str
    sha256: str
    component_count: int
    matched_count: int
    created_at: datetime


class ComponentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    name: str
    version: str | None
    purl: str | None
    licenses: list[str]
    matched_findings: int


class InventoryChanges(BaseModel):
    baseline_scan_id: UUID | None
    baseline_sbom_id: UUID | None
    added_count: int
    removed_count: int
    rows: list[ComponentOut]
