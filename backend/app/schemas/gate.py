from datetime import datetime
from typing import Annotated, Any
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StringConstraints,
    model_validator,
)

from app.schemas.identity import Environment, Input
from app.schemas.scans import Branch, Commit, Digest, ImageRef


class PolicyRules(Input):
    warn_at: Annotated[StrictInt, Field(ge=0, le=99)]
    block_at: Annotated[StrictInt, Field(ge=1, le=100)]
    max_age_hours: Annotated[StrictInt, Field(ge=1, le=168)]
    require_container: StrictBool = False
    require_sbom: StrictBool = False

    @model_validator(mode="after")
    def thresholds(self) -> "PolicyRules":
        if self.warn_at >= self.block_at:
            raise ValueError("warn_at must be below block_at")
        return self


class PolicyCreate(PolicyRules):
    expected_version: Annotated[StrictInt, Field(ge=0)]


class PolicyOut(BaseModel):
    project_id: UUID
    environment: str
    version: int
    rules: PolicyRules


class Release(Input):
    environment: Environment
    commit_sha: Commit
    branch: Branch
    image_reference: ImageRef | None = None
    archive_sha256: Digest | None = None

    @model_validator(mode="after")
    def exclusive_image(self) -> "Release":
        if self.image_reference and self.archive_sha256:
            raise ValueError("Choose one expected image identity")
        return self


class ExceptionCreate(Input):
    environment: Environment
    finding_id: UUID
    justification: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=10, max_length=500)
    ]
    expires_in_hours: Annotated[StrictInt, Field(ge=1, le=720)]


class ExceptionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    scan_id: UUID
    finding_id: UUID
    environment: str
    policy_version: int
    justification: str
    created_by: UUID
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None


class DecisionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    project_id: UUID
    scan_id: UUID
    environment: str
    policy_version: int
    policy_snapshot: dict[str, Any]
    context: dict[str, Any]
    release: dict[str, Any]
    decision: str
    risk_score: int | None
    reasons: list[dict[str, Any]]
    coverage: dict[str, str]
    created_at: datetime
    expires_at: datetime


class PolicyPreview(PolicyCreate):
    scan_id: UUID


class PreviewOut(BaseModel):
    scan_id: UUID
    policy_version: int
    decision: str
    risk_score: int | None
    reasons: list[dict[str, Any]]
    coverage: dict[str, str]
