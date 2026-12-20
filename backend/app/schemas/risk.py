from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from app.schemas.identity import Environment, Input
from app.schemas.scans import FindingOut


class RiskCreate(Input):
    environment: Environment


class RiskOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    scan_id: UUID
    model_version: str
    context_sha256: str
    criticality: str
    exposure: str
    environment: str
    evidence_state: str
    coverage: dict[str, str]
    risk_score: int | None
    risk_level: str
    finding_count: int
    estimated_count: int
    severity_counts: dict[str, int]
    risk_counts: dict[str, int]
    created_at: datetime


class FindingRiskOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    finding_id: UUID
    score: int
    level: str
    estimated: bool
    rationale: dict[str, Any]


class RankedFindingOut(FindingRiskOut):
    finding: FindingOut
