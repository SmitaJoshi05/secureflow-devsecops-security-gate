from datetime import datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StringConstraints

from app.schemas.identity import Input

Kind = Literal[
    "semgrep:sast", "trivy:dependency", "trivy:configuration", "gitleaks:secrets", "trivy:container"
]
ExecutionStatus = Literal[
    "complete", "missing_tool", "unsupported_version", "failed", "timeout", "invalid_report"
]
Digest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
Commit = Annotated[str, StringConstraints(pattern=r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")]
Branch = Annotated[str, StringConstraints(pattern=r"^[a-zA-Z0-9._/-]{1,255}$")]
ImageRef = Annotated[
    str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._:/-]{0,400}@sha256:[0-9a-f]{64}$")
]


class Bundle(Input):
    manifest: str = Field(min_length=1, max_length=65536)
    reports: dict[str, str] = Field(max_length=5)


class Execution(Input):
    kind: Kind
    status: ExecutionStatus
    version: Annotated[str, StringConstraints(pattern=r"^\d{1,8}\.\d{1,8}\.\d{1,8}$")] | None
    started_at: datetime
    finished_at: datetime
    exit_code: StrictInt | None
    finding_count: Annotated[StrictInt, Field(ge=0, le=10000)] | None
    report_file: Annotated[str, StringConstraints(max_length=128)] | None
    report_sha256: Digest | None
    error_code: (
        Literal[
            "tool_probe_failed",
            "scanner_execution_failed",
            "invalid_scanner_output",
            "archive_changed_during_scan",
        ]
        | None
    )


class Manifest(Input):
    schema_version: Literal[1]
    run_id: UUID
    started_at: datetime
    finished_at: datetime
    target_name: Annotated[str, StringConstraints(min_length=1, max_length=255)]
    commit_sha: Commit | None
    branch: Branch | None
    image_reference: ImageRef | None
    archive_sha256: Digest | None
    status: Literal["complete", "error"]
    executions: list[Execution] = Field(min_length=1, max_length=5)
    semgrep_rules_sha256: Digest | None


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    project_id: UUID
    client_run_id: UUID
    bundle_sha256: str
    status: str
    commit_sha: str | None
    branch: str | None
    image_reference: str | None
    archive_sha256: str | None
    semgrep_rules_sha256: str | None
    started_at: datetime
    finished_at: datetime
    created_at: datetime
    executions: list[dict[str, Any]]
    finding_count: int


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    fingerprint: str
    category: str
    rule_id: str
    severity: str
    target: str
    line: int | None
    package: str | None
    installed_version: str | None
    fixed_version: str | None
    cvss: float | None
    occurrences: int


class FindingOccurrence(BaseModel):
    scan_id: UUID
    finding_id: UUID
    created_at: datetime
    commit_sha: str | None
    severity: str
    occurrences: int
