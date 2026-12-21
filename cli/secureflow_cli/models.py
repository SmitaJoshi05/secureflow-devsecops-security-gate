from dataclasses import dataclass
from enum import StrEnum


class ScanKind(StrEnum):
    SAST = "semgrep:sast"
    DEPENDENCY = "trivy:dependency"
    CONFIGURATION = "trivy:configuration"
    SECRETS = "gitleaks:secrets"
    CONTAINER = "trivy:container"


class Status(StrEnum):
    COMPLETE = "complete"
    MISSING_TOOL = "missing_tool"
    UNSUPPORTED_VERSION = "unsupported_version"
    FAILED = "failed"
    TIMEOUT = "timeout"
    INVALID_REPORT = "invalid_report"


VERSIONS = {"semgrep": "1.190.0", "trivy": "0.77.0", "gitleaks": "8.30.1"}


@dataclass(frozen=True)
class Execution:
    kind: str
    status: Status
    version: str | None
    started_at: str
    finished_at: str
    exit_code: int | None = None
    finding_count: int | None = None
    report_file: str | None = None
    report_sha256: str | None = None
    error_code: str | None = None
