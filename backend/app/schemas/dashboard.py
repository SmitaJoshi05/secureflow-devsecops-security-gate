from pydantic import BaseModel

from app.schemas.gate import DecisionOut
from app.schemas.risk import RiskOut
from app.schemas.scans import ScanOut


class Overview(BaseModel):
    total_scans: int
    latest_scan: ScanOut | None
    severity_counts: dict[str, int]
    latest_assessment: RiskOut | None
    latest_decision: DecisionOut | None
    decision_counts: dict[str, int]
