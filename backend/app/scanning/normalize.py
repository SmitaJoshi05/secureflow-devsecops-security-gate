"""Validate untrusted collector bundles and retain only normalized allowlisted metadata."""

import base64
import binascii
import hashlib
import json
import math
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

from app.schemas.scans import Bundle, Manifest

VERSIONS = {"semgrep": "1.190.0", "trivy": "0.77.0", "gitleaks": "8.30.1"}
MAX_RAW = 6 * 1024 * 1024
MAX_FINDINGS = 10000
SEVERITIES = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "unknown": 0}


class InvalidBundle(ValueError):
    pass


def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise InvalidBundle("duplicate key")
        result[key] = value
    return result


def reject_constant(_: str) -> Any:
    raise InvalidBundle("invalid JSON number")


def read_json(raw: bytes) -> Any:
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject_constant)


def decode(value: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise InvalidBundle("invalid encoding") from exc


def obj(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise InvalidBundle("expected object")
    return value


def arr(value: Any) -> list[Any]:
    if not isinstance(value, list) or len(value) > MAX_FINDINGS:
        raise InvalidBundle("invalid result list")
    return value


def txt(value: Any, limit: int = 2048, optional: bool = False) -> str | None:
    if value is None and optional:
        return None
    if (
        not isinstance(value, str)
        or len(value) > limit
        or not value
        or any(ord(c) < 32 or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF for c in value)
    ):
        raise InvalidBundle("invalid text")
    return value


def required(value: Any, limit: int = 2048) -> str:
    result = txt(value, limit)
    if result is None:
        raise InvalidBundle("missing text")
    return result


def path(value: Any) -> str:
    raw = required(value)
    parsed = PurePosixPath(raw)
    if parsed.is_absolute() or ".." in parsed.parts or "\\" in raw:
        raise InvalidBundle("invalid source path")
    return parsed.as_posix()


def line(value: Any) -> int:
    if type(value) is not int or not 1 <= value <= 2**31 - 1:
        raise InvalidBundle("invalid line")
    return value


def severity(value: Any, sast: bool = False) -> str:
    if value is None:
        return "unknown"
    normalized = required(value, 32).lower()
    if sast:
        normalized = {"error": "high", "warning": "medium", "info": "low"}.get(
            normalized, normalized
        )
    return normalized if normalized in SEVERITIES else "unknown"


def max_cvss(value: Any) -> float | None:
    values = []
    if isinstance(value, dict):
        for source in value.values():
            if isinstance(source, dict):
                for k in ("V2Score", "V3Score", "V4Score"):
                    score = source.get(k)
                    if (
                        isinstance(score, (int, float))
                        and not isinstance(score, bool)
                        and math.isfinite(score)
                        and 0 <= score <= 10
                    ):
                        values.append(float(score))
    return max(values, default=None)


def finding(
    kind: str,
    rule: str,
    target: str,
    level: str,
    location: int | None = None,
    package: str | None = None,
    installed: str | None = None,
    fixed: str | None = None,
    cvss: float | None = None,
) -> dict[str, Any]:
    identity = [kind, rule, target, location, package, installed]
    fingerprint = hashlib.sha256(
        json.dumps(identity, ensure_ascii=True, separators=(",", ":")).encode()
    ).hexdigest()
    return {
        "fingerprint": fingerprint,
        "category": kind,
        "rule_id": rule,
        "target": target,
        "severity": level,
        "line": location,
        "package": package,
        "installed_version": installed,
        "fixed_version": fixed,
        "cvss": cvss,
        "occurrences": 1,
    }


def normalize(kind: str, payload: Any) -> list[dict[str, Any]]:
    results = []
    if kind == "gitleaks:secrets":
        for item in arr(payload):
            row = obj(item)
            results.append(
                finding(
                    kind,
                    required(row.get("RuleID"), 256),
                    path(row.get("File")),
                    "high",
                    line(row.get("StartLine")),
                )
            )
    elif kind == "semgrep:sast":
        data = obj(payload)
        if data.get("version") != VERSIONS["semgrep"] or arr(data.get("errors")):
            raise InvalidBundle("invalid Semgrep report")
        for item in arr(data.get("results")):
            row = obj(item)
            results.append(
                finding(
                    kind,
                    required(row.get("check_id"), 256),
                    path(row.get("path")),
                    severity(obj(row.get("extra")).get("severity"), sast=True),
                    line(obj(row.get("start")).get("line")),
                )
            )
    else:
        data = obj(payload)
        if type(data.get("SchemaVersion")) is not int or data["SchemaVersion"] != 2:
            raise InvalidBundle("invalid Trivy report")
        if data.get("ArtifactType") != (
            "container_image" if kind == "trivy:container" else "filesystem"
        ):
            raise InvalidBundle("invalid artifact type")
        for item in arr(data.get("Results")):
            row = obj(item)
            target = required(row.get("Target"))
            if kind != "trivy:container":
                target = path(target)
            if kind == "trivy:configuration":
                for item in arr(row.get("Misconfigurations")):
                    m = obj(item)
                    start = obj(m.get("CauseMetadata", {})).get("StartLine")
                    results.append(
                        finding(
                            kind,
                            required(m.get("ID"), 256),
                            target,
                            severity(m.get("Severity")),
                            line(start) if start else None,
                        )
                    )
            else:
                for item in arr(row.get("Vulnerabilities")):
                    v = obj(item)
                    results.append(
                        finding(
                            kind,
                            required(v.get("VulnerabilityID"), 256),
                            target,
                            severity(v.get("Severity")),
                            package=required(v.get("PkgName"), 512),
                            installed=txt(v.get("InstalledVersion"), 512, True),
                            fixed=txt(v.get("FixedVersion"), 512, True),
                            cvss=max_cvss(v.get("CVSS")),
                        )
                    )
            if len(results) > MAX_FINDINGS:
                raise InvalidBundle("too many findings")
    return results


@dataclass
class Normalized:
    manifest: Manifest
    digest: str
    findings: list[dict[str, Any]]


def normalize_bundle(bundle: Bundle) -> Normalized:
    raw = decode(bundle.manifest)
    manifest = Manifest.model_validate(read_json(raw))
    total = len(raw)
    hashes = {"manifest": hashlib.sha256(raw).hexdigest()}
    if (
        manifest.started_at.tzinfo is None
        or manifest.finished_at.tzinfo is None
        or manifest.started_at > manifest.finished_at
    ):
        raise InvalidBundle("invalid timestamp")
    kinds = {e.kind for e in manifest.executions}
    if len(kinds) != len(manifest.executions):
        raise InvalidBundle("duplicate scanner")
    if ("trivy:container" in kinds) != bool(
        manifest.image_reference or manifest.archive_sha256
    ) or (manifest.image_reference and manifest.archive_sha256):
        raise InvalidBundle("invalid image identity")
    if ("semgrep:sast" in kinds) != bool(manifest.semgrep_rules_sha256):
        raise InvalidBundle("invalid rules identity")
    if (manifest.status == "complete") != all(e.status == "complete" for e in manifest.executions):
        raise InvalidBundle("inconsistent status")
    expected = set()
    findings: dict[str, dict[str, Any]] = {}
    count = 0
    for e in manifest.executions:
        if (
            e.started_at.tzinfo is None
            or e.finished_at.tzinfo is None
            or not manifest.started_at <= e.started_at <= e.finished_at <= manifest.finished_at
        ):
            raise InvalidBundle("invalid execution timestamp")
        if e.status != "complete":
            if (
                any(x is not None for x in (e.report_file, e.report_sha256, e.finding_count))
                or e.error_code is None
            ):
                raise InvalidBundle("invalid failed execution")
            continue
        name = e.kind.replace(":", "-") + ".json"
        if (
            e.report_file != name
            or name not in bundle.reports
            or e.version != VERSIONS[e.kind.split(":")[0]]
            or e.error_code is not None
        ):
            raise InvalidBundle("invalid execution metadata")
        expected.add(name)
        raw = decode(bundle.reports[name])
        total += len(raw)
        if total > MAX_RAW or hashlib.sha256(raw).hexdigest() != e.report_sha256:
            raise InvalidBundle("invalid report size or hash")
        hashes[name] = e.report_sha256
        rows = normalize(e.kind, read_json(raw))
        count += len(rows)
        if (
            count > MAX_FINDINGS
            or len(rows) != e.finding_count
            or e.exit_code != ((1 if e.kind == "semgrep:sast" else 10) if rows else 0)
        ):
            raise InvalidBundle("inconsistent finding count or exit status")
        for row in rows:
            key = row["fingerprint"]
            if key in findings:
                old = findings[key]
                old["occurrences"] += 1
                pair = {row["severity"], old["severity"]}
                if "critical" in pair:
                    old["severity"] = "critical"
                elif "unknown" in pair:
                    old["severity"] = "unknown"
                elif SEVERITIES[row["severity"]] > SEVERITIES[old["severity"]]:
                    old["severity"] = row["severity"]
                scores = [s for s in (old["cvss"], row["cvss"]) if s is not None]
                old["cvss"] = max(scores, default=None)
            else:
                findings[key] = row
    if expected != set(bundle.reports):
        raise InvalidBundle("unexpected report")
    digest = hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()
    return Normalized(manifest, digest, list(findings.values()))
