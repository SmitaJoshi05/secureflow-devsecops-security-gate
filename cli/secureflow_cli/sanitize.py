"""Allowlist scanner-native metadata without retaining code or secret values."""

import re
from pathlib import Path
from typing import Any

from secureflow_cli.models import ScanKind

MAX_FINDINGS = 30_000
MAX_TEXT = 4000
HEX_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


class InvalidReport(ValueError):
    pass


def mapping(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise InvalidReport("expected object")
    return value


def array(value: Any, *, nullable: bool = False) -> list[Any]:
    if value is None and nullable:
        return []
    if not isinstance(value, list) or len(value) > MAX_FINDINGS:
        raise InvalidReport("invalid or oversized result array")
    return value


def string(value: Any, *, required: bool = False, maximum: int = MAX_TEXT) -> str | None:
    if isinstance(value, str) and 0 < len(value) <= maximum and "\x00" not in value:
        return value
    if required:
        raise InvalidReport("invalid required text field")
    return None


def safe_path(value: Any, target: Path) -> str:
    raw = string(value, required=True, maximum=2048)
    if raw is None:
        raise InvalidReport("invalid path")
    path = Path(raw)
    if path.is_absolute():
        try:
            path = path.relative_to(target)
        except ValueError as exc:
            raise InvalidReport("path outside scan target") from exc
    if ".." in path.parts:
        raise InvalidReport("relative path traversal")
    return path.as_posix()


def integer(value: Any, *, required: bool = False) -> int | None:
    if type(value) is int and 0 <= value <= 2**31 - 1:
        return value
    if required:
        raise InvalidReport("invalid location")
    return None


def select_text(value: dict[str, Any], names: tuple[str, ...]) -> dict[str, Any]:
    return {key: text for key in names if (text := string(value.get(key))) is not None}


def links(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [
        url
        for item in value[:50]
        if (url := string(item, maximum=2048))
        and url.startswith("https://")
        and "@" not in url
        and "?" not in url
        and "#" not in url
    ]


def location(value: Any) -> dict[str, int]:
    source = mapping(value)
    return {
        key: number
        for key in ("line", "col")
        if (number := integer(source.get(key), required=key == "line")) is not None
    }


def semgrep(payload: Any, target: Path) -> tuple[dict[str, Any], int]:
    data = mapping(payload)
    if array(data.get("errors")):
        raise InvalidReport("scanner reported errors")
    results = []
    for raw in array(data.get("results")):
        item = mapping(raw)
        extra = mapping(item.get("extra"))
        metadata = extra.get("metadata", {})
        cwes = []
        if isinstance(metadata, dict):
            source = metadata.get("cwe", [])
            if isinstance(source, str):
                source = [source]
            if isinstance(source, list):
                cwes = [
                    match.group(0)
                    for v in source[:20]
                    if isinstance(v, str) and (match := re.match(r"CWE-\d+", v))
                ]
        results.append(
            {
                "check_id": string(item.get("check_id"), required=True, maximum=256),
                "path": safe_path(item.get("path"), target),
                "start": location(item.get("start")),
                "end": location(item.get("end")),
                "extra": {
                    "severity": string(extra.get("severity"), maximum=32),
                    "metadata": {"cwe": cwes},
                },
            }
        )
    return {
        "version": string(data.get("version"), required=True, maximum=32),
        "results": results,
        "errors": [],
    }, len(results)


def gitleaks(payload: Any, target: Path) -> tuple[list[dict[str, Any]], int]:
    results = []
    for raw in array(payload, nullable=True):
        item = mapping(raw)
        # No Match, Secret, Fingerprint, author, commit message, or snippets.
        result: dict[str, Any] = {
            "RuleID": string(item.get("RuleID"), required=True, maximum=256),
            "File": safe_path(item.get("File"), target),
            "StartLine": integer(item.get("StartLine"), required=True),
        }
        for name in ("EndLine", "StartColumn", "EndColumn"):
            if (number := integer(item.get(name))) is not None:
                result[name] = number
        commit = string(item.get("Commit"), maximum=64)
        if commit and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit):
            result["Commit"] = commit
        results.append(result)
    return results, len(results)


def trivy(payload: Any, kind: ScanKind, target: Path) -> tuple[dict[str, Any], int]:
    data = mapping(payload)
    if data.get("SchemaVersion") != 2:
        raise InvalidReport("unsupported Trivy schema")
    string(data.get("ArtifactName"), required=True, maximum=2048)
    results = []
    count = 0
    for raw in array(data.get("Results"), nullable=True):
        item = mapping(raw)
        result = select_text(item, ("Class", "Type"))
        label = string(item.get("Target"), required=True, maximum=2048)
        if label is None:
            raise InvalidReport("invalid target label")
        if kind != ScanKind.CONTAINER and Path(label).is_absolute():
            label = safe_path(label, target)
        result["Target"] = label
        if kind in (ScanKind.DEPENDENCY, ScanKind.CONTAINER):
            vulnerabilities = []
            for vuln in array(item.get("Vulnerabilities"), nullable=True):
                v = mapping(vuln)
                record = select_text(
                    v,
                    (
                        "PkgName",
                        "InstalledVersion",
                        "FixedVersion",
                        "Severity",
                        "SeveritySource",
                        "Title",
                        "Description",
                        "Status",
                        "PkgPath",
                    ),
                )
                record["VulnerabilityID"] = string(
                    v.get("VulnerabilityID"), required=True, maximum=256
                )
                record["References"] = links(v.get("References"))
                record["PrimaryURL"] = next(iter(links([v.get("PrimaryURL")])), None)
                cvss = {}
                if isinstance(v.get("CVSS"), dict):
                    for source, scores in list(v["CVSS"].items())[:20]:
                        if isinstance(scores, dict) and re.fullmatch(
                            r"[a-zA-Z0-9_.-]{1,40}", source
                        ):
                            cvss[source] = {
                                key: number
                                for key in ("V2Score", "V3Score", "V4Score")
                                if isinstance(number := scores.get(key), (float, int))
                                and not isinstance(number, bool)
                                and 0 <= number <= 10
                            }
                record["CVSS"] = cvss
                identifier = v.get("PkgIdentifier")
                if isinstance(identifier, dict):
                    purl = string(identifier.get("PURL"), maximum=1024)
                    if purl and purl.startswith("pkg:"):
                        record["PkgIdentifier"] = {"PURL": purl}
                vulnerabilities.append(record)
            result["Vulnerabilities"] = vulnerabilities
            count += len(vulnerabilities)
        elif kind == ScanKind.CONFIGURATION:
            findings = []
            for misconfig in array(item.get("Misconfigurations"), nullable=True):
                m = mapping(misconfig)
                record = select_text(
                    m, ("AVDID", "Title", "Description", "Resolution", "Severity", "Status")
                )
                record["ID"] = string(m.get("ID"), required=True, maximum=256)
                record["References"] = links(m.get("References"))
                record["PrimaryURL"] = next(iter(links([m.get("PrimaryURL")])), None)
                cause = m.get("CauseMetadata")
                if isinstance(cause, dict):
                    record["CauseMetadata"] = {
                        k: n
                        for k in ("StartLine", "EndLine")
                        if (n := integer(cause.get(k))) is not None
                    }
                findings.append(record)
            result["Misconfigurations"] = findings
            count += len(findings)
        results.append(result)
        if count > MAX_FINDINGS:
            raise InvalidReport("oversized finding count")
    clean: dict[str, Any] = {
        "SchemaVersion": 2,
        "ArtifactType": string(data.get("ArtifactType"), required=True, maximum=80),
        "Results": results,
    }
    metadata = data.get("Metadata")
    if kind == ScanKind.CONTAINER and isinstance(metadata, dict):
        image_id = string(metadata.get("ImageID"), maximum=71)
        repo_digests = metadata.get("RepoDigests")
        clean["Metadata"] = {
            "ImageID": image_id if image_id and HEX_DIGEST.fullmatch(image_id) else None,
            "RepoDigests": [
                d
                for d in repo_digests[:20]
                if isinstance(d, str)
                and len(d) <= 512
                and HEX_DIGEST.fullmatch(d.rsplit("@", 1)[-1])
                and "@" in d
            ]
            if isinstance(repo_digests, list)
            else [],
        }
    return clean, count


def sanitize(payload: Any, kind: ScanKind, target: Path) -> tuple[Any, int]:
    if kind == ScanKind.SAST:
        return semgrep(payload, target)
    if kind == ScanKind.SECRETS:
        return gitleaks(payload, target)
    return trivy(payload, kind, target)
