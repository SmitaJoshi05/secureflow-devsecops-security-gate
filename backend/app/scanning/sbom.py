"""Bounded, allowlisted package inventory extraction, not full schema validation."""

import hashlib
from dataclasses import dataclass
from typing import Any

from app.scanning.normalize import decode, obj, read_json, required, txt
from app.schemas.sbom import SBOMUpload

MAX_COMPONENTS = 10000
MAX_BYTES = 5 * 1024 * 1024


@dataclass(frozen=True)
class Package:
    name: str
    version: str | None
    purl: str | None
    licenses: tuple[str, ...]


def items(value: Any, limit: int = MAX_COMPONENTS) -> list[Any]:
    if not isinstance(value, list) or len(value) > limit:
        raise ValueError("invalid inventory list")
    return value


def package_url(value: Any) -> str | None:
    result = txt(value, 1024, optional=True)
    if result is not None and not result.startswith("pkg:"):
        raise ValueError("invalid package URL")
    return result


def cdx_packages(data: dict[str, Any]) -> list[Package]:
    result = []
    pending = list(items(data.get("components", [])))
    visited = 0
    while pending:
        row = obj(pending.pop())
        visited += 1
        if visited > MAX_COMPONENTS:
            raise ValueError("component limit")
        pending.extend(items(row.get("components", [])))
        if visited + len(pending) > MAX_COMPONENTS:
            raise ValueError("component limit")
        if required(row.get("type"), 32) not in {
            "library",
            "application",
            "framework",
            "device-driver",
            "firmware",
        }:
            continue
        licenses = set()
        for choice in items(row.get("licenses", []), 32):
            entry = obj(choice)
            if "expression" in entry:
                licenses.add(required(entry["expression"], 512))
            elif "license" in entry:
                license_data = obj(entry["license"])
                identifier = license_data.get("id") or license_data.get("name")
                if identifier:
                    licenses.add(required(identifier, 512))
        result.append(
            Package(
                required(row.get("name"), 512),
                txt(row.get("version"), 512, optional=True),
                package_url(row.get("purl")),
                tuple(sorted(licenses)),
            )
        )
    return result


def spdx_packages(data: dict[str, Any]) -> list[Package]:
    result = []
    roots = set(items(data.get("documentDescribes", [])))
    for link in items(data.get("relationships", []), 50000):
        record = obj(link)
        if record.get("relationshipType") == "DESCRIBES" and record.get(
            "spdxElementId"
        ) == data.get("SPDXID"):
            roots.add(required(record.get("relatedSpdxElement"), 1024))
    for item in items(data.get("packages", [])):
        row = obj(item)
        if row.get("SPDXID") in roots:
            continue
        purls = {
            package_url(ref["referenceLocator"])
            for ref in (obj(value) for value in items(row.get("externalRefs", []), 64))
            if ref.get("referenceType") == "purl"
        }
        if len(purls) > 1:
            raise ValueError("ambiguous package URL")
        licenses = {
            required(row[key], 512)
            for key in ("licenseDeclared", "licenseConcluded")
            if row.get(key) not in (None, "NOASSERTION", "NONE")
        }
        result.append(
            Package(
                required(row.get("name"), 512),
                txt(row.get("versionInfo"), 512, optional=True),
                next(iter(purls), None),
                tuple(sorted(licenses)),
            )
        )
    return result


def normalize(payload: SBOMUpload) -> tuple[str, list[Package]]:
    raw = decode(payload.document)
    if len(raw) > MAX_BYTES or hashlib.sha256(raw).hexdigest() != payload.sha256:
        raise ValueError("invalid inventory digest")
    data = obj(read_json(raw))
    if payload.format == "cyclonedx":
        version = required(data.get("specVersion"), 20)
        if data.get("bomFormat") != "CycloneDX" or version not in {"1.4", "1.5", "1.6", "1.7"}:
            raise ValueError("unsupported CycloneDX document")
        packages = cdx_packages(data)
    else:
        version = required(data.get("spdxVersion"), 20)
        if version not in {"SPDX-2.2", "SPDX-2.3"} or data.get("SPDXID") != "SPDXRef-DOCUMENT":
            raise ValueError("unsupported SPDX document")
        packages = spdx_packages(data)
    # Preserve distinct PURLs; merge duplicate entries and license labels deterministically.
    merged: dict[tuple[str, str | None, str | None], set[str]] = {}
    for package in packages:
        key = (package.name, package.version, package.purl)
        values = merged.setdefault(key, set())
        values.update(package.licenses)
        if len(values) > 32:
            raise ValueError("license limit")
    rows = [Package(*key, tuple(sorted(values))) for key, values in merged.items()]
    return version, sorted(rows, key=lambda p: (p.name, p.version or "", p.purl or ""))
