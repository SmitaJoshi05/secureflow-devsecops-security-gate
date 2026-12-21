"""Send only a previously collected bundle over an authenticated, non-redirecting connection."""

import base64
import json
import re
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import UUID

from secureflow_cli.runner import verify_bundle

MAX_RAW = 6 * 1024 * 1024
MAX_BODY = 8 * 1024 * 1024


class SubmitError(ValueError):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(
        self, req: Request, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        return None


def endpoint(origin: str, project: UUID) -> str:
    parsed = urlsplit(origin)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
        or (parsed.scheme == "http" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"})
    ):
        raise SubmitError("Use an HTTPS origin or loopback HTTP")
    if any(ord(c) < 33 or ord(c) == 127 for c in origin):
        raise SubmitError("Invalid origin")
    _ = parsed.port
    return f"{parsed.scheme}://{parsed.netloc}/api/v1/projects/{project}/scans"


def bundle_body(directory: Path) -> bytes:
    manifest = verify_bundle(directory)
    files = [directory / "manifest.json"] + [
        directory / row["report_file"] for row in manifest["executions"] if row["report_file"]
    ]
    encoded: dict[str, str] = {}
    total = 0
    for file in files:
        if file.is_symlink() or not file.is_file() or file.stat().st_size > MAX_RAW - total:
            raise SubmitError("Bundle exceeds submission limit or is not a regular file")
        with file.open("rb") as stream:
            raw = stream.read(MAX_RAW - total + 1)
        total += len(raw)
        if total > MAX_RAW:
            raise SubmitError("Bundle exceeds submission limit")
        encoded[file.name] = base64.b64encode(raw).decode("ascii")
    body = json.dumps(
        {"manifest": encoded.pop("manifest.json"), "reports": encoded}, separators=(",", ":")
    ).encode()
    if len(body) > MAX_BODY:
        raise SubmitError("Bundle exceeds submission limit")
    return body


def submit(directory: Path, origin: str, project: UUID, token: str, timeout: int) -> dict[str, Any]:
    if not re.fullmatch(r"sfci_[A-Za-z0-9_-]{43}", token):
        raise SubmitError("Set SECUREFLOW_TOKEN to a valid integration credential")
    url = endpoint(origin, project)
    body = bundle_body(directory)
    request = Request(  # noqa: S310 (endpoint validates HTTP(S) scheme)
        url,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    opener = build_opener(ProxyHandler({}), NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            status = response.status
            raw = response.read(65537)
    except HTTPError as exc:
        raise SubmitError(f"Submission rejected (HTTP {exc.code})") from None
    except (URLError, OSError, TimeoutError):
        raise SubmitError("Submission connection failed; retry the same bundle") from None
    if len(raw) > 65536 or status not in (200, 201):
        raise SubmitError("Invalid server response")
    try:
        info = json.loads(raw)
        if UUID(info["project_id"]) != project or info["status"] not in {"complete", "error"}:
            raise ValueError("mismatch")
        scan_id = str(UUID(info["id"]))
        client_run = str(UUID(info["client_run_id"]))
        count = info["finding_count"]
        if type(count) is not int or count < 0:
            raise ValueError("invalid count")
        if client_run != verify_bundle(directory)["run_id"]:
            raise ValueError("mismatch")
    except (ValueError, TypeError, KeyError, RecursionError):
        raise SubmitError("Invalid server response") from None
    return {
        "scan_id": scan_id,
        "client_run_id": client_run,
        "status": info["status"],
        "finding_count": count,
        "replayed": status == 200,
    }
