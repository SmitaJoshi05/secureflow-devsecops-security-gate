"""Evaluate a release against server policy; fail closed on invalid responses."""

import json
import re
from datetime import UTC, datetime
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener
from uuid import UUID

from secureflow_cli.submit import NoRedirect, SubmitError, endpoint


def evaluate_gate(
    origin: str, project: UUID, scan: UUID, token: str, release: dict[str, Any], timeout: int
) -> dict[str, Any]:
    if not re.fullmatch(r"sfci_[A-Za-z0-9_-]{43}", token):
        raise SubmitError("Set SECUREFLOW_TOKEN to a valid integration credential")
    base = endpoint(origin, project)
    url = (
        base.replace("/api/v1/projects/", "/api/v1/integrations/projects/")
        + f"/{scan}/gate-decisions"
    )
    req = Request(  # noqa: S310 (endpoint validates HTTP(S))
        url,
        data=json.dumps(release).encode(),
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    try:
        with build_opener(ProxyHandler({}), NoRedirect()).open(req, timeout=timeout) as response:
            status = response.status
            raw = response.read(65537)
    except HTTPError as exc:
        raise SubmitError(f"Gate request rejected (HTTP {exc.code})") from None
    except (URLError, OSError, TimeoutError):
        raise SubmitError("Gate unavailable; deployment must not proceed") from None
    if status != 201 or len(raw) > 65536:
        raise SubmitError("Invalid gate response")
    try:
        result = json.loads(raw)
        if (
            UUID(result["project_id"]) != project
            or UUID(result["scan_id"]) != scan
            or result["environment"] != release["environment"]
            or result["release"] != release
            or result["decision"] not in {"PASS", "WARN", "BLOCK"}
        ):
            raise ValueError("mismatch")
        _ = UUID(result["id"])
        created = datetime.fromisoformat(result["created_at"])
        expires = datetime.fromisoformat(result["expires_at"])
        if created.tzinfo is None or expires.tzinfo is None or expires < created:
            raise ValueError("invalid timestamps")
        if result["decision"] != "BLOCK" and expires <= datetime.now(UTC):
            raise ValueError("expired decision")
        if not isinstance(result["reasons"], list) or any(
            not isinstance(r, dict)
            or r.get("action") not in {"BLOCK", "WARN"}
            or not isinstance(r.get("code"), str)
            for r in result["reasons"]
        ):
            raise ValueError("invalid reasons")
        actions = {r["action"] for r in result["reasons"]}
        expected = "BLOCK" if "BLOCK" in actions else "WARN" if "WARN" in actions else "PASS"
        if result["decision"] != expected:
            raise ValueError("inconsistent decision")
    except (ValueError, TypeError, KeyError, RecursionError, AttributeError):
        raise SubmitError("Invalid or expired gate response; deployment must not proceed") from None
    return result  # type: ignore[no-any-return]
