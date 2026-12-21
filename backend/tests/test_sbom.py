# ruff: noqa: F811
from test_gate import evaluate, ingest, setup  # noqa: F401
from test_identity import client, create_project, credential, login, write_headers  # noqa: F401
from test_scans import encode


def payload(format="cyclonedx", empty=False):
    if format == "cyclonedx":
        document = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": []
            if empty
            else [
                {
                    "type": "library",
                    "name": "example",
                    "version": "1.0",
                    "purl": "pkg:pypi/example@1.0",
                    "licenses": [{"license": {"id": "MIT"}}],
                    "description": "DO_NOT_STORE",
                },
                {
                    "type": "library",
                    "name": "example",
                    "version": "1.0",
                    "purl": "pkg:pypi/example@1.0",
                },
                {"type": "library", "name": "other", "version": "2.0"},
            ],
        }
    else:
        document = {
            "SPDXID": "SPDXRef-DOCUMENT",
            "spdxVersion": "SPDX-2.3",
            "packages": [
                {
                    "name": "example",
                    "versionInfo": "1.0",
                    "externalRefs": [
                        {"referenceType": "purl", "referenceLocator": "pkg:pypi/example@1.0"}
                    ],
                    "licenseDeclared": "MIT",
                    "licenseConcluded": "NOASSERTION",
                }
            ],
        }
    encoded, sha = encode(document)
    return {
        "format": format,
        "document": encoded,
        "sha256": sha,
        "commit_sha": "a" * 40,
        "branch": "main",
        "archive_sha256": "b" * 64,
    }


def routes(pid, sid):
    read = f"/api/v1/projects/{pid}/scans/{sid}/sboms"
    return read, read.replace("/api/v1/", "/api/v1/integrations/")


def test_inventory_formats_replay_and_matches(client, setup):
    pid, auth = setup
    sid = ingest(client, setup, "all")
    read, write = routes(pid, sid)
    assert client.get(read).json() == []
    for format in ("cyclonedx", "spdx"):
        body = payload(format)
        res = client.post(write, headers=auth, json=body)
        assert res.status_code == 201, res.text
        row = res.json()
        assert row["component_count"] == (2 if format == "cyclonedx" else 1)
        assert row["matched_count"] == 1
        replay = client.post(write, headers=auth, json=body)
        assert replay.status_code == 200 and replay.json()["id"] == row["id"]
        components = client.get(f"{read}/{row['id']}/components", params={"matched": True}).json()
        assert len(components) == 1
        assert components[0]["name"] == "example" and components[0]["matched_findings"] == 1
        assert "DO_NOT_STORE" not in str(components)
        assert client.get(f"{read}/{row['id']}/components", params={"q": "%"}).json() == []
    assert len(client.get(read).json()) == 2
    assert client.post(write, headers=auth, json=payload(empty=True)).status_code == 409


def test_inventory_identity_scope_and_hash(client, setup):
    pid, auth = setup
    sid = ingest(client, setup, "clean")
    read, write = routes(pid, sid)
    for change in ({"sha256": "0" * 64}, {"commit_sha": "c" * 40}, {"archive_sha256": None}):
        assert client.post(write, headers=auth, json={**payload(), **change}).status_code == 422
    token = credential(client, pid, ["scan:evaluate"])["token"]
    assert (
        client.post(write, headers={"Authorization": "Bearer " + token}, json=payload()).status_code
        == 403
    )
    other = create_project(client, "Other")
    assert client.post(routes(other, sid)[1], headers=auth, json=payload()).status_code == 403
    login(client, "auditor")
    assert client.get(read).status_code == 404


def test_required_inventory_blocks_then_passes(client, setup):
    pid, auth = setup
    sid = ingest(client, setup, "clean")
    policy = f"/api/v1/projects/{pid}/gate-policies/development"
    response = client.post(
        policy,
        headers=write_headers(client),
        json={
            "expected_version": 0,
            "warn_at": 65,
            "block_at": 85,
            "max_age_hours": 72,
            "require_sbom": True,
        },
    )
    assert response.status_code == 201, response.text
    blocked = evaluate(client, setup, sid)
    assert blocked["decision"] == "BLOCK"
    assert "missing_sbom" in {r["code"] for r in blocked["reasons"]}
    _, write = routes(pid, sid)
    assert client.post(write, headers=auth, json=payload(empty=True)).status_code == 201
    assert evaluate(client, setup, sid)["decision"] == "BLOCK"
    assert client.post(write, headers=auth, json=payload("spdx")).status_code == 201
    result = evaluate(client, setup, sid)
    assert result["decision"] == "PASS"
    assert result["coverage"]["sbom"] == "complete"
    assert len(result["context"]["sboms"]) == 2


def test_untrusted_inventory_rejects_malformed_and_excludes_files(client, setup):
    pid, auth = setup
    sid = ingest(client, setup, "clean")
    read, write = routes(pid, sid)
    base = payload()
    cases = [
        {"bomFormat": "CycloneDX", "specVersion": "9.0", "components": []},
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{"type": "library", "name": "bad\nname"}],
        },
        {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": "invalid"},
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{"type": "library", "name": "example", "purl": "https://example.test"}],
        },
    ]
    for document in cases:
        encoded, sha = encode(document)
        result = client.post(write, headers=auth, json={**base, "document": encoded, "sha256": sha})
        assert result.status_code == 422
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {"type": "file", "name": "/private/path"},
            {
                "type": "library",
                "name": "safe",
                "version": "1",
                "components": [{"type": "library", "name": "nested", "version": "2"}],
            },
        ],
    }
    encoded, sha = encode(document)
    result = client.post(write, headers=auth, json={**base, "document": encoded, "sha256": sha})
    assert result.status_code == 201, result.text
    assert result.json()["component_count"] == 2
    components = client.get(f"{read}/{result.json()['id']}/components").json()
    assert {c["name"] for c in components} == {"safe", "nested"}
