from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from secvault.app import create_app


def _client(tmp_path: Path) -> TestClient:
    app = create_app(db_path=tmp_path / "test.db", frontend_dist=tmp_path / "no-dist")
    return TestClient(app)


def test_health_reports_cpp20_engine(tmp_path: Path) -> None:
    client = _client(tmp_path)
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["engine"] == "cpp20"


def test_snippet_scan_triage_and_sarif_flow(tmp_path: Path) -> None:
    client = _client(tmp_path)
    aws = "AKIA" + "IOSFODNN7EXAMPLE"
    code = f'AWS = "{aws}"\neval("1+1")\n'
    create = client.post(
        "/api/v1/scans/snippet",
        json={"code": code, "filename": "api.py", "language": "python"},
    )
    assert create.status_code == 200
    scan = create.json()
    assert scan["engine"] == "cpp20"
    assert scan["total_findings"] == 2
    assert scan["critical_count"] == 2

    scan_id = scan["id"]
    finding_id = scan["findings"][0]["id"]

    listing = client.get("/api/v1/scans")
    assert listing.status_code == 200
    assert len(listing.json()["scans"]) == 1

    patched = client.patch(
        f"/api/v1/findings/{finding_id}",
        json={"status": "suppressed"},
    )
    assert patched.status_code == 200
    assert patched.json()["status"] == "suppressed"

    sarif = client.get(f"/api/v1/scans/{scan_id}/sarif")
    assert sarif.status_code == 200
    sarif_body = sarif.json()
    assert sarif_body["version"] == "2.1.0"
    assert len(sarif_body["runs"][0]["results"]) == 2
    assert any(
        r["properties"]["status"] == "suppressed"
        for r in sarif_body["runs"][0]["results"]
    )


def test_headers_audit_and_demo_seed(tmp_path: Path) -> None:
    client = _client(tmp_path)
    audit = client.post(
        "/api/v1/audit/headers",
        json={
            "headers": {
                "Strict-Transport-Security": "max-age=31536000",
                "X-Content-Type-Options": "nosniff",
            }
        },
    )
    assert audit.status_code == 200
    assert audit.json()["score"] == 45

    bad_cookie = client.post(
        "/api/v1/audit/headers",
        json={
            "headers": {
                "Strict-Transport-Security": "max-age=31536000",
                "X-Content-Type-Options": "nosniff",
                "Set-Cookie": "sid=123",
            }
        },
    )
    assert bad_cookie.status_code == 200
    assert bad_cookie.json()["score"] == 35

    seeded = client.post("/api/v1/demo/seed")
    assert seeded.status_code == 200
    assert seeded.json()["total_findings"] >= 7
    assert client.get("/api/v1/scans/9999").status_code == 404
