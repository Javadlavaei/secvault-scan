from __future__ import annotations

from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from secvault import __version__
from secvault.config import DEFAULT_FRONTEND_DIST
from secvault.headers_audit import audit_http_headers
from secvault.sarif import build_sarif_report
from secvault.scanner import SecVaultScanner
from secvault.storage import ScanStorage

FindingStatus = Literal["open", "suppressed", "fixed"]


class SnippetScanRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=250_000)
    filename: str = Field(default="snippet.py", max_length=200)
    language: str = Field(default="python", max_length=32)


class StatusUpdateRequest(BaseModel):
    status: FindingStatus


class HeadersAuditRequest(BaseModel):
    headers: dict[str, str]


_DEMO_SNIPPET = "\n".join(
    [
        "import hashlib",
        "import os",
        "import pickle",
        "import requests",
        "import subprocess",
        "",
        "DEBUG = True",
        "AWS_KEY = \"" + "AKIA" + "IOSFODNN7EXAMPLE\"",
        "GH_TOKEN = \"" + "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8\"",
        "DB_PASSWORD = \"s3cr3t!P9xK2mQ7wR4v\"",
        "",
        "def run_query(cursor, user_id):",
        "    cursor.execute(f\"SELECT * FROM users WHERE id = {user_id}\")",
        "    digest = hashlib.md5(user_id.encode()).hexdigest()",
        "    requests.get(\"https://internal.local/health\", verify=False)",
        "    subprocess.run(f\"echo {user_id}\", shell=True)",
        "    return digest, pickle.loads(b\"\")",
    ]
)


def create_app(
    *,
    db_path: Path | None = None,
    frontend_dist: Path | None = None,
) -> FastAPI:
    app = FastAPI(title="secvault-scan API", version=__version__)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    scanner = SecVaultScanner()
    storage = ScanStorage(db_path=db_path)
    dist_dir = frontend_dist or DEFAULT_FRONTEND_DIST

    @app.get("/health")
    def health() -> dict[str, object]:
        return {
            "status": "ok",
            "version": __version__,
            "engine": scanner.bridge.engine_name,
            "core_version": scanner.bridge.core_version,
        }

    @app.post("/api/v1/scans/snippet")
    def scan_snippet(payload: SnippetScanRequest) -> dict[str, object]:
        result = scanner.scan_snippet(
            payload.code,
            filename=payload.filename,
            language=payload.language,
        )
        return storage.save_scan(
            target=result.target,
            target_type=result.target_type,
            engine=result.engine,
            files_scanned=result.files_scanned,
            duration_ms=result.duration_ms,
            findings=result.findings,
        )

    @app.get("/api/v1/scans")
    def list_scans(limit: int = Query(default=30, ge=1, le=200)) -> dict[str, object]:
        return {"scans": storage.list_scans(limit=limit)}

    @app.get("/api/v1/scans/{scan_id}")
    def get_scan(scan_id: int) -> dict[str, object]:
        scan = storage.get_scan(scan_id)
        if scan is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        return scan

    @app.get("/api/v1/scans/{scan_id}/sarif")
    def get_scan_sarif(scan_id: int) -> dict[str, object]:
        scan = storage.get_scan(scan_id)
        if scan is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        return build_sarif_report(scan, scan["findings"])

    @app.patch("/api/v1/findings/{finding_id}")
    def update_finding(finding_id: int, payload: StatusUpdateRequest) -> dict[str, object]:
        updated = storage.update_finding_status(finding_id, payload.status)
        if updated is None:
            raise HTTPException(status_code=404, detail="Finding not found")
        return updated

    @app.post("/api/v1/audit/headers")
    def audit_headers(payload: HeadersAuditRequest) -> dict[str, object]:
        return audit_http_headers(payload.headers)

    @app.post("/api/v1/demo/seed")
    def seed_demo() -> dict[str, object]:
        result = scanner.scan_snippet(
            _DEMO_SNIPPET,
            filename="demo/insecure_service.py",
            language="python",
        )
        return storage.save_scan(
            target=result.target,
            target_type=result.target_type,
            engine=result.engine,
            files_scanned=result.files_scanned,
            duration_ms=result.duration_ms,
            findings=result.findings,
        )

    if dist_dir.exists():
        assets_dir = dist_dir / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/", include_in_schema=False)
        def serve_index() -> FileResponse:
            return FileResponse(str(dist_dir / "index.html"))

    return app


app = create_app()
