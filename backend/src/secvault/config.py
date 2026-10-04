from __future__ import annotations

import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DB_PATH = Path(os.getenv("SECVAULT_DB_PATH", str(REPO_ROOT / "secvault.db")))
DEFAULT_SCHEMA_PATH = Path(os.getenv("SECVAULT_SCHEMA_PATH", str(REPO_ROOT / "sql" / "schema.sql")))
DEFAULT_NATIVE_LIB = Path(
    os.getenv(
        "SECVAULT_NATIVE_LIB",
        str(REPO_ROOT / "engine-cpp" / "build" / "libsecvault_core.so"),
    )
)
DEFAULT_FRONTEND_DIST = Path(
    os.getenv("SECVAULT_FRONTEND_DIST", str(REPO_ROOT / "frontend" / "dist"))
)

SEVERITY_ORDER = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}
