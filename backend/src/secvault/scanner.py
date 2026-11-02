from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path

from secvault.ast_sast import scan_python_ast
from secvault.config import SEVERITY_ORDER
from secvault.native_bridge import NativeScannerBridge, RawFinding

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".pytest_cache",
    ".ruff_cache",
}
MAX_FILE_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class ScanResult:
    target: str
    target_type: str
    engine: str
    files_scanned: int
    duration_ms: float
    findings: list[RawFinding]


def _is_binary(data: bytes) -> bool:
    return b"\x00" in data[:4096]


class SecVaultScanner:
    def __init__(self, bridge: NativeScannerBridge | None = None) -> None:
        self.bridge = bridge or NativeScannerBridge()

    def scan_snippet(
        self,
        code: str,
        filename: str = "snippet.py",
        language: str = "python",
    ) -> ScanResult:
        t0 = time.perf_counter()
        findings = self.bridge.scan_secrets(code, file_path=filename)
        if language.lower() in {"python", "py"} or filename.endswith(".py"):
            findings.extend(scan_python_ast(code, file_path=filename))
        findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.line, f.rule_id))
        elapsed = (time.perf_counter() - t0) * 1000.0
        return ScanResult(
            target=filename,
            target_type="snippet",
            engine=self.bridge.engine_name,
            files_scanned=1,
            duration_ms=round(elapsed, 2),
            findings=findings,
        )

    def scan_path(self, target: Path) -> ScanResult:
        resolved = target.resolve()
        t0 = time.perf_counter()
        findings: list[RawFinding] = []
        files_scanned = 0

        if resolved.is_file():
            candidates = [resolved]
            base = resolved.parent
            target_type = "file"
        else:
            candidates = [
                p
                for p in sorted(resolved.rglob("*"))
                if p.is_file()
                and not any(part in SKIP_DIRS for part in p.relative_to(resolved).parts)
            ]
            base = resolved
            target_type = "directory"

        for path in candidates:
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    continue
                raw = path.read_bytes()
            except OSError:
                continue
            if _is_binary(raw):
                continue
            text = raw.decode("utf-8", errors="ignore")
            rel = str(path.relative_to(base))
            files_scanned += 1
            findings.extend(self.bridge.scan_secrets(text, file_path=rel))
            if path.suffix == ".py":
                findings.extend(scan_python_ast(text, file_path=rel))

        findings.sort(
            key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file_path, f.line, f.rule_id)
        )
        elapsed = (time.perf_counter() - t0) * 1000.0
        return ScanResult(
            target=str(target),
            target_type=target_type,
            engine=self.bridge.engine_name,
            files_scanned=files_scanned,
            duration_ms=round(elapsed, 2),
            findings=findings,
        )
