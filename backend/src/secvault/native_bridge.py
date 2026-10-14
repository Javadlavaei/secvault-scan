from __future__ import annotations

import ctypes
import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from secvault.config import DEFAULT_NATIVE_LIB


@dataclass(frozen=True, slots=True)
class RawFinding:
    rule_id: str
    cwe: str
    severity: str
    category: str
    file_path: str
    line: int
    column: int
    entropy: float
    message: str
    snippet: str


class _SvFinding(ctypes.Structure):
    _fields_ = [
        ("rule_id", ctypes.c_char * 16),
        ("cwe", ctypes.c_char * 16),
        ("severity", ctypes.c_char * 16),
        ("line", ctypes.c_size_t),
        ("column", ctypes.c_size_t),
        ("entropy", ctypes.c_double),
        ("message", ctypes.c_char * 128),
        ("snippet", ctypes.c_char * 160),
    ]


_AWS_RE = re.compile(r"\b(AKIA[0-9A-Z]{16})\b")
_GH_RE = re.compile(r"\b((?:ghp|gho|ghu)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b")
_PEM_RE = re.compile(r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)")
_JWT_RE = re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,})\b")
_ASSIGN_RE = re.compile(
    r"(?i)(?:api_key|apikey|secret|password|passwd|token)\s*[:=]\s*['\"]?([^'\"\s,;\#\)]{16,256})['\"]?"
)
_PLACEHOLDERS = ("example", "placeholder", "changeme", "your_", "replace_me", "xxxxxxx")


def _redact(val: str) -> str:
    if len(val) < 6:
        return "***"
    return f"{val[:2]}***{val[-2:]}"


def _py_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _snippet(line: str, start: int, end: int) -> str:
    masked = _redact(line[start:end])
    ctx_start = max(0, start - 24)
    ctx_end = min(len(line), end + 24)
    prefix = "..." if ctx_start > 0 else ""
    suffix = "..." if ctx_end < len(line) else ""
    text = f"{prefix}{line[ctx_start:start]}{masked}{line[end:ctx_end]}{suffix}"
    return text[:152] + "..." if len(text) > 155 else text


def _py_scan(text: str, file_path: str) -> list[RawFinding]:
    results: list[RawFinding] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        before = len(results)
        for rule_id, cwe, severity, message, pattern in (
            ("SEC001", "CWE-798", "critical", "Hardcoded AWS access key ID", _AWS_RE),
            ("SEC002", "CWE-798", "critical", "Hardcoded GitHub personal access token", _GH_RE),
            ("SEC003", "CWE-321", "critical", "Embedded PEM private key header", _PEM_RE),
            ("SEC004", "CWE-798", "high", "Hardcoded JSON Web Token (JWT)", _JWT_RE),
        ):
            for match in pattern.finditer(raw_line):
                val = match.group(1)
                results.append(
                    RawFinding(
                        rule_id=rule_id,
                        cwe=cwe,
                        severity=severity,
                        category="secret",
                        file_path=file_path,
                        line=line_no,
                        column=match.start(1) + 1,
                        entropy=_py_entropy(val),
                        message=message,
                        snippet=_snippet(raw_line, match.start(1), match.end(1)),
                    )
                )
        if len(results) == before:
            m = _ASSIGN_RE.search(raw_line)
            if m:
                val = m.group(1)
                low = val.lower()
                if (
                    "$" not in val
                    and "os.getenv" not in val
                    and not any(marker in low for marker in _PLACEHOLDERS)
                ):
                    ent = _py_entropy(val)
                    if ent >= 3.4:
                        results.append(
                            RawFinding(
                                rule_id="SEC005",
                                cwe="CWE-798",
                                severity="high",
                                category="secret",
                                file_path=file_path,
                                line=line_no,
                                column=m.start(1) + 1,
                                entropy=ent,
                                message="High-entropy hardcoded credential assignment detected",
                                snippet=_snippet(raw_line, m.start(1), m.end(1)),
                            )
                        )
    return results


class NativeScannerBridge:
    def __init__(self, lib_path: Path | None = None) -> None:
        self._lib_path = lib_path or DEFAULT_NATIVE_LIB
        self._lib: ctypes.CDLL | None = None
        self.core_version = "python-fallback"
        if self._lib_path.exists():
            try:
                lib = ctypes.CDLL(str(self._lib_path))
                lib.sv_core_version.restype = ctypes.c_char_p
                lib.sv_core_version.argtypes = []
                lib.sv_shannon_entropy.restype = ctypes.c_double
                lib.sv_shannon_entropy.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
                lib.sv_scan_buffer.restype = ctypes.c_size_t
                lib.sv_scan_buffer.argtypes = [
                    ctypes.c_char_p,
                    ctypes.c_size_t,
                    ctypes.POINTER(_SvFinding),
                    ctypes.c_size_t,
                ]
                ver = lib.sv_core_version()
                self.core_version = ver.decode("utf-8") if ver else "unknown"
                self._lib = lib
            except OSError:
                self._lib = None

    @property
    def using_native(self) -> bool:
        return self._lib is not None

    @property
    def engine_name(self) -> str:
        return "cpp20" if self._lib is not None else "python-fallback"

    def shannon_entropy(self, text: str) -> float:
        if self._lib is not None:
            raw = text.encode("utf-8", errors="ignore")
            return float(self._lib.sv_shannon_entropy(raw, len(raw)))
        return _py_entropy(text)

    def scan_secrets(
        self,
        text: str,
        file_path: str = "<snippet>",
        max_findings: int = 512,
    ) -> list[RawFinding]:
        if self._lib is None:
            return _py_scan(text, file_path)
        raw = text.encode("utf-8", errors="replace")
        if not raw:
            return []
        buf = (_SvFinding * max_findings)()
        count = int(self._lib.sv_scan_buffer(raw, len(raw), buf, max_findings))
        findings: list[RawFinding] = []
        for idx in range(count):
            item = buf[idx]
            findings.append(
                RawFinding(
                    rule_id=item.rule_id.decode("utf-8", errors="replace"),
                    cwe=item.cwe.decode("utf-8", errors="replace"),
                    severity=item.severity.decode("utf-8", errors="replace"),
                    category="secret",
                    file_path=file_path,
                    line=int(item.line),
                    column=int(item.column),
                    entropy=round(float(item.entropy), 3),
                    message=item.message.decode("utf-8", errors="replace"),
                    snippet=item.snippet.decode("utf-8", errors="replace"),
                )
            )
        return findings
