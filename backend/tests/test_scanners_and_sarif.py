from __future__ import annotations

import json
from pathlib import Path

from secvault.ast_sast import scan_python_ast
from secvault.cli import main as cli_main
from secvault.headers_audit import audit_http_headers
from secvault.native_bridge import NativeScannerBridge
from secvault.sarif import build_sarif_report
from secvault.scanner import SecVaultScanner


def test_native_bridge_uses_cpp20() -> None:
    bridge = NativeScannerBridge()
    assert bridge.using_native is True
    assert bridge.engine_name == "cpp20"
    assert bridge.core_version == "0.1.0"
    assert bridge.shannon_entropy("abababab") == 1.0


def test_secret_scanner_detects_and_redacts() -> None:
    aws = "AKIA" + "IOSFODNN7EXAMPLE"
    gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    pem = "-----BEGIN RSA " + "PRIVATE KEY-----"
    jwt = (
        "eyJhbGciOiJIUzI1NiJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    sample = "\n".join(
        [
            f'aws = "{aws}"',
            f'gh = "{gh}"',
            pem,
            f'jwt = "{jwt}"',
            'api_secret = "s3cr3t!P9xK2mQ7wR4v"',
        ]
    )
    findings = NativeScannerBridge().scan_secrets(sample, "cfg.py")
    rule_ids = [f.rule_id for f in findings]
    assert rule_ids == ["SEC001", "SEC002", "SEC003", "SEC004", "SEC005"]
    for secret in (aws, gh, jwt, "s3cr3t!P9xK2mQ7wR4v"):
        assert all(secret not in f.snippet for f in findings)


def test_python_ast_sast_rules() -> None:
    code = """
import hashlib
import os
import pickle
import requests
import subprocess
import yaml

DEBUG = True

def bad(cursor, uid, raw):
    os.system("ls " + uid)
    subprocess.run("echo hi", shell=True)
    eval(raw)
    pickle.loads(raw)
    yaml.load(raw)
    cursor.execute(f"SELECT * FROM t WHERE id={uid}")
    hashlib.md5(b"x")
    requests.get("https://example.com", verify=False)
"""
    findings = scan_python_ast(code, "bad.py")
    rule_ids = {f.rule_id for f in findings}
    assert rule_ids == {
        "SAST001",
        "SAST002",
        "SAST003",
        "SAST004",
        "SAST005",
        "SAST006",
        "SAST007",
    }


def test_headers_auditor_grades() -> None:
    strong = audit_http_headers(
        {
            "Content-Security-Policy": "default-src 'self'",
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=(), microphone=()",
            "Set-Cookie": "sid=abc; Secure; HttpOnly; SameSite=Lax",
        }
    )
    assert strong["score"] == 100
    assert strong["grade"] == "A"
    assert strong["remediations"] == []

    weak = audit_http_headers({"X-Frame-Options": "ALLOWALL"})
    assert weak["grade"] == "F"
    assert len(weak["remediations"]) >= 5


def test_sarif_export_and_cli_fail_on(tmp_path: Path) -> None:
    target = tmp_path / "svc.py"
    target.write_text(f'TOKEN = "{"AKIA" + "1234567890ABCDEF"}"\n', encoding="utf-8")
    sarif_out = tmp_path / "report.sarif"

    exit_code = cli_main(
        ["scan", str(target), "--sarif", str(sarif_out), "--fail-on", "critical"]
    )
    assert exit_code == 1
    data = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["results"][0]["ruleId"] == "SEC001"

    scanner = SecVaultScanner()
    report = build_sarif_report(
        {"id": 1, "target": str(target), "engine": scanner.bridge.engine_name},
        [
            {
                "rule_id": "SEC001",
                "cwe": "CWE-798",
                "severity": "critical",
                "category": "secret",
                "file_path": "svc.py",
                "line": 1,
                "column_num": 10,
                "entropy": 3.9,
                "message": "Hardcoded AWS access key ID",
                "snippet": "AK***EF",
                "status": "open",
            }
        ],
    )
    assert report["runs"][0]["invocations"][0]["properties"]["engine"] == "cpp20"
