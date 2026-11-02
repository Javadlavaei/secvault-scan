from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from secvault.config import SEVERITY_ORDER
from secvault.sarif import build_sarif_report
from secvault.scanner import SecVaultScanner


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secvault",
        description="Polyglot secret detection and Python AST SAST scanner",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    scan_cmd = sub.add_parser("scan", help="Scan a file or directory")
    scan_cmd.add_argument("path", type=Path, help="Target file or directory path")
    scan_cmd.add_argument(
        "--sarif",
        type=Path,
        default=None,
        help="Write SARIF 2.1.0 report to file",
    )
    scan_cmd.add_argument("--json", action="store_true", help="Print findings as JSON")
    scan_cmd.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        default=None,
        help="Exit non-zero if any finding meets or exceeds this severity",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command != "scan":
        return 2
    if not args.path.exists():
        print(f"Target path does not exist: {args.path}", file=sys.stderr)
        return 2

    scanner = SecVaultScanner()
    result = scanner.scan_path(args.path)
    findings_dicts = [
        {
            "rule_id": f.rule_id,
            "cwe": f.cwe,
            "severity": f.severity,
            "category": f.category,
            "file_path": f.file_path,
            "line": f.line,
            "column_num": f.column,
            "entropy": f.entropy,
            "message": f.message,
            "snippet": f.snippet,
            "status": "open",
        }
        for f in result.findings
    ]

    if args.sarif is not None:
        report = build_sarif_report(
            {
                "id": 0,
                "target": result.target,
                "engine": result.engine,
            },
            findings_dicts,
        )
        args.sarif.parent.mkdir(parents=True, exist_ok=True)
        args.sarif.write_text(json.dumps(report, indent=2), encoding="utf-8")

    if args.json:
        print(
            json.dumps(
                {
                    "target": result.target,
                    "engine": result.engine,
                    "files_scanned": result.files_scanned,
                    "duration_ms": result.duration_ms,
                    "total_findings": len(findings_dicts),
                    "findings": findings_dicts,
                },
                indent=2,
            )
        )
    else:
        print(
            f"Scanned {result.files_scanned} file(s) in {result.duration_ms:.2f} ms "
            f"[engine={result.engine}] -> {len(findings_dicts)} finding(s)"
        )
        for item in findings_dicts:
            print(
                f"  [{item['severity'].upper()}] {item['rule_id']} ({item['cwe']}) "
                f"{item['file_path']}:{item['line']} - {item['message']}"
            )

    if args.fail_on is not None:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER.get(f["severity"], 0) >= threshold for f in findings_dicts):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
