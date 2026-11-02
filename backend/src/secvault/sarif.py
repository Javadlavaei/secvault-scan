from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from secvault import __version__

_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}


def build_sarif_report(scan: dict[str, Any], findings: Iterable[dict[str, Any]]) -> dict[str, Any]:
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        rule_id = str(f["rule_id"])
        severity = str(f["severity"])
        level = _SARIF_LEVEL.get(severity, "warning")

        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": str(f["message"])},
                "properties": {
                    "cwe": str(f["cwe"]),
                    "category": str(f["category"]),
                    "severity": severity,
                },
            }

        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": str(f["message"])},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(f["file_path"])},
                            "region": {
                                "startLine": int(f["line"]),
                                "startColumn": int(f.get("column_num", f.get("column", 1))),
                                "snippet": {"text": str(f["snippet"])},
                            },
                        }
                    }
                ],
                "properties": {
                    "cwe": str(f["cwe"]),
                    "severity": severity,
                    "status": str(f.get("status", "open")),
                    "entropy": float(f.get("entropy", 0.0)),
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "secvault-scan",
                        "version": __version__,
                        "informationUri": "https://github.com/Javadlavaei/secvault-scan",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "scanId": scan.get("id"),
                            "target": scan.get("target"),
                            "engine": scan.get("engine"),
                        },
                    }
                ],
                "results": results,
            }
        ],
    }
