from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class HeaderCheck:
    header: str
    status: str
    points: int
    max_points: int
    value: str
    remediation: str


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 65:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def audit_http_headers(headers: dict[str, str]) -> dict[str, object]:
    normalized = {k.strip().lower(): v.strip() for k, v in headers.items() if k.strip()}
    checks: list[HeaderCheck] = []

    csp = normalized.get("content-security-policy", "")
    if csp and "unsafe-inline" not in csp.lower() and "unsafe-eval" not in csp.lower():
        checks.append(HeaderCheck("Content-Security-Policy", "pass", 20, 20, csp, ""))
    elif csp:
        checks.append(
            HeaderCheck(
                "Content-Security-Policy",
                "warn",
                10,
                20,
                csp,
                "Remove 'unsafe-inline' and 'unsafe-eval' directives from CSP.",
            )
        )
    else:
        checks.append(
            HeaderCheck(
                "Content-Security-Policy",
                "fail",
                0,
                20,
                "",
                "Add a restrictive Content-Security-Policy (e.g. default-src 'self').",
            )
        )

    hsts = normalized.get("strict-transport-security", "")
    if hsts and "max-age=" in hsts.lower():
        checks.append(HeaderCheck("Strict-Transport-Security", "pass", 20, 20, hsts, ""))
    else:
        checks.append(
            HeaderCheck(
                "Strict-Transport-Security",
                "fail",
                0,
                20,
                hsts,
                "Set Strict-Transport-Security: max-age=31536000; includeSubDomains.",
            )
        )

    xcto = normalized.get("x-content-type-options", "")
    if xcto.lower() == "nosniff":
        checks.append(HeaderCheck("X-Content-Type-Options", "pass", 15, 15, xcto, ""))
    else:
        checks.append(
            HeaderCheck(
                "X-Content-Type-Options",
                "fail",
                0,
                15,
                xcto,
                "Set X-Content-Type-Options: nosniff.",
            )
        )

    xfo = normalized.get("x-frame-options", "")
    if xfo.upper() in {"DENY", "SAMEORIGIN"}:
        checks.append(HeaderCheck("X-Frame-Options", "pass", 15, 15, xfo, ""))
    else:
        checks.append(
            HeaderCheck(
                "X-Frame-Options",
                "fail",
                0,
                15,
                xfo,
                "Set X-Frame-Options: DENY or SAMEORIGIN.",
            )
        )

    ref = normalized.get("referrer-policy", "")
    good_ref = {
        "no-referrer",
        "strict-origin",
        "strict-origin-when-cross-origin",
        "same-origin",
    }
    if ref.lower() in good_ref:
        checks.append(HeaderCheck("Referrer-Policy", "pass", 10, 10, ref, ""))
    elif ref:
        checks.append(
            HeaderCheck(
                "Referrer-Policy",
                "warn",
                5,
                10,
                ref,
                "Prefer Referrer-Policy: strict-origin-when-cross-origin.",
            )
        )
    else:
        checks.append(
            HeaderCheck(
                "Referrer-Policy",
                "fail",
                0,
                10,
                "",
                "Add Referrer-Policy: strict-origin-when-cross-origin.",
            )
        )

    perm = normalized.get("permissions-policy", "")
    if perm:
        checks.append(HeaderCheck("Permissions-Policy", "pass", 10, 10, perm, ""))
    else:
        checks.append(
            HeaderCheck(
                "Permissions-Policy",
                "fail",
                0,
                10,
                "",
                "Restrict unused browser features with Permissions-Policy.",
            )
        )

    cookie = normalized.get("set-cookie", "")
    if not cookie:
        checks.append(HeaderCheck("Set-Cookie", "pass", 10, 10, "", ""))
    else:
        low_cookie = cookie.lower()
        missing = [
            flag
            for flag in ("secure", "httponly", "samesite=")
            if flag not in low_cookie
        ]
        if not missing:
            checks.append(HeaderCheck("Set-Cookie", "pass", 10, 10, cookie, ""))
        else:
            checks.append(
                HeaderCheck(
                    "Set-Cookie",
                    "warn" if len(missing) == 1 else "fail",
                    max(0, 10 - 4 * len(missing)),
                    10,
                    cookie,
                    f"Missing cookie attributes: {', '.join(m.rstrip('=') for m in missing)}.",
                )
            )

    score = sum(c.points for c in checks)
    return {
        "score": score,
        "grade": _grade(score),
        "checks": [
            {
                "header": c.header,
                "status": c.status,
                "points": c.points,
                "max_points": c.max_points,
                "value": c.value,
                "remediation": c.remediation,
            }
            for c in checks
        ],
        "remediations": [c.remediation for c in checks if c.remediation],
    }
