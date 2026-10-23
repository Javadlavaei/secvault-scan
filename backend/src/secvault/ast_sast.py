from __future__ import annotations

import ast

from secvault.native_bridge import RawFinding


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _is_true_const(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _is_false_const(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


def _line_snippet(lines: list[str], line_no: int) -> str:
    if 1 <= line_no <= len(lines):
        text = lines[line_no - 1].strip()
        return text[:152] + "..." if len(text) > 155 else text
    return ""


def _is_interpolated_sql(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    )


class _SecurityVisitor(ast.NodeVisitor):
    def __init__(self, source: str, file_path: str) -> None:
        self._lines = source.splitlines()
        self._file_path = file_path
        self.findings: list[RawFinding] = []

    def _add(
        self,
        node: ast.AST,
        rule_id: str,
        cwe: str,
        severity: str,
        message: str,
    ) -> None:
        line = int(getattr(node, "lineno", 1))
        col = int(getattr(node, "col_offset", 0)) + 1
        self.findings.append(
            RawFinding(
                rule_id=rule_id,
                cwe=cwe,
                severity=severity,
                category="sast",
                file_path=self._file_path,
                line=line,
                column=col,
                entropy=0.0,
                message=message,
                snippet=_line_snippet(self._lines, line),
            )
        )

    def visit_Call(self, node: ast.Call) -> None:
        name = _dotted_name(node.func)
        kw = {k.arg: k.value for k in node.keywords if k.arg is not None}

        if name in {"os.system", "os.popen"}:
            self._add(
                node,
                "SAST001",
                "CWE-78",
                "critical",
                f"Shell command execution via {name}",
            )
        elif (
            name.startswith("subprocess.")
            and "shell" in kw
            and _is_true_const(kw["shell"])
        ):
            self._add(
                node,
                "SAST001",
                "CWE-78",
                "high",
                f"{name} called with shell=True",
            )

        if name in {"eval", "exec"}:
            self._add(
                node,
                "SAST002",
                "CWE-95",
                "critical",
                f"Dynamic code execution via {name}()",
            )

        if name in {"pickle.load", "pickle.loads"}:
            self._add(
                node,
                "SAST003",
                "CWE-502",
                "high",
                f"Unsafe deserialization via {name}()",
            )
        elif name == "yaml.load":
            loader = _dotted_name(kw["Loader"]) if "Loader" in kw else ""
            if loader not in {"SafeLoader", "yaml.SafeLoader", "CSafeLoader", "yaml.CSafeLoader"}:
                self._add(
                    node,
                    "SAST003",
                    "CWE-502",
                    "high",
                    "yaml.load() called without SafeLoader",
                )

        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in {"execute", "executemany"}
            and node.args
            and _is_interpolated_sql(node.args[0])
        ):
            self._add(
                node,
                "SAST004",
                "CWE-89",
                "critical",
                "Possible SQL injection via interpolated query string",
            )

        if name in {"hashlib.md5", "hashlib.sha1"}:
            used_for_sec = kw.get("usedforsecurity")
            if used_for_sec is None or not _is_false_const(used_for_sec):
                self._add(
                    node,
                    "SAST005",
                    "CWE-327",
                    "medium",
                    f"Weak cryptographic hash {name}() without usedforsecurity=False",
                )

        if "verify" in kw and _is_false_const(kw["verify"]):
            self._add(
                node,
                "SAST006",
                "CWE-295",
                "high",
                f"TLS certificate verification disabled (verify=False) in {name or 'call'}",
            )

        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        if _is_true_const(node.value):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "DEBUG":
                    self._add(
                        node,
                        "SAST007",
                        "CWE-798",
                        "medium",
                        "DEBUG = True enabled in source configuration",
                    )
        self.generic_visit(node)


def scan_python_ast(source: str, file_path: str = "<snippet>") -> list[RawFinding]:
    try:
        tree = ast.parse(source, filename=file_path)
    except SyntaxError:
        return []
    visitor = _SecurityVisitor(source, file_path)
    visitor.visit(tree)
    return visitor.findings
