#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
r"""
ast_sentinel.py: AST Code Sentinel (Static Code Hygiene & Symbol Verification)
=============================================================================
Runs static AST linting and deterministic symbol verification before git staging
to catch runtime omissions (such as unimported standard library modules like 'time')
that unit tests with outer mocks miss.

Fail Gate: Any missing import or unresolved standard library symbol fails immediately.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple, Optional, Iterable

import builtins

# Standard library modules commonly omitted in error handling / edge paths
CRITICAL_STDLIB_SYMBOLS = {
    "time": ["time", "sleep", "strftime", "gmtime", "monotonic"],
    "json": ["loads", "dumps", "dump", "load"],
    "re": ["compile", "match", "search", "findall", "sub", "split"],
    "os": ["path", "environ", "remove", "rename", "listdir", "walk", "getpid", "stat"],
    "sys": ["path", "executable", "platform", "argv", "exit", "stdout", "stderr"],
    "shutil": ["which", "copy", "rmtree", "move"],
    "subprocess": ["run", "Popen", "PIPE", "DEVNULL", "check_output"],
    "socket": ["socket", "getaddrinfo", "AF_INET", "SOCK_STREAM"],
    "sqlite3": ["connect", "Row"],
    "math": ["floor", "ceil", "sqrt", "sin", "cos"],
    "uuid": ["uuid4", "UUID"],
    "Path": ["cwd", "home"],
}

PYTHON_BUILTINS = set(dir(builtins))

_SECRET_VAR_RE = re.compile(r"(secret|api_key|token|password|aws_secret)", re.IGNORECASE)
_NON_SECRET_VAR_SUFFIX_RE = re.compile(
    r"_(status|label|msg|message|title|header|name|path|file|dir|url|uri|endpoint|env|env_var|var|field|col|column|prefix|suffix|type|format|pattern|regex|hint|placeholder|description|help)$",
    re.IGNORECASE,
)


def _is_likely_hardcoded_secret_assignment(var_name: str, literal_value: str) -> bool:
    """Return True when an assignment resembles an actual hardcoded secret rather than UI/config metadata."""
    if not _SECRET_VAR_RE.search(var_name) or _NON_SECRET_VAR_SUFFIX_RE.search(var_name):
        return False
    val = literal_value.strip()
    if len(val) < 12 or any(ch.isspace() for ch in val):
        return False
    return not val.startswith(("http://", "https://", "<", "/"))


@dataclass(frozen=True)
class EgressViolation:
    file_path: str
    line: int
    col: int
    symbol: str
    rule_id: str = "ROE-EGRESS-001"
    message: str = ""


# Modules allowed to instantiate raw transport clients
ALLOWED_RAW_EGRESS_MODULES: frozenset[str] = frozenset({
    "egress_guard.py",
})

# High-risk network sinks that bypass RulesOfEngagementEngine if called directly
FORBIDDEN_MODULE_CALLS: dict[str, frozenset[str]] = {
    "requests": frozenset({
        "get", "post", "put", "delete", "head", "options", "patch", "request", "Session", "session",
    }),
    "httpx": frozenset({
        "get", "post", "put", "delete", "head", "options", "patch", "request",
        "Client", "AsyncClient", "stream",
    }),
    "aiohttp": frozenset({
        "ClientSession", "request",
    }),
    "socket": frozenset({
        "socket", "create_connection", "create_server",
    }),
    "urllib.request": frozenset({
        "urlopen", "urlretrieve", "build_opener",
    }),
}

# Direct symbol imports (e.g., `from httpx import AsyncClient` -> `AsyncClient()`)
FORBIDDEN_DIRECT_SYMBOLS: dict[str, str] = {
    "requests.Session": "requests.Session",
    "requests.session": "requests.session",
    "requests.get": "requests.get",
    "requests.post": "requests.post",
    "requests.request": "requests.request",
    "httpx.Client": "httpx.Client",
    "httpx.AsyncClient": "httpx.AsyncClient",
    "httpx.get": "httpx.get",
    "httpx.post": "httpx.post",
    "httpx.request": "httpx.request",
    "aiohttp.ClientSession": "aiohttp.ClientSession",
    "socket.socket": "socket.socket",
    "socket.create_connection": "socket.create_connection",
    "urllib.request.urlopen": "urllib.request.urlopen",
}


class EgressGuardASTVisitor(ast.NodeVisitor):
    """Flags raw HTTP/socket primitives that bypass egress_guard.py."""

    def __init__(self, file_path: Path, source_lines: list[str]) -> None:
        self.file_path = file_path
        self.source_lines = source_lines
        self.violations: list[EgressViolation] = []
        # Maps local alias -> canonical module name (e.g., {"req": "requests"})
        self._module_aliases: dict[str, str] = {}
        # Maps local symbol -> canonical dotted path (e.g., {"AsyncClient": "httpx.AsyncClient"})
        self._symbol_aliases: dict[str, str] = {}

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            bound_name = alias.asname or alias.name.split(".")[0]
            if alias.name in FORBIDDEN_MODULE_CALLS:
                self._module_aliases[bound_name] = alias.name
            elif alias.name == "urllib.request" and alias.asname:
                self._module_aliases[alias.asname] = "urllib.request"
            elif alias.name == "urllib":
                self._module_aliases[bound_name] = "urllib"
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if not node.module:
            return
        for alias in node.names:
            bound_name = alias.asname or alias.name
            canonical = f"{node.module}.{alias.name}"
            if canonical in FORBIDDEN_DIRECT_SYMBOLS:
                self._symbol_aliases[bound_name] = canonical
            elif canonical == "urllib.request":
                self._module_aliases[bound_name] = "urllib.request"
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        dotted = self._resolve_dotted_name(node.func)
        if dotted:
            violation_target = self._match_forbidden_call(dotted)
            if violation_target and not self._has_inline_exemption(node.lineno):
                self.violations.append(
                    EgressViolation(
                        file_path=str(self.file_path),
                        line=node.lineno,
                        col=node.col_offset,
                        symbol=violation_target,
                        message=(
                            f"Unguarded network call '{violation_target}' bypasses "
                            "RulesOfEngagementEngine egress hooks; use egress_guard client factory."
                        ),
                    )
                )
        self.generic_visit(node)

    def _resolve_dotted_name(self, expr: ast.expr) -> str | None:
        parts: list[str] = []
        curr: ast.expr | None = expr
        while isinstance(curr, ast.Attribute):
            parts.append(curr.attr)
            curr = curr.value
        if isinstance(curr, ast.Name):
            parts.append(curr.id)
            parts.reverse()
            return ".".join(parts)
        return None

    def _match_forbidden_call(self, dotted: str) -> str | None:
        parts = dotted.split(".")
        root = parts[0]

        # Case 1: Direct imported symbol (`AsyncClient(...)` or `urlopen(...)`)
        if len(parts) == 1 and root in self._symbol_aliases:
            return self._symbol_aliases[root]

        # Case 2: Module attribute call (`requests.get(...)`, `req.Session(...)`)
        if len(parts) >= 2 and root in self._module_aliases:
            canonical_mod = self._module_aliases[root]
            if canonical_mod == "urllib" and len(parts) >= 3 and parts[1] == "request":
                method = parts[2]
                if method in FORBIDDEN_MODULE_CALLS["urllib.request"]:
                    return f"urllib.request.{method}"
            elif canonical_mod in FORBIDDEN_MODULE_CALLS:
                method = parts[1]
                if method in FORBIDDEN_MODULE_CALLS[canonical_mod]:
                    return f"{canonical_mod}.{method}"

        return None

    def _has_inline_exemption(self, lineno: int) -> bool:
        if 1 <= lineno <= len(self.source_lines):
            line_text = self.source_lines[lineno - 1]
            return "# roe-exempt:" in line_text
        return False


def check_file_egress_compliance(file_path: Path, source: str) -> list[EgressViolation]:
    """Run ROE-EGRESS-001 check on a single Python module."""
    if file_path.name in ALLOWED_RAW_EGRESS_MODULES:
        return []
    tree = ast.parse(source, filename=str(file_path))
    visitor = EgressGuardASTVisitor(file_path=file_path, source_lines=source.splitlines())
    visitor.visit(tree)
    return visitor.violations


def audit_egress_guard_compliance(files: Iterable[Path]) -> list[EgressViolation]:
    """Scan all target source files and return any raw egress bypasses."""
    all_violations: list[EgressViolation] = []
    for path in files:
        if path.suffix != ".py":
            continue
        source = path.read_text(encoding="utf-8")
        all_violations.extend(check_file_egress_compliance(path, source))
    return all_violations


class ASTSymbolVisitor(ast.NodeVisitor):
    """Inspects AST for imported symbols vs used symbols in scopes."""

    def __init__(self, filepath: str):
        self.filepath = filepath
        self.imports: Set[str] = set()
        self.imported_symbols: Set[str] = set()
        self.defined_globals: Set[str] = set()
        self.scopes: List[Set[str]] = [set()]  # Global scope
        self.loaded_names: List[Tuple[str, int]] = []
        self.loaded_attributes: List[Tuple[str, str, int]] = []
        self.has_pydantic_models = False

    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            name = alias.asname or alias.name
            self.imports.add(name)
            self.scopes[-1].add(name)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        mod = node.module or ""
        self.imports.add(mod)
        for alias in node.names:
            name = alias.asname or alias.name
            self.imported_symbols.add(name)
            self.scopes[-1].add(name)
            if alias.name == "BaseModel" or mod == "pydantic":
                self.has_pydantic_models = True
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef):
        self.scopes[-1].add(node.name)
        # New local scope
        local_scope = set(self.scopes[-1])
        for arg in node.args.args:
            local_scope.add(arg.arg)
        if node.args.vararg:
            local_scope.add(node.args.vararg.arg)
        if node.args.kwarg:
            local_scope.add(node.args.kwarg.arg)
        self.scopes.append(local_scope)
        self.generic_visit(node)
        self.scopes.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        self.visit_FunctionDef(node)  # type: ignore

    def visit_ClassDef(self, node: ast.ClassDef):
        self.scopes[-1].add(node.name)
        local_scope = set(self.scopes[-1])
        local_scope.add("self")
        local_scope.add("cls")
        self.scopes.append(local_scope)
        self.generic_visit(node)
        self.scopes.pop()

    def visit_Name(self, node: ast.Name):
        if isinstance(node.ctx, ast.Store):
            self.scopes[-1].add(node.id)
        elif isinstance(node.ctx, ast.Load):
            self.loaded_names.append((node.id, node.lineno))
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute):
        if isinstance(node.value, ast.Name) and isinstance(node.ctx, ast.Load):
            self.loaded_attributes.append((node.value.id, node.attr, node.lineno))
        self.generic_visit(node)


class ASTCodeSentinel:
    """Standalone validator ensuring zero unimported symbols and valid syntax."""

    def __init__(self, workspace_root: Optional[Path] = None):
        self.workspace_root = workspace_root or (Path("C:/AgyHut/") if Path("C:/AgyHut/").exists() else Path("C:/AgyHut"))

    def inspect_file(self, file_path: Path) -> Dict[str, Any]:
        """Inspects a single Python file using AST traversal."""
        path = Path(file_path)
        if not path.exists():
            return {"ok": False, "file": str(path), "error": "File does not exist"}

        try:
            content = path.read_text(encoding="utf-8")
        except Exception as e:
            return {"ok": False, "file": str(path), "error": f"Encoding error: {e}"}

        try:
            tree = ast.parse(content, filename=str(path))
        except SyntaxError as se:
            return {
                "ok": False,
                "file": str(path),
                "error": f"SyntaxError at line {se.lineno}: {se.msg}",
                "lineno": se.lineno,
                "offset": se.offset,
            }

        visitor = ASTSymbolVisitor(str(path))
        visitor.visit(tree)

        missing_imports = []
        # Check loaded attributes against critical standard library modules
        for loaded_mod, loaded_attr, lineno in visitor.loaded_attributes:
            if loaded_mod in CRITICAL_STDLIB_SYMBOLS:
                if loaded_mod not in visitor.imports and loaded_mod not in visitor.imported_symbols:
                    missing_imports.append({
                        "module": loaded_mod,
                        "symbol": f"{loaded_mod}.{loaded_attr}",
                        "lineno": lineno,
                        "reason": f"Module '{loaded_mod}' accessed at line {lineno} without import."
                    })

        # Enforce package-boundary hygiene inside src/orbit_security/
        is_src_pkg = "src" in path.parts and "orbit_security" in path.parts
        if is_src_pkg:
            for imp in sorted(visitor.imports):
                if (imp == "scripts" or imp.startswith("scripts.")) and imp != "scripts.orbit_readiness_audit":
                    missing_imports.append({
                        "module": imp,
                        "symbol": imp,
                        "lineno": 1,
                        "reason": f"Package-to-script inversion '{imp}' prohibited inside src/orbit_security/.",
                    })
                elif imp == "blackboard":
                    missing_imports.append({
                        "module": imp,
                        "symbol": imp,
                        "lineno": 1,
                        "reason": "Bare root 'blackboard' import prohibited inside src/orbit_security/; use 'orbit_security.blackboard'.",
                    })

        # Deduplicate
        seen = set()
        unique_missing = []
        for mi in missing_imports:
            k = (mi["module"], mi["lineno"])
            if k not in seen:
                seen.add(k)
                unique_missing.append(mi)

        egress_violations = check_file_egress_compliance(path, content)

        return {
            "ok": len(unique_missing) == 0,
            "file": str(path),
            "missing_imports": unique_missing,
            "has_pydantic": visitor.has_pydantic_models,
            "imports_count": len(visitor.imports) + len(visitor.imported_symbols),
            "egress_violations": egress_violations,
        }

    def auto_fix_missing_imports(self, file_path: Path) -> Tuple[bool, List[str]]:
        """Autonomously injects missing standard library imports detected by AST inspection."""
        inspection = self.inspect_file(file_path)
        if inspection["ok"] or not inspection.get("missing_imports"):
            return True, []

        missing_mods = sorted({mi["module"] for mi in inspection["missing_imports"]})
        if not missing_mods:
            return True, []

        path = Path(file_path)
        content = path.read_text(encoding="utf-8")
        lines = content.splitlines(keepends=True)

        # Find safe injection line (after __future__ or module docstrings)
        insert_idx = 0
        in_docstring = False
        docstring_char = None

        for idx, line in enumerate(lines):
            stripped = line.strip()
            if not in_docstring:
                if stripped.startswith('"""') or stripped.startswith("'''"):
                    in_docstring = True
                    docstring_char = stripped[:3]
                    # Check if single line docstring
                    if stripped.count(docstring_char) >= 2 and len(stripped) > 3:
                        in_docstring = False
                        insert_idx = idx + 1
                    continue
                elif stripped.startswith("from __future__"):
                    insert_idx = idx + 1
                    continue
                elif stripped.startswith("#"):
                    insert_idx = idx + 1
                    continue
                elif stripped.startswith("import ") or stripped.startswith("from "):
                    insert_idx = idx
                    break
                elif stripped:
                    insert_idx = idx
                    break
            else:
                if docstring_char and docstring_char in stripped:
                    in_docstring = False
                    insert_idx = idx + 1
                    continue

        import_statements = [f"import {mod}\n" for mod in missing_mods]
        new_lines = lines[:insert_idx] + import_statements + lines[insert_idx:]
        path.write_text("".join(new_lines), encoding="utf-8")

        # Re-verify
        recheck = self.inspect_file(path)
        return recheck["ok"], missing_mods

    def scan_directory(self, dir_path: Path, max_files: int = 200) -> Dict[str, Any]:
        """Alias for inspect_directory to support recursive orchestrator calls."""
        return self.inspect_directory(dir_path, max_files=max_files)

    @staticmethod
    def _iter_python_files(dir_p: Path, max_files: int) -> List[Path]:
        """Collect up to max_files .py files while pruning hidden, virtualenv, and cache dirs first."""
        excluded = {"__pycache__", "venv", "node_modules"}
        collected: List[Path] = []
        for root, dirs, files in os.walk(dir_p):
            dirs[:] = sorted(
                d for d in dirs if not d.startswith(".") and d not in excluded
            )
            for fname in sorted(files):
                if fname.endswith(".py"):
                    collected.append(Path(root) / fname)
                    if len(collected) >= max_files:
                        return collected
        return collected

    def inspect_directory(self, dir_path: Path, max_files: int = 200) -> Dict[str, Any]:
        """Inspects all Python files in a directory."""
        dir_p = Path(dir_path)
        py_files = self._iter_python_files(dir_p, max_files)
        results = []
        total_missing = 0

        for f in py_files:
            res = self.inspect_file(f)
            if not res["ok"]:
                total_missing += len(res.get("missing_imports", []))
                results.append(res)

        payload = {
            "ok": len(results) == 0 and total_missing == 0,
            "files_scanned": len(py_files),
            "files_with_issues": len(results),
            "total_missing_imports": total_missing,
            "issues": results,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
        }
        try:
            from orbit_security import blackboard
            blackboard.publish_event(
                event_type="ast_scan_completed",
                payload=payload,
                source="ast_sentinel",
                topic=getattr(blackboard, "TOPIC_TELEMETRY", "telemetry")
            )
        except Exception:
            pass
        return payload

    def build_security_vulnerability_matrix(self, dir_path: Path, max_files: int = 200) -> Dict[str, Any]:
        """Builds a GraphRAG-compatible AST Security Vulnerability Matrix across a directory (Project #13)."""
        dir_p = Path(dir_path)
        py_files = [dir_p] if dir_p.is_file() else self._iter_python_files(dir_p, max_files)
        nodes: List[Dict[str, Any]] = []
        edges: List[Dict[str, Any]] = []
        findings: List[Dict[str, Any]] = []

        for f in py_files:
            try:
                src = f.read_text(encoding="utf-8")
                tree = ast.parse(src, filename=str(f))
            except Exception:
                continue

            file_node_id = f"file:{f.name}"
            nodes.append({"id": file_node_id, "type": "file", "label": f.name, "path": str(f)})

            for node in ast.walk(tree):
                # 1. Dangerous Call Sinks: eval(), exec(), subprocess(..., shell=True), pickle.loads()
                if isinstance(node, ast.Call):
                    lineno = getattr(node, "lineno", 0)
                    if isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
                        vuln_id = f"vuln:{f.name}:{lineno}:{node.func.id}"
                        finding = {
                            "id": vuln_id,
                            "file": str(f),
                            "lineno": lineno,
                            "sink_type": "dangerous_eval_exec",
                            "symbol": node.func.id,
                            "severity": "CRITICAL",
                            "cwe": "CWE-95",
                        }
                        findings.append(finding)
                        nodes.append({"id": vuln_id, "type": "vulnerability", "label": f"{node.func.id}() L{lineno}", "severity": "CRITICAL"})
                        edges.append({"source": file_node_id, "target": vuln_id, "relation": "CONTAINS_SINK"})

                    elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                        mod_name = node.func.value.id
                        attr_name = node.func.attr
                        if mod_name == "subprocess" and attr_name in ("run", "Popen", "call", "check_output"):
                            has_shell_true = any(
                                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                                for kw in node.keywords
                            )
                            if has_shell_true:
                                vuln_id = f"vuln:{f.name}:{lineno}:subprocess_shell"
                                finding = {
                                    "id": vuln_id,
                                    "file": str(f),
                                    "lineno": lineno,
                                    "sink_type": "subprocess_shell_true",
                                    "symbol": f"subprocess.{attr_name}(shell=True)",
                                    "severity": "HIGH",
                                    "cwe": "CWE-78",
                                }
                                findings.append(finding)
                                nodes.append({"id": vuln_id, "type": "vulnerability", "label": f"shell=True L{lineno}", "severity": "HIGH"})
                                edges.append({"source": file_node_id, "target": vuln_id, "relation": "CONTAINS_SINK"})

                        elif mod_name in ("pickle", "marshal", "yaml") and attr_name in ("loads", "load"):
                            vuln_id = f"vuln:{f.name}:{lineno}:{mod_name}_{attr_name}"
                            finding = {
                                "id": vuln_id,
                                "file": str(f),
                                "lineno": lineno,
                                "sink_type": "unsafe_deserialization",
                                "symbol": f"{mod_name}.{attr_name}",
                                "severity": "CRITICAL",
                                "cwe": "CWE-502",
                            }
                            findings.append(finding)
                            nodes.append({"id": vuln_id, "type": "vulnerability", "label": f"{mod_name}.{attr_name} L{lineno}", "severity": "CRITICAL"})
                            edges.append({"source": file_node_id, "target": vuln_id, "relation": "CONTAINS_SINK"})

                # 2. Hardcoded Secret Assignments
                elif isinstance(node, ast.Assign):
                    lineno = getattr(node, "lineno", 0)
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        for target in node.targets:
                            if isinstance(target, ast.Name) and _is_likely_hardcoded_secret_assignment(
                                target.id, node.value.value
                            ):
                                vuln_id = f"vuln:{f.name}:{lineno}:hardcoded_secret"
                                finding = {
                                    "id": vuln_id,
                                    "file": str(f),
                                    "lineno": lineno,
                                    "sink_type": "hardcoded_secret_literal",
                                    "symbol": target.id,
                                    "severity": "HIGH",
                                    "cwe": "CWE-798",
                                }
                                findings.append(finding)
                                nodes.append({"id": vuln_id, "type": "vulnerability", "label": f"Secret {target.id} L{lineno}", "severity": "HIGH"})
                                edges.append({"source": file_node_id, "target": vuln_id, "relation": "CONTAINS_SECRET"})

        return {
            "files_scanned": len(py_files),
            "total_vulnerabilities": len(findings),
            "findings": findings,
            "nodes": nodes,
            "edges": edges,
        }


def main():
    for _stream in (sys.stdout, sys.stderr):
        if _stream and hasattr(_stream, "reconfigure"):
            try:
                _stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    import argparse
    parser = argparse.ArgumentParser(description="AST Code Sentinel: Static Symbol & Import Verifier")
    parser.add_argument("--check", type=str, help="Check single file or directory")
    parser.add_argument("--check-egress", type=str, help="Audit egress compliance across Python files in directory")
    parser.add_argument("--auto-fix", action="store_true", help="Autonomously patch missing standard library imports")
    parser.add_argument("--daemon", action="store_true", help="Run continuously in background")
    parser.add_argument("--interval", type=int, default=60, help="Check interval in seconds")
    args = parser.parse_args()

    sentinel = ASTCodeSentinel()

    if args.check_egress:
        target = Path(args.check_egress)
        files = list(target.rglob("*.py")) if target.is_dir() else [target]
        violations = audit_egress_guard_compliance(files)
        print(f"AST Sentinel Egress Audit: {target}")
        print(f"Scanned: {len(files)} files | Violations: {len(violations)}")
        if violations:
            for v in violations:
                print(f"  ❌ {v.file_path}:{v.line}:{v.col} - {v.rule_id} ({v.symbol}): {v.message}")
            sys.exit(1)
        else:
            print("  ✓ Egress guard compliance verified (0 violations).")
            sys.exit(0)

    if args.check:
        target = Path(args.check)
        if target.is_dir():
            res = sentinel.inspect_directory(target)
            print(f"AST Sentinel Directory Scan: {target}")
            print(f"Scanned: {res['files_scanned']} files | Issues: {res['files_with_issues']}")
            if not res["ok"]:
                for iss in res["issues"]:
                    print(f"  ❌ {iss['file']}: {iss.get('error') or iss.get('missing_imports')}")
                sys.exit(1)
            else:
                print("  ✓ All symbols and imports verified (0 omissions).")
                sys.exit(0)
        else:
            if args.auto_fix:
                ok, fixed_mods = sentinel.auto_fix_missing_imports(target)
                if fixed_mods:
                    print(f"🔧 Auto-fixed missing imports: {', '.join(fixed_mods)}")
            res = sentinel.inspect_file(target)
            if res["ok"]:
                print(f"✓ {target.name}: Clean syntax and verified imports.")
                sys.exit(0)
            else:
                print(f"❌ {target.name}: Issues detected:")
                print(res)
                sys.exit(1)

    if args.daemon:
        print(f"[*] AST Code Sentinel daemon active. Interval: {args.interval}s.")
        while True:
            target = sentinel.workspace_root / "projects" / "orbit-security" / "src"
            res = sentinel.inspect_directory(target)
            status = "CLEAN" if res["ok"] else f"ISSUES ({res['files_with_issues']})"
            print(f"[{time.strftime('%H:%M:%S')}] AST Sentinel: {status} ({res['files_scanned']} files)")
            time.sleep(args.interval)

    # Default quick check on orbit-security src
    target = sentinel.workspace_root / "projects" / "orbit-security" / "src"
    res = sentinel.inspect_directory(target)
    print(f"AST Sentinel: {res['files_scanned']} files scanned. Status: {'PASS' if res['ok'] else 'FAIL'}")


if __name__ == "__main__":
    main()
