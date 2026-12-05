#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Orbit Security — Composite GitHub Action Entrypoint & SARIF 2.1.0 Exporter.

Executes the Orbit Security CI/CD PR & Perimeter Gate across three engines:
  1. AST Code Sentinel (unresolved stdlib symbols & syntax verification)
  2. Static AST Vulnerability & Secret Graph (CWE-78, CWE-95, CWE-502, CWE-798)
  3. CISA KEV Pull Request & Dependency Auditor (actively exploited CVEs)

Emits GitHub Actions annotations (`::error`), writes a rich Markdown report
to `$GITHUB_STEP_SUMMARY`, structured outputs to `$GITHUB_OUTPUT`, and optional
SARIF 2.1.0 reports (`--sarif-output`) compatible with `github/codeql-action/upload-sarif@v3`.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path and SRC_DIR.exists():
    sys.path.insert(0, str(SRC_DIR))

from orbit_security import __version__ as ORBIT_VERSION
from orbit_security.ast_sentinel import ASTCodeSentinel
from orbit_security.github_sentinel import GitHubPRAuditor

_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def _escape_annotation_data(value: Any) -> str:
    return (
        str(value)
        .replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
    )


def _escape_annotation_property(value: Any) -> str:
    return (
        _escape_annotation_data(value)
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def format_github_error_annotation(
    message: str,
    *,
    file_path: Optional[str] = None,
    line: Optional[int] = None,
) -> str:
    """Format a GitHub Actions ::error annotation safely escaped against workflow command injection."""
    props: List[str] = []
    if file_path:
        props.append(f"file={_escape_annotation_property(file_path)}")
    if line is not None:
        props.append(f"line={max(1, int(line))}")
    prop_str = (" " + ",".join(props)) if props else " "
    return f"::error{prop_str}::{_escape_annotation_data(message)}"

SARIF_RULES: List[Dict[str, Any]] = [
    {
        "id": "ORBIT-AST-001",
        "name": "UnresolvedStdlibSymbol",
        "shortDescription": {
            "text": "Unresolved standard library symbol or syntax error detected by AST Sentinel."
        },
        "fullDescription": {
            "text": "Static AST analysis detected an unimported standard library module or Python syntax error that will fail at runtime."
        },
        "help": {
            "text": "Import the missing standard library module at the top of the file or fix the syntax error.",
            "markdown": "**Remediation:** Import the missing standard library module at the top of the module or resolve the syntax error.",
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "correctness", "ast"],
            "precision": "very-high",
            "security-severity": "6.5",
        },
    },
    {
        "id": "CWE-95",
        "name": "DangerousEvalExec",
        "shortDescription": {"text": "Dynamic code execution via eval() or exec() (CWE-95)."},
        "fullDescription": {
            "text": "Use of eval() or exec() allows arbitrary code execution if untrusted input reaches the sink."
        },
        "help": {
            "text": "Replace eval()/exec() with ast.literal_eval() or safe structured parsers.",
            "markdown": "**Remediation:** Avoid `eval()` and `exec()`. Use `ast.literal_eval()` or structured JSON/YAML safe loaders.",
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-95"],
            "precision": "high",
            "security-severity": "9.0",
        },
    },
    {
        "id": "CWE-78",
        "name": "SubprocessShellTrue",
        "shortDescription": {"text": "OS command execution with shell=True (CWE-78)."},
        "fullDescription": {
            "text": "Invoking subprocess with shell=True enables shell metacharacter injection when combined with dynamic arguments."
        },
        "help": {
            "text": "Pass command arguments as a list with shell=False.",
            "markdown": "**Remediation:** Pass argument arrays to `subprocess.run([...], shell=False)`.",
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-78"],
            "precision": "high",
            "security-severity": "8.5",
        },
    },
    {
        "id": "CWE-502",
        "name": "UnsafeDeserialization",
        "shortDescription": {"text": "Deserialization of untrusted data (CWE-502)."},
        "fullDescription": {
            "text": "Deserializing untrusted payloads via pickle, marshal, or unsafe YAML loaders can lead to arbitrary code execution."
        },
        "help": {
            "text": "Use json.loads() or yaml.safe_load().",
            "markdown": "**Remediation:** Replace `pickle.loads()` / `yaml.load()` with `json.loads()` or `yaml.safe_load()`.",
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-502"],
            "precision": "high",
            "security-severity": "9.0",
        },
    },
    {
        "id": "CWE-798",
        "name": "HardcodedSecretLiteral",
        "shortDescription": {"text": "Use of hard-coded credentials or secret tokens (CWE-798)."},
        "fullDescription": {
            "text": "Hardcoded API keys, tokens, or passwords in source code risk credential exposure in version control."
        },
        "help": {
            "text": "Load credentials from environment variables or a secret manager.",
            "markdown": "**Remediation:** Move secrets out of source code and load them via `os.environ` or CI secret stores.",
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "external/cwe/cwe-798"],
            "precision": "high",
            "security-severity": "7.5",
        },
    },
    {
        "id": "ORBIT-KEV-001",
        "name": "CisaKnownExploitedVulnerability",
        "shortDescription": {
            "text": "Reference or dependency matching a CISA Known Exploited Vulnerability (KEV)."
        },
        "fullDescription": {
            "text": "The pull request diff introduces or references a CVE present in the CISA Known Exploited Vulnerabilities catalog."
        },
        "help": {
            "text": "Upgrade the affected package to a patched release not listed in CISA KEV.",
            "markdown": "**Remediation:** Upgrade the dependency immediately to a patched version outside the CISA KEV catalog.",
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "cisa-kev", "supply-chain"],
            "precision": "very-high",
            "security-severity": "9.5",
        },
    },
]

RULE_INDEX_MAP: Dict[str, int] = {r["id"]: idx for idx, r in enumerate(SARIF_RULES)}
STICKY_COMMENT_MARKER = "<!-- orbit-security-pr-scorecard -->"
CI_BASELINE_SCHEMA_VERSION = "1.0"


def _fingerprint_ast_issue(iss: Dict[str, Any], base_dir: Optional[Path] = None) -> str:
    uri = _normalize_sarif_uri(str(iss.get("file", "")), base_dir=base_dir)
    missing = iss.get("missing_imports") or []
    syms = sorted(
        str(m.get("symbol") or m.get("module") or m) if isinstance(m, dict) else str(m)
        for m in missing
    )
    detail = str(iss.get("error") or ",".join(syms)).strip()
    return f"ast:{uri}:{detail}"


def _fingerprint_vuln_finding(vuln: Dict[str, Any], base_dir: Optional[Path] = None) -> str:
    uri = _normalize_sarif_uri(str(vuln.get("file", "")), base_dir=base_dir)
    cwe = str(vuln.get("cwe", "CWE-95")).upper()
    sink = str(vuln.get("sink_type", "security_sink")).strip()
    sym = str(vuln.get("symbol", "")).strip()
    return f"sink:{cwe}:{uri}:{sink}:{sym}"


def _fingerprint_kev_hit(cve: str) -> str:
    return f"kev:{str(cve).strip().upper()}"


def load_ci_baseline_fingerprints(baseline_file: Optional[Path]) -> Set[str]:
    """Load suppressed finding fingerprints from .orbit-baseline.json if present."""
    if baseline_file is None or not Path(baseline_file).is_file():
        return set()
    try:
        raw = json.loads(Path(baseline_file).read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"::warning ::Failed to parse baseline file {baseline_file}: {exc}", file=sys.stderr)
        return set()

    fps: Set[str] = set()
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, str) and item.strip():
                fps.add(item.strip())
        return fps

    if isinstance(raw, dict):
        for item in raw.get("suppressed") or []:
            if isinstance(item, str) and item.strip():
                fps.add(item.strip())
        for entry in raw.get("entries") or []:
            if isinstance(entry, dict) and entry.get("fingerprint"):
                fps.add(str(entry["fingerprint"]).strip())
    return fps


def build_ci_baseline_payload(
    report: Dict[str, Any],
    base_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Build a versioned .orbit-baseline.json payload from a gate report."""
    fps: Set[str] = set()
    for iss in report.get("ast_issues", []) + report.get("suppressed_ast_issues", []):
        fps.add(_fingerprint_ast_issue(iss, base_dir=base_dir))
    for vuln in report.get("vuln_graph_findings", []) + report.get("suppressed_vuln_findings", []):
        fps.add(_fingerprint_vuln_finding(vuln, base_dir=base_dir))
    for cve in report.get("cisa_kev_hits", []) + report.get("suppressed_kev_hits", []):
        fps.add(_fingerprint_kev_hit(cve))
    return {
        "schema_version": CI_BASELINE_SCHEMA_VERSION,
        "tool": "orbit-security-ci-gate",
        "suppressed": sorted(fps),
    }


def _apply_baseline_suppression(
    ast_issues: List[Dict[str, Any]],
    vuln_findings: List[Dict[str, Any]],
    kev_hits: List[str],
    suppressed_fps: Set[str],
    base_dir: Optional[Path],
) -> Tuple[
    List[Dict[str, Any]],
    List[Dict[str, Any]],
    List[str],
    List[Dict[str, Any]],
    List[Dict[str, Any]],
    List[str],
]:
    if not suppressed_fps:
        return ast_issues, vuln_findings, kev_hits, [], [], []

    active_ast, supp_ast = [], []
    for iss in ast_issues:
        (_ := supp_ast if _fingerprint_ast_issue(iss, base_dir=base_dir) in suppressed_fps else active_ast).append(iss)

    active_vuln, supp_vuln = [], []
    for vuln in vuln_findings:
        (_ := supp_vuln if _fingerprint_vuln_finding(vuln, base_dir=base_dir) in suppressed_fps else active_vuln).append(vuln)

    active_kev, supp_kev = [], []
    for cve in kev_hits:
        (_ := supp_kev if _fingerprint_kev_hit(cve) in suppressed_fps else active_kev).append(cve)

    return active_ast, active_vuln, active_kev, supp_ast, supp_vuln, supp_kev


def _normalize_sarif_uri(raw_path: str, base_dir: Optional[Path] = None) -> str:
    """Converts a file path into a relative POSIX URI without drive letters or backslashes."""
    if not raw_path:
        return "pyproject.toml"
    p = Path(raw_path)
    for root_candidate in (base_dir, REPO_ROOT):
        if root_candidate is not None:
            try:
                rel = p.resolve().relative_to(root_candidate.resolve())
                uri = rel.as_posix().lstrip("./")
                if uri and ":" not in uri:
                    return uri
            except Exception:
                pass
    # Fallback: use filename or clean posix segments without drive letters
    posix_str = p.as_posix()
    if ":" in posix_str:
        posix_str = posix_str.split(":", 1)[-1]
    cleaned = posix_str.lstrip("/")
    return cleaned or p.name or "pyproject.toml"


def build_sarif_report(
    report: Dict[str, Any],
    base_dir: Optional[Path] = None,
    *,
    white_label: bool = False,
    license_status: Optional[Any] = None,
) -> Dict[str, Any]:
    """Builds a GitHub Code Scanning compliant SARIF 2.1.0 payload from a gate report."""
    results: List[Dict[str, Any]] = []

    def _append_results(
        ast_items: List[Dict[str, Any]],
        vuln_items: List[Dict[str, Any]],
        kev_items: List[str],
        *,
        suppressed: bool = False,
    ) -> None:
        supp_block = (
            [
                {
                    "kind": "external",
                    "status": "accepted",
                    "justification": "Suppressed via .orbit-baseline.json legacy baseline.",
                }
            ]
            if suppressed
            else None
        )

        for iss in ast_items:
            uri = _normalize_sarif_uri(str(iss.get("file", "")), base_dir=base_dir)
            missing_list = iss.get("missing_imports", [])
            formatted_missing = [
                f"{m.get('symbol', m.get('module', ''))} (L{m.get('lineno', 1)})" if isinstance(m, dict) else str(m)
                for m in missing_list
            ]
            first_line = 1
            if missing_list and isinstance(missing_list[0], dict):
                first_line = max(1, int(missing_list[0].get("lineno", 1) or 1))
            detail = iss.get("error") or f"Missing stdlib imports: {', '.join(formatted_missing)}"
            entry: Dict[str, Any] = {
                "ruleId": "ORBIT-AST-001",
                "ruleIndex": RULE_INDEX_MAP["ORBIT-AST-001"],
                "level": "error",
                "message": {"text": f"AST Code Sentinel: {detail}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"},
                            "region": {"startLine": first_line, "startColumn": 1},
                        }
                    }
                ],
            }
            if supp_block:
                entry["suppressions"] = supp_block
            results.append(entry)

        for vuln in vuln_items:
            cwe = str(vuln.get("cwe", "CWE-95")).upper()
            rule_id = cwe if cwe in RULE_INDEX_MAP else "CWE-95"
            uri = _normalize_sarif_uri(str(vuln.get("file", "")), base_dir=base_dir)
            start_line = max(1, int(vuln.get("lineno", 1) or 1))
            entry = {
                "ruleId": rule_id,
                "ruleIndex": RULE_INDEX_MAP[rule_id],
                "level": "error",
                "message": {
                    "text": f"[{rule_id}] {vuln.get('sink_type', 'security_sink')} ({vuln.get('symbol', '')}) detected."
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"},
                            "region": {"startLine": start_line, "startColumn": 1},
                        }
                    }
                ],
            }
            if supp_block:
                entry["suppressions"] = supp_block
            results.append(entry)

        for cve in kev_items:
            entry = {
                "ruleId": "ORBIT-KEV-001",
                "ruleIndex": RULE_INDEX_MAP["ORBIT-KEV-001"],
                "level": "error",
                "message": {
                    "text": f"CISA KEV Actively Exploited Vulnerability detected in PR diff: {cve}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": "pyproject.toml", "uriBaseId": "%SRCROOT%"},
                            "region": {"startLine": 1, "startColumn": 1},
                        }
                    }
                ],
            }
            if supp_block:
                entry["suppressions"] = supp_block
            results.append(entry)

    _append_results(
        report.get("ast_issues", []),
        report.get("vuln_graph_findings", []),
        report.get("cisa_kev_hits", []),
        suppressed=False,
    )
    _append_results(
        report.get("suppressed_ast_issues", []),
        report.get("suppressed_vuln_findings", []),
        report.get("suppressed_kev_hits", []),
        suppressed=True,
    )

    from orbit_security.licensing import build_audit_receipt

    audit_receipt = build_audit_receipt(
        {"sarif_version": "2.1.0", "tool_version": ORBIT_VERSION, "results": results},
        license_status=license_status,
        white_label=white_label,
    )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Orbit Security CI/CD Gate",
                        "version": ORBIT_VERSION,
                        "informationUri": "https://cmfh009.github.io/Orbit-Security/",
                        "rules": SARIF_RULES,
                    }
                },
                "results": results,
                "properties": {
                    "audit_receipt": audit_receipt,
                },
            }
        ],
    }


_KEV_IGNORED_PREFIXES = (
    "docs/",
    "landing/",
    "tests/",
)

_KEV_IGNORED_FILENAMES = (
    "cisa_kev.py",
    "cms_kev.py",
    "llms.txt",
    "sitemap.xml",
)

_KEV_IGNORED_SUFFIXES = (
    ".md",
    ".rst",
    ".html",
    ".htm",
    ".xml",
    ".svg",
)


def _is_kev_excluded_path(rel_path: str) -> bool:
    """Returns True for docs, marketing pages, tests, and threat-intel catalog files."""
    norm = rel_path.replace("\\", "/").lstrip("./").lower()
    if not norm:
        return False
    if any(norm.startswith(prefix) for prefix in _KEV_IGNORED_PREFIXES):
        return True
    name = norm.rsplit("/", 1)[-1]
    if name in _KEV_IGNORED_FILENAMES:
        return True
    if name.endswith(".txt") and not name.startswith("requirements"):
        return True
    if any(norm.endswith(ext) for ext in _KEV_IGNORED_SUFFIXES):
        return True
    return False


def _filter_diff_for_kev(diff_text: str) -> str:
    """Filters unified git diffs to added lines in non-doc/non-catalog files.

    Plain non-unified diff strings (e.g. PR descriptions or unit-test fixtures)
    are returned unchanged.
    """
    if not diff_text or "diff --git " not in diff_text:
        return diff_text

    kept_lines: List[str] = []
    skip_current = False
    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            parts = line.split()
            b_path = parts[3][2:] if len(parts) >= 4 and parts[3].startswith("b/") else ""
            skip_current = _is_kev_excluded_path(b_path)
            continue
        if skip_current:
            continue
        if line.startswith("+") and not line.startswith("+++"):
            kept_lines.append(line[1:])
    return "\n".join(kept_lines)


def _collect_git_diff(cwd: Path) -> str:
    """Collects the latest git commit diff if running inside a git repository."""
    try:
        res = subprocess.run(
            ["git", "diff", "HEAD~1..HEAD"],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        if res.returncode == 0:
            return res.stdout
    except Exception:
        pass
    return ""


def render_step_summary_markdown(report: Dict[str, Any]) -> str:
    """Renders a GitHub Actions Step Summary Markdown table from the gate report."""
    verdict = report["verdict"]
    badge = "✅ **PASS**" if report["passed"] else "❌ **FAIL**"
    files_scanned = report["files_scanned"]
    ast_issues = report.get("ast_issues", [])
    vuln_findings = report.get("vuln_graph_findings", [])
    kev_hits = report.get("cisa_kev_hits", [])
    suppressed_count = int(report.get("suppressed_count", 0) or 0)

    ast_status = "PASS" if not ast_issues else f"FAIL ({len(ast_issues)} issue(s))"
    vuln_status = "PASS" if not vuln_findings else f"FAIL ({len(vuln_findings)} finding(s))"
    kev_status = "PASS" if not kev_hits else f"FAIL ({len(kev_hits)} KEV hit(s))"

    supp_note = (
        f" | **Suppressed Legacy:** `{suppressed_count}` via `.orbit-baseline.json`"
        if suppressed_count > 0
        else ""
    )

    lines = [
        f"## 🛡️ Orbit Security CI/CD Gate — {badge}",
        "",
        "| Engine | Status | Details |",
        "|---|---|---|",
        f"| **AST Code Sentinel** | `{ast_status}` | {files_scanned} Python files scanned |",
        f"| **Static Secret & Sink Graph** | `{vuln_status}` | CWE-78 / CWE-95 / CWE-502 / CWE-798 checks |",
        f"| **CISA KEV PR Auditor** | `{kev_status}` | {len(kev_hits)} Known Exploited Vulnerabilities matched |",
        "",
        f"**Overall Verdict:** `{verdict}` ({report['findings_count']} total finding(s)){supp_note}",
        "",
        "> **Continuous Perimeter & DNS Protection:** Run an instant DNS/SPF/DMARC & HTTP Header Fixpack audit at "
        "[cmfh009.github.io/Orbit-Security/audit.html](https://cmfh009.github.io/Orbit-Security/audit.html?utm_source=gh_action) "
        "or upgrade to 24/7 Growth monitoring ($59/mo) at "
        "[cmfh009.github.io/Orbit-Security/signup.html?tier=growth](https://cmfh009.github.io/Orbit-Security/signup.html?tier=growth&utm_source=gh_action).",
        "",
    ]
    return "\n".join(lines)


def render_sticky_pr_scorecard(report: Dict[str, Any]) -> str:
    """Render an idempotent sticky Pull Request scorecard comment with HTML marker."""
    return f"{STICKY_COMMENT_MARKER}\n{render_step_summary_markdown(report)}"


def _resolve_pr_number_from_event(event_path: Optional[str] = None) -> Optional[int]:
    path_str = event_path or os.environ.get("GITHUB_EVENT_PATH") or ""
    if not path_str:
        return None
    p = Path(path_str)
    if not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        pr_num = (data.get("pull_request") or {}).get("number") or data.get("number")
        return int(pr_num) if pr_num is not None else None
    except Exception:
        return None


def upsert_sticky_pr_comment(
    report: Dict[str, Any],
    *,
    repo: Optional[str] = None,
    pr_number: Optional[int] = None,
    github_token: Optional[str] = None,
    api_url: str = "https://api.github.com",
    timeout: float = 8.0,
) -> Dict[str, Any]:
    """Create or update a single sticky Orbit Security PR scorecard comment.

    Gracefully falls back without raising on missing token, non-PR events, or
    read-only fork permissions (HTTP 403/404).
    """
    token = (github_token if github_token is not None else os.environ.get("GITHUB_TOKEN", "")).strip()
    if not token:
        return {"status": "skipped_no_token", "comment_id": None}

    repo_slug = (repo if repo is not None else os.environ.get("GITHUB_REPOSITORY", "")).strip()
    pr_num = pr_number if pr_number is not None else _resolve_pr_number_from_event()
    if not repo_slug or not pr_num or not _REPO_SLUG_RE.match(repo_slug):
        return {"status": "skipped_no_pr", "comment_id": None}

    base = api_url.rstrip("/")
    parsed_api = urllib.parse.urlparse(base)
    if parsed_api.scheme != "https" and not (
        parsed_api.scheme == "http" and parsed_api.hostname in ("127.0.0.1", "localhost", "::1")
    ):
        return {"status": "error", "comment_id": None, "error": "Unsupported GitHub API URL scheme"}
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": f"OrbitSecurity-Action/{ORBIT_VERSION}",
        "Content-Type": "application/json",
    }
    body_md = render_sticky_pr_scorecard(report)

    try:
        list_req = urllib.request.Request(
            f"{base}/repos/{repo_slug}/issues/{pr_num}/comments?per_page=100",
            headers=headers,
            method="GET",
        )
        with urllib.request.urlopen(list_req, timeout=timeout) as resp:
            existing_comments = json.loads(resp.read().decode("utf-8"))

        existing_id: Optional[int] = None
        if isinstance(existing_comments, list):
            for c in existing_comments:
                if isinstance(c, dict) and STICKY_COMMENT_MARKER in str(c.get("body") or ""):
                    existing_id = int(c["id"])
                    break

        payload_bytes = json.dumps({"body": body_md}).encode("utf-8")
        if existing_id is not None:
            patch_req = urllib.request.Request(
                f"{base}/repos/{repo_slug}/issues/comments/{existing_id}",
                data=payload_bytes,
                headers=headers,
                method="PATCH",
            )
            with urllib.request.urlopen(patch_req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            return {"status": "updated", "comment_id": int(data.get("id", existing_id))}

        post_req = urllib.request.Request(
            f"{base}/repos/{repo_slug}/issues/{pr_num}/comments",
            data=payload_bytes,
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(post_req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return {"status": "created", "comment_id": int(data.get("id", 0)) or None}
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403, 404):
            return {"status": "skipped_permissions", "comment_id": None, "http_status": exc.code}
        return {"status": "error", "comment_id": None, "http_status": exc.code}
    except Exception as exc:
        return {"status": "error", "comment_id": None, "error": str(exc)}


def run_ci_security_gate(
    target_path: Path,
    scan_types: List[str],
    diff_text: Optional[str] = None,
    step_summary_path: Optional[Path] = None,
    github_output_path: Optional[Path] = None,
    sarif_output_path: Optional[Path] = None,
    baseline_file: Optional[Path] = None,
    comment_pr: bool = False,
    github_token: Optional[str] = None,
    repo: Optional[str] = None,
    pr_number: Optional[int] = None,
) -> Dict[str, Any]:
    """Executes enabled security engines on target_path and returns structured verdict."""
    normalized_types = {t.strip().lower() for t in scan_types if t.strip()}
    sentinel = ASTCodeSentinel()
    auditor = GitHubPRAuditor()

    files_scanned = 0
    ast_issues: List[Dict[str, Any]] = []
    vuln_graph_findings: List[Dict[str, Any]] = []
    cisa_kev_hits: List[str] = []

    if "ast" in normalized_types:
        if target_path.is_dir():
            ast_res = sentinel.inspect_directory(target_path)
            files_scanned = int(ast_res.get("files_scanned", 0))
            ast_issues = list(ast_res.get("issues", []))
        elif target_path.is_file():
            files_scanned = 1
            single_res = sentinel.inspect_file(target_path)
            if not single_res.get("ok"):
                ast_issues.append(single_res)

    if "secrets" in normalized_types and target_path.exists():
        scan_dir = target_path if target_path.is_dir() else target_path.parent
        graph_res = sentinel.build_security_vulnerability_matrix(scan_dir)
        if files_scanned == 0:
            files_scanned = int(graph_res.get("files_scanned", 0))
        vuln_graph_findings = list(graph_res.get("findings", []))

    if "cisa-kev" in normalized_types:
        raw_diff = diff_text if diff_text is not None else _collect_git_diff(
            target_path if target_path.is_dir() else target_path.parent
        )
        effective_diff = _filter_diff_for_kev(raw_diff)
        kev_res = auditor.audit_pr_against_cisa_kev(effective_diff)
        cisa_kev_hits = list(kev_res.get("matched_kev_cves", []))

    base_dir = target_path if target_path.is_dir() else target_path.parent
    suppressed_fps = load_ci_baseline_fingerprints(baseline_file)
    (
        active_ast,
        active_vuln,
        active_kev,
        supp_ast,
        supp_vuln,
        supp_kev,
    ) = _apply_baseline_suppression(
        ast_issues,
        vuln_graph_findings,
        cisa_kev_hits,
        suppressed_fps,
        base_dir=base_dir,
    )

    findings_count = len(active_ast) + len(active_vuln) + len(active_kev)
    suppressed_count = len(supp_ast) + len(supp_vuln) + len(supp_kev)
    passed = findings_count == 0
    verdict = "PASS" if passed else "FAIL"

    report: Dict[str, Any] = {
        "verdict": verdict,
        "passed": passed,
        "files_scanned": files_scanned,
        "findings_count": findings_count,
        "suppressed_count": suppressed_count,
        "ast_issues": active_ast,
        "vuln_graph_findings": active_vuln,
        "cisa_kev_hits": active_kev,
        "suppressed_ast_issues": supp_ast,
        "suppressed_vuln_findings": supp_vuln,
        "suppressed_kev_hits": supp_kev,
    }

    summary_file = step_summary_path or (
        Path(os.environ["GITHUB_STEP_SUMMARY"]) if os.environ.get("GITHUB_STEP_SUMMARY") else None
    )
    if summary_file:
        md = render_step_summary_markdown(report)
        with open(summary_file, "a", encoding="utf-8") as fh:
            fh.write(md + "\n")

    output_file = github_output_path or (
        Path(os.environ["GITHUB_OUTPUT"]) if os.environ.get("GITHUB_OUTPUT") else None
    )
    if output_file:
        with open(output_file, "a", encoding="utf-8") as fh:
            fh.write(f"verdict={verdict}\n")
            fh.write(f"files_scanned={files_scanned}\n")
            fh.write(f"findings_count={findings_count}\n")
            fh.write(f"suppressed_count={suppressed_count}\n")

    if sarif_output_path:
        sarif_payload = build_sarif_report(report, base_dir=base_dir)
        sarif_output_path.parent.mkdir(parents=True, exist_ok=True)
        sarif_output_path.write_text(json.dumps(sarif_payload, indent=2), encoding="utf-8")

    if comment_pr:
        report["pr_comment"] = upsert_sticky_pr_comment(
            report,
            repo=repo,
            pr_number=pr_number,
            github_token=github_token,
        )

    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Orbit Security GitHub Action Gate")
    parser.add_argument("--target-path", default=".", help="Target directory or file to scan")
    parser.add_argument("--scan-types", default="ast,secrets,cisa-kev", help="Comma-separated scan types")
    parser.add_argument("--fail-on-findings", default="true", help="Exit non-zero if findings detected")
    parser.add_argument("--sarif-output", default="", help="Optional file path to write SARIF 2.1.0 report")
    parser.add_argument("--baseline-file", default="", help="Optional .orbit-baseline.json file for legacy suppression")
    parser.add_argument("--comment-pr", default="false", help="Post or update sticky PR scorecard comment")
    parser.add_argument("--write-baseline", default="", help="Optional path to export .orbit-baseline.json")
    args = parser.parse_args()

    target = Path(args.target_path).resolve()
    scan_types = [s.strip() for s in args.scan_types.split(",") if s.strip()]
    fail_on_findings = str(args.fail_on_findings).strip().lower() in ("true", "1", "yes")
    comment_pr = str(args.comment_pr).strip().lower() in ("true", "1", "yes")
    sarif_path = Path(args.sarif_output) if args.sarif_output.strip() else None
    baseline_path = Path(args.baseline_file) if args.baseline_file.strip() else None

    report = run_ci_security_gate(
        target_path=target,
        scan_types=scan_types,
        sarif_output_path=sarif_path,
        baseline_file=baseline_path,
        comment_pr=comment_pr,
    )

    if args.write_baseline.strip():
        out_base = Path(args.write_baseline)
        base_dir = target if target.is_dir() else target.parent
        out_base.parent.mkdir(parents=True, exist_ok=True)
        out_base.write_text(
            json.dumps(build_ci_baseline_payload(report, base_dir=base_dir), indent=2) + "\n",
            encoding="utf-8",
        )

    for issue in report["ast_issues"]:
        print(
            format_github_error_annotation(
                f"AST Sentinel: {issue.get('error') or issue.get('missing_imports')}",
                file_path=str(issue.get("file", "")),
            )
        )
    for vuln in report["vuln_graph_findings"]:
        print(
            format_github_error_annotation(
                f"[{vuln.get('cwe')}] {vuln.get('sink_type')} ({vuln.get('symbol')})",
                file_path=str(vuln.get("file", "")),
                line=int(vuln.get("lineno", 1) or 1),
            )
        )
    for cve in report["cisa_kev_hits"]:
        print(
            format_github_error_annotation(
                f"CISA KEV Actively Exploited Vulnerability detected in PR diff: {cve}"
            )
        )

    print(
        f"[Orbit Security Gate] Verdict: {report['verdict']} | "
        f"Files Scanned: {report['files_scanned']} | Findings: {report['findings_count']} | "
        f"Suppressed: {report.get('suppressed_count', 0)}"
    )

    if fail_on_findings and not report["passed"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
