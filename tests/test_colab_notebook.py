"""Validation and contract tests for tools/orbit_cloud_recon_colab.ipynb."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

from orbit_security.cli import build_parser

REPO_ROOT = Path(__file__).resolve().parent.parent
NOTEBOOK_PATH = REPO_ROOT / "tools" / "orbit_cloud_recon_colab.ipynb"


def _load_notebook() -> dict:
    return json.loads(NOTEBOOK_PATH.read_text(encoding="utf-8"))


def _strip_ipython_magics(source: str) -> str:
    """Replace IPython shell/magic lines (!cmd, %magic) with pass-safe comments for AST check."""
    cleaned: list[str] = []
    for line in source.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("!") or stripped.startswith("%"):
            cleaned.append(f"# magic: {line}")
        else:
            cleaned.append(line)
    return "\n".join(cleaned)


def test_notebook_exists_and_valid_nbformat() -> None:
    assert NOTEBOOK_PATH.exists(), f"Missing Colab notebook at {NOTEBOOK_PATH}"
    nb = _load_notebook()
    assert nb.get("nbformat") == 4
    assert nb.get("nbformat_minor", 0) >= 2
    assert isinstance(nb.get("cells"), list) and len(nb["cells"]) >= 5
    assert "kernelspec" in nb.get("metadata", {})


def test_all_code_cells_parse_cleanly_as_python() -> None:
    nb = _load_notebook()
    code_cells = [c for c in nb["cells"] if c.get("cell_type") == "code"]
    assert len(code_cells) >= 4
    for idx, cell in enumerate(code_cells):
        src = "".join(cell.get("source", []))
        cleaned = _strip_ipython_magics(src)
        try:
            ast.parse(cleaned)
        except SyntaxError as exc:
            raise AssertionError(f"Code cell {idx} failed AST parse: {exc}\n{src}") from exc


def test_removed_legacy_symbols_absent() -> None:
    raw = NOTEBOOK_PATH.read_text(encoding="utf-8")
    assert "nuclei_generator" not in raw
    assert "NucleiTemplateGenerator" not in raw
    assert "bounty_radar_state.json" not in raw
    assert "50,000+" not in raw


def test_colab_form_params_present_and_well_formed() -> None:
    nb = _load_notebook()
    all_code = "\n".join(
        "".join(c.get("source", []))
        for c in nb["cells"]
        if c.get("cell_type") == "code"
    )
    params = re.findall(r"#@param\s+\{[^}]+\}", all_code)
    assert len(params) >= 6, f"Expected >= 6 Colab @param widgets, found {len(params)}"
    assert "target_domain" in all_code
    assert "enable_tls_ct" in all_code
    assert "enable_cms_kev" in all_code
    assert "export_fixpack" in all_code


def test_scan_cli_flags_accepted_by_live_parser() -> None:
    parser = build_parser()
    args = parser.parse_args(
        [
            "scan",
            "example.com",
            "--subdomains",
            "www,shop",
            "--agency-name",
            "Orbit Security",
            "--agency-email",
            "security@orbitsec.io",
            "--agency-website",
            "https://cmfh009.github.io/Orbit-Security/",
            "--output-md",
            "/tmp/audit.md",
            "--output-json",
            "/tmp/audit.json",
            "--output-pdf",
            "/tmp/audit.pdf",
            "--tls-ct",
            "--cms-kev",
            "--export-fixpack",
            "--output-dir",
            "/tmp/out",
        ]
    )
    assert args.command == "scan"
    assert args.domain == "example.com"
    assert args.tls_ct is True
    assert args.cms_kev is True
    assert args.export_fixpack is True


def test_notebook_uses_subprocess_list_not_shell_injection() -> None:
    nb = _load_notebook()
    all_code = "\n".join(
        "".join(c.get("source", []))
        for c in nb["cells"]
        if c.get("cell_type") == "code"
    )
    assert "subprocess.run" in all_code
    assert "shell=True" not in all_code
