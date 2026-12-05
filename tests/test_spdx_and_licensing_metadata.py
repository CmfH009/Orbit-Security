# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""CI lint and governance verification for Orbit Security dual-licensing and SPDX headers."""

from __future__ import annotations

import ast
import json
import re
import tomllib
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
SPDX_EXPR = "AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial"
SPDX_HEADER = f"SPDX-License-Identifier: {SPDX_EXPR}"
COPYRIGHT_HOLDER = "Carson (CmfH009)"


def _load_deal_desk_monthly_prices() -> list[int]:
    """Read canonical deal_desk monthly USD prices without requiring optional runtime deps in minimal CI."""
    try:
        from orbit_security.billing.catalog import COMMERCIAL_PRICING_CATALOG

        return [int(spec["monthly_usd"]) for spec in COMMERCIAL_PRICING_CATALOG["deal_desk"].values()]
    except Exception:
        catalog_src = (ROOT / "src" / "orbit_security" / "billing" / "catalog.py").read_text(encoding="utf-8")
        tree = ast.parse(catalog_src)
        for node in tree.body:
            if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "COMMERCIAL_PRICING_CATALOG":
                catalog = ast.literal_eval(node.value)
                return [int(spec["monthly_usd"]) for spec in catalog["deal_desk"].values()]
        raise AssertionError("Unable to locate COMMERCIAL_PRICING_CATALOG in billing/catalog.py")


def _governed_source_files() -> list[Path]:
    py_files = sorted((ROOT / "src" / "orbit_security").rglob("*.py"))
    js_files = sorted((ROOT / "functions" / "api").rglob("*.js"))
    js_files.append(ROOT / "infra" / "cloudflare_worker_edge_headers.js")
    php_files = sorted((ROOT / "integrations" / "mainwp-orbit-security").rglob("*.php"))
    action_files = [
        ROOT / "action.yml",
        ROOT / "tools" / "orbit-recon.py",
        ROOT / "scripts" / "github_action_entrypoint.py",
    ]

    assert len(py_files) >= 100, f"Expected >=100 Python source files, found {len(py_files)}"
    assert len(js_files) >= 5, f"Expected >=5 governed JS edge files, found {len(js_files)}"
    assert len(php_files) >= 3, f"Expected >=3 MainWP PHP files, found {len(php_files)}"
    return py_files + js_files + php_files + action_files


def test_root_legal_documents_exist_and_cover_dual_license_stack():
    required_docs = (
        "LICENSE",
        "LICENSE-COMMERCIAL.md",
        "NOTICE",
        "TRADEMARKS.md",
        "LICENSING.md",
        "CLA.md",
        "CONTRIBUTING.md",
    )
    for rel in required_docs:
        path = ROOT / rel
        assert path.is_file(), f"Missing required legal/governance file: {rel}"
        assert path.stat().st_size > 200, f"Legal/governance file is unexpectedly small: {rel}"

    # 1. LICENSE: full verbatim GNU AGPLv3 + dual-license/historical MIT boundary
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert len(license_text) >= 30_000, "LICENSE must contain the full unabridged GNU AGPLv3 text"
    for token in (
        "GNU AFFERO GENERAL PUBLIC LICENSE",
        "Version 3, 19 November 2007",
        "7. Additional Terms.",
        "13. Remote Network Interaction",
        "END OF TERMS AND CONDITIONS",
        COPYRIGHT_HOLDER,
        SPDX_EXPR,
        "v1.3.1",
        "MIT",
    ):
        assert token in license_text, f"LICENSE missing required token: {token!r}"

    # 2. LICENSE-COMMERCIAL.md: aligned to COMMERCIAL_PRICING_CATALOG ($29 / $59 / $99)
    commercial_text = (ROOT / "LICENSE-COMMERCIAL.md").read_text(encoding="utf-8")
    for token in (
        COPYRIGHT_HOLDER,
        "LicenseRef-Orbit-Commercial",
        "white-label",
        "Section 13",
        "Ed25519",
        "Montana",
    ):
        assert token.lower() in commercial_text.lower(), f"LICENSE-COMMERCIAL.md missing: {token!r}"
    for monthly_usd in _load_deal_desk_monthly_prices():
        price_token = f"${monthly_usd}"
        assert price_token in commercial_text, f"LICENSE-COMMERCIAL.md missing catalog price {price_token}"

    # 3. NOTICE: Section 7(b) attribution + third-party dependency summary
    notice_text = (ROOT / "NOTICE").read_text(encoding="utf-8")
    for token in (
        COPYRIGHT_HOLDER,
        SPDX_EXPR,
        "v1.3.1",
        "7(b)",
        "dnspython",
        "httpx",
        "reportlab",
        "pydantic",
        "edge-tts",
        "LGPL",
    ):
        assert token in notice_text, f"NOTICE missing required token: {token!r}"

    # 4. TRADEMARKS.md: brand protection + truthful fork attribution
    trademarks_text = (ROOT / "TRADEMARKS.md").read_text(encoding="utf-8")
    for token in (COPYRIGHT_HOLDER, "Orbit Security", "Astro-Cat", "fork"):
        assert token.lower() in trademarks_text.lower(), f"TRADEMARKS.md missing: {token!r}"

    # 5. LICENSING.md: plain-English CI/CD & GitHub Action non-copyleft FAQ
    faq_text = (ROOT / "LICENSING.md").read_text(encoding="utf-8")
    for token in (
        "GitHub Action",
        "CI/CD",
        "v1.3.1",
        "Section 7(b)",
        "Section 13",
        "LICENSE-COMMERCIAL.md",
        SPDX_EXPR,
    ):
        assert token in faq_text, f"LICENSING.md missing required token: {token!r}"

    # 6. CLA.md: copyright + patent dual-license grant while contributor keeps ownership
    cla_text = (ROOT / "CLA.md").read_text(encoding="utf-8")
    for token in (COPYRIGHT_HOLDER, "AGPL-3.0-or-later", "LicenseRef-Orbit-Commercial", "patent", "copyright"):
        assert token.lower() in cla_text.lower(), f"CLA.md missing required token: {token!r}"

    # 7. CONTRIBUTING.md: CLA + SPDX + testing/landing workflow
    contributing_text = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    for token in ("CLA.md", "LICENSING.md", "SECURITY.md", SPDX_HEADER, "check:landing", "pytest"):
        assert token in contributing_text, f"CONTRIBUTING.md missing required token: {token!r}"


def test_spdx_headers_present_across_all_governed_source_trees():
    missing_spdx: list[str] = []
    broken_shebang: list[str] = []
    broken_coding_cookie: list[str] = []
    syntax_errors: list[str] = []

    for path in _governed_source_files():
        rel = path.relative_to(ROOT).as_posix()
        text = path.read_text(encoding="utf-8")
        lines = text.splitlines()
        head = "\n".join(lines[:15])
        if SPDX_HEADER not in head:
            missing_spdx.append(rel)

        if path.suffix == ".py":
            for idx, line in enumerate(lines[1:5], start=2):
                if line.startswith("#!"):
                    broken_shebang.append(f"{rel}:L{idx}")
            for idx, line in enumerate(lines[2:10], start=3):
                if re.search(r"coding[:=]\s*[-\w.]+", line):
                    broken_coding_cookie.append(f"{rel}:L{idx}")
            try:
                ast.parse(text, filename=rel)
            except SyntaxError as exc:
                syntax_errors.append(f"{rel}: {exc}")

    assert not missing_spdx, f"Files missing SPDX header in first 15 lines ({len(missing_spdx)}): {missing_spdx[:10]}"
    assert not broken_shebang, f"Shebang pushed below line 1: {broken_shebang}"
    assert not broken_coding_cookie, f"PEP 263 coding cookie pushed past line 2: {broken_coding_cookie}"
    assert not syntax_errors, f"Python syntax errors after SPDX stamping: {syntax_errors}"


def test_package_and_integration_licensing_metadata_parity():
    # pyproject.toml (PEP 639 license expression + license-files, bumped to 1.4.0 in Phase 4)
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = pyproject["project"]
    assert project["version"] == "1.4.0"
    assert project["license"] == SPDX_EXPR
    license_files = set(project.get("license-files", []))
    for required in ("LICENSE", "LICENSE-COMMERCIAL.md", "NOTICE"):
        assert required in license_files, f"pyproject.toml license-files missing {required}"

    # package.json
    pkg = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
    assert pkg["version"] == "1.4.0"
    assert pkg["license"] == SPDX_EXPR

    # MainWP connector metadata
    php_src = (ROOT / "integrations" / "mainwp-orbit-security" / "orbit-security-mainwp.php").read_text(encoding="utf-8")
    wp_readme = (ROOT / "integrations" / "mainwp-orbit-security" / "readme.txt").read_text(encoding="utf-8")
    for name, content in (("orbit-security-mainwp.php", php_src), ("readme.txt", wp_readme)):
        assert SPDX_EXPR in content, f"{name} missing dual-license expression"
        assert "opensource.org/licenses/MIT" not in content, f"{name} still links stale MIT URI"
        assert "License: MIT" not in content and "License:           MIT" not in content, f"{name} still declares MIT"

    # README.md badge & links
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "License-MIT-blue.svg" not in readme, "README.md still displays stale MIT badge"
    for link in ("LICENSE", "LICENSE-COMMERCIAL.md", "LICENSING.md", "NOTICE", "TRADEMARKS.md", "CLA.md", "CONTRIBUTING.md"):
        assert link in readme, f"README.md missing link/reference to {link}"
    assert SPDX_EXPR in readme


def test_landing_and_docs_dual_license_parity():
    for tree in ("landing", "docs"):
        base = ROOT / tree

        disclaimer = (base / "disclaimer.html").read_text(encoding="utf-8")
        terms = (base / "terms.html").read_text(encoding="utf-8")
        for page_name, html in (("disclaimer.html", disclaimer), ("terms.html", terms)):
            assert "AGPL-3.0-or-later" in html, f"{tree}/{page_name} missing AGPL-3.0-or-later notice"
            assert "LICENSE-COMMERCIAL.md" in html, f"{tree}/{page_name} missing LICENSE-COMMERCIAL.md link"
            assert "v1.3.1" in html, f"{tree}/{page_name} missing v1.3.1 MIT historical permanence note"

        assert "CI/CD" in disclaimer or "GitHub Action" in disclaimer, (
            f"{tree}/disclaimer.html should clarify CI/CD non-copyleft scanning guarantee"
        )

        stealthbridge = (base / "stealthbridge" / "index.html").read_text(encoding="utf-8")
        assert ">MIT<" not in stealthbridge, f"{tree}/stealthbridge/index.html still advertises stale MIT badge"
        assert "AGPLv3" in stealthbridge, f"{tree}/stealthbridge/index.html missing AGPLv3 label"

        simple_cat_data = (base / "assets" / "simple_cat_data.js").read_text(encoding="utf-8")
        assert "MIT-licensed open-core CLI" not in simple_cat_data, (
            f"{tree}/assets/simple_cat_data.js still contains stale MIT-licensed CLI copy"
        )

        index_html = (base / "index.html").read_text(encoding="utf-8")
        assert "ORBIT SECURITY v1.4" in index_html, f"{tree}/index.html hero eyebrow must advertise v1.4"
        assert "ORBIT SECURITY v1.3" not in index_html, f"{tree}/index.html still has stale v1.3 hero eyebrow"

        fleet_html = (base / "fleet.html").read_text(encoding="utf-8")
        assert "FLEET SENTINEL ENGINE v1.4" in fleet_html, f"{tree}/fleet.html eyebrow must advertise v1.4"
        assert "FLEET SENTINEL ENGINE v1.3" not in fleet_html, f"{tree}/fleet.html still has stale v1.3 eyebrow"


def test_ci_workflow_enforces_spdx_and_licensing_gate():
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "orbit-ci.yml").read_text(encoding="utf-8"))
    parity_steps = wf["jobs"]["parity"]["steps"]
    assert any(
        "test_spdx_and_licensing_metadata.py" in str(step.get("run", ""))
        for step in parity_steps
    ), "orbit-ci.yml parity job must explicitly execute tests/test_spdx_and_licensing_metadata.py"
