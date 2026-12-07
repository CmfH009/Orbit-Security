# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Regression tests for local/CI landing check parity and Orbit Security CI workflow hardening."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "orbit-ci.yml"
PACKAGE_JSON_PATH = REPO_ROOT / "package.json"


def test_package_json_check_landing_includes_m1_adversarial_suite():
    """Local npm run check:landing must mirror CI by running tests/test_m1_adversarial_verify_landing.py."""
    pkg = json.loads(PACKAGE_JSON_PATH.read_text(encoding="utf-8"))
    check_landing = pkg.get("scripts", {}).get("check:landing", "")
    assert "tests/test_m1_adversarial_verify_landing.py" in check_landing


def test_orbit_ci_cancels_superseded_runs_per_ref():
    """orbit-ci.yml must cancel superseded runs on the same ref to stop stale failure noise."""
    wf = yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))
    concurrency = wf.get("concurrency")
    assert isinstance(concurrency, dict), "orbit-ci.yml missing top-level concurrency block"
    assert concurrency.get("group") == "orbit-ci-${{ github.ref }}"
    assert concurrency.get("cancel-in-progress") is True


def test_orbit_ci_tests_job_enables_pip_cache_with_pyproject_toml():
    """Windows Tests job must enable setup-python pip caching keyed on existing pyproject.toml."""
    wf = yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))
    steps = wf["jobs"]["tests"]["steps"]
    setup_python_steps = [
        step for step in steps if str(step.get("uses", "")).startswith("actions/setup-python@")
    ]
    assert len(setup_python_steps) == 1, "Expected exactly one actions/setup-python step in tests job"
    with_cfg = setup_python_steps[0].get("with", {})
    assert with_cfg.get("cache") == "pip"
    dep_path = with_cfg.get("cache-dependency-path")
    assert dep_path == "pyproject.toml"
    assert (REPO_ROOT / dep_path).is_file(), f"cache-dependency-path does not exist: {dep_path}"
