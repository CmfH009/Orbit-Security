"""Pytest bridge for Orbit Security SSE Dev Status Deck (Node ESM unit tests + snapshot parity)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def test_roadmap_json_and_public_snapshot_valid():
    roadmap = json.loads((ROOT / "roadmap.json").read_text(encoding="utf-8"))
    assert roadmap["project"]["repo"] == "orbit-security"
    assert len(roadmap["blocks"]) >= 3

    snap_path = ROOT / "public" / "dev-status.json"
    html_path = ROOT / "public" / "dev-status.html"
    assert snap_path.is_file(), "Missing public/dev-status.json (run npm run status)"
    assert html_path.is_file(), "Missing public/dev-status.html (run npm run status)"

    snap = json.loads(snap_path.read_text(encoding="utf-8"))
    assert snap["roadmap"]["driftWarnings"] == []
    assert snap["landingDocsParity"]["inSync"] is True
    # All file-backed version parity sources (pyproject, package.json, MainWP PHP/readme, ROADMAP)
    # must match canonical; gitTag may lag by one release on pre-tag release-prep commits.
    file_mismatches = [
        m for m in snap["versionParity"]["mismatches"] if m.get("id") != "gitTag"
    ]
    assert file_mismatches == []


def test_node_dev_status_suite_passes():
    node = shutil.which("node")
    if not node:
        pytest.skip("node binary not available")
    proc = subprocess.run(
        [node, "--test", "tests/devStatus.test.mjs"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=20,
    )
    assert proc.returncode == 0, f"node --test failed:\n{proc.stdout}\n{proc.stderr}"
