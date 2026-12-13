"""Regression tests for .github/workflows/refresh-livewire-cve-feed.yml protected-branch safety."""

from __future__ import annotations

from pathlib import Path
import re

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "refresh-livewire-cve-feed.yml"


def test_refresh_livewire_workflow_respects_protected_main():
    assert WORKFLOW_PATH.is_file()
    raw = WORKFLOW_PATH.read_text(encoding="utf-8")
    wf = yaml.safe_load(raw)

    perms = wf.get("permissions") or {}
    assert perms.get("contents") == "write"
    assert perms.get("pull-requests") == "write"

    jobs = wf.get("jobs") or {}
    steps = [step for job in jobs.values() for step in (job.get("steps") or [])]
    run_blocks = [str(s.get("run", "")) for s in steps if s.get("run")]
    combined_run = "\n".join(run_blocks)

    # Must never attempt a bare `git push` straight into protected main (triggers GH006).
    assert not re.search(r"^\s*git push\s*$", combined_run, re.MULTILINE)
    env_values = [
        str(val)
        for s in steps
        for val in (s.get("env") or {}).values()
    ]
    assert "chore/live-threat-wire-refresh" in env_values
    assert "gh pr" in combined_run
    assert any(str(s.get("uses", "")).startswith("actions/upload-artifact@v7") for s in steps)


def test_refresh_livewire_workflow_wires_threat_wire_pat_with_fallback():
    wf = yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))
    steps = wf["jobs"]["refresh-feed"]["steps"]
    expected_token = "${{ secrets.THREAT_WIRE_PAT || secrets.GITHUB_TOKEN }}"

    checkout_steps = [
        step for step in steps if str(step.get("uses", "")).startswith("actions/checkout@v7")
    ]
    assert len(checkout_steps) == 1
    assert (checkout_steps[0].get("with") or {}).get("token") == expected_token

    publish_steps = [
        step
        for step in steps
        if (step.get("env") or {}).get("REFRESH_BRANCH") == "chore/live-threat-wire-refresh"
    ]
    assert len(publish_steps) == 1
    assert (publish_steps[0].get("env") or {}).get("GH_TOKEN") == expected_token

