"""Offline TDD tests for Slice 5.4 GitHub Action Sticky PR Scorecard & .orbit-baseline.json Suppression."""

from __future__ import annotations

import io
import json
import urllib.error
from pathlib import Path
from unittest.mock import MagicMock, patch

import yaml

from scripts.github_action_entrypoint import (
    STICKY_COMMENT_MARKER,
    build_ci_baseline_payload,
    build_sarif_report,
    render_step_summary_markdown,
    render_sticky_pr_scorecard,
    run_ci_security_gate,
    upsert_sticky_pr_comment,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_action_yml_declares_opt_in_sticky_pr_and_baseline_suppression_inputs():
    action = yaml.safe_load((REPO_ROOT / "action.yml").read_text(encoding="utf-8"))
    inputs = action["inputs"]
    assert "comment-pr" in inputs
    assert str(inputs["comment-pr"]["default"]).lower() == "false"
    assert "baseline-file" in inputs
    assert inputs["baseline-file"]["default"] == ""
    assert "github-token" in inputs
    assert "suppressed-count" in action["outputs"]


def test_baseline_suppression_passes_legacy_findings_across_line_shifts_and_gates_new_findings(tmp_path: Path):
    pkg = tmp_path / "app_pkg"
    pkg.mkdir()
    legacy_file = pkg / "legacy.py"
    legacy_file.write_text(
        "def run(expr: str):\n    return eval(expr)\n",
        encoding="utf-8",
    )

    # 1. Initial scan detects legacy finding
    initial = run_ci_security_gate(
        target_path=pkg,
        scan_types=["ast", "secrets", "cisa-kev"],
        diff_text="",
    )
    assert initial["passed"] is False
    assert initial["findings_count"] == 1

    # Write .orbit-baseline.json from initial report
    baseline_path = tmp_path / ".orbit-baseline.json"
    baseline_payload = build_ci_baseline_payload(initial, base_dir=pkg)
    assert baseline_payload["schema_version"] == "1.0"
    assert len(baseline_payload["suppressed"]) == 1
    baseline_path.write_text(json.dumps(baseline_payload, indent=2), encoding="utf-8")

    # 2. Shift line numbers in legacy.py -> legacy finding stays suppressed and gate PASSES
    legacy_file.write_text(
        "# header comment\n\n\n\ndef run(expr: str):\n    return eval(expr)\n",
        encoding="utf-8",
    )
    summary_file = tmp_path / "summary.md"
    output_file = tmp_path / "output.txt"
    sarif_file = tmp_path / "suppressed.sarif"

    suppressed_report = run_ci_security_gate(
        target_path=pkg,
        scan_types=["ast", "secrets", "cisa-kev"],
        diff_text="",
        baseline_file=baseline_path,
        step_summary_path=summary_file,
        github_output_path=output_file,
        sarif_output_path=sarif_file,
    )
    assert suppressed_report["passed"] is True
    assert suppressed_report["verdict"] == "PASS"
    assert suppressed_report["findings_count"] == 0
    assert suppressed_report["suppressed_count"] == 1
    assert "suppressed_count=1" in output_file.read_text(encoding="utf-8")
    summary_md = summary_file.read_text(encoding="utf-8")
    assert "1 suppressed" in summary_md.lower() or "suppressed legacy" in summary_md.lower()

    sarif = json.loads(sarif_file.read_text(encoding="utf-8"))
    sarif_results = sarif["runs"][0]["results"]
    assert len(sarif_results) == 1
    assert sarif_results[0]["suppressions"][0]["kind"] == "external"
    assert sarif_results[0]["suppressions"][0]["status"] == "accepted"

    # 3. Introduce a net-new finding -> fails ONLY on net-new while preserving suppressed count
    (pkg / "new_feature.py").write_text(
        'AWS_SECRET_KEY = "AKIAIOSFODNN7EXAMPLEKEY999999"\n',
        encoding="utf-8",
    )
    reg_sarif_file = tmp_path / "reg.sarif"
    reg_report = run_ci_security_gate(
        target_path=pkg,
        scan_types=["ast", "secrets", "cisa-kev"],
        diff_text="",
        baseline_file=baseline_path,
        sarif_output_path=reg_sarif_file,
    )
    assert reg_report["passed"] is False
    assert reg_report["findings_count"] == 1
    assert reg_report["suppressed_count"] == 1
    reg_sarif = json.loads(reg_sarif_file.read_text(encoding="utf-8"))
    active_res = [r for r in reg_sarif["runs"][0]["results"] if "suppressions" not in r]
    suppressed_res = [r for r in reg_sarif["runs"][0]["results"] if "suppressions" in r]
    assert len(active_res) == 1
    assert len(suppressed_res) == 1


def _fake_http_response(status: int, payload: object) -> MagicMock:
    resp = MagicMock()
    resp.status = status
    resp.read.return_value = json.dumps(payload).encode("utf-8")
    resp.__enter__.return_value = resp
    return resp


@patch("urllib.request.urlopen")
def test_sticky_pr_comment_creates_then_updates_idempotently(mock_urlopen):
    report = {
        "verdict": "PASS",
        "passed": True,
        "files_scanned": 5,
        "findings_count": 0,
        "suppressed_count": 2,
        "ast_issues": [],
        "vuln_graph_findings": [],
        "cisa_kev_hits": [],
    }
    body = render_sticky_pr_scorecard(report)
    assert STICKY_COMMENT_MARKER in body
    assert "2" in body

    # First run: no existing comment -> POST new comment
    mock_urlopen.side_effect = [
        _fake_http_response(200, [{"id": 10, "body": "Unrelated comment"}]),
        _fake_http_response(201, {"id": 42, "html_url": "https://github.com/org/repo/pull/7#issuecomment-42"}),
    ]
    created = upsert_sticky_pr_comment(
        report=report,
        repo="org/repo",
        pr_number=7,
        github_token="ghs_test_token",
    )
    assert created["status"] == "created"
    assert created["comment_id"] == 42
    assert mock_urlopen.call_args_list[1][0][0].get_method() == "POST"

    # Second run: existing marker comment found -> PATCH same comment idempotently
    mock_urlopen.reset_mock()
    mock_urlopen.side_effect = [
        _fake_http_response(200, [{"id": 42, "body": f"{STICKY_COMMENT_MARKER}\nold body"}]),
        _fake_http_response(200, {"id": 42, "html_url": "https://github.com/org/repo/pull/7#issuecomment-42"}),
    ]
    updated = upsert_sticky_pr_comment(
        report=report,
        repo="org/repo",
        pr_number=7,
        github_token="ghs_test_token",
    )
    assert updated["status"] == "updated"
    assert updated["comment_id"] == 42
    patch_req = mock_urlopen.call_args_list[1][0][0]
    assert patch_req.get_method() == "PATCH"
    assert patch_req.full_url.endswith("/repos/org/repo/issues/comments/42")


@patch("urllib.request.urlopen")
def test_sticky_pr_comment_graceful_fallback_on_missing_token_pr_or_403_permissions(mock_urlopen, monkeypatch):
    # Isolate from live GitHub Actions pull_request runner env (e.g. GITHUB_EVENT_PATH on PRs)
    for var in ("GITHUB_EVENT_PATH", "GITHUB_REF", "GITHUB_TOKEN", "GITHUB_REPOSITORY"):
        monkeypatch.delenv(var, raising=False)

    report = {
        "verdict": "PASS",
        "passed": True,
        "files_scanned": 1,
        "findings_count": 0,
        "suppressed_count": 0,
        "ast_issues": [],
        "vuln_graph_findings": [],
        "cisa_kev_hits": [],
    }

    no_tok = upsert_sticky_pr_comment(report=report, repo="org/repo", pr_number=5, github_token="")
    assert no_tok["status"] == "skipped_no_token"
    mock_urlopen.assert_not_called()

    no_pr = upsert_sticky_pr_comment(report=report, repo="org/repo", pr_number=None, github_token="ghs_tok")
    assert no_pr["status"] == "skipped_no_pr"
    mock_urlopen.assert_not_called()

    # Fork PR with read-only permissions returns 403 -> gracefully degrade without throwing
    mock_urlopen.side_effect = urllib.error.HTTPError(
        url="https://api.github.com/repos/org/repo/issues/5/comments",
        code=403,
        msg="Resource not accessible by integration",
        hdrs=None,
        fp=io.BytesIO(b'{"message":"Resource not accessible by integration"}'),
    )
    perm_res = upsert_sticky_pr_comment(report=report, repo="org/repo", pr_number=5, github_token="ghs_readonly")
    assert perm_res["status"] == "skipped_permissions"
