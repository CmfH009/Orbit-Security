"""Offline TDD tests for Slice 5.2 Fleet Baseline Diff CLI & Versioned Snapshot Schema."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from orbit_security.baseline_diff import (
    BASELINE_SCHEMA_VERSION,
    FleetDiffReport,
    diff_snapshots,
    finding_fingerprint,
    load_baseline_snapshot,
    normalize_snapshot,
    save_baseline_snapshot,
    snapshot_from_audit_results,
)
from orbit_security.cli import build_parser
from orbit_security.cli_handlers.diff_cmd import handle_diff
from orbit_security.models import DomainAuditResult, Finding, Severity


def _make_finding(
    title: str,
    severity: Severity = Severity.HIGH,
    category: str = "DNS Security",
    target: str = "example.com",
    description: str = "Test finding description",
    remediation: str = "Fix it",
    evidence: str = "proof",
) -> Finding:
    return Finding(
        title=title,
        severity=severity,
        category=category,
        target=target,
        description=description,
        remediation=remediation,
        evidence=evidence,
    )


def test_snapshot_from_audit_results_and_roundtrip(tmp_path: Path):
    audit = DomainAuditResult(
        domain="ClientBrand.com",
        score=82,
        grade="B",
        subdomains_scanned=["www.clientbrand.com", "shop.clientbrand.com"],
        findings=[
            _make_finding("Missing DMARC Record", Severity.HIGH, "Email Auth", "_dmarc.clientbrand.com"),
        ],
    )
    snap = snapshot_from_audit_results([audit])
    assert snap["schema_version"] == BASELINE_SCHEMA_VERSION
    assert "clientbrand.com" in snap["domains"]
    dom_entry = snap["domains"]["clientbrand.com"]
    assert dom_entry["score"] == 82
    assert dom_entry["grade"] == "B"
    assert len(dom_entry["findings"]) == 1
    assert dom_entry["findings"][0]["fingerprint"]

    out_path = tmp_path / "baseline.json"
    save_baseline_snapshot(out_path, snap)
    reloaded = load_baseline_snapshot(out_path)
    assert reloaded["schema_version"] == BASELINE_SCHEMA_VERSION
    assert reloaded["domains"]["clientbrand.com"]["findings"][0]["fingerprint"] == dom_entry["findings"][0]["fingerprint"]


def test_finding_fingerprint_is_deterministic_across_case_and_whitespace():
    f1 = _make_finding("Missing DMARC Record", Severity.HIGH, "Email Auth", "_dmarc.Example.COM")
    f2 = _make_finding("  missing dmarc record  ", Severity.HIGH, "email auth", "_dmarc.example.com.")
    assert finding_fingerprint("example.com", f1) == finding_fingerprint("EXAMPLE.COM", f2)

    f_escalated = _make_finding("Missing DMARC Record", Severity.CRITICAL, "Email Auth", "_dmarc.example.com")
    assert finding_fingerprint("example.com", f1) != finding_fingerprint("example.com", f_escalated)


def test_normalize_snapshot_accepts_single_domain_export_and_rejects_bad_schema():
    raw_single = {
        "domain": "solo.io",
        "score": 90,
        "grade": "A",
        "findings": [
            {
                "title": "HSTS Missing",
                "severity": "MEDIUM",
                "category": "Transport Security",
                "target": "solo.io",
                "description": "Missing HSTS",
                "remediation": "Enable HSTS",
            }
        ],
    }
    normalized = normalize_snapshot(raw_single)
    assert normalized["schema_version"] == BASELINE_SCHEMA_VERSION
    assert "solo.io" in normalized["domains"]
    assert len(normalized["domains"]["solo.io"]["findings"]) == 1

    with pytest.raises(ValueError, match="Unsupported baseline schema_version"):
        normalize_snapshot({"schema_version": "99.0", "domains": {}})


def test_diff_snapshots_identifies_new_resolved_unchanged_and_fleet_changes():
    f_dmarc = _make_finding("Missing DMARC Record", Severity.HIGH, "Email Auth", "_dmarc.alpha.com")
    f_spf = _make_finding("Permissive SPF", Severity.MEDIUM, "Email Auth", "alpha.com")
    f_takeover = _make_finding("Dangling CNAME Takeover", Severity.CRITICAL, "DNS Takeover", "promo.alpha.com")
    f_info = _make_finding("Missing BIMI", Severity.INFO, "Email Auth", "beta.com")

    baseline = snapshot_from_audit_results(
        [
            DomainAuditResult(domain="alpha.com", score=80, grade="B", findings=[f_dmarc, f_spf]),
            DomainAuditResult(domain="legacy.com", score=95, grade="A+", findings=[]),
        ]
    )
    current = snapshot_from_audit_results(
        [
            DomainAuditResult(domain="alpha.com", score=45, grade="D", findings=[f_dmarc, f_takeover]),
            DomainAuditResult(domain="beta.com", score=100, grade="A+", findings=[f_info]),
        ]
    )

    report = diff_snapshots(baseline, current, min_severity=Severity.LOW)
    assert isinstance(report, FleetDiffReport)
    assert report.has_regressions is True
    assert report.added_domains == ["beta.com"]
    assert report.removed_domains == ["legacy.com"]
    assert report.total_new == 2  # f_takeover (CRITICAL) + f_info (INFO)
    assert report.failing_new_count == 1  # only f_takeover meets min_severity=LOW
    assert report.total_resolved == 1  # f_spf
    assert report.total_unchanged == 1  # f_dmarc
    assert report.new_by_severity["CRITICAL"] == 1
    assert report.new_by_severity["INFO"] == 1

    alpha_diff = report.domain_diffs["alpha.com"]
    assert alpha_diff.score_delta == -35
    assert [f.title for f in alpha_diff.new_findings] == ["Dangling CNAME Takeover"]
    assert [f.title for f in alpha_diff.resolved_findings] == ["Permissive SPF"]
    assert [f.title for f in alpha_diff.unchanged_findings] == ["Missing DMARC Record"]

    md = report.to_markdown()
    assert "Dangling CNAME Takeover" in md
    assert "Permissive SPF" in md
    assert "alpha.com" in md


def test_diff_snapshots_clean_and_resolved_only_has_no_regressions():
    f_old = _make_finding("Expired SSL Cert", Severity.CRITICAL, "Transport Security", "shop.com")
    baseline = snapshot_from_audit_results([DomainAuditResult(domain="shop.com", score=40, grade="F", findings=[f_old])])
    current = snapshot_from_audit_results([DomainAuditResult(domain="shop.com", score=100, grade="A+", findings=[])])

    report = diff_snapshots(baseline, current)
    assert report.has_regressions is False
    assert report.total_new == 0
    assert report.total_resolved == 1
    assert report.domain_diffs["shop.com"].score_delta == 60


def test_cli_diff_exit_codes_outputs_and_webhook_dispatch(tmp_path: Path, capsys):
    f_base = _make_finding("Missing SPF", Severity.MEDIUM, "Email Auth", "agency.io")
    f_new = _make_finding("Subdomain Takeover", Severity.CRITICAL, "DNS Takeover", "blog.agency.io")

    base_path = tmp_path / "base.json"
    curr_reg_path = tmp_path / "curr_reg.json"
    curr_clean_path = tmp_path / "curr_clean.json"
    out_json = tmp_path / "diff.json"
    out_md = tmp_path / "diff.md"
    promoted_path = tmp_path / "promoted.json"

    save_baseline_snapshot(
        base_path,
        snapshot_from_audit_results([DomainAuditResult(domain="agency.io", score=88, grade="A", findings=[f_base])]),
    )
    save_baseline_snapshot(
        curr_reg_path,
        snapshot_from_audit_results(
            [DomainAuditResult(domain="agency.io", score=40, grade="F", findings=[f_base, f_new])]
        ),
    )
    save_baseline_snapshot(
        curr_clean_path,
        snapshot_from_audit_results([DomainAuditResult(domain="agency.io", score=100, grade="A+", findings=[])]),
    )

    parser = build_parser()

    # 1. Regression triggers exit code 1 + writes JSON/MD + dispatches signed webhook
    args_reg = parser.parse_args(
        [
            "diff",
            str(base_path),
            str(curr_reg_path),
            "--fail-on",
            "HIGH",
            "--json",
            "--output-json",
            str(out_json),
            "--output-md",
            str(out_md),
            "--write-baseline",
            str(promoted_path),
            "--webhook-url",
            "https://alerts.agency.example/hook",
            "--webhook-secret",
            "top-secret-key",
        ]
    )
    with patch("orbit_security.notifications.WebhookDispatcher.send_drift_alert") as mock_send:
        mock_send.return_value = {"slack": False, "discord": False, "webhook": True}
        rc = handle_diff(args_reg)

    assert rc == 1
    mock_send.assert_called_once()
    stdout_payload = json.loads(capsys.readouterr().out)
    assert stdout_payload["has_regressions"] is True
    assert stdout_payload["failing_new_count"] == 1
    assert out_json.is_file()
    assert out_md.is_file() and "Subdomain Takeover" in out_md.read_text(encoding="utf-8")
    assert promoted_path.is_file()

    # 2. Clean/resolved diff exits 0 and does NOT spam webhooks by default
    args_clean = parser.parse_args(
        [
            "diff",
            str(base_path),
            str(curr_clean_path),
            "--webhook-url",
            "https://alerts.agency.example/hook",
        ]
    )
    with patch("orbit_security.notifications.WebhookDispatcher.send_drift_alert") as mock_send_clean:
        rc_clean = handle_diff(args_clean)
    assert rc_clean == 0
    mock_send_clean.assert_not_called()

    # 3. --fail-on NONE exits 0 even with regressions
    args_none = parser.parse_args(["diff", str(base_path), str(curr_reg_path), "--fail-on", "NONE"])
    assert handle_diff(args_none) == 0

    # 4. Missing file exits 2
    args_missing = parser.parse_args(["diff", str(tmp_path / "missing.json"), str(curr_clean_path)])
    assert handle_diff(args_missing) == 2
