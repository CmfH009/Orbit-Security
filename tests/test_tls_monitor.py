"""Offline unit tests for Slice 5.1 Passive TLS & Certificate Transparency Delta Monitor."""

from __future__ import annotations

import asyncio
import datetime
import ssl
from pathlib import Path
from typing import Any, Dict, List

import pytest

from orbit_security.models import AgencyBranding, DomainAuditResult, Severity
from orbit_security.perimeter.tls_monitor import (
    CtDeltaReport,
    CtIssuanceRecord,
    TlsCertificateMonitor,
    TlsCertificateSnapshot,
    detect_ct_delta,
    evaluate_ct_delta,
    evaluate_tls_snapshot,
    findings_to_sarif,
    parse_crtsh_entries,
)
from orbit_security.reporter import ReportGenerator, _summarize_security_pillars
from orbit_security.scoring import score_findings


def _make_snapshot(**overrides: Any) -> TlsCertificateSnapshot:
    now = datetime.datetime(2026, 12, 3, 12, 0, 0, tzinfo=datetime.timezone.utc)
    defaults: Dict[str, Any] = {
        "domain": "clientbrand.com",
        "port": 443,
        "subject_cn": "clientbrand.com",
        "issuer_cn": "Let's Encrypt E5",
        "san_dns_names": ["clientbrand.com", "www.clientbrand.com"],
        "not_before": now - datetime.timedelta(days=30),
        "not_after": now + datetime.timedelta(days=60),
        "days_remaining": 60,
        "protocol_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
        "chain_valid": True,
        "error": "",
    }
    defaults.update(overrides)
    return TlsCertificateSnapshot(**defaults)


def test_tls_snapshot_clean_cert_produces_zero_findings():
    snap = _make_snapshot(days_remaining=60, protocol_version="TLSv1.3")
    findings = evaluate_tls_snapshot(snap)
    assert findings == []


def test_tls_snapshot_expired_and_expiring_thresholds():
    expired = evaluate_tls_snapshot(_make_snapshot(days_remaining=-3))
    assert len(expired) == 1
    assert expired[0].severity == Severity.CRITICAL
    assert "Expired" in expired[0].title

    soon = evaluate_tls_snapshot(_make_snapshot(days_remaining=7))
    assert len(soon) == 1
    assert soon[0].severity == Severity.HIGH
    assert "Expiring Soon" in soon[0].title

    window = evaluate_tls_snapshot(_make_snapshot(days_remaining=24))
    assert len(window) == 1
    assert window[0].severity == Severity.MEDIUM
    assert "Renewal Window" in window[0].title


def test_tls_snapshot_chain_failure_weak_protocol_and_cipher():
    bad_chain = evaluate_tls_snapshot(
        _make_snapshot(chain_valid=False, error="certificate verify failed: self-signed certificate")
    )
    assert any(f.severity == Severity.HIGH and "Chain" in f.title for f in bad_chain)

    weak_proto = evaluate_tls_snapshot(
        _make_snapshot(protocol_version="TLSv1.1", cipher_suite="TLS_RSA_WITH_3DES_EDE_CBC_SHA")
    )
    titles = [f.title for f in weak_proto]
    assert any("Deprecated TLS Protocol" in t for t in titles)
    assert any("Weak TLS Cipher" in t for t in titles)
    assert any(f.severity == Severity.HIGH for f in weak_proto)
    assert any(f.severity == Severity.MEDIUM for f in weak_proto)


def test_tls_monitor_blocks_ssrf_internal_and_metadata_targets():
    monitor = TlsCertificateMonitor(timeout=2.0)
    for blocked in ("127.0.0.1", "169.254.169.254", "localhost", "metadata.google.internal"):
        snap = monitor.inspect_tls(blocked)
        assert snap.chain_valid is False
        assert "ssrf" in snap.error.lower() or "disallowed" in snap.error.lower()
        findings = evaluate_tls_snapshot(snap)
        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH
        assert "SSRF" in findings[0].title


def test_tls_monitor_batch_enforces_timeout_without_stalling(monkeypatch):
    monitor = TlsCertificateMonitor(timeout=1.0)

    def _fake_inspect(domain: str, port: int = 443, *, now=None):
        if domain == "slow.example.net":
            import time

            time.sleep(0.35)
        return _make_snapshot(domain=domain, days_remaining=5 if domain == "expiring.example.net" else 60)

    monkeypatch.setattr(monitor, "inspect_tls", _fake_inspect)
    results = asyncio.run(
        monitor.audit_tls_batch(
            ["clean.example.net", "expiring.example.net", "slow.example.net"],
            per_host_timeout=0.08,
            concurrency=3,
        )
    )
    assert results["clean.example.net"] == []
    assert any(f.severity == Severity.HIGH for f in results["expiring.example.net"])
    assert any("Timeout" in f.title for f in results["slow.example.net"])


def test_ct_delta_detects_shadow_subdomains_wildcards_and_unauthorized_issuers():
    raw_crtsh = [
        {
            "common_name": "www.clientbrand.com",
            "name_value": "clientbrand.com\nwww.clientbrand.com",
            "issuer_name": "C=US, O=Let's Encrypt, CN=E5",
            "not_before": "2026-11-01T00:00:00",
            "not_after": "2027-01-30T00:00:00",
            "entry_timestamp": "2026-11-01T00:01:00",
            "serial_number": "01aa",
        },
        {
            "common_name": "shadow-admin.clientbrand.com",
            "name_value": "*.staging.clientbrand.com\nshadow-admin.clientbrand.com",
            "issuer_name": "C=GB, O=Rogue CA Ltd, CN=Rogue Issuing CA",
            "not_before": "2026-12-01T00:00:00",
            "not_after": "2027-03-01T00:00:00",
            "entry_timestamp": "2026-12-01T00:05:00",
            "serial_number": "02bb",
        },
    ]

    records = parse_crtsh_entries(raw_crtsh, "clientbrand.com")
    assert len(records) == 2

    delta = detect_ct_delta(
        "clientbrand.com",
        records,
        known_subdomains=["clientbrand.com", "www.clientbrand.com"],
        allowed_issuers=["Let's Encrypt", "Google Trust Services"],
    )
    assert isinstance(delta, CtDeltaReport)
    assert "shadow-admin.clientbrand.com" in delta.new_subdomains
    assert "staging.clientbrand.com" in delta.new_subdomains
    assert "*.staging.clientbrand.com" in delta.unexpected_wildcards
    assert any("Rogue CA" in iss for iss in delta.unexpected_issuers)

    findings = evaluate_ct_delta(delta)
    assert len(findings) == 3
    severities = {f.title: f.severity for f in findings}
    assert any("Wildcard" in t and s == Severity.HIGH for t, s in severities.items())
    assert any("Subdomain" in t and s == Severity.MEDIUM for t, s in severities.items())
    assert any("Unauthorized" in t and s == Severity.HIGH for t, s in severities.items())


def test_tls_and_ct_findings_wire_into_scoring_reporter_and_sarif(tmp_path):
    tls_findings = evaluate_tls_snapshot(_make_snapshot(days_remaining=-1, protocol_version="TLSv1.0"))
    ct_delta = CtDeltaReport(
        domain="clientbrand.com",
        total_records=2,
        discovered_subdomains=["www.clientbrand.com", "rogue.clientbrand.com"],
        baseline_subdomains=["www.clientbrand.com"],
        new_subdomains=["rogue.clientbrand.com"],
        unexpected_wildcards=["*.rogue.clientbrand.com"],
        unexpected_issuers=[],
    )
    ct_findings = evaluate_ct_delta(ct_delta)
    all_findings = tls_findings + ct_findings

    # 1. Scoring engine applies real CRITICAL/HIGH/MEDIUM exploitability weight (never hygiene=0)
    scored = score_findings(all_findings)
    assert scored.score <= 59
    assert scored.grade in ("D", "F")

    # 2. Reporter security pillars map TLS & CT findings onto SSL Certificate & Transport & TLS pillars
    pillars = dict(_summarize_security_pillars(all_findings))
    assert pillars["SSL Certificate"] == "CRITICAL"
    assert pillars["Transport & TLS"] == "CRITICAL"

    audit = DomainAuditResult(
        domain="clientbrand.com",
        findings=all_findings,
        agency_branding=AgencyBranding(),
    )
    audit.calculate_grade_and_score()
    md = ReportGenerator.generate_markdown(audit)
    assert "SSL/TLS Certificate Expired" in md
    assert "Unexpected Wildcard Certificate" in md
    pdf_path = tmp_path / "tls_ct_audit.pdf"
    ReportGenerator.generate_pdf(audit, str(pdf_path))
    assert pdf_path.is_file() and pdf_path.stat().st_size > 1000

    # 3. SARIF 2.1.0 output validates required schema, tool rules, and result levels
    sarif = findings_to_sarif(all_findings, domain="clientbrand.com")
    assert sarif["version"] == "2.1.0"
    assert "$schema" in sarif
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "Orbit Security TLS & CT Monitor"
    assert not run["tool"]["driver"]["version"].endswith("-dev")
    import tomllib
    from pathlib import Path

    expected_ver = tomllib.loads((Path(__file__).resolve().parent.parent / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    assert run["tool"]["driver"]["version"] == expected_ver
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    result_rule_ids = {r["ruleId"] for r in run["results"]}
    assert result_rule_ids.issubset(rule_ids)
    assert "ORBIT-TLS-EXPIRY" in result_rule_ids
    assert "ORBIT-TLS-PROTOCOL" in result_rule_ids
    assert "ORBIT-CT-WILDCARD" in result_rule_ids
    assert "ORBIT-CT-DELTA" in result_rule_ids
