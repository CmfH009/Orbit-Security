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
    build_pqc_client_hello,
    detect_ct_delta,
    evaluate_ct_delta,
    evaluate_tls_snapshot,
    findings_to_sarif,
    parse_crtsh_entries,
    parse_server_hello_key_share_group,
    probe_pqc_key_exchange,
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


def _synthetic_hrr_for_group(group_id: int) -> bytes:
    """Build a minimal TLS 1.3 HelloRetryRequest record carrying *group_id* in key_share."""
    import struct

    hrr_random = bytes.fromhex(
        "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
    )
    ext_vers = struct.pack("!HHH", 0x002B, 2, 0x0304)
    ext_ks = struct.pack("!HHH", 0x0033, 2, group_id)
    exts = ext_vers + ext_ks
    body = b"\x03\x03" + hrr_random + b"\x00" + struct.pack("!H", 0x1301) + b"\x00"
    body += struct.pack("!H", len(exts)) + exts
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs


def test_pqc_client_hello_and_server_hello_group_parser():
    ch = build_pqc_client_hello("example.com")
    assert ch[:3] == b"\x16\x03\x01"
    assert b"example.com" in ch
    assert b"\x11\xec" in ch  # X25519MLKEM768 NamedGroup

    assert parse_server_hello_key_share_group(_synthetic_hrr_for_group(0x11EC)) == 0x11EC
    assert parse_server_hello_key_share_group(_synthetic_hrr_for_group(0x001D)) == 0x001D
    assert parse_server_hello_key_share_group(b"\x15\x03\x03\x00\x02\x02\x28") is None  # TLS alert
    assert parse_server_hello_key_share_group(b"") is None


def test_tls_snapshot_pqc_readiness_finding_and_sarif():
    hybrid_group_name = "X25519" + "MLKEM768"
    supported = evaluate_tls_snapshot(
        _make_snapshot(pqc_supported=True, negotiated_key_exchange_group=hybrid_group_name)
    )
    assert supported == []

    skipped = evaluate_tls_snapshot(_make_snapshot(pqc_supported=None))
    assert skipped == []

    missing = evaluate_tls_snapshot(
        _make_snapshot(pqc_supported=False, negotiated_key_exchange_group="X25519")
    )
    assert len(missing) == 1
    assert missing[0].severity == Severity.LOW
    assert "Post-Quantum" in missing[0].title
    assert "X25519MLKEM768" in missing[0].title
    assert "X25519" in missing[0].evidence

    sarif = findings_to_sarif(missing, domain="clientbrand.com")
    results = sarif["runs"][0]["results"]
    assert len(results) == 1
    assert results[0]["ruleId"] == "ORBIT-TLS-PQC"
    assert results[0]["level"] == "note"


def test_pqc_finding_maps_to_transport_pillar_and_scoring():
    findings = evaluate_tls_snapshot(
        _make_snapshot(pqc_supported=False, negotiated_key_exchange_group="X25519")
    )
    assert len(findings) == 1
    pillars = dict(_summarize_security_pillars(findings))
    assert pillars["Transport & TLS"] == findings[0].severity.value
    assert pillars["SSL Certificate"] == "PASS"
    scored = score_findings(findings)
    assert scored.score < 100


def test_scanner_audit_tls_emits_pqc_finding(monkeypatch):
    from orbit_security.scanner import OrbitSecurityScanner

    def _fake_inspect(self, domain, port=443, *, now=None, check_pqc=True):
        assert check_pqc is True
        return _make_snapshot(domain=domain, pqc_supported=False, negotiated_key_exchange_group="X25519")

    monkeypatch.setattr(TlsCertificateMonitor, "inspect_tls", _fake_inspect)
    scanner = OrbitSecurityScanner.__new__(OrbitSecurityScanner)
    scanner.timeout = 4.0
    findings = scanner.audit_tls("clientbrand.com")
    assert any("Post-Quantum" in f.title for f in findings)


def test_probe_pqc_key_exchange_blocks_ssrf_and_handles_mock_socket(monkeypatch):
    import socket as _socket

    assert probe_pqc_key_exchange("127.0.0.1") == (None, "")
    assert probe_pqc_key_exchange("169.254.169.254") == (None, "")

    class _FakeSocket:
        def __init__(self, payload: bytes):
            self._payload = payload
            self.sent = b""

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def sendall(self, data: bytes):
            self.sent += data

        def recv(self, _bufsize: int) -> bytes:
            return self._payload

    monkeypatch.setattr("orbit_security.perimeter.tls_monitor.is_safe_host", lambda _h: True)
    monkeypatch.setattr("orbit_security.perimeter.tls_monitor.enforce_egress_or_raise", lambda *_a, **_kw: None)

    monkeypatch.setattr(_socket, "create_connection", lambda *_a, **_kw: _FakeSocket(_synthetic_hrr_for_group(0x11EC)))
    assert probe_pqc_key_exchange("pqc.example.com") == (True, "X25519MLKEM768")

    monkeypatch.setattr(_socket, "create_connection", lambda *_a, **_kw: _FakeSocket(_synthetic_hrr_for_group(0x001D)))
    assert probe_pqc_key_exchange("legacy.example.com") == (False, "X25519")


def test_crypto_agility_inventory_check():
    from orbit_security.perimeter.tls_monitor import audit_crypto_agility_inventory

    # Fully compliant: CAA present, hybrid PQC group, 256-bit AEAD
    clean = audit_crypto_agility_inventory(
        "pqc.example.com",
        caa_records=['0 issue "letsencrypt.org"'],
        negotiated_group="X25519MLKEM768",
        cipher_suite="TLS_AES_256_GCM_SHA384",
    )
    assert clean == []

    # Gaps: missing CAA, classical-only group, 128-bit cipher
    gaps = audit_crypto_agility_inventory(
        "legacy.example.com",
        caa_records=[],
        negotiated_group="X25519",
        cipher_suite="TLS_AES_128_GCM_SHA256",
    )
    titles = [f.title for f in gaps]
    assert len(gaps) == 3
    assert any("CAA" in t for t in titles)
    assert any("CNSA 2.0" in t and "Key Exchange" in t for t in titles)
    assert any("CNSA 2.0" in t and "Symmetric" in t for t in titles)


def test_scanner_audit_tls_wires_crypto_agility_without_duplicate_pqc(monkeypatch):
    from orbit_security.scanner import OrbitSecurityScanner

    def _fake_inspect(self, domain, port=443, *, now=None, check_pqc=True):
        return _make_snapshot(
            domain=domain,
            pqc_supported=False,
            negotiated_key_exchange_group="X25519",
            cipher_suite="TLS_AES_128_GCM_SHA256",
        )

    monkeypatch.setattr(TlsCertificateMonitor, "inspect_tls", _fake_inspect)
    scanner = OrbitSecurityScanner.__new__(OrbitSecurityScanner)
    scanner.timeout = 4.0

    findings = scanner.audit_tls("clientbrand.com")
    kex_findings = [f for f in findings if "Key Exchange" in f.title]
    sym_findings = [f for f in findings if "CNSA 2.0" in f.title and "Symmetric" in f.title]
    assert len(kex_findings) == 1
    assert len(sym_findings) == 1

    sarif = findings_to_sarif(findings, "clientbrand.com")
    rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert "ORBIT-TLS-PQC" in rule_ids
    assert "ORBIT-TLS-CIPHER" in rule_ids


def test_scanner_audit_crypto_agility_resolves_caa_and_tls(monkeypatch):
    import dns.resolver
    from orbit_security.scanner import OrbitSecurityScanner

    class _FakeResolver:
        def __init__(self, mode):
            self.mode = mode

        async def resolve(self, _domain, rdtype):
            assert rdtype == "CAA"
            if self.mode == "missing":
                raise dns.resolver.NoAnswer()
            if self.mode == "timeout":
                raise dns.resolver.LifetimeTimeout()
            return ['0 issue "letsencrypt.org"']

    scanner = OrbitSecurityScanner.__new__(OrbitSecurityScanner)
    scanner.timeout = 4.0

    # Legacy host: missing CAA + X25519 + AES-128
    scanner.resolver = _FakeResolver("missing")
    monkeypatch.setattr(
        TlsCertificateMonitor,
        "inspect_tls",
        lambda self, dom, port=443, **_kw: _make_snapshot(
            domain=dom,
            pqc_supported=False,
            negotiated_key_exchange_group="X25519",
            cipher_suite="TLS_AES_128_GCM_SHA256",
        ),
    )
    legacy = asyncio.run(scanner.audit_crypto_agility("legacy.example.com"))
    assert len(legacy) == 3

    # Compliant host: CAA present + X25519MLKEM768 + AES-256
    scanner.resolver = _FakeResolver("present")
    monkeypatch.setattr(
        TlsCertificateMonitor,
        "inspect_tls",
        lambda self, dom, port=443, **_kw: _make_snapshot(
            domain=dom,
            pqc_supported=True,
            negotiated_key_exchange_group="X25519" + "MLKEM768",
            cipher_suite="TLS_AES_256_GCM_SHA384",
        ),
    )
    clean = asyncio.run(scanner.audit_crypto_agility("pqc.example.com"))
    assert clean == []

    # Transient DNS timeout must NOT emit a false-positive missing CAA finding
    scanner.resolver = _FakeResolver("timeout")
    timeout_res = asyncio.run(scanner.audit_crypto_agility("pqc.example.com"))
    assert timeout_res == []
