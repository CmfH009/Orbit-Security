# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Phase 3 TDD suite: Offline Ed25519 licensing, AGPLv3 attribution vs --white-label,
License CLI, deterministic SHA-256 audit_receipt provenance, and Cloudflare Worker cross-runtime interop."""

from __future__ import annotations

import base64
import datetime
import json
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from orbit_security.models import AgencyBranding, DomainAuditResult, Finding, Severity

ROOT = Path(__file__).resolve().parent.parent


def _sample_audit() -> DomainAuditResult:
    return DomainAuditResult(
        domain="acme-client.example",
        timestamp=datetime.datetime(2026, 12, 5, 12, 0, 0, tzinfo=datetime.timezone.utc),
        score=82,
        grade="B",
        subdomains_scanned=["www.acme-client.example", "shop.acme-client.example"],
        findings=[
            Finding(
                title="Missing DMARC Policy",
                severity=Severity.HIGH,
                category="Email Auth",
                description="No _dmarc TXT record found.",
                remediation="Publish v=DMARC1; p=quarantine; pct=100;",
                target="acme-client.example",
                evidence="NXDOMAIN",
            )
        ],
        agency_branding=AgencyBranding(
            agency_name="Northstar Digital",
            agency_tagline="Web Care & Perimeter Ops",
            support_email="care@northstardigital.example",
            website="https://northstardigital.example",
        ),
    )


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def test_ed25519_mint_and_verify_offline_zero_network(monkeypatch):
    from orbit_security.licensing import (
        DOMAIN_SEPARATOR,
        generate_ed25519_keypair,
        mint_license_key,
        verify_license_key,
    )

    assert DOMAIN_SEPARATOR == b"orbit-security-license-v1\n"
    priv_pem, pub_b64 = generate_ed25519_keypair()
    keyring = {"k1": pub_b64}

    now = int(time.time())
    token = mint_license_key(
        private_key_pem=priv_pem,
        kid="k1",
        tier="growth",
        holder="Northstar Digital LLC",
        email="care@northstardigital.example",
        issued_at=now,
        expires_at=now + 86400 * 30,
        sub_id="sub_test_growth_001",
    )
    assert token.startswith("ORBIT1.")

    # Enforce strict zero phone-home guarantee
    def _ban_network(*args, **kwargs):
        raise AssertionError("Offline license verification attempted network I/O!")

    monkeypatch.setattr(socket, "create_connection", _ban_network)

    res = verify_license_key(token, keyring=keyring, now=now + 10)
    assert res.valid is True
    assert res.mode == "commercial"
    assert res.tier == "growth"
    assert res.holder == "Northstar Digital LLC"
    assert res.max_domains == 40
    assert res.kid == "k1"
    assert "white_label" in res.features
    assert res.reason == "ok"


def test_ed25519_rejects_missing_domain_separator_and_non_canonical_json():
    from orbit_security.licensing import (
        DOMAIN_SEPARATOR,
        generate_ed25519_keypair,
        verify_license_key,
    )
    from cryptography.hazmat.primitives import serialization

    priv_pem, pub_b64 = generate_ed25519_keypair()
    priv_key = serialization.load_pem_private_key(priv_pem.encode("utf-8"), password=None)
    assert isinstance(priv_key, Ed25519PrivateKey)
    keyring = {"k1": pub_b64}
    now = int(time.time())

    payload = {
        "email": "ops@agency.example",
        "exp": now + 3600,
        "features": ["commercial_saas", "non_agpl", "white_label"],
        "holder": "Agency One",
        "iat": now,
        "kid": "k1",
        "max_domains": 15,
        "sub_id": "sub_1",
        "tier": "starter",
        "v": 1,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")

    # 1. Signed WITHOUT domain separator -> MUST fail
    raw_sig = priv_key.sign(canonical)
    bad_domain_token = f"ORBIT1.{_b64url_encode(canonical)}.{_b64url_encode(raw_sig)}"
    res_bad_domain = verify_license_key(bad_domain_token, keyring=keyring, now=now + 1)
    assert res_bad_domain.valid is False
    assert res_bad_domain.mode == "agpl"
    assert res_bad_domain.reason == "invalid_signature"

    # 2. Non-canonical JSON (extra spaces) signed WITH domain separator -> MUST fail
    non_canonical = json.dumps(payload, sort_keys=True, separators=(", ", ": ")).encode("utf-8")
    nc_sig = priv_key.sign(DOMAIN_SEPARATOR + non_canonical)
    nc_token = f"ORBIT1.{_b64url_encode(non_canonical)}.{_b64url_encode(nc_sig)}"
    res_nc = verify_license_key(nc_token, keyring=keyring, now=now + 1)
    assert res_nc.valid is False
    assert res_nc.mode == "agpl"
    assert res_nc.reason == "non_canonical_payload"


def test_ed25519_key_rotation_tampering_expiry_and_clock_skew():
    from orbit_security.licensing import (
        generate_ed25519_keypair,
        mint_license_key,
        verify_license_key,
    )

    priv1, pub1 = generate_ed25519_keypair()
    priv2, pub2 = generate_ed25519_keypair()
    now = 1_800_000_000

    tok_k1 = mint_license_key(
        private_key_pem=priv1,
        kid="k1",
        tier="starter",
        holder="Starter Agency",
        issued_at=now,
        expires_at=now + 3600,
    )
    tok_k2 = mint_license_key(
        private_key_pem=priv2,
        kid="k2",
        tier="pro",
        holder="Pro Agency",
        issued_at=now,
        expires_at=now + 3600,
    )

    # Both keys active in rotated keyring
    keyring = {"k1": pub1, "k2": pub2}
    assert verify_license_key(tok_k1, keyring=keyring, now=now + 10).valid is True
    res2 = verify_license_key(tok_k2, keyring=keyring, now=now + 10)
    assert res2.valid is True
    assert res2.max_domains == 100

    # Retiring k1 invalidates tok_k1 while tok_k2 remains valid
    rotated = {"k2": pub2}
    res_retired = verify_license_key(tok_k1, keyring=rotated, now=now + 10)
    assert res_retired.valid is False
    assert res_retired.reason == "unknown_kid"
    assert verify_license_key(tok_k2, keyring=rotated, now=now + 10).valid is True

    # Tampered signature fails closed
    parts = tok_k2.split(".")
    flipped = ("A" if parts[2][0] != "A" else "B") + parts[2][1:]
    tampered = f"{parts[0]}.{parts[1]}.{flipped}"
    assert verify_license_key(tampered, keyring=keyring, now=now + 10).valid is False

    # Clock skew tolerance (300s) works; beyond 300s rejects both expired and future iat
    assert verify_license_key(tok_k2, keyring=keyring, now=now + 3600 + 250).valid is True
    res_exp = verify_license_key(tok_k2, keyring=keyring, now=now + 3600 + 301)
    assert res_exp.valid is False
    assert res_exp.reason == "expired"

    assert verify_license_key(tok_k2, keyring=keyring, now=now - 250).valid is True
    res_future = verify_license_key(tok_k2, keyring=keyring, now=now - 301)
    assert res_future.valid is False
    assert res_future.reason == "not_yet_valid"


def test_license_resolution_precedence_and_deterministic_audit_receipt(tmp_path):
    from orbit_security.licensing import (
        AGPL_ATTRIBUTION_TEXT,
        build_audit_receipt,
        generate_ed25519_keypair,
        mint_license_key,
        resolve_license_status,
    )

    priv, pub = generate_ed25519_keypair()
    keyring = {"k1": pub}
    now = int(time.time())
    tok_file = mint_license_key(private_key_pem=priv, kid="k1", tier="starter", holder="File Holder", issued_at=now, expires_at=now + 3600)
    tok_env = mint_license_key(private_key_pem=priv, kid="k1", tier="growth", holder="Env Holder", issued_at=now, expires_at=now + 3600)
    tok_arg = mint_license_key(private_key_pem=priv, kid="k1", tier="pro", holder="Arg Holder", issued_at=now, expires_at=now + 3600)

    key_file = tmp_path / "license.key"
    key_file.write_text(tok_file + "\n", encoding="utf-8")

    # File fallback
    st_file = resolve_license_status(env={"ORBIT_LICENSE_FILE": str(key_file)}, keyring=keyring, now=now + 1)
    assert st_file.valid and st_file.holder == "File Holder"

    # Env overrides file
    st_env = resolve_license_status(
        env={"ORBIT_LICENSE_FILE": str(key_file), "ORBIT_LICENSE_KEY": tok_env},
        keyring=keyring,
        now=now + 1,
    )
    assert st_env.valid and st_env.holder == "Env Holder"

    # Explicit arg overrides env
    st_arg = resolve_license_status(
        explicit_token=tok_arg,
        env={"ORBIT_LICENSE_FILE": str(key_file), "ORBIT_LICENSE_KEY": tok_env},
        keyring=keyring,
        now=now + 1,
    )
    assert st_arg.valid and st_arg.holder == "Arg Holder"

    # Deterministic SHA-256 audit receipt
    payload = {"domain": "acme-client.example", "score": 82, "grade": "B", "findings": [{"title": "DMARC"}]}
    r1 = build_audit_receipt(payload)
    r2 = build_audit_receipt(payload)
    assert r1["sha256"] == r2["sha256"]
    assert len(r1["sha256"]) == 64
    assert r1["license_mode"] == "agpl-3.0-or-later"
    assert r1["white_label"] is False
    assert r1["attribution"] == AGPL_ATTRIBUTION_TEXT

    # Mutating content changes hash
    r_mod = build_audit_receipt({"domain": "acme-client.example", "score": 81, "grade": "B", "findings": [{"title": "DMARC"}]})
    assert r_mod["sha256"] != r1["sha256"]

    # Authorized commercial white-label suppresses AGPL attribution while keeping identical content SHA-256
    r_wl = build_audit_receipt(payload, license_status=st_arg, white_label=True)
    assert r_wl["sha256"] == r1["sha256"]
    assert r_wl["license_mode"] == "commercial"
    assert r_wl["white_label"] is True
    assert r_wl["attribution"] is None


def test_attribution_vs_white_label_across_markdown_pdf_html_json_and_sarif(tmp_path):
    from orbit_security.baseline_diff import snapshot_from_audit_results
    from orbit_security.bundling.reports import BundleReportsMixin
    from orbit_security.licensing import (
        AGPL_ATTRIBUTION_TEXT,
        generate_ed25519_keypair,
        mint_license_key,
        verify_license_key,
    )
    from orbit_security.reporter import ReportGenerator
    from orbit_security.reporting.client_portal import ClientBriefingData, ClientThreatPortalExporter

    # Import github_action_entrypoint dynamically from scripts/
    import importlib.util

    ga_spec = importlib.util.spec_from_file_location("ga_entry", ROOT / "scripts" / "github_action_entrypoint.py")
    assert ga_spec is not None and ga_spec.loader is not None
    ga_mod = importlib.util.module_from_spec(ga_spec)
    ga_spec.loader.exec_module(ga_mod)

    priv, pub = generate_ed25519_keypair()
    now = int(time.time())
    tok = mint_license_key(private_key_pem=priv, kid="k1", tier="pro", holder="Northstar Digital", issued_at=now, expires_at=now + 3600)
    valid_lic = verify_license_key(tok, keyring={"k1": pub}, now=now + 1)
    assert valid_lic.valid is True

    audit = _sample_audit()

    # 1. Markdown: free vs unverified white_label (fail-closed) vs valid commercial white_label
    md_free = ReportGenerator.generate_markdown(audit)
    assert AGPL_ATTRIBUTION_TEXT in md_free
    assert "Audit Provenance Receipt" in md_free

    md_unauth_wl = ReportGenerator.generate_markdown(audit, white_label=True)
    assert AGPL_ATTRIBUTION_TEXT in md_unauth_wl, "Unverified white_label=True must fail closed to AGPL attribution"

    md_wl = ReportGenerator.generate_markdown(audit, white_label=True, license_status=valid_lic)
    assert AGPL_ATTRIBUTION_TEXT not in md_wl
    assert "Audit Provenance Receipt" in md_wl
    assert "Northstar Digital" in md_wl

    # 2. PDF: generates cleanly in both free AGPL and commercial white-label modes
    pdf_free = tmp_path / "free.pdf"
    pdf_wl = tmp_path / "wl.pdf"
    ReportGenerator.generate_pdf(audit, str(pdf_free))
    ReportGenerator.generate_pdf(audit, str(pdf_wl), white_label=True, license_status=valid_lic)
    assert pdf_free.is_file() and pdf_free.stat().st_size > 1000
    assert pdf_wl.is_file() and pdf_wl.stat().st_size > 1000

    # 3. HTML Portal (ClientPortalExporter + bundling ReportRendererMixin)
    briefing = ClientBriefingData(
        domain="acme-client.example",
        client_name="Acme Client",
        score=82,
        grade="B",
        timestamp="2026-12-05T12:00:00Z",
        executive_summary="Summary text",
        findings=[{"title": "Missing DMARC", "severity": "HIGH", "category": "Email Auth", "target": "acme-client.example"}],
        duckdb_metrics={"engine": "DuckDB", "severity_breakdown": {"HIGH": 1}},
        mermaid_attack_tree="graph TD; A-->B;",
        care_plan_tiers=[{"tier": "Growth", "price_mrr": 59, "sla": "24h", "coverage": "40 domains"}],
        pgp_advisory={"pgp_armored_block": "-----BEGIN PGP MESSAGE-----"},
    )
    exporter = ClientThreatPortalExporter()
    html_free = exporter.export_html(briefing)
    assert "AGPL-3.0-or-later" in html_free
    assert "orbit-audit-receipt/v1" in html_free
    html_wl = exporter.export_html(briefing, white_label=True, license_status=valid_lic)
    assert "AGPL-3.0-or-later" not in html_wl
    assert "orbit-audit-receipt/v1" in html_wl

    renderer = BundleReportsMixin()
    bundle_html_free = renderer.generate_html_report(
        agency_name="Northstar Digital",
        tagline="Web Care & Perimeter Ops",
        primary_color="#0B132B",
        accent_color="#10B981",
        domains=["acme-client.example"],
        findings=[{"title": "Missing DMARC", "severity": "HIGH"}],
    )
    assert "AGPL-3.0-or-later" in bundle_html_free
    bundle_html_wl = renderer.generate_html_report(
        agency_name="Northstar Digital",
        tagline="Web Care & Perimeter Ops",
        primary_color="#0B132B",
        accent_color="#10B981",
        domains=["acme-client.example"],
        findings=[{"title": "Missing DMARC", "severity": "HIGH"}],
        white_label=True,
        license_status=valid_lic,
    )
    assert "AGPL-3.0-or-later" not in bundle_html_wl
    assert "Northstar Digital" in bundle_html_wl

    # 4. JSON snapshot & ClientPortalExporter JSON
    snap_free = snapshot_from_audit_results([audit])
    assert "audit_receipt" in snap_free
    assert len(snap_free["audit_receipt"]["sha256"]) == 64
    assert snap_free["audit_receipt"]["attribution"] == AGPL_ATTRIBUTION_TEXT

    snap_wl = snapshot_from_audit_results([audit], white_label=True, license_status=valid_lic)
    assert snap_wl["audit_receipt"]["sha256"] == snap_free["audit_receipt"]["sha256"]
    assert snap_wl["audit_receipt"]["white_label"] is True
    assert snap_wl["audit_receipt"]["attribution"] is None

    portal_json = json.loads(exporter.export_json(briefing))
    assert "audit_receipt" in portal_json
    assert len(portal_json["audit_receipt"]["sha256"]) == 64

    # 5. SARIF 2.1.0 report provenance & attribution
    sarif_free = ga_mod.build_sarif_report({"ast_issues": [], "vuln_graph_findings": [], "cisa_kev_hits": []})
    run_props = sarif_free["runs"][0]["properties"]
    assert run_props["audit_receipt"]["schema"] == "orbit-audit-receipt/v1"
    assert len(run_props["audit_receipt"]["sha256"]) == 64
    assert run_props["audit_receipt"]["attribution"] == AGPL_ATTRIBUTION_TEXT

    sarif_wl = ga_mod.build_sarif_report(
        {"ast_issues": [], "vuln_graph_findings": [], "cisa_kev_hits": []},
        white_label=True,
        license_status=valid_lic,
    )
    assert sarif_wl["runs"][0]["properties"]["audit_receipt"]["attribution"] is None
    assert sarif_wl["runs"][0]["properties"]["audit_receipt"]["white_label"] is True


def test_license_cli_show_verify_and_notice(capsys, monkeypatch):
    from orbit_security.cli import build_parser
    from orbit_security.cli_handlers.license_cmd import handle_license
    from orbit_security.licensing import generate_ed25519_keypair, mint_license_key

    priv, pub = generate_ed25519_keypair()
    now = int(time.time())
    valid_tok = mint_license_key(
        private_key_pem=priv,
        kid="k1",
        tier="growth",
        holder="CLI Test Agency",
        issued_at=now,
        expires_at=now + 3600,
    )
    monkeypatch.setenv("ORBIT_LICENSE_PUBLIC_KEY_B64", pub)
    monkeypatch.delenv("ORBIT_LICENSE_KEY", raising=False)

    parser = build_parser()

    # --show in default free AGPL mode
    args_show_free = parser.parse_args(["license", "--show", "--json"])
    assert handle_license(args_show_free) == 0
    out_free = json.loads(capsys.readouterr().out)
    assert out_free["mode"] == "agpl"
    assert out_free["valid"] is False

    # --verify with valid key -> exit 0
    args_verify_ok = parser.parse_args(["license", "--verify", "--license-key", valid_tok, "--json"])
    assert handle_license(args_verify_ok) == 0
    out_ok = json.loads(capsys.readouterr().out)
    assert out_ok["valid"] is True
    assert out_ok["tier"] == "growth"
    assert out_ok["holder"] == "CLI Test Agency"

    # --verify with tampered key -> exit 1
    args_verify_bad = parser.parse_args(["license", "--verify", "--license-key", valid_tok + "x", "--json"])
    assert handle_license(args_verify_bad) == 1
    out_bad = json.loads(capsys.readouterr().out)
    assert out_bad["valid"] is False

    # --notice -> exit 0 and includes AGPLv3 + Section 7(b)
    args_notice = parser.parse_args(["license", "--notice"])
    assert handle_license(args_notice) == 0
    out_notice = capsys.readouterr().out
    assert "AGPL-3.0-or-later" in out_notice
    assert "7(b)" in out_notice


def test_cross_runtime_cloudflare_worker_webcrypto_to_python_verification():
    """Verify Ed25519 license minted by Cloudflare Worker Web Crypto verifies cleanly in Python cryptography."""
    from orbit_security.licensing import verify_license_key

    node_script = r"""
    import { webcrypto } from 'node:crypto';
    import { mintCommercialLicenseKey } from './infra/cloudflare_worker_edge_headers.js';

    const kp = await webcrypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
    const pkcs8 = Buffer.from(await webcrypto.subtle.exportKey('pkcs8', kp.privateKey)).toString('base64');
    const spki = Buffer.from(await webcrypto.subtle.exportKey('spki', kp.publicKey));
    const rawPub = spki.subarray(spki.length - 32).toString('base64');

    const nowSec = Math.floor(Date.now() / 1000);
    const token = await mintCommercialLicenseKey(
      {
        tier: 'pro',
        holder: 'Cross-Runtime WebCrypto Agency',
        email: 'billing@crossruntime.example',
        sub_id: 'sub_cross_001',
      },
      pkcs8,
      { kid: 'k1', nowSeconds: nowSec, validityDays: 35 }
    );
    console.log(JSON.stringify({ token, rawPub, nowSec }));
    """

    proc = subprocess.run(
        ["node", "--input-type=module", "-e", node_script],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    data = json.loads(proc.stdout.strip())
    res = verify_license_key(data["token"], keyring={"k1": data["rawPub"]}, now=data["nowSec"] + 5)
    assert res.valid is True, f"Cross-runtime verification failed: {res}"
    assert res.tier == "pro"
    assert res.max_domains == 100
    assert res.holder == "Cross-Runtime WebCrypto Agency"
    assert res.sub_id == "sub_cross_001"


def test_scan_cli_white_label_never_blocks_free_scan_and_unlocks_with_valid_key(tmp_path, monkeypatch):
    """All scanning remains 100% free under AGPLv3; --white-label fails closed without valid key and unlocks with valid key."""
    import asyncio
    from orbit_security.cli import build_parser
    from orbit_security.cli_handlers import scan_cmd
    from orbit_security.licensing import AGPL_ATTRIBUTION_TEXT, generate_ed25519_keypair, mint_license_key

    class _FakeScanner:
        async def scan_domain(self, domain, subdomains=None, agency_branding=None, **kwargs):
            res = _sample_audit()
            res.domain = domain
            if agency_branding is not None:
                res.agency_branding = agency_branding
            return res

    priv, pub = generate_ed25519_keypair()
    now = int(time.time())
    valid_tok = mint_license_key(
        private_key_pem=priv,
        kid="k1",
        tier="starter",
        holder="Northstar Digital",
        issued_at=now,
        expires_at=now + 3600,
    )
    monkeypatch.setenv("ORBIT_LICENSE_PUBLIC_KEY_B64", pub)
    monkeypatch.delenv("ORBIT_LICENSE_KEY", raising=False)
    monkeypatch.setattr(scan_cmd, "_resolve_scanner_cls", lambda: _FakeScanner)

    parser = build_parser()

    # 1. --white-label WITHOUT a commercial key still completes full scan & writes reports with AGPLv3 attribution
    md_free = tmp_path / "free.md"
    json_free = tmp_path / "free.json"
    args_free = parser.parse_args(
        ["scan", "acme-client.example", "--white-label", "--output-md", str(md_free), "--output-json", str(json_free)]
    )
    asyncio.run(scan_cmd.run_scan(args_free))
    assert AGPL_ATTRIBUTION_TEXT in md_free.read_text(encoding="utf-8")
    snap_free = json.loads(json_free.read_text(encoding="utf-8"))
    assert snap_free["audit_receipt"]["white_label"] is False
    assert snap_free["audit_receipt"]["attribution"] == AGPL_ATTRIBUTION_TEXT

    # 2. --white-label WITH a valid signed commercial key strips Orbit Security attribution cleanly
    md_wl = tmp_path / "wl.md"
    json_wl = tmp_path / "wl.json"
    args_wl = parser.parse_args(
        [
            "scan",
            "acme-client.example",
            "--white-label",
            "--license-key",
            valid_tok,
            "--output-md",
            str(md_wl),
            "--output-json",
            str(json_wl),
        ]
    )
    asyncio.run(scan_cmd.run_scan(args_wl))
    assert AGPL_ATTRIBUTION_TEXT not in md_wl.read_text(encoding="utf-8")
    snap_wl = json.loads(json_wl.read_text(encoding="utf-8"))
    assert snap_wl["audit_receipt"]["white_label"] is True
    assert snap_wl["audit_receipt"]["attribution"] is None
    assert snap_wl["audit_receipt"]["sha256"] == snap_free["audit_receipt"]["sha256"]


def test_default_public_keyring_pins_valid_k1_public_key_only():
    """Production v1.4.0 keyring pins a valid 32-byte Ed25519 k1 public key and never private material."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from orbit_security.licensing import DEFAULT_PUBLIC_KEYRING, _load_ed25519_public_key

    assert "k1" in DEFAULT_PUBLIC_KEYRING
    pub_b64 = DEFAULT_PUBLIC_KEYRING["k1"]
    assert "PRIVATE KEY" not in pub_b64
    raw = base64.b64decode(pub_b64, validate=True)
    assert len(raw) == 32
    loaded = _load_ed25519_public_key(pub_b64)
    assert isinstance(loaded, Ed25519PublicKey)
