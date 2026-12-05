# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Hermetic TDD tests for Cloudflare KV edge fulfillment sync and telemetry summaries."""

from __future__ import annotations

import json
from pathlib import Path

from orbit_security.billing.edge_fulfillment import (
    InMemoryKvAdapter,
    parse_wrangler_kv_namespaces,
    summarize_edge_telemetry,
    sync_edge_fulfillment,
)
from orbit_security.cli import build_parser


def _sample_kv() -> InMemoryKvAdapter:
    return InMemoryKvAdapter(
        {
            "ORBIT_STRIPE_KV": {
                "stripe_event:evt_live_001": json.dumps(
                    {
                        "id": "evt_live_001",
                        "type": "checkout.session.completed",
                        "livemode": True,
                        "received_at": "2026-12-05T15:00:00Z",
                    }
                ),
                "license:sub_live_acme01": json.dumps(
                    {
                        "license_key": "ORBIT1.eyJ0aWVyIjoiZ3Jvd3RoIn0.c2lnbmF0dXJl",
                        "tier": "growth",
                        "max_domains": 40,
                        "holder": "Acme Web Studio",
                        "email": "ops@acmewebstudio.example",
                        "kid": "k1",
                        "sub_id": "sub_live_acme01",
                        "event_id": "evt_live_001",
                        "issued_at": 1796482800,
                        "expires_at": 1799506800,
                    }
                ),
            },
            "ORBIT_FUNNEL_KV": {
                "funnel:2026-12-05:audit_run": "20",
                "funnel:2026-12-05:pdf_export": "8",
                "funnel:2026-12-05:signup_view": "5",
                "funnel:2026-12-05:stripe_click": "2",
                "onboarding:acme-web-1234abcd": json.dumps(
                    {
                        "event": "AGENCY_ONBOARDING",
                        "client_reference_id": "acme-web-1234abcd",
                        "agency_id": "acme-web",
                        "agency_name": "Acme Web Studio",
                        "tier": "Growth",
                        "custom_domain": "security.acmewebstudio.example",
                        "primary_color": "#0B132B",
                        "accent_color": "#10B981",
                        "saved_at": "2026-12-05T14:58:00Z",
                    }
                ),
            },
        }
    )


def test_parse_wrangler_kv_namespaces_reads_repo_bindings(tmp_path: Path):
    toml_file = tmp_path / "wrangler.toml"
    toml_file.write_text(
        'name = "orbit-security"\n'
        '[[kv_namespaces]]\n'
        'binding = "ORBIT_FUNNEL_KV"\n'
        'id = "1111aaaa"\n'
        '[[kv_namespaces]]\n'
        'binding = "ORBIT_STRIPE_KV"\n'
        'id = "2222bbbb"\n',
        encoding="utf-8",
    )
    bindings = parse_wrangler_kv_namespaces(toml_file)
    assert bindings == {
        "ORBIT_FUNNEL_KV": "1111aaaa",
        "ORBIT_STRIPE_KV": "2222bbbb",
    }


def test_sync_edge_fulfillment_provisions_subscriber_portal_sla_and_staged_welcome_email_idempotently(
    tmp_path: Path,
):
    kv = _sample_kv()
    staging_dir = tmp_path / "data" / "remediation" / "fulfillment"

    # First run: provisions everything and stages welcome email (never auto-sends)
    first = sync_edge_fulfillment(
        kv_adapter=kv,
        workspace_root=tmp_path,
        staging_dir=staging_dir,
    )
    assert first["ok"] is True
    assert first["fulfilled_count"] == 1
    assert first["skipped_count"] == 0
    assert first["auto_sent_count"] == 0

    item = first["fulfilled"][0]
    assert item["sub_id"] == "sub_live_acme01"
    assert item["agency_id"] == "acme-web"
    assert item["tier"] == "growth"
    assert item["monthly_usd"] == 59
    assert item["auto_sent"] is False
    assert item["approval_required"] is True

    # 1. Subscriber registered in isolated workspace data/subscribers.json
    subs_file = tmp_path / "data" / "subscribers.json"
    assert subs_file.is_file()
    subs = json.loads(subs_file.read_text(encoding="utf-8"))
    assert len(subs) == 1
    assert subs[0]["customer_email"] == "ops@acmewebstudio.example"
    assert subs[0]["stripe_customer_id"] == "sub_live_acme01"
    assert subs[0]["amount_cents"] == 5900

    # 2. Initial SLA PDF generated on disk
    sla_path = Path(item["sla_certificate_path"])
    assert sla_path.is_file()
    assert sla_path.read_bytes().startswith(b"%PDF")

    # 3. Co-branded portal built inside staging_dir/portals (never mutates docs/ directly)
    portal_path = Path(item["portal_path"])
    assert portal_path.is_file()
    assert staging_dir.resolve() in portal_path.resolve().parents
    portal_html = portal_path.read_text(encoding="utf-8")
    assert "Acme Web Studio" in portal_html
    assert not (tmp_path / "docs" / "portals").exists()

    # 4. Staged welcome email contains signed ORBIT1 license key + explicit human gate header
    welcome_path = Path(item["welcome_email_path"])
    assert welcome_path.is_file()
    assert staging_dir.resolve() in welcome_path.resolve().parents
    email_text = welcome_path.read_text(encoding="utf-8")
    assert "To: ops@acmewebstudio.example" in email_text
    assert "X-Orbit-Approval-Required: human-gate" in email_text
    assert "ORBIT1.eyJ0aWVyIjoiZ3Jvd3RoIn0.c2lnbmF0dXJl" in email_text
    assert "orbit-security license --verify" in email_text

    # Second run against identical KV state: 100% idempotent (0 new fulfillments, 1 skipped)
    second = sync_edge_fulfillment(
        kv_adapter=kv,
        workspace_root=tmp_path,
        staging_dir=staging_dir,
    )
    assert second["ok"] is True
    assert second["fulfilled_count"] == 0
    assert second["skipped_count"] == 1
    assert second["skipped"][0]["sub_id"] == "sub_live_acme01"
    assert second["skipped"][0]["reason"] == "already_fulfilled"


def test_sync_edge_fulfillment_dry_run_makes_no_disk_writes(tmp_path: Path):
    kv = _sample_kv()
    staging_dir = tmp_path / "data" / "remediation" / "fulfillment"
    res = sync_edge_fulfillment(
        kv_adapter=kv,
        workspace_root=tmp_path,
        staging_dir=staging_dir,
        dry_run=True,
    )
    assert res["ok"] is True
    assert res["dry_run"] is True
    assert res["fulfilled_count"] == 1
    assert not (tmp_path / "data" / "subscribers.json").exists()
    assert not staging_dir.exists()


def test_summarize_edge_telemetry_computes_conversion_funnel_and_masks_license_secrets():
    kv = _sample_kv()
    summary = summarize_edge_telemetry(kv_adapter=kv)

    assert summary["ok"] is True
    assert summary["funnel_totals"] == {
        "audit_run": 20,
        "pdf_export": 8,
        "signup_view": 5,
        "stripe_click": 2,
    }
    assert summary["conversions"]["audit_to_pdf_pct"] == 40.0
    assert summary["conversions"]["audit_to_signup_pct"] == 25.0
    assert summary["conversions"]["signup_to_stripe_pct"] == 40.0
    assert summary["conversions"]["audit_to_stripe_pct"] == 10.0
    assert summary["conversions"]["stripe_click_to_paid_pct"] == 50.0
    assert summary["onboarding_count"] == 1
    assert summary["stripe_event_count"] == 1
    assert summary["license_count"] == 1
    assert summary["licenses_by_tier"] == {"growth": 1}

    # Telemetry summary must NEVER emit raw ORBIT1 tokens or raw customer emails
    serialized = json.dumps(summary)
    assert "ORBIT1." not in serialized
    assert "ops@acmewebstudio.example" not in serialized


def test_sync_edge_fulfillment_re_stages_when_subscription_renews_with_new_key(tmp_path: Path):
    kv = _sample_kv()
    staging_dir = tmp_path / "data" / "remediation" / "fulfillment"
    first = sync_edge_fulfillment(kv_adapter=kv, workspace_root=tmp_path, staging_dir=staging_dir)
    assert first["fulfilled_count"] == 1

    # Simulate next billing cycle invoice.paid rotating license_key + event_id
    renewed_kv = InMemoryKvAdapter(
        {
            "ORBIT_STRIPE_KV": {
                "license:sub_live_acme01": json.dumps(
                    {
                        "license_key": "ORBIT1.eyJ0aWVyIjoiZ3Jvd3RoIiwiY3ljbGUiOjJ9.bmV3c2ln",
                        "tier": "growth",
                        "max_domains": 40,
                        "holder": "Acme Web Studio",
                        "email": "ops@acmewebstudio.example",
                        "kid": "k1",
                        "sub_id": "sub_live_acme01",
                        "event_id": "evt_live_002",
                        "issued_at": 1799074800,
                        "expires_at": 1802098800,
                    }
                ),
            },
            "ORBIT_FUNNEL_KV": {},
        }
    )
    second = sync_edge_fulfillment(kv_adapter=renewed_kv, workspace_root=tmp_path, staging_dir=staging_dir)
    assert second["fulfilled_count"] == 1
    assert second["skipped_count"] == 0
    welcome_text = Path(second["fulfilled"][0]["welcome_email_path"]).read_text(encoding="utf-8")
    assert "ORBIT1.eyJ0aWVyIjoiZ3Jvd3RoIiwiY3ljbGUiOjJ9.bmV3c2ln" in welcome_text


def test_cli_registers_edge_ops_subcommand():
    parser = build_parser()
    args = parser.parse_args(["edge-ops", "--telemetry", "--json"])
    assert args.command == "edge-ops"
    assert args.telemetry is True
    assert args.sync is False
    assert args.json is True

    sync_args = parser.parse_args(["edge-ops", "--sync", "--dry-run"])
    assert sync_args.command == "edge-ops"
    assert sync_args.sync is True
    assert sync_args.dry_run is True
