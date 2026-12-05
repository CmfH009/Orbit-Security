# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""CLI handler for `orbit-security edge-ops --telemetry | --sync`."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from rich.console import Console
from rich.table import Table

from orbit_security.billing.edge_fulfillment import (
    FUNNEL_STEPS,
    summarize_edge_telemetry,
    sync_edge_fulfillment,
)

console = Console()


def _render_telemetry_tables(summary: Dict[str, Any]) -> None:
    totals = summary["funnel_totals"]
    conv = summary["conversions"]

    funnel_table = Table(title="Orbit Edge Funnel Telemetry (ORBIT_FUNNEL_KV)", border_style="cyan")
    funnel_table.add_column("Step", style="bold cyan")
    funnel_table.add_column("Count", justify="right", style="bold white")
    funnel_table.add_column("Conversion", justify="right", style="green")

    funnel_table.add_row("audit_run", str(totals["audit_run"]), "100.0%" if totals["audit_run"] else "--")
    funnel_table.add_row("pdf_export", str(totals["pdf_export"]), f"{conv['audit_to_pdf_pct']:.2f}% of audits")
    funnel_table.add_row("signup_view", str(totals["signup_view"]), f"{conv['audit_to_signup_pct']:.2f}% of audits")
    funnel_table.add_row("stripe_click", str(totals["stripe_click"]), f"{conv['signup_to_stripe_pct']:.2f}% of signups")
    console.print(funnel_table)

    if summary["funnel_by_day"]:
        day_table = Table(title="Daily Funnel Breakdown", border_style="blue")
        day_table.add_column("Date (UTC)", style="bold")
        for step in FUNNEL_STEPS:
            day_table.add_column(step, justify="right")
        for day, counts in summary["funnel_by_day"].items():
            day_table.add_row(day, *(str(counts.get(s, 0)) for s in FUNNEL_STEPS))
        console.print(day_table)

    stripe_table = Table(title="Stripe & Onboarding Edge State (ORBIT_STRIPE_KV)", border_style="magenta")
    stripe_table.add_column("Metric", style="bold magenta")
    stripe_table.add_column("Value", justify="right", style="white")
    stripe_table.add_row("ORBIT_FUNNEL_KV Keys", str(summary["funnel_kv_total_keys"]))
    stripe_table.add_row("ORBIT_STRIPE_KV Keys", str(summary["stripe_kv_total_keys"]))
    stripe_table.add_row("Onboarding Records", str(summary["onboarding_count"]))
    stripe_table.add_row("Stripe Events", f"{summary['stripe_event_count']} ({summary['stripe_live_events']} live)")
    stripe_table.add_row("Minted Licenses", str(summary["license_count"]))
    stripe_table.add_row("Stripe Click -> Paid", f"{conv['stripe_click_to_paid_pct']:.2f}%")
    if summary["licenses_by_tier"]:
        tiers_str = ", ".join(f"{k}={v}" for k, v in sorted(summary["licenses_by_tier"].items()))
        stripe_table.add_row("Licenses by Tier", tiers_str)
    console.print(stripe_table)


def _render_sync_table(result: Dict[str, Any]) -> None:
    mode = "DRY-RUN" if result.get("dry_run") else "STAGED (HUMAN GATE)"
    table = Table(title=f"Orbit Edge Fulfillment Sync [{mode}]", border_style="green")
    table.add_column("Field", style="bold cyan")
    table.add_column("Value", style="white")
    table.add_row("Licenses Seen (KV)", str(result["licenses_seen"]))
    table.add_row("Onboardings Seen (KV)", str(result["onboardings_seen"]))
    table.add_row("Stripe Events Seen (KV)", str(result["stripe_events_seen"]))
    table.add_row("Newly Fulfilled", str(result["fulfilled_count"]))
    table.add_row("Skipped (Idempotent)", str(result["skipped_count"]))
    table.add_row("Auto-Sent Emails", "0 (human approval gate enforced)")
    table.add_row("Staging Dir", str(result["staging_dir"]))
    console.print(table)

    for item in result.get("fulfilled", []):
        console.print(
            f"  [green]+[/green] {item['agency_name']} ({item['tier_name']}, ${item['monthly_usd']}/mo) "
            f"sub={item['sub_id']} -> welcome draft: {item['welcome_email_path']}"
        )


def handle_edge_ops(args) -> int:
    """Run read-only Cloudflare KV telemetry summary and/or idempotent subscriber fulfillment sync."""
    run_sync = bool(getattr(args, "sync", False))
    run_telemetry = bool(getattr(args, "telemetry", False)) or not run_sync
    as_json = bool(getattr(args, "json", False))
    dry_run = bool(getattr(args, "dry_run", False))
    wrangler_toml = Path(args.wrangler_toml) if getattr(args, "wrangler_toml", None) else None
    workspace_root = Path(args.workspace_root) if getattr(args, "workspace_root", None) else None
    staging_dir = Path(args.staging_dir) if getattr(args, "staging_dir", None) else None

    output: Dict[str, Any] = {}
    if run_sync:
        output["fulfillment"] = sync_edge_fulfillment(
            workspace_root=workspace_root,
            staging_dir=staging_dir,
            wrangler_toml=wrangler_toml,
            dry_run=dry_run,
        )
    if run_telemetry:
        output["telemetry"] = summarize_edge_telemetry(wrangler_toml=wrangler_toml)

    if as_json:
        payload = output["telemetry"] if (run_telemetry and not run_sync) else (
            output["fulfillment"] if (run_sync and not run_telemetry) else output
        )
        print(json.dumps(payload, indent=2))
        return 0

    if "fulfillment" in output:
        _render_sync_table(output["fulfillment"])
    if "telemetry" in output:
        _render_telemetry_tables(output["telemetry"])
    return 0
