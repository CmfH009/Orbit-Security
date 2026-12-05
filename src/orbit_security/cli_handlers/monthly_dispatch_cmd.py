# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""CLI handler for `orbit-security monthly-dispatch` scheduled 1st-of-month white-label PDF dispatch."""

from __future__ import annotations

import asyncio
import datetime
import json
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.table import Table

from orbit_security.fleet import FleetRegistry, FleetSentinel
from orbit_security.licensing import is_white_label_authorized, resolve_license_status
from orbit_security.models import AgencyBranding

console = Console()


def _parse_reference_date(raw: Optional[str]) -> Optional[datetime.date]:
    if not raw or not raw.strip():
        return None
    return datetime.date.fromisoformat(raw.strip())


def handle_monthly_dispatch(args) -> int:
    """Execute 1st-of-month white-label executive PDF dispatch across active fleet clients."""
    try:
        ref_date = _parse_reference_date(getattr(args, "date", None))
    except ValueError as exc:
        console.print(f"[bold red]✘ Invalid --date value (expected YYYY-MM-DD):[/bold red] {exc}")
        return 2

    clients_file = getattr(args, "clients_file", None)
    registry = FleetRegistry(data_path=Path(clients_file) if clients_file else None)
    sentinel = FleetSentinel(registry=registry)

    branding = AgencyBranding(
        agency_name=getattr(args, "agency_name", "Apex Digital Studio") or "Apex Digital Studio",
        support_email=getattr(args, "agency_email", "ops@apexdigital.io") or "ops@apexdigital.io",
        website=getattr(args, "agency_website", "https://apexdigital.io") or "https://apexdigital.io",
    )

    output_dir = Path(getattr(args, "output_dir", None) or "reports/monthly_dispatch")
    ledger_raw = getattr(args, "ledger", None)
    audit_log_raw = getattr(args, "audit_log", None)

    requested_wl = bool(getattr(args, "white_label", False))
    license_status = resolve_license_status(explicit_token=getattr(args, "license_key", None))
    wl_authorized = is_white_label_authorized(white_label=requested_wl, license_status=license_status)

    summary = asyncio.run(
        sentinel.run_monthly_dispatch(
            output_dir=output_dir,
            agency_branding=branding,
            reference_date=ref_date,
            force=bool(getattr(args, "force", False)),
            dry_run=bool(getattr(args, "dry_run", False)),
            ledger_path=Path(ledger_raw) if ledger_raw else None,
            audit_log_path=Path(audit_log_raw) if audit_log_raw else None,
            white_label=wl_authorized,
            license_status=license_status,
        )
    )

    payload = summary.to_dict()
    output_json_raw = getattr(args, "output_json", None)
    if output_json_raw:
        out_path = Path(output_json_raw)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2))
    else:
        mode = "DRY-RUN" if summary.dry_run else "LIVE"
        table = Table(
            title=f"Orbit Security Monthly PDF Dispatch ({summary.billing_period} · {mode})",
            border_style="red" if summary.failed_count > 0 else "green",
        )
        table.add_column("Client", style="bold cyan")
        table.add_column("Domain", style="white")
        table.add_column("Status", style="bold")
        table.add_column("Score / Grade", style="yellow")
        table.add_column("PDF SHA-256", style="dim")

        for rec in summary.records:
            score_label = f"{rec.score} ({rec.grade})" if rec.score is not None else "--"
            sha_short = rec.pdf_sha256[:12] if rec.pdf_sha256 else "--"
            table.add_row(rec.client_name, rec.apex_domain, rec.status, score_label, sha_short)
        console.print(table)
        console.print(
            f"[dim]Active: {summary.total_active_clients} | Dispatched: {summary.dispatched_count} "
            f"| Dry-Run: {summary.dry_run_count} | Skipped: {summary.skipped_count} "
            f"| Failed: {summary.failed_count} | Audit Log: {summary.audit_log_path}[/dim]"
        )

    return 1 if summary.failed_count > 0 else 0
