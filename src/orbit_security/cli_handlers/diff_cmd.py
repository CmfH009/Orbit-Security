# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""CLI handler for `orbit-security diff` fleet baseline comparison and drift alerting (Slice 5.2)."""

from __future__ import annotations

import json
import os
from pathlib import Path

from rich.console import Console
from rich.table import Table

from orbit_security.baseline_diff import (
    diff_snapshots,
    load_baseline_snapshot,
    parse_severity,
    save_baseline_snapshot,
)
from orbit_security.models import Severity
from orbit_security.notifications import WebhookDispatcher

console = Console()


def handle_diff(args) -> int:
    """Compare a baseline JSON snapshot against a current JSON snapshot."""
    try:
        baseline = load_baseline_snapshot(args.baseline)
        current = load_baseline_snapshot(args.current)
    except (FileNotFoundError, ValueError) as exc:
        console.print(f"[bold red]✘ Snapshot error:[/bold red] {exc}")
        return 2

    fail_on_raw = (getattr(args, "fail_on", "LOW") or "LOW").strip().upper()
    fail_enabled = fail_on_raw != "NONE"
    min_sev = parse_severity(fail_on_raw, default=Severity.LOW) if fail_enabled else Severity.LOW

    report = diff_snapshots(baseline, current, min_severity=min_sev)

    if getattr(args, "write_baseline", None):
        save_baseline_snapshot(args.write_baseline, current)

    if getattr(args, "output_json", None):
        out_json_path = Path(args.output_json)
        out_json_path.parent.mkdir(parents=True, exist_ok=True)
        out_json_path.write_text(json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8")

    if getattr(args, "output_md", None):
        out_md_path = Path(args.output_md)
        out_md_path.parent.mkdir(parents=True, exist_ok=True)
        out_md_path.write_text(report.to_markdown(), encoding="utf-8")

    slack_url = getattr(args, "slack_webhook", None) or os.environ.get("ORBIT_SLACK_WEBHOOK_URL")
    discord_url = getattr(args, "discord_webhook", None) or os.environ.get("ORBIT_DISCORD_WEBHOOK_URL")
    generic_url = getattr(args, "webhook_url", None) or os.environ.get("ORBIT_DRIFT_WEBHOOK_URL")
    webhook_secret = getattr(args, "webhook_secret", None) or os.environ.get("ORBIT_DRIFT_WEBHOOK_SECRET")
    notify_on_clean = bool(getattr(args, "notify_on_clean", False))

    if (slack_url or discord_url or generic_url) and (report.has_regressions or notify_on_clean):
        dispatcher = WebhookDispatcher()
        dispatcher.send_drift_alert(
            report,
            slack_webhook_url=slack_url,
            discord_webhook_url=discord_url,
            generic_webhook_url=generic_url,
            webhook_secret=webhook_secret,
            force=True,
        )

    if getattr(args, "json", False):
        print(json.dumps(report.to_dict(), indent=2))
    else:
        table = Table(
            title=f"Orbit Security Fleet Baseline Diff ({len(report.domains_compared)} domain(s))",
            border_style="red" if report.has_regressions else "green",
        )
        table.add_column("Domain", style="bold cyan")
        table.add_column("Score", style="white")
        table.add_column("New", style="bold red")
        table.add_column("Resolved", style="bold green")
        table.add_column("Unchanged", style="dim")

        for dom in report.domains_compared:
            d = report.domain_diffs[dom]
            delta = ""
            if d.score_delta is not None:
                sign = "+" if d.score_delta > 0 else ""
                delta = f" ({sign}{d.score_delta})"
            score_label = f"{d.current_score if d.current_score is not None else '--'}{delta}"
            table.add_row(
                dom,
                score_label,
                str(len(d.new_findings)),
                str(len(d.resolved_findings)),
                str(len(d.unchanged_findings)),
            )
        console.print(table)

    if fail_enabled and report.has_regressions:
        return 1
    return 0
