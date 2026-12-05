# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""CLI handler for `orbit-security license --show | --verify | --notice`."""

from __future__ import annotations

import datetime
import json
from typing import Optional

from rich.console import Console
from rich.table import Table

from orbit_security.licensing import (
    load_notice_text,
    resolve_license_status,
    verify_license_key,
)

console = Console()


def _format_epoch(ts: Optional[int]) -> str:
    if ts is None:
        return "--"
    return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def handle_license(args) -> int:
    """Inspect, cryptographically verify offline, or print dual-license / AGPLv3 notices."""
    if getattr(args, "notice", False):
        print(load_notice_text().rstrip())
        return 0

    explicit_key = getattr(args, "license_key", None) or getattr(args, "token", None)
    verify_mode = bool(getattr(args, "verify", False))
    as_json = bool(getattr(args, "json", False))

    if verify_mode:
        if explicit_key:
            result = verify_license_key(explicit_key, source="explicit")
        else:
            result = resolve_license_status()
    else:
        result = resolve_license_status(explicit_token=explicit_key)

    payload = result.to_dict()
    if as_json:
        print(json.dumps(payload, indent=2))
    else:
        table = Table(title="Orbit Security License Status (Offline Ed25519)", border_style="green" if result.valid else "cyan")
        table.add_column("Field", style="bold cyan")
        table.add_column("Value", style="white")
        table.add_row("License Mode", payload["license_expression"])
        table.add_row("Verified", "YES" if result.valid else "NO (Free AGPL-3.0-or-later)")
        table.add_row("Status Reason", result.reason)
        table.add_row("Source", result.source)
        table.add_row("White-Label Unlocked", "YES" if result.allows_white_label else "NO")
        if result.valid:
            table.add_row("Tier", str(result.tier or "--"))
            table.add_row("Holder", str(result.holder or "--"))
            table.add_row("Max Domains", str(result.max_domains))
            table.add_row("Key ID (kid)", str(result.kid or "--"))
            table.add_row("Issued At", _format_epoch(result.issued_at))
            table.add_row("Expires At", _format_epoch(result.expires_at))
        console.print(table)

    if verify_mode:
        return 0 if result.valid else 1
    return 0
