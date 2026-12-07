# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Per-command handlers backing orbit_security.cli."""

from orbit_security.cli_handlers.commands import (
    _is_unresolvable_cname_target,
    generate_takeover_poc_proof,
    handle_email_audit,
    handle_pr_gate,
    handle_radar,
    handle_radar_telemetry,
    handle_remediate,
    handle_sherlock_osint,
    handle_takeover_poc,
    handle_triage,
    handle_tui,
)
from orbit_security.cli_handlers.diff_cmd import handle_diff
from orbit_security.cli_handlers.edge_ops_cmd import handle_edge_ops
from orbit_security.cli_handlers.license_cmd import handle_license
from orbit_security.cli_handlers.monthly_dispatch_cmd import handle_monthly_dispatch
from orbit_security.cli_handlers.scan_cmd import (
    _extract_cname_target,
    handle_direct_fixpack,
    run_scan,
)

__all__ = [
    "_extract_cname_target",
    "_is_unresolvable_cname_target",
    "generate_takeover_poc_proof",
    "handle_diff",
    "handle_direct_fixpack",
    "handle_edge_ops",
    "handle_email_audit",
    "handle_license",
    "handle_monthly_dispatch",
    "handle_pr_gate",
    "handle_radar",
    "handle_radar_telemetry",
    "handle_remediate",
    "handle_sherlock_osint",
    "handle_takeover_poc",
    "handle_triage",
    "handle_tui",
    "run_scan",
]
