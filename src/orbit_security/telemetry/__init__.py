# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Modular radar telemetry service, onboarding/funnel store, tunnel watchdog, and HTTP server."""

from __future__ import annotations

from orbit_security.telemetry.formatting import (  # noqa: F401
    ACTION_SIGNING_SALT,
    ALLOWED_FUNNEL_STEPS,
    DATA_DIR,
    DOMAIN_REGEX,
    EMAIL_SIMPLE_REGEX,
    HEX_COLOR_REGEX,
    REPO_ROOT,
    RESTRICTED_DOMAINS,
    _RFC1918_NETWORKS,
    RadarQueryRecord,
    anonymize_client_ip,
    format_discord_radar_embed,
    generate_action_token,
    get_effective_data_dir,
    parse_user_agent_summary,
    verify_action_token,
)
from orbit_security.telemetry.http_server import (  # noqa: F401
    RadarTelemetryHandler,
    RadarTelemetryHTTPHandler,
    _print_query_line,
    main,
    run_server,
    run_stats,
    run_tail,
)
from orbit_security.telemetry.onboarding_store import OnboardingAndFunnelMixin  # noqa: F401
from orbit_security.telemetry.service import (  # noqa: F401
    DEFAULT_QUERIES_FILE,
    RadarTelemetryService,
)
from orbit_security.telemetry.watchdog import (  # noqa: F401
    DEFAULT_TUNNEL_STATE_FILE,
    RadarTunnelWatchdog,
)

__all__ = [
    "ACTION_SIGNING_SALT",
    "ALLOWED_FUNNEL_STEPS",
    "DATA_DIR",
    "DEFAULT_QUERIES_FILE",
    "DEFAULT_TUNNEL_STATE_FILE",
    "DOMAIN_REGEX",
    "EMAIL_SIMPLE_REGEX",
    "HEX_COLOR_REGEX",
    "REPO_ROOT",
    "RESTRICTED_DOMAINS",
    "OnboardingAndFunnelMixin",
    "RadarQueryRecord",
    "RadarTelemetryHTTPHandler",
    "RadarTelemetryHandler",
    "RadarTelemetryService",
    "RadarTunnelWatchdog",
    "anonymize_client_ip",
    "format_discord_radar_embed",
    "generate_action_token",
    "get_effective_data_dir",
    "main",
    "parse_user_agent_summary",
    "run_server",
    "run_stats",
    "run_tail",
    "verify_action_token",
]
