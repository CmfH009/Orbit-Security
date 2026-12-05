#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Orbit Security Radar Telemetry & Observer compatibility facade.

Implementation is decomposed under ``orbit_security.telemetry``:
- ``formatting.py``: Writable data-dir resolution, IP anonymizer, UA parser, HMAC tokens, Discord embeds
- ``onboarding_store.py``: Pre-checkout agency onboarding store and zero-PII funnel telemetry mixin
- ``service.py``: Thread-safe ``RadarTelemetryService`` recorder, enricher, and deliverable reader
- ``watchdog.py``: Self-healing ``RadarTunnelWatchdog`` HTTPS tunnel tracker
- ``http_server.py``: Zero-dependency ``RadarTelemetryHTTPHandler`` and CLI observer
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from orbit_security.radar_lead_enricher import DEFAULT_ENRICHED_LEADS_FILE, RadarLeadEnricher  # noqa: F401
from orbit_security.radar_proposal_stager import DEFAULT_CAMPAIGNS_DIR, RadarRetainerProposalStager  # noqa: F401
from orbit_security.telemetry import (  # noqa: F401
    ACTION_SIGNING_SALT,
    ALLOWED_FUNNEL_STEPS,
    DATA_DIR,
    DEFAULT_QUERIES_FILE,
    DEFAULT_TUNNEL_STATE_FILE,
    DOMAIN_REGEX,
    EMAIL_SIMPLE_REGEX,
    HEX_COLOR_REGEX,
    RESTRICTED_DOMAINS,
    _RFC1918_NETWORKS,
    OnboardingAndFunnelMixin,
    RadarQueryRecord,
    RadarTelemetryHandler,
    RadarTelemetryHTTPHandler,
    RadarTelemetryService,
    RadarTunnelWatchdog,
    _print_query_line,
    anonymize_client_ip,
    format_discord_radar_embed,
    generate_action_token,
    get_effective_data_dir,
    main,
    parse_user_agent_summary,
    run_server,
    run_stats,
    run_tail,
    verify_action_token,
)

logger = logging.getLogger("orbit_security.radar_telemetry")

if __name__ == "__main__":
    sys.exit(main())
