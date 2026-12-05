# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Orbit Security Inbound Deal Desk & IMAP Agent compatibility facade.

Implementation is decomposed under ``orbit_security.inbox``:
- ``classifier.py``: ``LeadIntent`` enum, vendor/system filters, and heuristic classifier
- ``lead_processor.py``: Triage bridge, guardrail enforcement, deal-desk staging, reply drafting
- ``poller.py``: Stripe checkout session poller and Gmail IMAP inbox listener
- ``agent.py``: ``InboxAgent`` orchestrator and CLI entrypoint
"""

from __future__ import annotations

import sys
from pathlib import Path

_SRC_DIR = str(Path(__file__).resolve().parent.parent)
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from orbit_security.inbox import (  # noqa: F401
    DEFAULT_DATA_DIR,
    DEFAULT_KNOWN_AGENCY_DOMAINS,
    DEFAULT_KNOWN_KEYWORDS,
    SYSTEM_SENDER_PATTERNS,
    SYSTEM_SUBJECT_PATTERNS,
    VENDOR_AND_SYSTEM_DOMAINS,
    InboxAgent,
    InboxClassifierMixin,
    InboxLeadProcessorMixin,
    InboxPollerMixin,
    LeadIntent,
    main,
)
from orbit_security.inbox_guardrail import (  # noqa: F401
    AutonomousReplyGuardrail,
    GuardrailStatus,
    PromptInjectionSanitizer,
)
from orbit_security.inbox_triage_bridge import InboxTriageBridge, TriageAction  # noqa: F401
from orbit_security.mailer import EmailDispatcher  # noqa: F401

if __name__ == "__main__":
    sys.exit(main())
