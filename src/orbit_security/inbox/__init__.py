# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Modular inbound deal-desk classifier, lead processor, and IMAP/Stripe poller."""

from __future__ import annotations

from orbit_security.inbox.agent import InboxAgent, main  # noqa: F401
from orbit_security.inbox.classifier import (  # noqa: F401
    DEFAULT_KNOWN_AGENCY_DOMAINS,
    DEFAULT_KNOWN_KEYWORDS,
    SYSTEM_SENDER_PATTERNS,
    SYSTEM_SUBJECT_PATTERNS,
    VENDOR_AND_SYSTEM_DOMAINS,
    InboxClassifierMixin,
    LeadIntent,
)
from orbit_security.inbox.lead_processor import InboxLeadProcessorMixin  # noqa: F401
from orbit_security.inbox.poller import DEFAULT_DATA_DIR, InboxPollerMixin  # noqa: F401

__all__ = [
    "DEFAULT_DATA_DIR",
    "DEFAULT_KNOWN_AGENCY_DOMAINS",
    "DEFAULT_KNOWN_KEYWORDS",
    "SYSTEM_SENDER_PATTERNS",
    "SYSTEM_SUBJECT_PATTERNS",
    "VENDOR_AND_SYSTEM_DOMAINS",
    "InboxAgent",
    "InboxClassifierMixin",
    "InboxLeadProcessorMixin",
    "InboxPollerMixin",
    "LeadIntent",
    "main",
]
