# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Orbit Security Deep Billing & Agency Onboarding compatibility facade.

Implementation is decomposed under ``orbit_security.billing``:
- ``catalog.py``: Canonical pricing catalog, tier aliases, and Stripe env resolvers
- ``stripe_client.py``: Stripe HTTP/in-memory transports, HMAC-SHA256 verification, crypto hashes
- ``fulfillment.py``: SLA PDF certificate generator, subscriber store, workspace isolation
- ``webhooks.py``: Signed Stripe webhook routing and retainer/bundle provisioning handlers
- ``onboarding.py``: ``BillingOnboarding`` orchestrator facade
"""

from __future__ import annotations

import logging

from orbit_security.billing import (  # noqa: F401
    COMMERCIAL_PRICING_CATALOG,
    DEAL_DESK_TIER_KEYS,
    DEFAULT_CERTIFICATES_DIR,
    DEFAULT_CLIENTS_FILE,
    DEFAULT_ENV_FILE,
    DEFAULT_PRICE_IDS,
    DEFAULT_STRIPE_TOLERANCE_SECONDS,
    DEFAULT_SUBSCRIBERS_FILE,
    PROJECT_ROOT,
    STRIPE_API_BASE,
    STRIPE_PRICE_ENV,
    TIER_ALIASES,
    BillingOnboarding,
    InMemoryStripeTransport,
    SlaCertificateGenerator,
    StripeTransport,
    SubscriberManager,
    UrllibStripeTransport,
    WebhookHandlerMixin,
    _UNSET,
    _infer_isolated_workspace_root,
    _is_within_root,
    _read_dotenv_file,
    compute_sla_crypto_hash,
    generate_stripe_signature,
    get_deal_desk_pricing_tiers,
    get_guardrail_canonical_pricing,
    get_price_id,
    normalize_apex_domain,
    resolve_deal_desk_tier_key,
    resolve_retainer_tier,
    resolve_stripe_secret_key,
    resolve_webhook_secret,
    verify_stripe_signature,
)

logger = logging.getLogger("orbit_security.billing_onboarding")
