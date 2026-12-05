# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Canonical commercial pricing catalog, tier alias resolution, and Stripe env helpers."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any, Dict, Mapping, Optional

from dotenv import dotenv_values

from orbit_security.agency_retainer import RetainerTier

logger = logging.getLogger("orbit_security.billing_onboarding")

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent
DEFAULT_ENV_FILE = PROJECT_ROOT / ".env"
DEFAULT_SUBSCRIBERS_FILE = PROJECT_ROOT / "data" / "subscribers.json"
DEFAULT_CERTIFICATES_DIR = PROJECT_ROOT / "data" / "certificates"
DEFAULT_CLIENTS_FILE = PROJECT_ROOT / "data" / "clients.json"
DEFAULT_STRIPE_TOLERANCE_SECONDS = int(os.environ.get("STRIPE_WEBHOOK_TOLERANCE", "600"))

STRIPE_API_BASE = "https://api.stripe.com/v1"

# ---------------------------------------------------------------------------
# Canonical Tier & Pricing Resolution (Single Source of Truth)
# ---------------------------------------------------------------------------

STRIPE_PRICE_ENV: Dict[RetainerTier, str] = {
    RetainerTier.STARTER: "STRIPE_PRICE_STARTER",
    RetainerTier.SCALE: "STRIPE_PRICE_SCALE",
    RetainerTier.ENTERPRISE: "STRIPE_PRICE_ENTERPRISE",
}

DEFAULT_PRICE_IDS: Dict[RetainerTier, str] = {
    RetainerTier.STARTER: "price_starter_299_monthly",
    RetainerTier.SCALE: "price_scale_499_monthly",
    RetainerTier.ENTERPRISE: "price_enterprise_999_monthly",
}

TIER_ALIASES: Dict[str, RetainerTier] = {
    "starter": RetainerTier.STARTER,
    "monitoring": RetainerTier.STARTER,
    "scale": RetainerTier.SCALE,
    "growth": RetainerTier.SCALE,
    "remediation": RetainerTier.SCALE,
    "enterprise": RetainerTier.ENTERPRISE,
    "pro": RetainerTier.ENTERPRISE,
}

DEAL_DESK_TIER_KEYS: Dict[RetainerTier, str] = {
    RetainerTier.STARTER: "monitoring",
    RetainerTier.SCALE: "remediation",
    RetainerTier.ENTERPRISE: "enterprise",
}

COMMERCIAL_PRICING_CATALOG: Dict[str, Dict[str, Dict[str, Any]]] = {
    "cloud_saas": {
        "starter": {
            "tier_name": "Starter",
            "monthly": 29,
            "annual": 290,
            "features": ["Self-serve continuous DNS/SPF/DMARC monitoring", "Single domain coverage"],
        },
        "growth": {
            "tier_name": "Growth",
            "monthly": 59,
            "annual": 590,
            "features": ["Continuous DNS/Header/SARIF monitoring", "Automated DNS Fix Pack exports"],
        },
        "pro": {
            "tier_name": "Pro",
            "monthly": 99,
            "annual": 990,
            "features": ["Multi-domain agency fleet radar", "White-label client portal & SLA certificate"],
        },
    },
    "deal_desk": {
        "monitoring": {
            "tier_name": "Agency Starter Plan",
            "monthly_usd": 29,
            "features": ["Up to 15 Client Domains", "Continuous DNS/CNAME/SPF/DMARC Sentinel", "Automated White-Label Monthly Audit PDFs"],
            "stripe_price_env": "STRIPE_PRICE_STARTER",
            "default_price_id": "price_1UK2ePAP6kIX0ollIbW0B1vc",
            "checkout_url_env": "STRIPE_MONITORING_LINK",
            "default_checkout_url": "https://buy.stripe.com/8x29ASgAk3V15X2el6cs801",
        },
        "remediation": {
            "tier_name": "Agency Growth Plan",
            "monthly_usd": 59,
            "features": ["Up to 40 Client Domains", "Continuous Attack Surface & Subdomain Takeover Sentinel", "White-Label Co-Branded Portal & Monthly Audit PDFs"],
            "stripe_price_env": "STRIPE_PRICE_SCALE",
            "default_price_id": "price_1UJhQTAP6kIX0ollPNDpvoCF",
            "checkout_url_env": "STRIPE_PAYMENT_LINK",
            "default_checkout_url": "https://buy.stripe.com/4gM14m1Fq2QXetya4Qcs800",
        },
        "enterprise": {
            "tier_name": "Agency Pro Plan",
            "monthly_usd": 99,
            "features": ["Up to 100 Client Domains", "Dedicated Slack/Webhook Drift Alerts", "Auto-Dispatched Executive Audit PDFs & Priority Support"],
            "stripe_price_env": "STRIPE_PRICE_ENTERPRISE",
            "default_price_id": "price_1UK2eQAP6kIX0ollJuUxPRBd",
            "checkout_url_env": "STRIPE_ENTERPRISE_LINK",
            "default_checkout_url": "https://buy.stripe.com/5kQ14mbg0bnt716a4Qcs802",
        },
    },
    "concierge_retainer": {
        "monitoring": {
            "monthly": 499,
            "annual": 4990,
            "features": ["Continuous DNS radar", "DMARC/SPF monitor", "Subdomain takeover watcher", "Daily diffs"],
        },
        "remediation": {
            "monthly": 1499,
            "annual": 14990,
            "features": ["Active patching", "Direct DNS takeover mitigation", "DMARC alignment hands-on", "Monthly pentest audit"],
        },
        "enterprise": {
            "monthly": 4999,
            "features": ["Up to 25 agency client domains", "White-label client portals", "Dedicated Slack/email channel", "4-hour SLA"],
        },
    },
}


def get_deal_desk_pricing_tiers() -> Dict[str, Dict[str, Any]]:
    """Derive deal-desk retainer pricing tiers from the canonical commercial catalog."""
    tiers: Dict[str, Dict[str, Any]] = {}
    for key, spec in COMMERCIAL_PRICING_CATALOG["deal_desk"].items():
        tiers[key] = {
            "tier_name": spec["tier_name"],
            "monthly_usd": spec["monthly_usd"],
            "features": list(spec["features"]),
            "stripe_price_id": os.getenv(spec["stripe_price_env"], spec["default_price_id"]),
            "checkout_url": os.getenv(spec["checkout_url_env"], spec["default_checkout_url"]),
        }
    return tiers


def get_guardrail_canonical_pricing() -> Dict[str, Dict[str, Any]]:
    """Derive inbound guardrail pricing allowlist from the canonical commercial catalog."""
    pricing: Dict[str, Dict[str, Any]] = {}
    for group in ("cloud_saas", "concierge_retainer"):
        for key, spec in COMMERCIAL_PRICING_CATALOG[group].items():
            entry: Dict[str, Any] = {
                "monthly": spec["monthly"],
                "features": list(spec["features"]),
            }
            if "annual" in spec:
                entry["annual"] = spec["annual"]
            pricing[key] = entry
    return pricing


def resolve_retainer_tier(
    raw_tier: Any,
    *,
    default: RetainerTier = RetainerTier.SCALE,
    strict: bool = False,
) -> RetainerTier:
    """Resolve any user-facing, deal-desk, or canonical tier label to RetainerTier."""
    if isinstance(raw_tier, RetainerTier):
        return raw_tier

    normalized = str(raw_tier or "").strip()
    if not normalized:
        if strict:
            raise ValueError("Invalid tier: (missing)")
        return default

    aliased = TIER_ALIASES.get(normalized.lower())
    if aliased is not None:
        return aliased

    try:
        return RetainerTier(normalized)
    except ValueError:
        if strict:
            raise ValueError(f"Invalid tier: {normalized}") from None
        return default


def resolve_deal_desk_tier_key(
    raw_tier: Any,
    *,
    default: RetainerTier = RetainerTier.SCALE,
) -> str:
    """Map any canonical tier or alias to the deal-desk pricing table key."""
    tier = resolve_retainer_tier(raw_tier, default=default)
    return DEAL_DESK_TIER_KEYS[tier]


def get_price_id(
    tier: Any,
    *,
    price_ids: Optional[Mapping[RetainerTier, str]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> str:
    """Resolve the Stripe Price ID for a retainer tier or alias."""
    resolved_tier = resolve_retainer_tier(tier)
    if price_ids and resolved_tier in price_ids and price_ids[resolved_tier]:
        return str(price_ids[resolved_tier])

    env_map = os.environ if env is None else env
    env_var = STRIPE_PRICE_ENV[resolved_tier]
    configured = env_map.get(env_var)
    if configured:
        return str(configured)
    return DEFAULT_PRICE_IDS[resolved_tier]


def _read_dotenv_file(env_file: Optional[Path]) -> Dict[str, str]:
    if env_file is None:
        return {}
    path = Path(env_file)
    if not path.is_file():
        return {}
    try:
        raw = dotenv_values(path)
        return {str(k): str(v).strip() for k, v in raw.items() if v is not None and str(v).strip()}
    except Exception:
        return {}


def resolve_webhook_secret(
    explicit_secret: Optional[str] = None,
    *,
    env_file: Optional[Path] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Optional[str]:
    """Resolve Stripe webhook signing secret from explicit arg, env, or workspace .env."""
    if explicit_secret:
        return explicit_secret

    env_map = os.environ if env is None else env
    env_secret = str(env_map.get("STRIPE_WEBHOOK_SECRET") or "").strip()
    if env_secret:
        return env_secret

    dotenv_map = _read_dotenv_file(env_file)
    secret_val = dotenv_map.get("STRIPE_WEBHOOK_SECRET", "").strip()
    return secret_val or None


def resolve_stripe_secret_key(
    explicit_key: Optional[str] = None,
    *,
    env_file: Optional[Path] = None,
    env: Optional[Mapping[str, str]] = None,
) -> str:
    """Resolve Stripe API secret key from explicit arg, env, or workspace .env."""
    if explicit_key:
        return explicit_key

    env_map = os.environ if env is None else env
    api_key = str(env_map.get("STRIPE_SECRET_KEY") or env_map.get("STRIPE_API_KEY") or "").strip()
    if api_key:
        return api_key

    dotenv_map = _read_dotenv_file(env_file)
    api_key = str(dotenv_map.get("STRIPE_SECRET_KEY") or dotenv_map.get("STRIPE_API_KEY") or "").strip()
    if api_key:
        return api_key

    raise RuntimeError(
        "STRIPE_SECRET_KEY (or STRIPE_API_KEY) is not set. "
        "Add it to .env (see .env.example)."
    )


# ---------------------------------------------------------------------------
# Stripe Transport Seam (Port + Production & In-Memory Adapters)
# ---------------------------------------------------------------------------


