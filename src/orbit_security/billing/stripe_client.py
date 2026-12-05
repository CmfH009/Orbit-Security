# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Stripe HTTP transport adapters, HMAC-SHA256 webhook verification, and SLA crypto helpers."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Protocol

from orbit_security.agency_retainer import RetainerTier
from orbit_security.billing.catalog import (
    DEFAULT_PRICE_IDS,
    DEFAULT_STRIPE_TOLERANCE_SECONDS,
    STRIPE_API_BASE,
)

logger = logging.getLogger("orbit_security.billing_onboarding")


class StripeTransport(Protocol):
    """External transport port for Stripe REST API calls."""

    def request(
        self,
        method: str,
        endpoint: str,
        *,
        api_key: str,
        fields: Optional[Dict[str, Any]] = None,
        timeout: int = 30,
    ) -> Dict[str, Any]:
        ...


class UrllibStripeTransport:
    """Production Stripe transport adapter backed by stdlib urllib."""

    def __init__(
        self,
        *,
        api_base: str = STRIPE_API_BASE,
        http_open: Optional[Callable[..., Any]] = None,
    ) -> None:
        self.api_base = api_base.rstrip("/")
        self.http_open = http_open

    def request(
        self,
        method: str,
        endpoint: str,
        *,
        api_key: str,
        fields: Optional[Dict[str, Any]] = None,
        timeout: int = 30,
    ) -> Dict[str, Any]:
        verb = method.upper()
        url = f"{self.api_base}/{endpoint.lstrip('/')}"
        headers: Dict[str, str] = {"Authorization": f"Bearer {api_key}"}
        data: Optional[bytes] = None
        if verb == "POST":
            data = urllib.parse.urlencode(fields or {}).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"

        req = urllib.request.Request(url, data=data, method=verb, headers=headers)
        opener = self.http_open or urllib.request.urlopen
        try:
            with opener(req, timeout=timeout) as resp:
                status = getattr(resp, "status", 200)
                if status not in (200, 201):
                    raise RuntimeError(f"Stripe returned HTTP {status}")
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body_text = exc.read().decode("utf-8", errors="replace")
            logger.error("Stripe %s %s failed: %s %s", verb, endpoint, exc.code, body_text)
            raise RuntimeError(f"Stripe API error {exc.code}: {body_text}") from exc


class InMemoryStripeTransport:
    """Deterministic fake Stripe transport adapter for tests and hermetic dry-runs."""

    def __init__(self, *, api_base: str = STRIPE_API_BASE) -> None:
        self.api_base = api_base.rstrip("/")
        self.requests: List[Dict[str, Any]] = []
        self.sessions: Dict[str, Dict[str, Any]] = {}
        self.subscriptions: Dict[str, Dict[str, Any]] = {}
        self._item_to_sub: Dict[str, str] = {}
        self._seq = 0

    def _next_seq(self) -> int:
        self._seq += 1
        return self._seq

    def seed_subscription(
        self,
        subscription_id: str,
        *,
        customer: str = "cus_inmem_001",
        status: str = "active",
        price_id: str = DEFAULT_PRICE_IDS[RetainerTier.SCALE],
        metadata: Optional[Dict[str, Any]] = None,
        item_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        sub_item_id = item_id or f"si_{subscription_id}"
        sub = {
            "id": subscription_id,
            "status": status,
            "customer": customer,
            "current_period_start": 1700000000,
            "current_period_end": 1702592000,
            "cancel_at_period_end": False,
            "metadata": dict(metadata or {}),
            "items": {"data": [{"id": sub_item_id, "price": {"id": price_id}}]},
        }
        self.subscriptions[subscription_id] = sub
        self._item_to_sub[sub_item_id] = subscription_id
        return sub

    def request(
        self,
        method: str,
        endpoint: str,
        *,
        api_key: str,
        fields: Optional[Dict[str, Any]] = None,
        timeout: int = 30,
    ) -> Dict[str, Any]:
        verb = method.upper()
        clean_ep = endpoint.lstrip("/")
        url = f"{self.api_base}/{clean_ep}"
        recorded_fields = dict(fields or {})
        self.requests.append(
            {
                "method": verb,
                "endpoint": clean_ep,
                "url": url,
                "auth_bearer_prefix": f"Bearer {api_key}"[:14],
                "fields": recorded_fields,
                "timeout": timeout,
            }
        )

        if verb == "POST" and clean_ep == "checkout/sessions":
            seq = self._next_seq()
            session_id = f"cs_test_inmem_{seq:03d}"
            customer_id = f"cus_test_inmem_{seq:03d}"
            sub_id = f"sub_test_inmem_{seq:03d}"
            metadata = {
                k[len("metadata[") : -1]: v
                for k, v in recorded_fields.items()
                if k.startswith("metadata[") and k.endswith("]")
            }
            price_id = str(recorded_fields.get("line_items[0][price]", ""))
            session = {
                "id": session_id,
                "url": f"https://checkout.stripe.com/c/pay/{session_id}",
                "customer": customer_id,
                "subscription": sub_id,
                "customer_email": recorded_fields.get("customer_email"),
                "client_reference_id": recorded_fields.get("client_reference_id"),
                "metadata": metadata,
            }
            self.sessions[session_id] = session
            self.seed_subscription(
                sub_id,
                customer=customer_id,
                status="active",
                price_id=price_id or DEFAULT_PRICE_IDS[RetainerTier.SCALE],
                metadata=metadata,
            )
            return {"id": session_id, "url": session["url"]}

        if verb == "GET" and clean_ep.startswith("subscriptions/"):
            sub_id = clean_ep.split("/", 1)[1]
            if sub_id not in self.subscriptions:
                raise RuntimeError(f"Stripe API error 404: No such subscription: {sub_id}")
            return dict(self.subscriptions[sub_id])

        if verb == "POST" and clean_ep.startswith("subscription_items/"):
            item_id = clean_ep.split("/", 1)[1]
            sub_id = self._item_to_sub.get(item_id)
            if not sub_id or sub_id not in self.subscriptions:
                raise RuntimeError(f"Stripe API error 404: No such subscription item: {item_id}")
            sub = self.subscriptions[sub_id]
            new_price = recorded_fields.get("price")
            if new_price:
                sub["items"]["data"][0]["price"]["id"] = new_price
            sub["proration_behavior"] = recorded_fields.get("proration_behavior", "create_prorations")
            return dict(sub)

        if verb == "POST" and clean_ep.startswith("subscriptions/") and clean_ep.endswith("/cancel"):
            sub_id = clean_ep[len("subscriptions/") : -len("/cancel")]
            if sub_id not in self.subscriptions:
                raise RuntimeError(f"Stripe API error 404: No such subscription: {sub_id}")
            sub = self.subscriptions[sub_id]
            at_period_end = str(recorded_fields.get("cancel_at_period_end", "")).lower() == "true"
            sub["cancel_at_period_end"] = at_period_end
            sub["status"] = "active" if at_period_end else "canceled"
            return dict(sub)

        raise RuntimeError(f"Unsupported fake Stripe endpoint: {verb} {clean_ep}")


# ---------------------------------------------------------------------------
# 1. Stripe HMAC-SHA256 Cryptographic Verification
# ---------------------------------------------------------------------------


def generate_stripe_signature(
    payload: bytes, secret: str, timestamp: Optional[int] = None
) -> str:
    """Generates a valid Stripe-Signature header format for tests and webhooks."""
    ts = timestamp if timestamp is not None else int(time.time())
    signed_payload = f"{ts}.".encode("utf-8") + payload
    sig = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return f"t={ts},v1={sig}"


def verify_stripe_signature(
    payload: bytes,
    sig_header: Optional[str],
    secret: Optional[str],
    tolerance: int = DEFAULT_STRIPE_TOLERANCE_SECONDS,
) -> bool:
    """Verifies Stripe HMAC-SHA256 signature with replay tolerance."""
    if not secret:
        return True

    if not sig_header:
        logger.warning("Missing Stripe-Signature header.")
        return False

    timestamp_str: Optional[str] = None
    v1_sigs: List[str] = []
    for part in sig_header.split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            key = k.strip()
            val = v.strip()
            if key == "t":
                timestamp_str = val
            elif key == "v1" and val:
                v1_sigs.append(val)

    if not timestamp_str or not v1_sigs:
        logger.warning("Malformed Stripe-Signature header: %s", sig_header)
        return False

    try:
        ts = int(timestamp_str)
    except ValueError:
        return False

    now = int(time.time())
    if abs(now - ts) > tolerance:
        logger.warning(
            "Stripe signature timestamp expired: delta=%ds > tolerance=%ds",
            abs(now - ts),
            tolerance,
        )
        return False

    signed_payload = f"{ts}.".encode("utf-8") + payload
    expected_sig = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected_sig, candidate) for candidate in v1_sigs)


# ---------------------------------------------------------------------------
# 2. Cryptographic SLA Certificate Generator & Domain Normalization
# ---------------------------------------------------------------------------


def compute_sla_crypto_hash(
    cert_id: str,
    client_name: str,
    apex_domain: str,
    plan: str,
    effective_date: str,
    issuer: str = "Orbit Security Systems",
) -> str:
    """Computes a deterministic SHA-256 fingerprint anchoring the SLA certificate."""
    raw = f"{cert_id}:{client_name}:{apex_domain}:{plan}:{effective_date}:{issuer}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def normalize_apex_domain(domain_str: Optional[str]) -> str:
    """Normalizes and sanitizes an apex domain string."""
    if not domain_str:
        return ""
    d = str(domain_str).strip().lower()
    d = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", d)
    d = d.split("?")[0].split("#")[0]
    if "@" in d and "/" not in d.split("@")[0]:
        d = d.split("@", 1)[1]

    parts = [p.strip() for p in re.split(r"[/\\]+", d) if p.strip() and p.strip() not in (".", "..")]
    if not parts:
        return ""

    candidate = ""
    for p in parts:
        host_candidate = p.split(":")[0]
        cleaned = re.sub(r"[^a-zA-Z0-9._-]", "", host_candidate).strip("._-")
        if "." in cleaned and not cleaned.endswith("."):
            candidate = cleaned
            if p == parts[0]:
                break

    if not candidate:
        first_clean = re.sub(r"[^a-zA-Z0-9._-]", "", parts[0].split(":")[0]).strip("._-")
        last_clean = re.sub(r"[^a-zA-Z0-9._-]", "", parts[-1].split(":")[0]).strip("._-")
        candidate = first_clean or last_clean

    candidate = re.sub(r"^[-._]+|[-._]+$", "", candidate)
    return candidate


