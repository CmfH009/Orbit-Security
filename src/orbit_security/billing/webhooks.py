# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Stripe webhook verification, checkout fulfillment, and subscription lifecycle event handlers."""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from orbit_security.agency_retainer import RetainerTier
from orbit_security.billing.catalog import (
    resolve_deal_desk_tier_key,
    resolve_retainer_tier,
)
from orbit_security.billing.stripe_client import (
    normalize_apex_domain,
    verify_stripe_signature,
)
from orbit_security.remediation import DnsFixpackOptimizer

logger = logging.getLogger("orbit_security.billing_onboarding")


class WebhookHandlerMixin:
    """Webhook event routing and retainer/bundle provisioning handlers for BillingOnboarding."""

    def handle_webhook(
        self, payload_bytes: bytes, sig_header: Optional[str] = None
    ) -> Dict[str, Any]:
        """Validate payload signature and execute lifecycle provisioning/deprovisioning."""
        if self.webhook_secret:
            if not verify_stripe_signature(
                payload_bytes,
                sig_header,
                self.webhook_secret,
                tolerance=self.signature_tolerance,
            ):
                logger.error("Stripe webhook signature validation failed.")
                return {"status": "ERROR", "message": "Invalid Stripe signature"}

        try:
            event = json.loads(payload_bytes.decode("utf-8"))
        except Exception as exc:
            logger.error("Invalid JSON in webhook payload: %s", exc)
            return {"status": "ERROR", "message": "Invalid JSON"}

        if not isinstance(event, dict):
            logger.error("Invalid JSON structure in webhook payload: expected object.")
            return {"status": "ERROR", "message": "Invalid JSON: expected object"}

        event_type = event.get("type")
        raw_data = event.get("data")
        event_data = raw_data.get("object") if isinstance(raw_data, dict) else {}
        if not isinstance(event_data, dict):
            event_data = {}

        logger.info("Processing Stripe Webhook Event: %s (ID: %s)", event_type, event.get("id"))

        if event_type == "checkout.session.completed":
            return self._handle_checkout_session_completed(event_data)
        if event_type == "customer.subscription.deleted":
            return self._handle_subscription_deleted(event_data)
        if event_type == "customer.subscription.updated":
            return self._handle_subscription_updated(event_data)
        if event_type == "invoice.payment_succeeded":
            return self._handle_invoice_payment_succeeded(event_data)
        if event_type == "invoice.payment_failed":
            return self._handle_invoice_payment_failed(event_data)

        return {"status": "IGNORED", "event_type": event_type}

    def _handle_checkout_session_completed(self, session: Dict[str, Any]) -> Dict[str, Any]:
        """Provision subscriber, SLA PDF, Fleet client, AgencyRetainer, portal, bundle, and DNS fixpack."""
        resolved_meta = self._resolve_onboarding_metadata(session)
        customer_id = session.get("customer") or session.get("id") or "cus_unknown"
        customer_details = session.get("customer_details") or {}
        customer_email = (
            customer_details.get("email")
            or resolved_meta.get("contact_email")
            or "ops@client.com"
        )
        customer_name = (
            customer_details.get("name")
            or resolved_meta.get("agency_name")
            or customer_email.split("@")[0].title()
        )

        raw_domain = resolved_meta.get("domain") or resolved_meta.get("apex_domain")
        apex_domain = normalize_apex_domain(raw_domain) if raw_domain else ""
        if (not apex_domain or "." not in apex_domain) and resolved_meta.get("website"):
            clean_web = normalize_apex_domain(str(resolved_meta["website"]))
            if "." in clean_web:
                apex_domain = clean_web

        plan = resolved_meta.get("plan") or (
            f"{resolved_meta['tier']} Retainer" if resolved_meta.get("tier") else "Scale Retainer ($299/mo)"
        )

        if not apex_domain or "." not in apex_domain:
            if "@" in customer_email and not any(
                customer_email.endswith(d) for d in ("gmail.com", "yahoo.com", "hotmail.com")
            ):
                apex_domain = normalize_apex_domain(customer_email.split("@")[1].lower())
            else:
                clean_name = re.sub(r"[^a-zA-Z0-9]", "", customer_name.lower()) or "agency"
                apex_domain = f"{clean_name}.com"

        apex_domain = normalize_apex_domain(apex_domain) or "agency.com"

        amount_cents = session.get("amount_total", 29900)
        currency = session.get("currency", "usd")

        cert_path, cert_id, crypto_hash = self.sla_generator.generate_certificate(
            client_name=customer_name,
            apex_domain=apex_domain,
            plan=plan,
        )

        subscriber_record = self.subscriber_mgr.provision_subscriber(
            customer_id=customer_id,
            customer_email=customer_email,
            customer_name=customer_name,
            apex_domain=apex_domain,
            plan=plan,
            amount_cents=amount_cents,
            currency=currency,
            sla_cert_id=cert_id,
            sla_cert_path=str(cert_path),
            sla_crypto_hash=crypto_hash,
            stripe_session_id=session.get("id"),
        )

        self.register_client_for_monitoring(
            apex_domain=apex_domain,
            client_name=customer_name,
            contact_email=customer_email,
            plan=plan,
            agency_id=str(resolved_meta.get("agency_id") or "").strip() or "orbit-core",
        )

        retainer = self._sync_agency_retainer(session, resolved_metadata=resolved_meta)

        portal_path: Optional[str] = None
        if retainer:
            concierge = self._get_deal_desk()
            if concierge and hasattr(concierge, "generate_portal_for_agency"):
                try:
                    portal_res = concierge.generate_portal_for_agency(
                        agency_id=retainer.agency_id,
                        agency_name=retainer.agency_name,
                        tier=str(resolved_meta.get("tier") or retainer.tier.value),
                        primary_client_domain=apex_domain,
                        custom_domain=retainer.custom_domain,
                        support_email=retainer.support_email,
                        primary_color=retainer.primary_color,
                        accent_color=retainer.accent_color,
                        tagline=retainer.agency_tagline,
                        website=retainer.website,
                    )
                    portal_path = portal_res.get("portal_path")
                except Exception as exc:
                    logger.warning("Failed to provision white-label portal for %s: %s", retainer.agency_id, exc)

        bundle_path: Optional[str] = None
        bundle_sha256: Optional[str] = None
        concierge = self._get_deal_desk()
        if concierge and hasattr(concierge, "generate_bundle_for_agency"):
            try:
                bundle_agency_id = (
                    retainer.agency_id
                    if retainer
                    else str(resolved_meta.get("agency_id") or "client").strip()
                )
                bundle_domains: List[str] = [apex_domain] if apex_domain else []
                if retainer and retainer.client_domains:
                    for cd in retainer.client_domains:
                        d_name = getattr(cd, "domain", cd) if not isinstance(cd, str) else cd
                        if d_name and d_name not in bundle_domains:
                            bundle_domains.append(d_name)
                bundle_res = concierge.generate_bundle_for_agency(
                    agency_id=bundle_agency_id,
                    agency_name=retainer.agency_name if retainer else customer_name,
                    tier=str(resolved_meta.get("tier") or (retainer.tier.value if retainer else "Scale")),
                    primary_client_domain=apex_domain,
                    portfolio_domains=bundle_domains,
                    primary_color=retainer.primary_color if retainer else resolved_meta.get("primary_color"),
                    accent_color=retainer.accent_color if retainer else resolved_meta.get("accent_color"),
                    support_email=retainer.support_email if retainer else customer_email,
                    tagline=retainer.agency_tagline if retainer else resolved_meta.get("tagline"),
                )
                bundle_path = bundle_res.get("bundle_path")
                bundle_sha256 = bundle_res.get("sha256")
            except Exception as exc:
                logger.warning("Failed to generate client bundle for %s: %s", customer_name, exc)

        dns_fixpack: Optional[Dict[str, Any]] = None
        try:
            fixpack = DnsFixpackOptimizer().generate_fixpack(
                domain=apex_domain,
                original_spf="v=spf1 include:_spf.google.com ~all",
                flattened_ips=[],
                original_lookups=1,
            )
            dns_fixpack = fixpack.to_dict()
        except Exception as exc:
            logger.warning("Failed to generate DNS fixpack for %s: %s", apex_domain, exc)

        return {
            "status": "PROVISIONED",
            "apex_domain": apex_domain,
            "sla_certificate_id": cert_id,
            "sla_certificate_path": str(cert_path),
            "sla_crypto_hash": crypto_hash,
            "subscriber": subscriber_record,
            "agency_id": retainer.agency_id if retainer else None,
            "agency_name": retainer.agency_name if retainer else None,
            "stripe_customer_id": retainer.stripe_customer_id if retainer else None,
            "stripe_subscription_id": retainer.stripe_subscription_id if retainer else None,
            "billing_status": retainer.billing_status if retainer else None,
            "portal_path": portal_path,
            "bundle_path": bundle_path,
            "bundle_sha256": bundle_sha256,
            "dns_fixpack": dns_fixpack,
        }

    def _sync_agency_retainer(
        self,
        session: Dict[str, Any],
        resolved_metadata: Optional[Dict[str, Any]] = None,
    ) -> Optional[Any]:
        """Create/update the AgencyRetainer from a completed checkout session."""
        metadata = resolved_metadata if resolved_metadata is not None else self._resolve_onboarding_metadata(session)
        agency_id = metadata.get("agency_id")
        if not agency_id:
            logger.warning("checkout.session.completed metadata missing agency_id; skipping retainer sync")
            return None

        tier = resolve_retainer_tier(metadata.get("tier"), default=RetainerTier.SCALE)
        cust_name = (session.get("customer_details") or {}).get("name")
        resolved_agency_name = (
            metadata.get("agency_name")
            or cust_name
            or agency_id.replace("_", " ").replace("-", " ").title()
        )
        retainer = self.retainer_manager.register_agency(
            agency_id=agency_id,
            agency_name=resolved_agency_name,
            tier=tier,
            custom_domain=metadata.get("custom_domain") or None,
            support_email=metadata.get("support_email") or metadata.get("contact_email") or None,
            primary_color=metadata.get("primary_color") or "#0F172A",
            accent_color=metadata.get("accent_color") or "#3B82F6",
            agency_tagline=metadata.get("tagline") or "Managed Web & Security Operations",
            website=metadata.get("website") or "https://example.com",
        )

        customer_id = session.get("customer")
        subscription_id = session.get("subscription")
        if customer_id:
            retainer.stripe_customer_id = customer_id
        if subscription_id:
            retainer.stripe_subscription_id = subscription_id
        retainer.billing_status = "active"
        self.retainer_manager.save()

        logger.info(
            "Synced retainer %s: tier=%s customer=%s subscription=%s billing=active",
            agency_id,
            tier.value,
            customer_id,
            subscription_id,
        )
        return retainer

    def _find_agency_by_subscription(self, subscription_id: Optional[str]) -> Optional[Any]:
        if not subscription_id:
            return None
        for agency in self.retainer_manager.list_agencies():
            if agency.stripe_subscription_id == subscription_id:
                return agency
        return None

    def _mark_retainer_billing_status(self, subscription_id: str, billing_status: str) -> bool:
        agency = self._find_agency_by_subscription(subscription_id)
        if not agency:
            return False
        agency.billing_status = billing_status
        self.retainer_manager.save()
        logger.info(
            "Retainer %s billing_status -> %s (subscription %s)",
            agency.agency_id,
            billing_status,
            subscription_id,
        )
        return True

    def _handle_subscription_deleted(self, event_data: Dict[str, Any]) -> Dict[str, Any]:
        customer_id = event_data.get("customer")
        metadata = event_data.get("metadata") or {}
        domain = normalize_apex_domain(metadata.get("domain") if isinstance(metadata, dict) else None)
        target = domain or customer_id
        if target:
            self.subscriber_mgr.update_status(target, "canceled")
            if domain:
                client_id = f"client-{domain.replace('.', '-')}"
                client = self.fleet_registry.get_client(client_id)
                if client:
                    client.status = "canceled"
                    self.fleet_registry.save()
        subscription_id = event_data.get("id")
        if subscription_id:
            self._mark_retainer_billing_status(subscription_id, "past_due")
        return {"status": "DEPROVISIONED", "target": target}

    def _handle_subscription_updated(self, event_data: Dict[str, Any]) -> Dict[str, Any]:
        subscription_id = event_data.get("id")
        status = event_data.get("status")
        if not subscription_id:
            return {"status": "IGNORED", "reason": "missing subscription id"}

        billing_map = {
            "active": "active",
            "past_due": "past_due",
            "paused": "paused",
            "canceled": "past_due",
            "unpaid": "past_due",
        }
        billing_status = billing_map.get((status or "").lower(), "past_due")
        self._mark_retainer_billing_status(subscription_id, billing_status)

        customer_id = event_data.get("customer")
        if customer_id:
            self.subscriber_mgr.update_status(customer_id, billing_status)

        return {
            "status": "UPDATED",
            "subscription_id": subscription_id,
            "billing_status": billing_status,
        }

    def _handle_invoice_payment_succeeded(self, event_data: Dict[str, Any]) -> Dict[str, Any]:
        subscription_id = event_data.get("subscription")
        customer_id = event_data.get("customer")
        billing_status = "active"

        if subscription_id:
            self._mark_retainer_billing_status(subscription_id, billing_status)
        if customer_id:
            self.subscriber_mgr.update_status(customer_id, billing_status)

        return {
            "status": "PAYMENT_SUCCEEDED",
            "subscription_id": subscription_id,
            "billing_status": billing_status,
        }

    def _handle_invoice_payment_failed(self, event_data: Dict[str, Any]) -> Dict[str, Any]:
        subscription_id = event_data.get("subscription")
        customer_id = event_data.get("customer")
        billing_status = "past_due"

        if subscription_id:
            self._mark_retainer_billing_status(subscription_id, billing_status)
        if customer_id:
            self.subscriber_mgr.update_status(customer_id, billing_status)

        return {
            "status": "PAYMENT_FAILED",
            "subscription_id": subscription_id,
            "billing_status": billing_status,
        }
