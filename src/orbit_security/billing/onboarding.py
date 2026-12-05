# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Deep BillingOnboarding orchestrator owning Stripe checkout, subscriptions, and agency provisioning."""

from __future__ import annotations

import datetime
import logging
import os
import re
import urllib.parse
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional

from orbit_security._runtime_paths import resolve_isolated_data_path
from orbit_security.agency_retainer import AgencyRetainerManager, RetainerTier
from orbit_security.billing.catalog import (
    DEFAULT_CERTIFICATES_DIR,
    DEFAULT_CLIENTS_FILE,
    DEFAULT_ENV_FILE,
    DEFAULT_STRIPE_TOLERANCE_SECONDS,
    DEFAULT_SUBSCRIBERS_FILE,
    PROJECT_ROOT,
    STRIPE_API_BASE,
    _read_dotenv_file,
    get_price_id as _catalog_get_price_id,
    resolve_retainer_tier,
    resolve_stripe_secret_key,
    resolve_webhook_secret,
)
from orbit_security.billing.fulfillment import (
    _UNSET,
    SlaCertificateGenerator,
    SubscriberManager,
    _infer_isolated_workspace_root,
    _is_within_root,
)
from orbit_security.billing.stripe_client import (
    StripeTransport,
    UrllibStripeTransport,
    normalize_apex_domain,
)
from orbit_security.billing.webhooks import WebhookHandlerMixin
from orbit_security.fleet import ClientTarget, FleetRegistry

logger = logging.getLogger("orbit_security.billing_onboarding")


class BillingOnboarding(WebhookHandlerMixin):
    """Deep module owning Stripe checkout, subscription lifecycle, webhook
    verification, canonical tier resolution, and multi-store agency provisioning.

    External seam:
    - ``workspace_root``: single root directory owning all local data stores,
      certificates, bundles, portals, and optional ``.env``.
    - ``stripe_transport``: injected ``StripeTransport`` adapter (production
      ``UrllibStripeTransport`` or test ``InMemoryStripeTransport``).
    """

    def __init__(
        self,
        workspace_root: Optional[Path] = None,
        *,
        stripe_transport: Optional[StripeTransport] = None,
        stripe_secret_key: Optional[str] = None,
        webhook_secret: Optional[str] = None,
        checkout_base_url: Optional[str] = None,
        signature_tolerance: int = DEFAULT_STRIPE_TOLERANCE_SECONDS,
        price_ids: Optional[Mapping[RetainerTier, str]] = None,
        env_file: Any = _UNSET,
        event_publisher: Optional[Callable[..., Any]] = None,
        # Optional internal collaborator overrides for legacy thin adapters/tests
        subscriber_manager: Optional[SubscriberManager] = None,
        sla_generator: Optional[SlaCertificateGenerator] = None,
        fleet_registry: Optional[FleetRegistry] = None,
        retainer_manager: Optional[AgencyRetainerManager] = None,
        onboarding_service: Optional[Any] = None,
        deal_desk: Optional[Any] = None,
    ) -> None:
        inferred_root = (
            Path(workspace_root)
            if workspace_root is not None
            else _infer_isolated_workspace_root(
                subscriber_manager=subscriber_manager,
                sla_generator=sla_generator,
                fleet_registry=fleet_registry,
                retainer_manager=retainer_manager,
                onboarding_service=onboarding_service,
                deal_desk=deal_desk,
            )
        )
        self._explicit_workspace = workspace_root is not None
        self.workspace_root: Path = inferred_root if inferred_root is not None else PROJECT_ROOT
        self._is_live_repo = self.workspace_root.resolve() == PROJECT_ROOT.resolve()

        # Uniform layout when workspace_root is explicitly configured;
        # flat data_dir fallback when inferred from legacy per-file collaborator paths.
        if self._explicit_workspace or self._is_live_repo:
            self.data_dir = self.workspace_root / "data"
            self.portals_dir = self.workspace_root / "docs" / "portals"
            self.landing_portals_dir = self.workspace_root / "landing" / "portals"
            self.landing_assets_dir = self.workspace_root / "landing" / "assets"
            self.signup_html_path = self.workspace_root / "landing" / "signup.html"
            self.bundles_dir = self.data_dir / "client_bundles"
        else:
            self.data_dir = self.workspace_root
            self.portals_dir = self.workspace_root / "portals"
            self.landing_portals_dir = self.workspace_root / "landing" / "portals"
            self.landing_assets_dir = self.workspace_root / "landing" / "assets"
            self.signup_html_path = self.workspace_root / "landing" / "signup.html"
            self.bundles_dir = self.workspace_root / "client_bundles"

        self.subscribers_file = self.data_dir / "subscribers.json"
        self.clients_file = self.data_dir / "clients.json"
        self.retainers_file = self.data_dir / "agency_retainers.json"
        self.certificates_dir = self.data_dir / "certificates"
        self.onboarding_file = self.data_dir / "agency_onboardings.json"

        if env_file is _UNSET:
            self.env_file: Optional[Path] = self.workspace_root / ".env"
        elif env_file is None:
            self.env_file = None
        else:
            self.env_file = Path(env_file)
        self.transport: StripeTransport = stripe_transport or UrllibStripeTransport()
        self._explicit_stripe_secret_key = stripe_secret_key
        self._checkout_base_url = checkout_base_url
        self._price_ids: Optional[Dict[RetainerTier, str]] = (
            {resolve_retainer_tier(k): str(v) for k, v in price_ids.items()} if price_ids else None
        )
        self.signature_tolerance = signature_tolerance
        self.webhook_secret = resolve_webhook_secret(webhook_secret, env_file=self.env_file)

        # In-memory event capture for isolated workspaces (zero global blackboard mutation)
        self.published_events: List[Dict[str, Any]] = []
        if event_publisher is not None:
            self._event_publisher: Optional[Callable[..., Any]] = event_publisher
        elif not self._is_live_repo:
            self._event_publisher = self._record_local_event
        else:
            self._event_publisher = None

        # Wire multi-store collaborators from the single workspace_root
        if subscriber_manager is not None:
            self.subscriber_mgr = subscriber_manager
            self.subscribers_file = self.subscriber_mgr.subscribers_file
        elif self._explicit_workspace or not self._is_live_repo:
            self.subscriber_mgr = SubscriberManager(subscribers_file=self.subscribers_file)
        else:
            self.subscriber_mgr = SubscriberManager()
            self.subscribers_file = self.subscriber_mgr.subscribers_file

        if sla_generator is not None:
            self.sla_generator = sla_generator
            self.certificates_dir = self.sla_generator.output_dir
        elif self._explicit_workspace or not self._is_live_repo:
            self.sla_generator = SlaCertificateGenerator(output_dir=self.certificates_dir)
        else:
            self.sla_generator = SlaCertificateGenerator()
            self.certificates_dir = self.sla_generator.output_dir

        if fleet_registry is not None:
            self.fleet_registry = fleet_registry
            self.clients_file = self.fleet_registry.data_path
        elif self._explicit_workspace or not self._is_live_repo:
            self.fleet_registry = FleetRegistry(data_path=self.clients_file)
        else:
            self.fleet_registry = FleetRegistry()
            self.clients_file = self.fleet_registry.data_path

        if retainer_manager is not None:
            self.retainer_manager = retainer_manager
            self.retainers_file = self.retainer_manager.data_path
        elif self._explicit_workspace or not self._is_live_repo:
            self.retainer_manager = AgencyRetainerManager(data_path=self.retainers_file)
        else:
            self.retainer_manager = AgencyRetainerManager()
            self.retainers_file = self.retainer_manager.data_path

        self.onboarding_service = onboarding_service
        self.deal_desk = deal_desk

    def _record_local_event(
        self,
        event_type: str,
        payload: Dict[str, Any],
        source: str = "billing_onboarding",
        topic: str = "commercial",
    ) -> int:
        self.published_events.append(
            {
                "event_type": event_type,
                "payload": dict(payload),
                "source": source,
                "topic": topic,
            }
        )
        return len(self.published_events)

    def _effective_env(self) -> Dict[str, str]:
        merged = _read_dotenv_file(self.env_file)
        merged.update(os.environ)
        return merged

    def _api_key(self) -> str:
        return resolve_stripe_secret_key(
            self._explicit_stripe_secret_key,
            env_file=self.env_file,
        )

    # -----------------------------------------------------------------------
    # Pricing & Checkout Session Creation
    # -----------------------------------------------------------------------

    def get_price_id(self, tier: Any) -> str:
        """Resolve the Stripe Price ID for a tier or alias within this workspace."""
        return _catalog_get_price_id(
            tier,
            price_ids=self._price_ids,
            env=self._effective_env(),
        )

    def create_checkout_session(
        self,
        *,
        agency_id: str,
        agency_name: str,
        tier: Any = RetainerTier.SCALE,
        contact_email: str,
        website: str = "https://example.com",
        support_email: str = "ops@example.com",
        primary_color: str = "#0F172A",
        accent_color: str = "#3B82F6",
        tagline: str = "Managed Web & Security Operations",
        custom_domain: Optional[str] = None,
        domain: Optional[str] = None,
        client_reference_id: Optional[str] = None,
        success_url: Optional[str] = None,
        cancel_url: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Create a Stripe Checkout Session (mode=subscription) via the injected transport."""
        resolved_tier = resolve_retainer_tier(tier)
        price_id = self.get_price_id(resolved_tier)

        base_url = (
            self._checkout_base_url
            or self._effective_env().get("STRIPE_CHECKOUT_BASE_URL")
            or "http://localhost:8089"
        )
        slug = agency_id.strip().lower().replace(" ", "-")
        if success_url is None:
            success_url = f"{base_url}/portal/{slug}?session_id={{CHECKOUT_SESSION_ID}}"
        if cancel_url is None:
            cancel_url = f"{base_url}/canceled"

        metadata: Dict[str, str] = {
            "agency_id": slug,
            "agency_name": agency_name,
            "tier": resolved_tier.value,
            "contact_email": contact_email,
            "support_email": support_email,
            "website": website,
            "primary_color": primary_color,
            "accent_color": accent_color,
            "tagline": tagline,
        }
        if custom_domain:
            metadata["custom_domain"] = custom_domain
        if domain:
            metadata["domain"] = domain
        if client_reference_id:
            metadata["client_reference_id"] = client_reference_id

        body_fields: Dict[str, Any] = {
            "mode": "subscription",
            "line_items[0][price]": price_id,
            "line_items[0][quantity]": "1",
            "customer_email": contact_email,
            "success_url": success_url,
            "cancel_url": cancel_url,
        }
        if client_reference_id:
            body_fields["client_reference_id"] = client_reference_id
        for key, value in metadata.items():
            body_fields[f"metadata[{key}]"] = value

        return self.transport.request(
            "POST",
            "checkout/sessions",
            api_key=self._api_key(),
            fields=body_fields,
        )

    # -----------------------------------------------------------------------
    # Subscription Lifecycle (Get / Update / Cancel)
    # -----------------------------------------------------------------------

    def get_subscription(self, subscription_id: str) -> Dict[str, Any]:
        """Retrieve a Stripe Subscription by id."""
        return self.transport.request(
            "GET",
            f"subscriptions/{subscription_id}",
            api_key=self._api_key(),
        )

    def update_subscription(
        self,
        subscription_id: str,
        new_tier: Any,
        *,
        proration_behavior: str = "create_prorations",
    ) -> Dict[str, Any]:
        """Change a subscription's plan to a new retainer tier (canonical or alias)."""
        resolved_tier = resolve_retainer_tier(new_tier, strict=True)
        price_id = self.get_price_id(resolved_tier)

        sub = self.get_subscription(subscription_id)
        items = sub.get("items", {}).get("data", [])
        if not items:
            raise RuntimeError(f"Subscription {subscription_id} has no line items")
        item_id = items[0]["id"]

        return self.transport.request(
            "POST",
            f"subscription_items/{item_id}",
            api_key=self._api_key(),
            fields={
                "price": price_id,
                "proration_behavior": proration_behavior,
            },
        )

    def cancel_subscription(
        self,
        subscription_id: str,
        *,
        cancel_at_period_end: bool = False,
    ) -> Dict[str, Any]:
        """Cancel a Stripe Subscription immediately or at period end."""
        fields: Dict[str, Any] = {}
        if cancel_at_period_end:
            fields["cancel_at_period_end"] = "true"
        return self.transport.request(
            "POST",
            f"subscriptions/{subscription_id}/cancel",
            api_key=self._api_key(),
            fields=fields,
        )

    # -----------------------------------------------------------------------
    # Subscribers & Portal Resolution
    # -----------------------------------------------------------------------

    def list_subscribers(self) -> List[Dict[str, Any]]:
        """List all provisioned subscribers in this workspace."""
        return self.subscriber_mgr.list_subscribers()

    def resolve_portal_path(self, agency_id: str) -> Optional[Path]:
        """Safely locate an agency's provisioned HTML portal inside this workspace."""
        if not re.match(r"^[a-zA-Z0-9_-]+$", agency_id):
            return None

        slug_candidates: List[str] = []
        for candidate in (
            f"{agency_id}.html",
            f"{agency_id.replace('-', '_')}.html",
            f"{agency_id.replace('_', '-')}.html",
        ):
            if candidate not in slug_candidates:
                slug_candidates.append(candidate)

        search_dirs = [self.portals_dir]
        if self.landing_portals_dir.is_dir():
            search_dirs.append(self.landing_portals_dir)

        for base_dir in search_dirs:
            resolved_base = base_dir.resolve()
            for filename in slug_candidates:
                portal_path = (base_dir / filename).resolve()
                if not _is_within_root(portal_path, resolved_base):
                    continue
                if portal_path.is_file():
                    return portal_path
        return None

    # -----------------------------------------------------------------------
    # Internal Collaborator Accessors (Private Seam)
    # -----------------------------------------------------------------------

    def _get_onboarding_service(self) -> Optional[Any]:
        if self.onboarding_service is not None:
            return self.onboarding_service
        try:
            from orbit_security.radar_telemetry import RadarTelemetryService

            data_dir = self.subscriber_mgr.subscribers_file.parent
            self.onboarding_service = RadarTelemetryService(
                queries_file=data_dir / "radar_queries.jsonl",
                leads_file=data_dir / "radar_enriched_leads.json",
                campaigns_dir=data_dir / "campaigns",
                onboarding_file=data_dir / "agency_onboardings.json",
            )
            return self.onboarding_service
        except Exception as exc:
            logger.debug("Onboarding service lookup unavailable: %s", exc)
            return None

    def _get_deal_desk(self) -> Optional[Any]:
        if self.deal_desk is not None:
            return self.deal_desk
        try:
            from orbit_security.deal_desk import RetainerDealDeskConcierge

            self.deal_desk = RetainerDealDeskConcierge(
                workspace_root=self.workspace_root,
                portals_dir=self.portals_dir,
                bundles_dir=self.bundles_dir,
                event_publisher=self._event_publisher,
            )
            return self.deal_desk
        except Exception as exc:
            logger.debug("Deal desk concierge unavailable: %s", exc)
            return None

    # -----------------------------------------------------------------------
    # Webhook Verification & Multi-Store Provisioning Pipeline
    # -----------------------------------------------------------------------

    def _resolve_onboarding_metadata(self, session: Dict[str, Any]) -> Dict[str, Any]:
        """Merge Stripe session metadata with pre-checkout white-label onboarding record."""
        raw_meta = dict(session.get("metadata") or {})
        client_ref_id = str(session.get("client_reference_id") or raw_meta.get("client_reference_id") or "").strip()
        customer_details = session.get("customer_details") or {}
        customer_email = str(customer_details.get("email") or raw_meta.get("contact_email") or "").strip()
        agency_id = str(raw_meta.get("agency_id") or "").strip()

        onb_record: Optional[Dict[str, Any]] = None
        svc = self._get_onboarding_service()
        if svc and hasattr(svc, "get_onboarding_record"):
            onb_record = svc.get_onboarding_record(
                client_reference_id=client_ref_id or None,
                email=customer_email or None,
                agency_id=agency_id or None,
            )

        merged: Dict[str, Any] = {}
        if onb_record:
            for key in (
                "client_reference_id",
                "agency_id",
                "agency_name",
                "contact_email",
                "support_email",
                "website",
                "tier",
                "custom_domain",
                "tagline",
                "primary_color",
                "accent_color",
            ):
                if onb_record.get(key):
                    merged[key] = onb_record[key]

        for key, value in raw_meta.items():
            if value is not None and value != "":
                merged[key] = value

        if not merged.get("agency_id") and client_ref_id:
            derived_slug = re.sub(r"-[0-9a-fA-F]{8}$", "", client_ref_id).strip("-_")
            if derived_slug:
                merged["agency_id"] = derived_slug

        return merged

    def register_client_for_monitoring(
        self,
        apex_domain: str,
        client_name: str,
        contact_email: str,
        plan: str,
        agency_id: str = "orbit-core",
    ) -> ClientTarget:
        """Register client target into data/clients.json for 24/7 continuous monitoring."""
        client_id = f"client-{apex_domain.replace('.', '-')}"
        client = ClientTarget(
            client_id=client_id,
            client_name=client_name,
            apex_domain=apex_domain,
            subdomains=[apex_domain],
            contact_email=contact_email,
            agency_id=agency_id or "orbit-core",
            retainer_plan=plan,
            status="active",
        )
        self.fleet_registry.add_client(client)
        logger.info("Registered %s for 24/7 Fleet Sentinel monitoring.", apex_domain)
        return client

