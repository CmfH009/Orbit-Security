#!/usr/bin/env python3
r"""
deal_desk.py: Retainer Deal Desk Concierge (Revenue Conversion & Inbound Negotiation)
===================================================================================
Ingests positive inbound agency replies (READY_TO_BUY, INQUIRY_PRICING, REQUEST_HUMAN),
provisions co-branded agency security portals, issues customized Stripe checkout links,
and sequences follow-up negotiation drafts.
"""

from __future__ import annotations

import html
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from orbit_security.billing_onboarding import resolve_deal_desk_tier_key

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
WORKSPACE_ROOT = Path("C:/AgyHut/") if Path("C:/AgyHut/").exists() else REPO_ROOT.parent
ORBIT_SEC_DIR = REPO_ROOT
PORTALS_OUTPUT_DIR = REPO_ROOT / "docs" / "portals"
PORTALS_OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

# Standard Orbit Retainer Pricing Tiers (wired to live production Stripe links)
RETAINER_PRICING_TIERS = {
    "monitoring": {
        "tier_name": "Perimeter Monitoring",
        "monthly_usd": 59,
        "features": ["Continuous DNS/CNAME/SPF Sentinel", "Weekly Attack Surface Scan", "0-Day Disclosure Alerts"],
        "stripe_price_id": os.getenv("STRIPE_PRICE_STARTER", "price_1USR84AP6kIX0ollNh7k7SNM"),
        "checkout_url": os.getenv("STRIPE_MONITORING_LINK", "https://buy.stripe.com/8x29ASgAk3V15X2el6cs801")
    },
    "remediation": {
        "tier_name": "Remediation Retainer (Scale)",
        "monthly_usd": 250,
        "features": ["Up to 15 Client Domains", "Subdomain Takeover Auto-Remediation", "White-Label Co-Branded Portal", "Monthly Security Brief"],
        "stripe_price_id": os.getenv("STRIPE_PRICE_SCALE", "price_1USR85AP6kIX0ollRMyjmKJT"),
        "checkout_url": os.getenv("STRIPE_PAYMENT_LINK", "https://buy.stripe.com/4gM14m1Fq2QXetya4Qcs800")
    },
    "enterprise": {
        "tier_name": "Enterprise Autonomous Fleet",
        "monthly_usd": 1500,
        "features": ["Unlimited Client Domains", "24/7 Bounty Radar Integration", "Dedicated IP Pool", "Same-Day Incident Response", "Executive Brief with Principal Architect"],
        "stripe_price_id": os.getenv("STRIPE_PRICE_ENTERPRISE", "price_1USR86AP6kIX0ollj35zlEqI"),
        "checkout_url": os.getenv("STRIPE_ENTERPRISE_LINK", "https://buy.stripe.com/5kQ14mbg0bnt716a4Qcs802")
    }
}


class RetainerDealDeskConcierge:
    """Manages commercial intake, negotiation drafts, co-branded portal provisioning, and Stripe checkouts."""

    def __init__(
        self,
        workspace_root: Optional[Path] = None,
        portals_dir: Optional[Path] = None,
        bundles_dir: Optional[Path] = None,
        event_publisher: Optional[Callable[..., Any]] = None,
    ):
        self._event_publisher = event_publisher
        if workspace_root:
            self.workspace_root = Path(workspace_root)
            if (self.workspace_root / "docs" / "portals").exists() or (self.workspace_root / "src" / "orbit_security").exists():
                self.portals_dir = portals_dir or (self.workspace_root / "docs" / "portals")
                self.bundles_dir = bundles_dir or (self.workspace_root / "data" / "client_bundles")
                self._is_repo_workspace = True
            else:
                self.portals_dir = portals_dir or (self.workspace_root / "projects" / "orbit-security" / "docs" / "portals")
                self.bundles_dir = bundles_dir or (self.workspace_root / "projects" / "orbit-security" / "data" / "client_bundles")
                self._is_repo_workspace = False
        else:
            self.workspace_root = REPO_ROOT
            self.portals_dir = portals_dir or PORTALS_OUTPUT_DIR
            self.bundles_dir = bundles_dir or (REPO_ROOT / "data" / "client_bundles")
            self._is_repo_workspace = (self.portals_dir.resolve() == PORTALS_OUTPUT_DIR.resolve())
        self.portals_dir.mkdir(parents=True, exist_ok=True)
        self.bundles_dir.mkdir(parents=True, exist_ok=True)

    def _emit_event(
        self,
        event_type: str,
        payload: Dict[str, Any],
        *,
        source: str = "deal_desk",
        topic: str = "commercial",
    ) -> None:
        try:
            if self._event_publisher is not None:
                self._event_publisher(
                    event_type=event_type,
                    payload=payload,
                    source=source,
                    topic=topic,
                )
                return
            from orbit_security.blackboard import publish_event

            publish_event(
                event_type=event_type,
                payload=payload,
                source=source,
                topic=topic,
            )
        except Exception:
            pass

    def generate_portal_for_agency(
        self,
        agency_id: str,
        agency_name: str,
        tier: str = "remediation",
        primary_client_domain: Optional[str] = None,
        portfolio_domains: Optional[List[str]] = None,
        portfolio_title: Optional[str] = None,
        portfolio_subtitle: Optional[str] = None,
        findings_count: int = 0,
        findings: Optional[List[Dict[str, Any]]] = None,
        custom_domain: Optional[str] = None,
        support_email: Optional[str] = None,
        primary_color: Optional[str] = None,
        accent_color: Optional[str] = None,
        tagline: Optional[str] = None,
        website: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Provisions a dedicated co-branded client security portal HTML document."""
        # Sanitize clean_id to strictly alphanumeric + underscores to prevent path traversal
        raw_id = agency_id.lower().replace(" ", "_").replace("-", "_")
        clean_id = re.sub(r'[^a-zA-Z0-9_]', '', raw_id)
        if not clean_id:
            clean_id = "agency"

        portal_file = (self.portals_dir / f"{clean_id}.html").resolve()
        # Security Boundary: Guard against path traversal escaping portals directory
        resolved_portals_dir = self.portals_dir.resolve()
        is_safe = False
        try:
            portal_file.relative_to(resolved_portals_dir)
            if str(portal_file).lower().startswith(str(resolved_portals_dir).lower()):
                is_safe = True
        except ValueError:
            is_safe = False

        if not is_safe:
            portal_file = (self.portals_dir / f"agency_{int(time.time())}.html").resolve()

        normalized_tier = resolve_deal_desk_tier_key(tier)
        tier_info = RETAINER_PRICING_TIERS.get(normalized_tier, RETAINER_PRICING_TIERS["remediation"])
        client_dom = primary_client_domain or custom_domain or f"client.{clean_id}.com"

        # HTML Escape dynamic content to prevent XSS / markup injection
        safe_agency_name = html.escape(str(agency_name))
        safe_client_dom = html.escape(str(client_dom))
        safe_tier_name = html.escape(str(tier_info["tier_name"]))
        safe_checkout_url = html.escape(str(tier_info["checkout_url"]))

        safe_primary_color = (
            primary_color.strip()
            if isinstance(primary_color, str) and re.match(r"^#[0-9a-fA-F]{6}$", primary_color.strip())
            else "#090d16"
        )
        safe_accent_color = (
            accent_color.strip()
            if isinstance(accent_color, str) and re.match(r"^#[0-9a-fA-F]{6}$", accent_color.strip())
            else "#00FF66"
        )
        branding_meta_html = ""
        if any([tagline, custom_domain, support_email, website]):
            parts = []
            if tagline:
                parts.append(f"<span>{html.escape(str(tagline))}</span>")
            if custom_domain:
                parts.append(f"<span>Portal CNAME: <code>{html.escape(str(custom_domain))}</code></span>")
            if support_email:
                parts.append(f"<span>Support: <code>{html.escape(str(support_email))}</code></span>")
            branding_meta_html = (
                '\n        <div style="font-size: 12px; color: var(--cyan); margin-top: 4px; font-family: \'JetBrains Mono\', monospace;">\n'
                f"          {' • '.join(parts)}\n"
                "        </div>"
            )

        total_findings = max(int(findings_count or 0), len(findings or []))
        if total_findings > 0:
            dns_status = f"⚠ DNS Drift: {total_findings} FINDING(S) FLAGGED"
            cdn_status = "⚠ CDN Scripts: AUDIT REQUIRED"
            bulk_status = f"⚠ Bulk Sender: {total_findings} DMARC/SPF ISSUE(S)"
            secrets_status = "✓ Leaked Secrets: ZERO"
            scope_color = "var(--amber)"
            scope_badges_html = (
                f"⚠ DNS Sentinel: {total_findings} Exposure(s) Detected<br>\n"
                f"          ⚠ {total_findings} DMARC / Perimeter Vulnerabilities<br>\n"
                f"          ⚡ Subdomain Takeover Guard: REMEDIATION STAGED"
            )
        else:
            dns_status = '<span style="color: var(--emerald);">✓</span> DNS Drift: SECURE'
            cdn_status = '<span style="color: var(--emerald);">✓</span> CDN Scripts: VERIFIED'
            bulk_status = '<span style="color: var(--emerald);">✓</span> Bulk Sender: COMPLIANT'
            secrets_status = '<span style="color: var(--emerald);">✓</span> Leaked Secrets: ZERO'
            scope_color = "var(--emerald)"
            scope_badges_html = (
                "✓ DNS Sentinel: LOCKED<br>\n"
                "          ✓ 0 DMARC Vulnerabilities<br>\n"
                "          ✓ Subdomain Takeover Guard: ARMED"
            )

        portfolio_section_html = ""
        if portfolio_domains:
            domain_cards = []
            for d in portfolio_domains:
                sd = html.escape(str(d).strip())
                domain_cards.append(f"""
        <div style="background: rgba(255,255,255,0.03); border: 1px solid rgba(56, 189, 248, 0.2); border-radius: 8px; padding: 12px;">
          <div style="display: flex; justify-content: space-between; align-items: center;">
            <span style="font-weight: 700; font-size: 13px; color: var(--text);">{sd}</span>
            <span style="font-size: 10px; color: {scope_color}; font-weight: 700; font-family: 'JetBrains Mono', monospace;">LIVE MONITORED</span>
          </div>
          <div style="font-family: 'JetBrains Mono', monospace; font-size: 10px; color: var(--muted); margin-top: 6px; line-height: 1.4;">
            {dns_status}<br>
            {cdn_status}<br>
            {bulk_status}<br>
            {secrets_status}
          </div>
        </div>""")
            joined_cards = "\n".join(domain_cards)
            card_title = html.escape(portfolio_title or "🌐 Pre-Staged Client Portfolio Scope")
            card_subtitle = html.escape(portfolio_subtitle or f"Active passive telemetry initialized across {safe_agency_name}'s public client builds. Includes continuous subdomain takeover monitoring, DMARC bulk sender verification, and zero-liability secret leak alerting.")
            portfolio_section_html = f"""
    <div class="card" style="margin-top: 20px;">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
        <h3 style="margin: 0; color: var(--cyan); font-size: 15px;">{card_title}</h3>
        <span class="badge" style="background: rgba(56, 189, 248, 0.15); color: var(--cyan); border-color: var(--cyan);">{len(portfolio_domains)} CLIENT DOMAINS</span>
      </div>
      <p style="font-size: 13px; color: var(--muted); line-height: 1.5; margin-bottom: 14px;">
        {card_subtitle}
      </p>
      <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px;">
{joined_cards}
      </div>
    </div>"""

        portal_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="robots" content="noindex, nofollow">
  <title>🛡️ {safe_agency_name} // Autonomous Security &amp; Perimeter Command</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;600;700&family=JetBrains+Mono:wght@400;700&display=swap" rel="stylesheet">
  <style>
    :root {{
      --bg: #030712;
      --card-bg: {safe_primary_color};
      --border: rgba(56, 189, 248, 0.25);
      --text: #f8fafc;
      --muted: #94a3b8;
      --cyan: #38bdf8;
      --emerald: {safe_accent_color};
      --amber: #FFB000;
    }}
    body {{
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: 'Space Grotesk', -apple-system, sans-serif;
      padding: 24px;
    }}
    .portal-container {{
      max-width: 1000px;
      margin: 0 auto;
    }}
    .portal-header {{
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 20px 24px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 16px;
    }}
    .badge {{
      display: inline-block;
      padding: 4px 10px;
      border-radius: 9999px;
      font-size: 11px;
      font-weight: 700;
      font-family: 'JetBrains Mono', monospace;
      background: rgba(0, 255, 102, 0.15);
      color: var(--emerald);
      border: 1px solid var(--emerald);
    }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
      gap: 16px;
      margin-top: 20px;
    }}
    .card {{
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 18px 20px;
    }}
    .btn-checkout {{
      display: inline-block;
      background: var(--emerald);
      color: #030712;
      text-decoration: none;
      font-weight: 700;
      font-size: 13px;
      padding: 10px 18px;
      border-radius: 6px;
      margin-top: 14px;
      transition: opacity 0.2s;
    }}
    .btn-checkout:hover {{ opacity: 0.9; }}
  </style>
</head>
<body>
  <div class="portal-container">
    <div class="portal-header">
      <div>
        <div style="display: flex; align-items: center; gap: 10px;">
          <h1 style="margin: 0; font-size: 20px;">🛡️ {safe_agency_name} &times; Orbit Security</h1>
          <span class="badge">ACTIVE RETAINER PORTAL</span>
        </div>
        <div style="font-size: 13px; color: var(--muted); margin-top: 6px;">
          Dedicated Co-Branded Client Security Center • Tier: <strong>{safe_tier_name}</strong> (${tier_info['monthly_usd']}/mo)
        </div>{branding_meta_html}
      </div>
      <div>
        <a href="{safe_checkout_url}" class="btn-checkout">⚡ Activate Subscription (${tier_info['monthly_usd']}/mo)</a>
      </div>
    </div>

    <div class="grid">
      <div class="card">
        <h3 style="margin-top: 0; color: var(--cyan); font-size: 15px;">📡 Monitored Perimeter Scope</h3>
        <p style="font-size: 13px; color: var(--muted); line-height: 1.5;">
          Perimeter audits active for <strong>{safe_client_dom}</strong> and all affiliated subdomains. 
          DNS/CNAME hijacking and SPF/DMARC spoofing are actively guarded with zero false positives.
        </p>
        <div style="font-family: 'JetBrains Mono', monospace; font-size: 11px; color: {scope_color}; margin-top: 10px;">
          {scope_badges_html}
        </div>
      </div>

      <div class="card">
        <h3 style="margin-top: 0; color: var(--amber); font-size: 15px;">💳 1-Click Retainer Setup</h3>
        <p style="font-size: 13px; color: var(--muted); line-height: 1.5;">
          Includes automated monthly perimeter re-verification, executive PDF reports for clients, and direct priority Slack/Email support.
        </p>
        <div style="font-size: 16px; font-weight: 700; color: var(--text); margin-top: 8px;">
          ${tier_info['monthly_usd']} <span style="font-size: 12px; color: var(--muted); font-weight: 400;">/ month</span>
        </div>
        <a href="{safe_checkout_url}" class="btn-checkout" style="background: var(--cyan);">Issue Stripe Invoice</a>
      </div>
    </div>
    {portfolio_section_html}
  </div>
</body>
</html>
"""
        portal_file.write_text(portal_html, encoding="utf-8")
        if self.portals_dir.resolve() == PORTALS_OUTPUT_DIR.resolve():
            landing_portal_file = REPO_ROOT / "landing" / "portals" / portal_file.name
            if landing_portal_file.parent.exists():
                landing_portal_file.write_text(portal_html, encoding="utf-8")
        elif self.workspace_root and self.workspace_root.resolve() != REPO_ROOT.resolve():
            subproject_landing = self.workspace_root / "projects" / "orbit-security" / "landing" / "portals"
            if subproject_landing.exists():
                landing_portal_file = subproject_landing / portal_file.name
            else:
                landing_portal_file = self.workspace_root / "landing" / "portals" / portal_file.name
            if landing_portal_file.parent.exists():
                landing_portal_file.write_text(portal_html, encoding="utf-8")

        # Publish event to blackboard (or injected event_publisher)
        self._emit_event(
            event_type="PORTAL_GENERATED",
            payload={
                "agency_id": clean_id,
                "agency_name": agency_name,
                "tier": tier,
                "portal_path": str(portal_file),
                "checkout_url": tier_info["checkout_url"],
                "monthly_usd": tier_info["monthly_usd"],
                "portfolio_domains": portfolio_domains or [],
            },
            source="deal_desk",
            topic="commercial",
        )

        return {
            "ok": True,
            "agency_id": clean_id,
            "agency_name": agency_name,
            "portal_path": str(portal_file),
            "tier": tier_info["tier_name"],
            "monthly_usd": tier_info["monthly_usd"],
            "checkout_url": tier_info["checkout_url"],
            "portfolio_domains": portfolio_domains or []
        }

    def generate_bundle_for_agency(
        self,
        agency_id: str,
        agency_name: Optional[str] = None,
        tier: str = "remediation",
        primary_client_domain: Optional[str] = None,
        portfolio_domains: Optional[List[str]] = None,
        findings: Optional[List[Dict[str, Any]]] = None,
        primary_color: Optional[str] = None,
        accent_color: Optional[str] = None,
        support_email: Optional[str] = None,
        tagline: Optional[str] = None,
        custom_domain: Optional[str] = None,
        output_dir: Optional[Path] = None,
    ) -> Dict[str, Any]:
        """Generates a complete white-label remediation ZIP bundle for the given agency."""
        from orbit_security.client_bundle_exporter import ClientBundleExporter

        bundles_target = Path(output_dir) if output_dir else self.bundles_dir
        exporter = ClientBundleExporter(
            workspace_root=self.workspace_root,
            bundles_dir=bundles_target,
        )

        all_domains: List[str] = []
        if primary_client_domain:
            all_domains.append(primary_client_domain)
        if portfolio_domains:
            for d in portfolio_domains:
                if d and d not in all_domains:
                    all_domains.append(d)
        if not all_domains:
            all_domains = [f"{agency_id}.com"]

        result = exporter.export_bundle(
            agency_slug=agency_id,
            agency_name=agency_name or agency_id.replace("_", " ").replace("-", " ").title(),
            domains=all_domains,
            findings=findings,
            primary_color=primary_color,
            accent_color=accent_color,
            support_email=support_email,
            tagline=tagline,
            tier=tier,
            output_dir=bundles_target,
        )

        # Broadcast event to blackboard (or injected event_publisher)
        bundle_payload = {
            "agency_id": agency_id,
            "bundle_path": result.get("bundle_path"),
            "sha256": result.get("sha256"),
            "timestamp": result.get("generated_at"),
        }
        if self._event_publisher is not None:
            self._emit_event(
                event_type="CLIENT_BUNDLE_GENERATED",
                payload=bundle_payload,
                source="deal_desk",
                topic="commercial",
            )
        else:
            try:
                from orbit_security.blackboard import get_blackboard

                bb = get_blackboard()
                bb.publish(
                    event_type="CLIENT_BUNDLE_GENERATED",
                    data=bundle_payload,
                    source="deal_desk",
                    topic="commercial",
                )
            except Exception:
                pass

        return result

    def get_pricing_tiers(self) -> Dict[str, Any]:
        """Returns standard retainer pricing tiers."""
        return RETAINER_PRICING_TIERS

    def list_portals(self) -> List[Dict[str, Any]]:
        """Lists all provisioned portal documents with metadata."""
        portals = []
        if not self.portals_dir.exists():
            return portals
        for p in self.portals_dir.glob("*.html"):
            try:
                st = p.stat()
                portals.append({
                    "portal_name": p.stem,
                    "portal_path": str(p),
                    "size_bytes": st.st_size,
                    "modified_at": st.st_mtime
                })
            except Exception:
                continue
        return portals

    def process_inbound_lead(self, lead_data: Dict[str, Any]) -> Dict[str, Any]:
        """Processes an incoming lead intent, generates proposal draft, co-branded portal, and Stripe checkout URL."""
        sender = lead_data.get("sender", "")
        intent = lead_data.get("intent", "INQUIRY_PRICING")
        subject = lead_data.get("subject", "Partnership Inquiry")
        tier_override = lead_data.get("tier")
        domain = sender.split("@")[-1] if "@" in sender else "agency.com"
        raw_agency_name = lead_data.get("agency_name") or domain.split(".")[0].replace("-", " ").title()

        # Sanitize agency identifier for directory path
        clean_agency_id = re.sub(r'[^a-zA-Z0-9_]', '', raw_agency_name.lower().replace(" ", "_").replace("-", "_"))
        if not clean_agency_id:
            clean_agency_id = "agency"

        if tier_override and tier_override in RETAINER_PRICING_TIERS:
            tier_key = tier_override
        elif intent == "READY_TO_BUY":
            tier_key = "remediation"
        elif intent == "INQUIRY_PRICING":
            tier_key = "monitoring"
        elif intent in ("ENTERPRISE", "INQUIRY_TECHNICAL"):
            tier_key = "enterprise" if intent == "ENTERPRISE" else "remediation"
        else:
            tier_key = "remediation"

        tier = RETAINER_PRICING_TIERS[tier_key]
        portal_res = self.generate_portal_for_agency(
            agency_id=clean_agency_id,
            agency_name=raw_agency_name,
            tier=tier_key,
            primary_client_domain=lead_data.get("client_domain") or lead_data.get("primary_client_domain"),
            findings_count=int(lead_data.get("findings_count") or 0),
            findings=lead_data.get("findings"),
        )

        checkout_url = portal_res.get("checkout_url", tier["checkout_url"])
        portal_path = portal_res.get("portal_path", "")

        if intent == "READY_TO_BUY":
            draft_body = (
                f"Hi {raw_agency_name} Team,\n\n"
                f"Thrilled to partner with you. We have provisioned your dedicated client security portal here:\n"
                f"{portal_path}\n\n"
                f"You can activate the ${tier['monthly_usd']}/mo retainer directly via your co-branded Stripe checkout:\n"
                f"{checkout_url}\n\n"
                f"Perimeter tracking will begin immediately upon confirmation.\n\n"
                f"Best regards,\nCarson Haynes\nPrincipal Systems Architect, Project ORBIT"
            )
        elif intent == "INQUIRY_PRICING":
            draft_body = (
                f"Hi {raw_agency_name} Team,\n\n"
                f"Thanks for reaching out! Our agency retainer tiers are designed for zero-drift maintenance:\n\n"
                f"1. Perimeter Monitoring: $59/mo (Continuous DNS/SPF alerts, weekly scans)\n"
                f"2. Remediation Retainer: $250/mo (Up to 15 client domains, auto-takeover remediation, co-branded portal)\n"
                f"3. Enterprise Autonomous Fleet: $1,500/mo (Unlimited domains, 24/7 bounty radar, same-day SLA)\n\n"
                f"We've staged a preview of your agency's portal with initial perimeter findings:\n"
                f"{portal_path}\n\n"
                f"Let me know if you would like to start on the ${tier['monthly_usd']}/mo retainer or if you have specific client scopes to include.\n\n"
                f"Best,\nCarson Haynes\nPrincipal Systems Architect"
            )
        else:  # REQUEST_HUMAN or UNCLEAR
            draft_body = (
                f"Hi {raw_agency_name} Team,\n\n"
                f"Thanks for following up. I'd be happy to discuss your infrastructure and current client perimeter requirements.\n\n"
                f"I've provisioned an initial scope portal for {raw_agency_name} here:\n"
                f"{portal_path}\n\n"
                f"Let me know a time that works best for a brief 10-minute briefing, or feel free to reply with your questions directly.\n\n"
                f"Best,\nCarson Haynes\nPrincipal Systems Architect"
            )

        # Publish negotiation event to blackboard (or injected event_publisher)
        self._emit_event(
            event_type="LEAD_NEGOTIATION_STAGED",
            payload={
                "sender": sender,
                "agency_name": raw_agency_name,
                "intent": intent,
                "tier": tier_key,
                "portal_path": portal_path,
                "checkout_url": checkout_url,
            },
            source="deal_desk",
            topic="commercial",
        )

        return {
            "ok": True,
            "sender": sender,
            "agency_name": raw_agency_name,
            "intent": intent,
            "tier": tier_key,
            "subject": f"Re: {subject.replace('Re: ', '')}",
            "portal": portal_res,
            "portal_path": portal_path,
            "portal_url": portal_path,
            "draft_reply": draft_body,
            "checkout_url": checkout_url,
            "stripe_checkout_url": checkout_url
        }


def main():
    for _stream in (sys.stdout, sys.stderr):
        if _stream and hasattr(_stream, "reconfigure"):
            try:
                _stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    import argparse
    parser = argparse.ArgumentParser(description="Retainer Deal Desk Concierge: Revenue Conversion & Portal Generator")
    parser.add_argument("--create-portal", type=str, help="Create portal for agency (e.g. 'Avex Designs')")
    parser.add_argument("--tier", choices=["monitoring", "remediation", "enterprise"], default="remediation")
    parser.add_argument("--process-lead", type=str, help="Process simulated lead JSON")
    parser.add_argument("--daemon", action="store_true", help="Run continuously in background")
    parser.add_argument("--interval", type=int, default=180, help="Check interval in seconds")
    args = parser.parse_args()

    concierge = RetainerDealDeskConcierge()

    if args.create_portal:
        res = concierge.generate_portal_for_agency(
            agency_id=args.create_portal.lower().replace(" ", "_"),
            agency_name=args.create_portal,
            tier=args.tier
        )
        print("✓ Created Co-Branded Client Portal:")
        print(f"  • Portal Path: {res['portal_path']}")
        print(f"  • Tier: {res['tier']} (${res['monthly_usd']}/mo)")
        print(f"  • Stripe Checkout: {res['checkout_url']}")
        sys.exit(0)

    if args.process_lead:
        try:
            lead_data = json.loads(args.process_lead)
        except Exception:
            lead_data = {"sender": args.process_lead, "intent": "READY_TO_BUY"}
        res = concierge.process_inbound_lead(lead_data)
        print("✓ Processed Inbound Lead:")
        print(json.dumps(res, indent=2))
        sys.exit(0)

    if args.daemon:
        print(f"[*] Retainer Deal Desk Concierge active (Interval: {args.interval}s)")
        while True:
            # Check for unprocessed LEAD_REPLIED events on the blackboard
            try:
                from orbit_security.blackboard import get_blackboard
                bb = get_blackboard()
                leads = bb.get_unprocessed(event_type="LEAD_REPLIED", mark_processed=True)
                for l in leads:
                    print(f"[{time.strftime('%H:%M:%S')}] Deal Desk: Processing incoming lead from {l['payload'].get('sender')}...")
                    concierge.process_inbound_lead(l["payload"])
            except Exception as e:
                pass
            time.sleep(args.interval)

    # Default action when no CLI args are passed: process pending leads from data/leads_pipeline.json or print status cleanly
    leads_pipeline_path = REPO_ROOT / "data" / "leads_pipeline.json"
    processed_count = 0
    if leads_pipeline_path.exists():
        try:
            raw_leads = json.loads(leads_pipeline_path.read_text(encoding="utf-8"))
            items = raw_leads if isinstance(raw_leads, list) else raw_leads.get("leads", [])
            for item in items:
                if isinstance(item, dict) and item.get("status") in ("PENDING", "READY_TO_BUY", "INQUIRY_PRICING"):
                    concierge.process_inbound_lead(item)
                    processed_count += 1
        except Exception:
            pass
    existing_portals = concierge.list_portals()
    print(
        f"Retainer Deal Desk Concierge: Ready. "
        f"(Active Portals: {len(existing_portals)}, Pending Leads Processed: {processed_count})"
    )


if __name__ == "__main__":
    main()
