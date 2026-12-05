# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""SLA certificate PDF synthesis, subscriber persistence, and workspace isolation helpers."""

from __future__ import annotations

import datetime
import html
import json
import logging
import re
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import (
    HRFlowable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from orbit_security._runtime_paths import resolve_isolated_data_path
from orbit_security.agency_retainer import AgencyRetainerManager
from orbit_security.billing.catalog import (
    DEFAULT_CERTIFICATES_DIR,
    DEFAULT_SUBSCRIBERS_FILE,
    PROJECT_ROOT,
)
from orbit_security.billing.stripe_client import compute_sla_crypto_hash, normalize_apex_domain
from orbit_security.fleet import FleetRegistry

logger = logging.getLogger("orbit_security.billing_onboarding")


class SlaCertificateGenerator:
    """Synthesizes high-assurance cryptographic SLA certificates in PDF format."""

    def __init__(self, output_dir: Optional[Path] = None) -> None:
        self.output_dir = resolve_isolated_data_path(output_dir, DEFAULT_CERTIFICATES_DIR)

    def generate_certificate(
        self,
        client_name: str,
        apex_domain: str,
        plan: str,
        effective_date: Optional[str] = None,
        cert_id: Optional[str] = None,
    ) -> Tuple[Path, str, str]:
        """Generates the signed PDF certificate and returns (cert_path, cert_id, crypto_hash)."""
        self.output_dir.mkdir(parents=True, exist_ok=True)
        date_str = effective_date or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        cid = cert_id or f"ORBIT-SLA-{uuid.uuid4().hex[:8].upper()}"
        crypto_hash = compute_sla_crypto_hash(cid, client_name, apex_domain, plan, date_str)

        clean_domain = re.sub(r"[^a-zA-Z0-9_-]", "_", str(apex_domain))
        clean_domain = re.sub(r"_+", "_", clean_domain).strip("_-") or "domain"
        target_filename = f"SLA_{clean_domain}_{cid}.pdf"
        pdf_path = (self.output_dir / target_filename).resolve()

        try:
            pdf_path.relative_to(self.output_dir.resolve())
        except ValueError:
            pdf_path = self.output_dir.resolve() / f"SLA_sanitized_{cid}.pdf"

        doc = SimpleDocTemplate(
            str(pdf_path),
            pagesize=letter,
            leftMargin=36,
            rightMargin=36,
            topMargin=36,
            bottomMargin=36,
        )

        styles = getSampleStyleSheet()
        title_style = ParagraphStyle(
            "CertTitle",
            parent=styles["Normal"],
            fontName="Helvetica-Bold",
            fontSize=22,
            leading=26,
            textColor=colors.HexColor("#0F172A"),
            alignment=1,
        )
        sub_style = ParagraphStyle(
            "CertSub",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=11,
            leading=14,
            textColor=colors.HexColor("#2563EB"),
            alignment=1,
        )
        body_style = ParagraphStyle(
            "CertBody",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=10,
            leading=14,
            textColor=colors.HexColor("#1E293B"),
        )
        hash_style = ParagraphStyle(
            "CertHash",
            parent=styles["Normal"],
            fontName="Courier",
            fontSize=8,
            leading=10,
            textColor=colors.HexColor("#64748B"),
            alignment=1,
        )

        elements: List[Any] = []
        elements.append(Spacer(1, 10))
        elements.append(Paragraph("🛡️ ORBIT SECURITY SYSTEMS", title_style))
        elements.append(Spacer(1, 4))
        elements.append(
            Paragraph("CERTIFICATE OF CYBERSECURITY SERVICE LEVEL AGREEMENT (SLA)", sub_style)
        )
        elements.append(Spacer(1, 12))
        elements.append(
            HRFlowable(width="100%", thickness=2, color=colors.HexColor("#2563EB"), spaceAfter=15)
        )

        safe_client_name = html.escape(str(client_name))
        safe_apex_domain = html.escape(str(apex_domain))
        safe_plan = html.escape(str(plan))
        safe_cid = html.escape(str(cid))
        safe_date_str = html.escape(str(date_str))

        intro = (
            f"This certifies that <b>{safe_client_name}</b> has successfully enrolled the digital assets under "
            f"<b>{safe_apex_domain}</b> into the Orbit Security Autonomous Perimeter &amp; Zero-Drift Sentinel Fleet. "
            f"Orbit Security guarantees continuous, high-frequency surveillance, automated RFC compliance diffing, "
            f"and cryptographic drift verification."
        )
        elements.append(Paragraph(intro, body_style))
        elements.append(Spacer(1, 14))

        details_data = [
            [Paragraph("<b>Certificate Identifier:</b>", body_style), Paragraph(f"<code>{safe_cid}</code>", body_style)],
            [Paragraph("<b>Subscribed Organization:</b>", body_style), Paragraph(f"<b>{safe_client_name}</b>", body_style)],
            [Paragraph("<b>Protected Apex Domain:</b>", body_style), Paragraph(f"<code>{safe_apex_domain}</code>", body_style)],
            [Paragraph("<b>Retainer Plan Tier:</b>", body_style), Paragraph(f"<b>{safe_plan}</b>", body_style)],
            [Paragraph("<b>Effective Commencement:</b>", body_style), Paragraph(safe_date_str, body_style)],
            [Paragraph("<b>Autonomous SLA Term:</b>", body_style), Paragraph("Continuous 24/7/365 Autonomous Active Sentinel", body_style)],
        ]
        t = Table(details_data, colWidths=[180, 360])
        t.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
                    ("PADDING", (0, 0), (-1, -1), 6),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ]
            )
        )
        elements.append(t)
        elements.append(Spacer(1, 16))

        elements.append(Paragraph("<b>SERVICE LEVEL COMMITMENTS & GUARANTEED REMEDIATION</b>", sub_style))
        elements.append(Spacer(1, 6))

        clauses = [
            "<b>1. 99.9% Continuous Sentinel Availability:</b> Continuous autonomous polling of DNS records, authoritative nameservers, and TLS perimeters without manual operator intervention.",
            "<b>2. &lt;5-Minute Drift Telemetry:</b> Sub-five-minute identification and dispatch of alerts for dangling CNAME takeovers, unmapped CloudFront/S3/Shopify pointers, and DMARC spoofing drift.",
            "<b>3. OWASP & RFC Strict Validation:</b> Periodic validation of security.txt (RFC 9116), CAA policies (RFC 8659), and strict HSTS headers.",
            "<b>4. Zero Unmitigated High/Critical Takeovers:</b> Immediate automated dispatch of white-label mitigation briefings and pull-request patches to partner engineers.",
        ]
        for clause in clauses:
            elements.append(Paragraph(f"• {clause}", body_style))
            elements.append(Spacer(1, 4))

        elements.append(Spacer(1, 14))

        sig_data = [
            [
                Paragraph("<b>Carson Haynes</b><br/>Founder & Systems Architect<br/>Orbit Security Systems (@_arsoncode)", body_style),
                Paragraph("<b>VERIFIED CYBERSECURITY SEAL</b><br/>Autonomous Cryptographic Hash Verification<br/>Issued under AgyHut Master Security Cluster", body_style),
            ]
        ]
        sig_table = Table(sig_data, colWidths=[270, 270])
        sig_table.setStyle(
            TableStyle(
                [
                    ("LINEABOVE", (0, 0), (-1, -1), 1, colors.HexColor("#94A3B8")),
                    ("PADDING", (0, 0), (-1, -1), 8),
                ]
            )
        )
        elements.append(sig_table)
        elements.append(Spacer(1, 14))

        elements.append(Paragraph("<b>CRYPTOGRAPHIC SHA-256 DIGITAL AUTHENTICATION DIGEST:</b>", hash_style))
        elements.append(Spacer(1, 2))
        elements.append(Paragraph(f"{crypto_hash}", hash_style))

        doc.build(elements)
        logger.info("Generated Cryptographic SLA Certificate: %s (SHA: %s...)", pdf_path.name, crypto_hash[:16])
        return pdf_path, cid, crypto_hash


# ---------------------------------------------------------------------------
# 3. Subscriber Store (data/subscribers.json)
# ---------------------------------------------------------------------------


class SubscriberManager:
    """Manages active subscriber records and SLA linkages in data/subscribers.json."""

    def __init__(self, subscribers_file: Optional[Path] = None) -> None:
        self.subscribers_file = resolve_isolated_data_path(subscribers_file, DEFAULT_SUBSCRIBERS_FILE)

    def list_subscribers(self) -> List[Dict[str, Any]]:
        """Loads subscriber list from disk."""
        if not self.subscribers_file.exists():
            return []
        try:
            with open(self.subscribers_file, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, list):
                    return data
                if isinstance(data, dict) and isinstance(data.get("subscribers"), list):
                    return data["subscribers"]
                return []
        except Exception as exc:
            logger.warning("Error reading subscribers file: %s", exc)
            return []

    def provision_subscriber(
        self,
        customer_id: str,
        customer_email: str,
        customer_name: str,
        apex_domain: str,
        plan: str,
        amount_cents: int,
        currency: str,
        sla_cert_id: str,
        sla_cert_path: str,
        sla_crypto_hash: str,
        stripe_session_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Provisions or updates a subscriber record with atomic persistence."""
        self.subscribers_file.parent.mkdir(parents=True, exist_ok=True)
        subs = self.list_subscribers()

        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        record = {
            "subscriber_id": f"sub_{uuid.uuid4().hex[:8]}",
            "stripe_customer_id": customer_id,
            "stripe_session_id": stripe_session_id,
            "customer_email": customer_email,
            "customer_name": customer_name,
            "apex_domain": apex_domain,
            "plan": plan,
            "amount_cents": amount_cents,
            "currency": currency,
            "status": "active",
            "subscribed_at": now_iso,
            "sla_certificate_id": sla_cert_id,
            "sla_certificate_path": str(sla_cert_path),
            "sla_crypto_hash": sla_crypto_hash,
            "monitoring_enabled": True,
            "scan_interval_minutes": 60,
        }

        updated = False
        for idx, item in enumerate(subs):
            if item.get("apex_domain") == apex_domain or item.get("stripe_customer_id") == customer_id:
                record["subscriber_id"] = item.get("subscriber_id", record["subscriber_id"])
                record["subscribed_at"] = item.get("subscribed_at", record["subscribed_at"])
                subs[idx] = record
                updated = True
                break

        if not updated:
            subs.append(record)

        tmp = self.subscribers_file.with_suffix(".tmp")
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(subs, f, indent=2)
            tmp.replace(self.subscribers_file)
            logger.info("Provisioned subscriber record for %s (%s)", apex_domain, customer_email)
        except Exception as exc:
            if tmp.exists():
                tmp.unlink()
            logger.error("Failed to persist subscriber: %s", exc)

        return record

    def update_status(self, domain_or_customer: str, status: str) -> bool:
        """Updates subscriber active status (e.g. 'canceled', 'paused', 'active')."""
        subs = self.list_subscribers()
        found = False
        for s in subs:
            if s.get("apex_domain") == domain_or_customer or s.get("stripe_customer_id") == domain_or_customer:
                s["status"] = status
                s["monitoring_enabled"] = status == "active"
                found = True
                break

        if found:
            tmp = self.subscribers_file.with_suffix(".tmp")
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(subs, f, indent=2)
            tmp.replace(self.subscribers_file)
        return found


# ---------------------------------------------------------------------------
# 4. Deep Module: BillingOnboarding
# ---------------------------------------------------------------------------


def _is_within_root(path: Path, root: Path) -> bool:
    try:
        return path.resolve().is_relative_to(root.resolve())
    except Exception:
        return False


def _infer_isolated_workspace_root(
    *,
    subscriber_manager: Optional[SubscriberManager] = None,
    sla_generator: Optional[SlaCertificateGenerator] = None,
    fleet_registry: Optional[FleetRegistry] = None,
    retainer_manager: Optional[AgencyRetainerManager] = None,
    onboarding_service: Optional[Any] = None,
    deal_desk: Optional[Any] = None,
) -> Optional[Path]:
    """Infer an isolated workspace root from injected collaborators when none was passed."""
    candidates: List[Path] = []
    if deal_desk is not None and getattr(deal_desk, "workspace_root", None):
        candidates.append(Path(deal_desk.workspace_root))
    if subscriber_manager is not None and getattr(subscriber_manager, "subscribers_file", None):
        candidates.append(Path(subscriber_manager.subscribers_file).parent)
    if sla_generator is not None and getattr(sla_generator, "output_dir", None):
        candidates.append(Path(sla_generator.output_dir).parent)
    if fleet_registry is not None and getattr(fleet_registry, "data_path", None):
        candidates.append(Path(fleet_registry.data_path).parent)
    if retainer_manager is not None and getattr(retainer_manager, "data_path", None):
        candidates.append(Path(retainer_manager.data_path).parent)
    if onboarding_service is not None and getattr(onboarding_service, "onboarding_file", None):
        candidates.append(Path(onboarding_service.onboarding_file).parent)

    for candidate in candidates:
        if not _is_within_root(candidate, PROJECT_ROOT):
            return candidate
    return None


_UNSET: Any = object()


