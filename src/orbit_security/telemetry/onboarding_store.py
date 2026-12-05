# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Onboarding metadata store and privacy-safe funnel conversion telemetry mixin."""

from __future__ import annotations

import datetime
import hashlib
import json
import logging
import re
from typing import Any, Dict, List, Optional

from orbit_security.telemetry.formatting import (
    ALLOWED_FUNNEL_STEPS,
    EMAIL_SIMPLE_REGEX,
    HEX_COLOR_REGEX,
    anonymize_client_ip,
)

logger = logging.getLogger("orbit_security.radar_telemetry")


class OnboardingAndFunnelMixin:
    """Handles zero-PII funnel telemetry and pre-checkout agency onboarding persistence."""

    def record_funnel_events(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Sanitize and persist zero-PII funnel conversion step events."""
        raw_events = payload.get("events") if isinstance(payload.get("events"), list) else [payload]
        accepted: List[Dict[str, Any]] = []
        default_bucket = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H")
        for item in raw_events[:50]:
            if not isinstance(item, dict):
                continue
            step = str(item.get("step") or "").strip()
            if step not in ALLOWED_FUNNEL_STEPS:
                continue
            page = str(item.get("page") or "/").split("?")[0][:120]
            tier = re.sub(r"[^a-zA-Z0-9_-]", "", str(item.get("tier") or ""))[:24] or None
            grade = re.sub(r"[^a-zA-Z+]", "", str(item.get("grade") or ""))[:4] or None
            source = re.sub(r"[^a-zA-Z0-9_-]", "", str(item.get("source") or ""))[:40] or None
            ts_bucket = str(item.get("ts_bucket") or default_bucket)[:20]
            session_anon = re.sub(r"[^a-zA-Z0-9_-]", "", str(item.get("session_anon") or "anon"))[:32] or "anon"
            accepted.append(
                {
                    "step": step,
                    "page": page,
                    "tier": tier,
                    "grade": grade,
                    "source": source,
                    "ts_bucket": ts_bucket,
                    "session_anon": session_anon,
                }
            )
        if accepted:
            with self._lock:
                self.funnel_file.parent.mkdir(parents=True, exist_ok=True)
                with open(self.funnel_file, "a", encoding="utf-8") as fh:
                    for rec in accepted:
                        fh.write(json.dumps(rec) + "\n")
        return {"ok": True, "accepted": len(accepted)}

    def get_funnel_summary(self) -> Dict[str, Any]:
        """Return aggregate funnel step counts and conversion rates."""
        counts: Dict[str, int] = {step: 0 for step in sorted(ALLOWED_FUNNEL_STEPS)}
        if self.funnel_file.is_file():
            with self._lock:
                lines = self.funnel_file.read_text(encoding="utf-8", errors="ignore").splitlines()
            for line in lines:
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except Exception:
                    continue
                step = rec.get("step")
                if step in counts:
                    counts[step] += 1
        audits = counts["audit_run"]
        return {
            "counts": counts,
            "total_events": sum(counts.values()),
            "audit_to_pdf_rate": round(counts["pdf_export"] / audits, 4) if audits else 0.0,
            "audit_to_stripe_rate": round(counts["stripe_click"] / audits, 4) if audits else 0.0,
        }

    @staticmethod
    def sanitize_email(raw_email: Any) -> Optional[str]:
        """Normalizes and validates an optional work email string."""
        if not raw_email or not isinstance(raw_email, str):
            return None
        clean = raw_email.strip().lower()[:128]
        if EMAIL_SIMPLE_REGEX.match(clean):
            return clean
        return None

    @staticmethod
    def compute_client_reference_id(agency_id: str, contact_email: str = "") -> str:
        """Generates a deterministic Stripe-compatible client_reference_id for white-label onboarding."""
        raw_slug = str(agency_id or "").strip().lower()
        clean_slug = re.sub(r"[^a-z0-9_-]", "-", raw_slug).strip("-_")
        if not clean_slug and contact_email and "@" in str(contact_email):
            local_part = str(contact_email).split("@")[0].strip().lower()
            clean_slug = re.sub(r"[^a-z0-9_-]", "-", local_part).strip("-_")
        if not clean_slug:
            clean_slug = "agency"
        clean_slug = clean_slug[:40]
        clean_email = str(contact_email or "").strip().lower()
        seed = f"{clean_slug}:{clean_email}"
        digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:8]
        return f"{clean_slug}-{digest}"

    def record_onboarding(
        self,
        payload: Dict[str, Any],
        client_ip: str = "",
    ) -> Dict[str, Any]:
        """Persists pre-checkout white-label agency onboarding metadata keyed by deterministic client_reference_id."""
        raw_agency_id = str(payload.get("agency_id") or "").strip().lower()
        clean_agency_id = re.sub(r"[^a-z0-9_-]", "-", raw_agency_id).strip("-_")[:64]
        contact_email = self.sanitize_email(payload.get("contact_email")) or ""
        support_email = self.sanitize_email(payload.get("support_email")) or contact_email
        agency_name = str(payload.get("agency_name") or clean_agency_id or "Agency Partner").strip()[:120]

        if not clean_agency_id:
            clean_agency_id = re.sub(r"[^a-z0-9_-]", "-", agency_name.lower()).strip("-_")[:64] or "agency"

        provided_ref = str(payload.get("client_reference_id") or "").strip()
        if provided_ref and re.match(r"^[a-zA-Z0-9_-]{3,128}$", provided_ref):
            client_ref_id = provided_ref
        else:
            client_ref_id = self.compute_client_reference_id(clean_agency_id, contact_email)

        primary_color = str(payload.get("primary_color") or "#0f172a").strip()
        if not HEX_COLOR_REGEX.match(primary_color):
            primary_color = "#0f172a"
        accent_color = str(payload.get("accent_color") or "#10b981").strip()
        if not HEX_COLOR_REGEX.match(accent_color):
            accent_color = "#10b981"

        website = str(payload.get("website") or "").strip()[:256]
        custom_domain = self.normalize_domain(str(payload.get("custom_domain") or ""))[:128]
        tier = str(payload.get("tier") or "Scale").strip()[:32]
        tagline = str(payload.get("tagline") or "Managed Web & Security Operations").strip()[:160]
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

        record = {
            "client_reference_id": client_ref_id,
            "agency_id": clean_agency_id,
            "agency_name": agency_name,
            "contact_email": contact_email or None,
            "support_email": support_email or None,
            "website": website or None,
            "tier": tier,
            "custom_domain": custom_domain or None,
            "tagline": tagline,
            "primary_color": primary_color,
            "accent_color": accent_color,
            "client_ip": anonymize_client_ip(client_ip),
            "saved_at": now_iso,
        }

        with self._lock:
            store = self._load_onboardings_unlocked()
            store[client_ref_id] = record
            self._save_onboardings_unlocked(store)

        return {
            "ok": True,
            "client_reference_id": client_ref_id,
            "agency_id": clean_agency_id,
            "record": record,
        }

    def get_onboarding_record(
        self,
        client_reference_id: Optional[str] = None,
        email: Optional[str] = None,
        agency_id: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Resolves a stored white-label agency onboarding record by client_reference_id, agency_id, or email."""
        with self._lock:
            store = self._load_onboardings_unlocked()

        if not store:
            return None

        ref = (client_reference_id or "").strip()
        if ref:
            if ref in store:
                return dict(store[ref])
            ref_lower = ref.lower()
            for k, rec in store.items():
                if k.lower() == ref_lower:
                    return dict(rec)
            for rec in store.values():
                raw_aid = rec.get("agency_id") or ""
                if raw_aid == ref or raw_aid.lower() == ref_lower:
                    return dict(rec)
                norm_aid = re.sub(r"[^a-z0-9]+", "-", raw_aid.lower()).strip("-")
                if norm_aid and norm_aid == ref_lower:
                    return dict(rec)
            base_slug = re.sub(r"-[0-9a-f]{8}$", "", ref_lower)
            for rec in store.values():
                if (rec.get("agency_id") or "").lower() == base_slug:
                    return dict(rec)

        aid = (agency_id or "").strip().lower()
        if aid:
            for rec in reversed(list(store.values())):
                if (rec.get("agency_id") or "").lower() == aid:
                    return dict(rec)

        clean_email = self.sanitize_email(email)
        if clean_email:
            for rec in reversed(list(store.values())):
                if (
                    (rec.get("contact_email") or "").lower() == clean_email
                    or (rec.get("support_email") or "").lower() == clean_email
                ):
                    return dict(rec)

        return None

    def _load_onboardings_unlocked(self) -> Dict[str, Dict[str, Any]]:
        if not self.onboarding_file.exists():
            return {}
        try:
            data = json.loads(self.onboarding_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception as ex:
            logger.warning(f"Failed to read onboarding store {self.onboarding_file}: {ex}")
        return {}

    def _save_onboardings_unlocked(self, store: Dict[str, Dict[str, Any]]) -> None:
        self.onboarding_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.onboarding_file.with_suffix(".tmp")
        try:
            tmp.write_text(json.dumps(store, indent=2), encoding="utf-8")
            tmp.replace(self.onboarding_file)
        except Exception as ex:
            if tmp.exists():
                try:
                    tmp.unlink()
                except Exception:
                    pass
            logger.warning(f"Failed to persist onboarding store {self.onboarding_file}: {ex}")
