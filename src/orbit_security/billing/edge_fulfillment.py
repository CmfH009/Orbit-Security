# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Cloudflare KV edge fulfillment sync and privacy-safe funnel telemetry summaries.

Reads ``ORBIT_STRIPE_KV`` (``license:*``, ``stripe_event:*``) and ``ORBIT_FUNNEL_KV``
(``funnel:<YYYY-MM-DD>:<step>``, ``onboarding:*``) via an injectable KV adapter
(``WranglerKvAdapter`` in production using Wrangler OAuth, ``InMemoryKvAdapter`` in
hermetic tests).

Safety invariants:
- Never auto-sends external emails; stages RFC 822 ``.eml`` drafts under
  ``data/remediation/fulfillment/`` with explicit human-gate headers.
- Never mutates ``docs/`` directly; stages co-branded portals under the fulfillment
  staging directory so ``landing/`` <-> ``docs/`` parity stays clean.
- Derives commercial pricing strictly from ``COMMERCIAL_PRICING_CATALOG``.
- Respects ``_runtime_paths.resolve_isolated_data_path`` during pytest runs.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import logging
import re
import shutil
import subprocess
import tomllib
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Protocol, Sequence

from orbit_security._runtime_paths import resolve_isolated_data_path
from orbit_security.agency_retainer import RetainerTier
from orbit_security.billing.catalog import (
    COMMERCIAL_PRICING_CATALOG,
    PROJECT_ROOT,
    resolve_deal_desk_tier_key,
    resolve_retainer_tier,
)
from orbit_security.billing.onboarding import BillingOnboarding
from orbit_security.billing.stripe_client import normalize_apex_domain

logger = logging.getLogger("orbit_security.billing.edge_fulfillment")

DEFAULT_WRANGLER_TOML = PROJECT_ROOT / "wrangler.toml"
DEFAULT_FULFILLMENT_STAGING_DIR = PROJECT_ROOT / "data" / "remediation" / "fulfillment"
FUNNEL_STEPS = ("audit_run", "pdf_export", "signup_view", "stripe_click")
_FREE_EMAIL_DOMAINS = frozenset(
    {"gmail.com", "googlemail.com", "yahoo.com", "hotmail.com", "outlook.com", "icloud.com", "proton.me", "protonmail.com"}
)
_FUNNEL_KEY_RE = re.compile(r"^funnel:(\d{4}-\d{2}-\d{2}):([a-z0-9_]+)$")
_EMAIL_RE = re.compile(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", re.IGNORECASE)


class CloudflareKvAdapter(Protocol):
    """Port for reading keys and values from Cloudflare Workers/Pages KV bindings."""

    def list_keys(self, binding: str, *, prefix: Optional[str] = None) -> List[str]:
        ...

    def get_value(self, binding: str, key: str) -> Optional[str]:
        ...


def parse_wrangler_kv_namespaces(wrangler_toml: Optional[Path] = None) -> Dict[str, str]:
    """Read KV binding -> namespace_id pairs from wrangler.toml."""
    config_path = Path(wrangler_toml) if wrangler_toml is not None else DEFAULT_WRANGLER_TOML
    if not config_path.is_file():
        raise FileNotFoundError(f"Wrangler configuration not found: {config_path}")
    raw = tomllib.loads(config_path.read_text(encoding="utf-8"))
    namespaces = raw.get("kv_namespaces") or []
    result: Dict[str, str] = {}
    for entry in namespaces:
        if not isinstance(entry, Mapping):
            continue
        binding = str(entry.get("binding") or "").strip()
        ns_id = str(entry.get("id") or "").strip()
        if binding and ns_id:
            result[binding] = ns_id
    return result


class InMemoryKvAdapter:
    """Hermetic in-memory KV adapter for unit and integration tests."""

    def __init__(self, store: Optional[Mapping[str, Mapping[str, str]]] = None) -> None:
        self._store: Dict[str, Dict[str, str]] = {
            str(binding): {str(k): str(v) for k, v in items.items()}
            for binding, items in (store or {}).items()
        }

    def list_keys(self, binding: str, *, prefix: Optional[str] = None) -> List[str]:
        keys = sorted(self._store.get(binding, {}).keys())
        if prefix:
            return [k for k in keys if k.startswith(prefix)]
        return keys

    def get_value(self, binding: str, key: str) -> Optional[str]:
        return self._store.get(binding, {}).get(key)


class WranglerKvAdapter:
    """Production read-only Cloudflare KV adapter backed by Wrangler OAuth CLI."""

    def __init__(
        self,
        *,
        wrangler_toml: Optional[Path] = None,
        cwd: Optional[Path] = None,
        timeout_seconds: int = 30,
    ) -> None:
        self.wrangler_toml = Path(wrangler_toml) if wrangler_toml is not None else DEFAULT_WRANGLER_TOML
        self.cwd = Path(cwd) if cwd is not None else self.wrangler_toml.parent
        self.timeout_seconds = max(5, int(timeout_seconds))
        self.namespaces = parse_wrangler_kv_namespaces(self.wrangler_toml)

    def _resolve_npx(self) -> str:
        return shutil.which("npx") or shutil.which("npx.cmd") or "npx"

    def _namespace_id(self, binding: str) -> str:
        ns_id = self.namespaces.get(binding)
        if not ns_id:
            raise KeyError(f"KV binding {binding!r} not found in {self.wrangler_toml}")
        return ns_id

    def _run_wrangler(self, args: Sequence[str]) -> str:
        cmd = [self._resolve_npx(), "wrangler", *args]
        proc = subprocess.run(
            cmd,
            cwd=str(self.cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=self.timeout_seconds,
            check=False,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()
            raise RuntimeError(f"Wrangler command failed ({proc.returncode}): {err}")
        return proc.stdout

    def list_keys(self, binding: str, *, prefix: Optional[str] = None) -> List[str]:
        ns_id = self._namespace_id(binding)
        args = ["kv", "key", "list", "--namespace-id", ns_id, "--remote"]
        if prefix:
            args.extend(["--prefix", prefix])
        stdout = self._run_wrangler(args).strip()
        if not stdout:
            return []
        parsed = json.loads(stdout)
        if not isinstance(parsed, list):
            return []
        return sorted(
            str(item["name"])
            for item in parsed
            if isinstance(item, Mapping) and item.get("name")
        )

    def get_value(self, binding: str, key: str) -> Optional[str]:
        ns_id = self._namespace_id(binding)
        args = ["kv", "key", "get", key, "--namespace-id", ns_id, "--remote", "--text"]
        try:
            return self._run_wrangler(args)
        except RuntimeError as exc:
            if "404" in str(exc) or "key not found" in str(exc).lower():
                return None
            raise


def _safe_json_loads(raw: Optional[str]) -> Optional[Dict[str, Any]]:
    if not raw:
        return None
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _mask_label(raw: Any) -> str:
    cleaned = _EMAIL_RE.sub("", str(raw or ""))
    cleaned = re.sub(r"[^a-zA-Z0-9 _-]", " ", cleaned).strip()
    if not cleaned:
        return "ag***"
    tokens = [tok for tok in cleaned.split() if tok][:4]
    return " ".join(f"{tok[: min(2, len(tok))]}***" for tok in tokens)[:48] or "ag***"


def _slugify(raw: str, fallback: str = "agency") -> str:
    slug = re.sub(r"[^a-z0-9_-]+", "-", str(raw or "").strip().lower()).strip("-_")
    return slug[:64] or fallback


def _safe_filename_token(raw: str) -> str:
    token = re.sub(r"[^a-zA-Z0-9_-]+", "_", str(raw or "").strip()).strip("_")
    return token[:80] or "unknown"


def _match_onboarding(
    license_record: Mapping[str, Any],
    onboardings: Sequence[Mapping[str, Any]],
) -> Optional[Mapping[str, Any]]:
    holder = str(license_record.get("holder") or "").strip().lower()
    holder_slug = _slugify(holder, fallback="")
    sub_id = str(license_record.get("sub_id") or "").strip().lower()

    for rec in onboardings:
        client_ref = str(rec.get("client_reference_id") or "").strip().lower()
        agency_id = str(rec.get("agency_id") or "").strip().lower()
        agency_name = str(rec.get("agency_name") or "").strip().lower()
        if client_ref and (client_ref == holder or client_ref == sub_id):
            return rec
        if agency_name and holder and agency_name == holder:
            return rec
        if agency_id and holder_slug and (agency_id == holder_slug or holder_slug.startswith(agency_id)):
            return rec
    return None


def _derive_apex_domain(
    *,
    onboarding: Optional[Mapping[str, Any]],
    email: str,
    agency_slug: str,
) -> str:
    if onboarding:
        custom_domain = normalize_apex_domain(str(onboarding.get("custom_domain") or ""))
        if custom_domain and "." in custom_domain:
            parts = custom_domain.split(".")
            return ".".join(parts[-2:]) if len(parts) > 2 else custom_domain
    if "@" in email:
        email_domain = normalize_apex_domain(email.split("@", 1)[1].lower())
        if email_domain and "." in email_domain and email_domain not in _FREE_EMAIL_DOMAINS:
            return email_domain
    clean_slug = re.sub(r"[^a-z0-9]", "", agency_slug.lower()) or "agency"
    return f"{clean_slug}.example"


def _catalog_pricing_for_tier(raw_tier: Any) -> Dict[str, Any]:
    deal_key = resolve_deal_desk_tier_key(raw_tier, default=RetainerTier.STARTER)
    spec = COMMERCIAL_PRICING_CATALOG["deal_desk"][deal_key]
    return {
        "deal_desk_key": deal_key,
        "tier_name": str(spec["tier_name"]),
        "monthly_usd": int(spec["monthly_usd"]),
        "amount_cents": int(spec["monthly_usd"]) * 100,
    }


def _load_ledger(ledger_path: Path) -> Dict[str, Any]:
    if not ledger_path.is_file():
        return {"fulfilled": {}}
    try:
        data = json.loads(ledger_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("fulfilled"), dict):
            return data
    except Exception as exc:
        logger.warning("Failed to read edge fulfillment ledger %s: %s", ledger_path, exc)
    return {"fulfilled": {}}


def _save_ledger(ledger_path: Path, ledger: Mapping[str, Any]) -> None:
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = ledger_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(ledger, indent=2, sort_keys=True), encoding="utf-8")
    tmp.replace(ledger_path)


def _render_welcome_email_draft(
    *,
    to_email: str,
    agency_name: str,
    tier_name: str,
    max_domains: int,
    sub_id: str,
    kid: str,
    license_key: str,
    expires_at: Optional[int],
    portal_path: Optional[str],
    sla_pdf_path: str,
    sla_cert_id: str,
    sla_crypto_hash: str,
) -> str:
    exp_iso = (
        datetime.datetime.fromtimestamp(int(expires_at), tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        if expires_at
        else "35 days from issuance"
    )
    recipient = to_email or "operator-review-required@orbit-security.local"
    lines = [
        "From: Orbit Security <ops@orbit-security.local>",
        f"To: {recipient}",
        f"Subject: Welcome to Orbit Security ({tier_name}) - Commercial License Key & SLA Certificate",
        "MIME-Version: 1.0",
        'Content-Type: text/plain; charset="utf-8"',
        "X-Orbit-Approval-Required: human-gate",
        "X-Orbit-Auto-Send: disabled",
        f"X-Orbit-Subscription-Id: {sub_id}",
        f"X-Orbit-License-Kid: {kid}",
        "",
        f"Hi {agency_name},",
        "",
        f"Thank you for subscribing to Orbit Security ({tier_name}, up to {max_domains} client domains).",
        "Your offline Ed25519 Commercial License Key is ready below (zero phone-home verification):",
        "",
        f"  {license_key}",
        "",
        "Activate and verify locally:",
        "  pip install --upgrade orbit-security",
        f'  orbit-security license --verify "{license_key}"',
        "  orbit-security scan yourclient.com --white-label --output-pdf audit.pdf",
        "",
        f"Subscription ID:   {sub_id}",
        f"Key ID (kid):      {kid}",
        f"Key Valid Until:   {exp_iso} (automatically renewed each billing cycle)",
        f"SLA Certificate:   {sla_cert_id} (SHA-256: {sla_crypto_hash[:16]}...)",
        f"SLA PDF Artifact:  {sla_pdf_path}",
        f"Staged Portal:     {portal_path or 'pending'}",
        "",
        "Reply to this email with your initial client domain list and logo/brand preferences if you would",
        "like us to enable automated 1st-of-month white-label PDF dispatch right away.",
        "",
        "Carson Haynes",
        "Orbit Security",
        "",
    ]
    return "\n".join(lines)


def sync_edge_fulfillment(
    *,
    kv_adapter: Optional[CloudflareKvAdapter] = None,
    workspace_root: Optional[Path] = None,
    staging_dir: Optional[Path] = None,
    wrangler_toml: Optional[Path] = None,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Idempotently sync paid Cloudflare KV licenses into local subscriber/portal/SLA/email staging."""
    adapter = kv_adapter or WranglerKvAdapter(wrangler_toml=wrangler_toml)

    license_keys = adapter.list_keys("ORBIT_STRIPE_KV", prefix="license:")
    stripe_event_keys = adapter.list_keys("ORBIT_STRIPE_KV", prefix="stripe_event:")
    onboarding_keys = adapter.list_keys("ORBIT_FUNNEL_KV", prefix="onboarding:")

    onboardings: List[Dict[str, Any]] = []
    for key in onboarding_keys:
        parsed = _safe_json_loads(adapter.get_value("ORBIT_FUNNEL_KV", key))
        if parsed:
            onboardings.append(parsed)

    if staging_dir is not None:
        resolved_staging = Path(staging_dir)
    elif workspace_root is not None:
        resolved_staging = Path(workspace_root) / "data" / "remediation" / "fulfillment"
    else:
        resolved_staging = resolve_isolated_data_path(None, DEFAULT_FULFILLMENT_STAGING_DIR)

    ledger_path = resolved_staging / "edge_fulfillment_ledger.json"
    ledger = _load_ledger(ledger_path)
    fulfilled_map: Dict[str, Any] = ledger.setdefault("fulfilled", {})

    billing = BillingOnboarding(workspace_root=workspace_root)
    existing_subs = billing.list_subscribers()
    existing_by_customer = {
        str(s.get("stripe_customer_id") or ""): s
        for s in existing_subs
        if s.get("stripe_customer_id")
    }

    from orbit_security.deal_desk import RetainerDealDeskConcierge

    concierge = None
    if not dry_run:
        concierge = RetainerDealDeskConcierge(
            workspace_root=billing.workspace_root,
            portals_dir=resolved_staging / "portals",
            bundles_dir=resolved_staging / "bundles",
            event_publisher=billing._event_publisher,
        )

    fulfilled: List[Dict[str, Any]] = []
    skipped: List[Dict[str, Any]] = []

    for key in license_keys:
        record = _safe_json_loads(adapter.get_value("ORBIT_STRIPE_KV", key))
        if not record:
            skipped.append({"kv_key": key, "reason": "malformed_json"})
            continue

        sub_id = str(record.get("sub_id") or key.removeprefix("license:")).strip()
        event_id = str(record.get("event_id") or "").strip()
        license_key = str(record.get("license_key") or "").strip()
        if not sub_id or not license_key:
            skipped.append({"kv_key": key, "sub_id": sub_id, "reason": "missing_sub_or_license"})
            continue

        key_fp = hashlib.sha256(license_key.encode("utf-8")).hexdigest()[:16]
        prev = fulfilled_map.get(sub_id)
        if isinstance(prev, Mapping) and (
            (event_id and prev.get("event_id") == event_id)
            or prev.get("license_sha256_prefix") == key_fp
        ):
            skipped.append({"kv_key": key, "sub_id": sub_id, "event_id": event_id, "reason": "already_fulfilled"})
            continue
        if sub_id in existing_by_customer and event_id and existing_by_customer[sub_id].get("stripe_session_id") == event_id:
            skipped.append({"kv_key": key, "sub_id": sub_id, "event_id": event_id, "reason": "already_in_subscribers"})
            continue

        onboarding = _match_onboarding(record, onboardings)
        tier_raw = str(record.get("tier") or (onboarding or {}).get("tier") or "starter").strip().lower()
        pricing = _catalog_pricing_for_tier(tier_raw)
        retainer_tier = resolve_retainer_tier(tier_raw, default=RetainerTier.STARTER)

        agency_name = str(
            (onboarding or {}).get("agency_name")
            or record.get("holder")
            or "Orbit Commercial Agency"
        ).strip()
        agency_id = _slugify(
            str((onboarding or {}).get("agency_id") or agency_name or sub_id),
            fallback=_slugify(sub_id),
        )
        email = str(record.get("email") or "").strip()
        apex_domain = _derive_apex_domain(onboarding=onboarding, email=email, agency_slug=agency_id)
        max_domains = int(record.get("max_domains") or 15)
        kid = str(record.get("kid") or "k1").strip() or "k1"
        expires_at = record.get("expires_at")

        safe_sub = _safe_filename_token(sub_id)
        welcome_path = resolved_staging / f"welcome_{safe_sub}.eml"

        if dry_run:
            fulfilled.append(
                {
                    "sub_id": sub_id,
                    "event_id": event_id,
                    "agency_id": agency_id,
                    "agency_name": agency_name,
                    "apex_domain": apex_domain,
                    "tier": tier_raw,
                    "tier_name": pricing["tier_name"],
                    "monthly_usd": pricing["monthly_usd"],
                    "kid": kid,
                    "welcome_email_path": str(welcome_path),
                    "auto_sent": False,
                    "approval_required": True,
                    "dry_run": True,
                }
            )
            continue

        cert_path, cert_id, crypto_hash = billing.sla_generator.generate_certificate(
            client_name=agency_name,
            apex_domain=apex_domain,
            plan=pricing["tier_name"],
        )

        billing.subscriber_mgr.provision_subscriber(
            customer_id=sub_id,
            customer_email=email or f"ops@{apex_domain}",
            customer_name=agency_name,
            apex_domain=apex_domain,
            plan=pricing["tier_name"],
            amount_cents=pricing["amount_cents"],
            currency="usd",
            sla_cert_id=cert_id,
            sla_cert_path=str(cert_path),
            sla_crypto_hash=crypto_hash,
            stripe_session_id=event_id or None,
        )

        billing.register_client_for_monitoring(
            apex_domain=apex_domain,
            client_name=agency_name,
            contact_email=email or f"ops@{apex_domain}",
            plan=pricing["tier_name"],
            agency_id=agency_id,
        )

        retainer = billing.retainer_manager.register_agency(
            agency_id=agency_id,
            agency_name=agency_name,
            tier=retainer_tier,
            custom_domain=(onboarding or {}).get("custom_domain") or None,
            support_email=email or None,
            primary_color=(onboarding or {}).get("primary_color") or "#0B132B",
            accent_color=(onboarding or {}).get("accent_color") or "#10B981",
        )
        retainer.stripe_customer_id = sub_id
        retainer.stripe_subscription_id = sub_id
        retainer.billing_status = "active"
        billing.retainer_manager.save()

        portal_path: Optional[str] = None
        if concierge is not None:
            portal_res = concierge.generate_portal_for_agency(
                agency_id=agency_id,
                agency_name=agency_name,
                tier=pricing["deal_desk_key"],
                primary_client_domain=apex_domain,
                custom_domain=(onboarding or {}).get("custom_domain") or None,
                support_email=email or None,
                primary_color=(onboarding or {}).get("primary_color") or "#0B132B",
                accent_color=(onboarding or {}).get("accent_color") or "#10B981",
            )
            portal_path = str(portal_res.get("portal_path") or "") or None

        resolved_staging.mkdir(parents=True, exist_ok=True)
        email_draft = _render_welcome_email_draft(
            to_email=email,
            agency_name=agency_name,
            tier_name=pricing["tier_name"],
            max_domains=max_domains,
            sub_id=sub_id,
            kid=kid,
            license_key=license_key,
            expires_at=expires_at if isinstance(expires_at, int) else None,
            portal_path=portal_path,
            sla_pdf_path=str(cert_path),
            sla_cert_id=cert_id,
            sla_crypto_hash=crypto_hash,
        )
        welcome_path.write_text(email_draft, encoding="utf-8")

        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        fulfilled_map[sub_id] = {
            "sub_id": sub_id,
            "event_id": event_id,
            "agency_id": agency_id,
            "tier": tier_raw,
            "kid": kid,
            "license_sha256_prefix": key_fp,
            "sla_certificate_id": cert_id,
            "sla_certificate_path": str(cert_path),
            "portal_path": portal_path,
            "welcome_email_path": str(welcome_path),
            "fulfilled_at": now_iso,
            "auto_sent": False,
        }
        _save_ledger(ledger_path, ledger)

        fulfilled.append(
            {
                "sub_id": sub_id,
                "event_id": event_id,
                "agency_id": agency_id,
                "agency_name": agency_name,
                "apex_domain": apex_domain,
                "tier": tier_raw,
                "tier_name": pricing["tier_name"],
                "monthly_usd": pricing["monthly_usd"],
                "kid": kid,
                "sla_certificate_id": cert_id,
                "sla_certificate_path": str(cert_path),
                "portal_path": portal_path,
                "welcome_email_path": str(welcome_path),
                "auto_sent": False,
                "approval_required": True,
            }
        )

    return {
        "ok": True,
        "dry_run": dry_run,
        "staging_dir": str(resolved_staging),
        "stripe_events_seen": len(stripe_event_keys),
        "licenses_seen": len(license_keys),
        "onboardings_seen": len(onboarding_keys),
        "fulfilled_count": len(fulfilled),
        "skipped_count": len(skipped),
        "auto_sent_count": 0,
        "fulfilled": fulfilled,
        "skipped": skipped,
    }


def _pct(num: int, den: int) -> float:
    if den <= 0:
        return 0.0
    return round((num / den) * 100.0, 2)


def summarize_edge_telemetry(
    *,
    kv_adapter: Optional[CloudflareKvAdapter] = None,
    wrangler_toml: Optional[Path] = None,
) -> Dict[str, Any]:
    """Read-only summary of ORBIT_FUNNEL_KV and ORBIT_STRIPE_KV conversion and license metrics."""
    adapter = kv_adapter or WranglerKvAdapter(wrangler_toml=wrangler_toml)

    funnel_keys = adapter.list_keys("ORBIT_FUNNEL_KV")
    stripe_keys = adapter.list_keys("ORBIT_STRIPE_KV")

    totals: Dict[str, int] = {step: 0 for step in FUNNEL_STEPS}
    by_day: Dict[str, Dict[str, int]] = {}
    onboardings: List[Dict[str, Any]] = []

    for key in funnel_keys:
        match = _FUNNEL_KEY_RE.match(key)
        if match:
            day, step = match.group(1), match.group(2)
            if step in totals:
                raw_val = adapter.get_value("ORBIT_FUNNEL_KV", key) or "0"
                try:
                    count = int(raw_val.strip())
                except ValueError:
                    count = 0
                totals[step] += count
                day_bucket = by_day.setdefault(day, {s: 0 for s in FUNNEL_STEPS})
                day_bucket[step] += count
        elif key.startswith("onboarding:"):
            rec = _safe_json_loads(adapter.get_value("ORBIT_FUNNEL_KV", key))
            if rec:
                onboardings.append(
                    {
                        "client_reference_id": str(rec.get("client_reference_id") or ""),
                        "agency_id": str(rec.get("agency_id") or ""),
                        "agency_label": _mask_label(rec.get("agency_name") or rec.get("agency_id")),
                        "tier": str(rec.get("tier") or ""),
                        "saved_at": str(rec.get("saved_at") or ""),
                    }
                )

    stripe_events_by_type: Dict[str, int] = {}
    stripe_live_events = 0
    stripe_event_count = 0
    licenses_by_tier: Dict[str, int] = {}
    licenses: List[Dict[str, Any]] = []

    for key in stripe_keys:
        if key.startswith("stripe_event:"):
            rec = _safe_json_loads(adapter.get_value("ORBIT_STRIPE_KV", key))
            stripe_event_count += 1
            if rec:
                ev_type = str(rec.get("type") or "unknown")
                stripe_events_by_type[ev_type] = stripe_events_by_type.get(ev_type, 0) + 1
                if rec.get("livemode"):
                    stripe_live_events += 1
        elif key.startswith("license:"):
            rec = _safe_json_loads(adapter.get_value("ORBIT_STRIPE_KV", key))
            if rec:
                tier = str(rec.get("tier") or "unknown").lower()
                licenses_by_tier[tier] = licenses_by_tier.get(tier, 0) + 1
                licenses.append(
                    {
                        "sub_id": str(rec.get("sub_id") or key.removeprefix("license:")),
                        "tier": tier,
                        "kid": str(rec.get("kid") or ""),
                        "agency_label": _mask_label(rec.get("holder")),
                        "expires_at": rec.get("expires_at"),
                    }
                )

    conversions = {
        "audit_to_pdf_pct": _pct(totals["pdf_export"], totals["audit_run"]),
        "audit_to_signup_pct": _pct(totals["signup_view"], totals["audit_run"]),
        "signup_to_stripe_pct": _pct(totals["stripe_click"], totals["signup_view"]),
        "audit_to_stripe_pct": _pct(totals["stripe_click"], totals["audit_run"]),
        "stripe_click_to_paid_pct": _pct(len(licenses), totals["stripe_click"]),
    }

    return {
        "ok": True,
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "funnel_kv_total_keys": len(funnel_keys),
        "stripe_kv_total_keys": len(stripe_keys),
        "funnel_totals": totals,
        "funnel_by_day": dict(sorted(by_day.items())),
        "conversions": conversions,
        "onboarding_count": len(onboardings),
        "onboardings": onboardings,
        "stripe_event_count": stripe_event_count,
        "stripe_live_events": stripe_live_events,
        "stripe_events_by_type": stripe_events_by_type,
        "license_count": len(licenses),
        "licenses_by_tier": licenses_by_tier,
        "licenses": licenses,
    }
