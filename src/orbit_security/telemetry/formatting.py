# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Data-dir resolution, IP anonymization, User-Agent parsing, action tokens, and Discord embeds."""

from __future__ import annotations

import datetime
import hashlib
import hmac
import ipaddress
import logging
import os
import re
import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parents[3]
DATA_DIR = REPO_ROOT / "data"

logger = logging.getLogger("orbit_security.radar_telemetry")

DOMAIN_REGEX = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)
RESTRICTED_DOMAINS = {
    "localhost",
    "localdomain",
    "internal",
    "lan",
    "home.arpa",
}

_RFC1918_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

ACTION_SIGNING_SALT = os.environ.get("ORBIT_ACTION_SALT", "orbit-action-secret-v1")
EMAIL_SIMPLE_REGEX = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$")
HEX_COLOR_REGEX = re.compile(r"^#[0-9a-fA-F]{6}$")
ALLOWED_FUNNEL_STEPS = frozenset({"audit_run", "pdf_export", "signup_view", "stripe_click"})


def _resolve_data_dir() -> Path:
    """Resolve ``DATA_DIR`` through the ``radar_telemetry`` facade when loaded for monkeypatch compatibility."""
    facade = sys.modules.get("orbit_security.radar_telemetry")
    facade_dir = getattr(facade, "DATA_DIR", None) if facade is not None else None
    if isinstance(facade_dir, Path):
        return facade_dir
    if isinstance(facade_dir, str) and facade_dir:
        return Path(facade_dir)
    return DATA_DIR


def get_effective_data_dir() -> Path:
    """Returns the writable data directory for radar telemetry logs.

    Detects read-only filesystems (such as Google Cloud Run containers with
    readOnlyRootFilesystem=true) and automatically falls back to /tmp/orbit_data.
    """
    env_dir = os.environ.get("ORBIT_DATA_DIR")
    if env_dir:
        p = Path(env_dir)
        p.mkdir(parents=True, exist_ok=True)
        return p

    base_dir = _resolve_data_dir()
    try:
        base_dir.mkdir(parents=True, exist_ok=True)
        test_file = base_dir / f".write_test_{os.getpid()}.tmp"
        test_file.write_text("test", encoding="utf-8")
        test_file.unlink(missing_ok=True)
        return base_dir
    except (OSError, PermissionError):
        fallback = Path("/tmp/orbit_data") if os.name != "nt" else Path(tempfile.gettempdir()) / "orbit_data"
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback


def generate_action_token(domain: str, action: str = "stage_retainer") -> str:
    """Generates a keyed HMAC-SHA256 signature for 1-click webhook action triggers."""
    facade = sys.modules.get("orbit_security.radar_telemetry")
    default_salt = getattr(facade, "ACTION_SIGNING_SALT", ACTION_SIGNING_SALT) if facade is not None else ACTION_SIGNING_SALT
    salt = os.environ.get("ORBIT_ACTION_SALT", default_salt)
    msg = f"{action}:{domain.lower().strip()}"
    return hmac.new(salt.encode("utf-8"), msg.encode("utf-8"), hashlib.sha256).hexdigest()[:16]


def verify_action_token(domain: str, action: str, token: str) -> bool:
    """Validates an action token in constant time.

    Fails closed on Cloud Run (``K_SERVICE`` set) when ``ORBIT_ACTION_SALT`` is
    unconfigured so the public source-code fallback salt can never authorize
    remote requests.
    """
    if not token or not domain:
        return False
    if os.environ.get("K_SERVICE") and not os.environ.get("ORBIT_ACTION_SALT", "").strip():
        logger.error("Rejected action token on Cloud Run because ORBIT_ACTION_SALT is unset.")
        return False
    expected = generate_action_token(domain, action)
    return hmac.compare_digest(expected, token)


def anonymize_client_ip(ip_raw: Optional[str]) -> Optional[str]:
    """GDPR/CCPA-compliant IP anonymizer: masks public IPv4 to /24 and IPv6 to /48 + SHA-256 token.

    Loopback and RFC1918 LAN addresses are preserved for local diagnostics and unit testing.
    Raw public visitor IP addresses are never persisted to disk logs.
    """
    if not ip_raw:
        return None
    clean = str(ip_raw).split(",")[0].strip()
    if not clean:
        return None
    try:
        ip_obj = ipaddress.ip_address(clean)
        if ip_obj.is_loopback or (
            isinstance(ip_obj, ipaddress.IPv4Address)
            and any(ip_obj in net for net in _RFC1918_NETWORKS)
        ):
            return str(ip_obj)
        salt = os.environ.get("ORBIT_IP_SALT", "orbit-privacy-shield-v1")
        token = hashlib.sha256(f"{salt}:{clean}".encode("utf-8")).hexdigest()[:8]
        if isinstance(ip_obj, ipaddress.IPv4Address):
            net = ipaddress.IPv4Network(f"{clean}/24", strict=False)
            return f"{net.network_address}/24#{token}"
        net6 = ipaddress.IPv6Network(f"{clean}/48", strict=False)
        return f"{net6.network_address}/48#{token}"
    except ValueError:
        return "anon#invalid"


def parse_user_agent_summary(
    user_agent: Optional[str], screen_resolution: Optional[str] = None
) -> Dict[str, str]:
    """Parses raw browser User-Agent string into human-readable device, OS, and browser telemetry."""
    ua = (user_agent or "").strip()
    screen = (screen_resolution or "").strip() or "N/A"
    if not ua:
        return {
            "device_type": "Unknown",
            "os": "Unknown OS",
            "browser": "Unknown Browser",
            "screen": screen,
            "summary": f"Unknown Device ({screen})" if screen != "N/A" else "Unknown Device",
            "raw": "N/A",
        }

    ua_lower = ua.lower()

    os_name = "Unknown OS"
    android_m = re.search(r"android\s+([0-9.]+)", ua, re.IGNORECASE)
    ios_m = re.search(r"(?:iphone os|cpu os)\s+([0-9_]+)", ua, re.IGNORECASE)
    if android_m:
        os_name = f"Android {android_m.group(1)}"
    elif ios_m:
        os_name = f"iOS {ios_m.group(1).replace('_', '.')}"
    elif "iphone" in ua_lower:
        os_name = "iOS (iPhone)"
    elif "ipad" in ua_lower:
        os_name = "iPadOS"
    elif "windows nt 10.0" in ua_lower:
        os_name = "Windows 10/11"
    elif "windows" in ua_lower:
        os_name = "Windows"
    elif "mac os x" in ua_lower or "macintosh" in ua_lower:
        os_name = "macOS"
    elif "linux" in ua_lower:
        os_name = "Linux"

    if any(tok in ua_lower for tok in ("mobile", "iphone", "android")) and "ipad" not in ua_lower:
        device_type = "Mobile"
    elif any(tok in ua_lower for tok in ("ipad", "tablet")):
        device_type = "Tablet"
    elif any(tok in ua_lower for tok in ("bot", "HeadlessChrome".lower(), "curl", "python")):
        device_type = "Bot/CLI"
    else:
        device_type = "Desktop"

    browser = "Browser"
    edg_m = re.search(r"edg(?:e|a|ios)?/([0-9.]+)", ua, re.IGNORECASE)
    chrome_m = re.search(r"(?:chrome|crios)/([0-9.]+)", ua, re.IGNORECASE)
    fx_m = re.search(r"(?:firefox|fxios)/([0-9.]+)", ua, re.IGNORECASE)
    safari_m = re.search(r"version/([0-9.]+).*safari", ua, re.IGNORECASE)

    if edg_m:
        browser = f"Edge {edg_m.group(1).split('.')[0]}"
    elif chrome_m:
        ver = chrome_m.group(1).split(".")[0]
        browser = f"Chrome Mobile {ver}" if device_type == "Mobile" else f"Chrome {ver}"
    elif fx_m:
        browser = f"Firefox {fx_m.group(1).split('.')[0]}"
    elif safari_m or ("safari" in ua_lower and "chrome" not in ua_lower):
        ver = safari_m.group(1).split(".")[0] if safari_m else ""
        browser = f"Mobile Safari {ver}".strip() if device_type in ("Mobile", "Tablet") else f"Safari {ver}".strip()

    res_suffix = f" ({screen})" if screen and screen != "N/A" else ""
    summary = f"{os_name} {device_type} • {browser}{res_suffix}"

    return {
        "device_type": device_type,
        "os": os_name,
        "browser": browser,
        "screen": screen,
        "summary": summary,
        "raw": ua[:180],
    }


def format_discord_radar_embed(
    record: Dict[str, Any],
    enrichment: Optional[Dict[str, Any]] = None,
    proposal: Optional[Dict[str, Any]] = None,
    base_url: Optional[str] = None,
) -> Dict[str, Any]:
    """Builds a rich Discord Embed payload for an inbound Radar Terminal domain scan."""
    domain = record.get("domain", "unknown")
    enrich = enrichment or {}
    prop = proposal or {}

    score = record.get("score")
    if score is None:
        score = enrich.get("computed_score")

    grade = record.get("grade") or enrich.get("computed_grade") or "PENDING"
    risk_label = record.get("risk_label") or (
        "LOW RISK" if (score is not None and score >= 88)
        else ("MODERATE RISK" if (score is not None and score >= 70) else "ACTION RECOMMENDED")
    )
    trigger_source = record.get("trigger_source") or "radar_submit"
    dmarc_status = (record.get("dmarc_status") or enrich.get("dmarc_status") or "pending").upper()
    spf_status = (record.get("spf_status") or enrich.get("spf_status") or "pending").upper()
    cname_status = (record.get("cname_status") or "PASS").upper()

    ua_info = parse_user_agent_summary(
        record.get("user_agent"),
        record.get("screen_resolution"),
    )

    if score is not None and score >= 88:
        color = 0x10B981
    elif score is not None and score >= 70:
        color = 0xF59E0B
    else:
        color = 0xEF4444

    score_display = f"**{score}/100** (Grade: `{grade}`)" if score is not None else f"Pending (Grade: `{grade}`)"

    fields: List[Dict[str, Any]] = [
        {"name": "🎯 Target Domain", "value": f"`{domain}`", "inline": True},
        {"name": "🛡️ Hygiene Score & Grade", "value": score_display, "inline": True},
        {"name": "⚡ Trigger & Posture", "value": f"`{trigger_source}` • `{risk_label}`", "inline": True},
        {"name": "📱 Visitor Device & User Agent", "value": f"**{ua_info['summary']}**\n`{ua_info['raw']}`", "inline": False},
        {"name": "📡 DNS Authentication Posture", "value": f"DMARC: `{dmarc_status}` | SPF: `{spf_status}` | CNAME: `{cname_status}`", "inline": False},
    ]

    if record.get("contact_email"):
        fields.append(
            {
                "name": "📧 Captured Work Email Lead",
                "value": f"`{record['contact_email']}`",
                "inline": False,
            }
        )

    if enrich:
        def _as_int(value: Any, default: int = 0) -> int:
            try:
                return int(value)
            except (TypeError, ValueError):
                return default

        history = enrich.get("enrichment_history") or []
        probe_count = _as_int(enrich.get("probe_count"), len(history) or 1)
        score_delta = _as_int(enrich.get("score_delta"), 0)
        previous_score = enrich.get("previous_score")
        previous_score = score if previous_score is None else previous_score
        current_score = score if score is not None else enrich.get("computed_score", "?")

        if enrich.get("is_buying_signal"):
            reason = (
                f"Posture regressed `{abs(score_delta)} pts` since the last probe"
                if score_delta <= -10
                else "Sustained repeat research intent"
            )
            fields.insert(
                0,
                {
                    "name": "🔥 BUYING SIGNAL DETECTED",
                    "value": (
                        f"**Repeat Probe #{probe_count}** • Delta: `{score_delta:+d} pts` "
                        f"({previous_score} → {current_score})\n{reason}"
                    ),
                    "inline": False,
                },
            )
        elif probe_count >= 2:
            fields.append(
                {
                    "name": "📈 Re-Scan Score Delta",
                    "value": (
                        f"Probe #{probe_count} • Delta: `{score_delta:+d} pts` "
                        f"({previous_score} → {current_score})"
                    ),
                    "inline": False,
                }
            )

        company = enrich.get("company_profile", {}).get("company_name") or domain
        registrar = enrich.get("registrar") or "Unknown"
        stack = ", ".join(enrich.get("tech_stack") or ["Standard Web"])
        mx_prov = enrich.get("mx_provider") or "Standard MX"
        osint = enrich.get("public_apis_osint") or {}
        osint_count = osint.get("security_osint_count", 0)
        total_apis = osint.get("total_catalog_apis", 0)

        fields.append(
            {
                "name": "🔍 OSINT & Tech Stack Profile (public-apis)",
                "value": (
                    f"**Company:** {company} | **Registrar:** `{registrar}`\n"
                    f"**Tech Stack:** `{stack}` | **MX:** `{mx_prov}`\n"
                    f"**OSINT Catalog:** `{osint_count}` security endpoints correlated (`{total_apis}` indexed APIs)"
                ),
                "inline": False,
            }
        )

    if prop:
        slug = prop.get("domain_slug") or domain.replace(".", "_")
        pdf_name = Path(prop.get("pdf_path") or f"{slug}_security_audit.pdf").name
        fields.append(
            {
                "name": "📄 Staged Retainer Deliverables",
                "value": (
                    f"Folder: `outbound_campaigns/{slug}/`\n"
                    f"• PDF Audit: `{pdf_name}`\n"
                    f"• DNS Fix: `dns_remediation_plan.md` | Proposal: `retainer_proposal.md`"
                ),
                "inline": False,
            }
        )

    ts = record.get("timestamp") or datetime.datetime.now(datetime.timezone.utc).isoformat()
    target_base = base_url or os.environ.get(
        "ORBIT_LIVE_CLOUD_ENDPOINT",
        "https://orbit-security-api-911438991206.us-central1.run.app",
    )
    action_token = generate_action_token(domain, "stage_retainer")
    stage_action_url = f"{target_base}/api/orbit/radar/action?action=stage_retainer&domain={domain}&token={action_token}"
    radar_url = f"https://cmfh009.github.io/Orbit-Security/?target={domain}"
    fleet_url = f"https://cmfh009.github.io/Orbit-Security/fleet.html?domain={domain}"

    embed = {
        "title": f"🎯 Orbit Radar Probe Detected: {domain} (Grade {grade})",
        "description": (
            f"⚡ **[1-Click Stage Retainer Proposal]({stage_action_url})** • "
            f"🛡️ **[Open Terminal Radar]({radar_url})** • "
            f"🌐 **[Fleet Command]({fleet_url})**"
        ),
        "color": color,
        "fields": fields,
        "footer": {"text": "Project ORBIT // Perimeter Radar Terminal Live Telemetry"},
        "timestamp": ts,
    }

    components = [
        {
            "type": 1,
            "components": [
                {"type": 2, "style": 5, "label": "⚡ Generate Retainer", "url": stage_action_url},
                {"type": 2, "style": 5, "label": "🛡️ Open Terminal Radar", "url": radar_url},
                {"type": 2, "style": 5, "label": "🌐 Fleet Command", "url": fleet_url},
            ],
        }
    ]

    return {
        "username": "ORBIT Radar Sentinel",
        "avatar_url": "https://cmfh009.github.io/Orbit-Security/assets/logo.png",
        "embeds": [embed],
        "components": components,
    }


@dataclass
class RadarQueryRecord:
    id: str
    domain: str
    raw_input: str
    timestamp: str
    timestamp_epoch: float
    trigger_source: str
    score: Optional[int] = None
    grade: Optional[str] = None
    risk_label: Optional[str] = None
    dmarc_status: Optional[str] = None
    spf_status: Optional[str] = None
    cname_status: Optional[str] = None
    is_nxdomain: bool = False
    is_lookup_failed: bool = False
    session_id: Optional[str] = None
    source_url: Optional[str] = None
    referrer: Optional[str] = None
    user_agent: Optional[str] = None
    screen_resolution: Optional[str] = None
    client_ip: Optional[str] = None
    contact_email: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
