# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Orbit Security Webhook Notifications Dispatcher (notifications.py).

Dispatches rich, real-time alert payloads to Slack and Discord webhooks
when client domain drift, dangling CNAME takeovers, or security regressions occur.
Includes alert deduplication and safe failure handling.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import datetime
import hashlib
import hmac
import json
import logging
import os
import re
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional
import urllib.error
from urllib.parse import urlparse
import urllib.request

from orbit_security.models import Finding, Severity
from orbit_security.perimeter.safety import is_safe_host

logger = logging.getLogger(__name__)


def _is_safe_webhook_url(webhook_url: str) -> bool:
    """Reject non-HTTP(S) schemes and internal/loopback/cloud-metadata webhook targets."""
    try:
        parsed = urlparse((webhook_url or "").strip())
    except Exception:
        return False
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    return is_safe_host(parsed.hostname)


def sign_webhook_payload(
    raw_body: bytes,
    secret: str,
    *,
    timestamp: Optional[int] = None,
    event_type: str = "fleet.drift.detected",
) -> Dict[str, str]:
    """Generate replay-resistant HMAC-SHA256 webhook signature headers."""
    ts = int(timestamp if timestamp is not None else time.time())
    signed_content = f"{ts}.".encode("utf-8") + raw_body
    digest = hmac.new(secret.encode("utf-8"), signed_content, hashlib.sha256).hexdigest()
    return {
        "X-Orbit-Timestamp": str(ts),
        "X-Orbit-Signature-256": f"sha256={digest}",
        "X-Orbit-Event": event_type,
    }


def verify_webhook_signature(
    raw_body: bytes,
    secret: str,
    signature_header: str,
    timestamp_header: str,
    *,
    tolerance_seconds: int = 300,
    now: Optional[int] = None,
) -> bool:
    """Verify an Orbit HMAC-SHA256 webhook signature and replay window in constant time."""
    if not secret or not signature_header or not timestamp_header:
        return False
    try:
        ts = int(str(timestamp_header).strip())
    except ValueError:
        return False
    ref_now = int(now if now is not None else time.time())
    if abs(ref_now - ts) > max(0, int(tolerance_seconds)):
        return False
    expected = sign_webhook_payload(raw_body, secret, timestamp=ts)["X-Orbit-Signature-256"]
    return hmac.compare_digest(expected, str(signature_header).strip())


@dataclass
class AlertPayload:
    client_name: str
    apex_domain: str
    current_score: int
    current_grade: str
    previous_score: Optional[int]
    previous_grade: Optional[str]
    findings: List[Finding]
    timestamp: str = field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat()
    )


@dataclass
class BountyAlertPayload:
    program_id: str
    program_name: str
    target_domain: str
    max_bounty: int
    provider: Optional[str]
    flaw_type: str = "subdomain_takeover"
    severity: str = "HIGH"
    evidence: str = ""
    cname_target: Optional[str] = None
    bounty_viability: str = "HIGH_CONFIDENCE"
    copy_command: str = ""
    timestamp: str = field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat()
    )


class WebhookDispatcher:
    def __init__(self, deduplication_ttl_seconds: int = 3600):
        self.deduplication_ttl = deduplication_ttl_seconds
        self._sent_cache: Dict[str, float] = {}

    def _compute_hash(self, payload: AlertPayload) -> str:
        """Computes deterministic hash for deduplication based on domain, score, and finding titles."""
        finding_keys = sorted([f"{f.severity}:{f.category}:{f.title}" for f in payload.findings])
        raw = f"{payload.apex_domain}:{payload.current_score}:{','.join(finding_keys)}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def is_duplicate(self, payload: AlertPayload) -> bool:
        """Checks if identical alert was dispatched recently."""
        h = self._compute_hash(payload)
        now = datetime.datetime.now(datetime.timezone.utc).timestamp()
        if h in self._sent_cache:
            if now - self._sent_cache[h] < self.deduplication_ttl:
                return True
        return False

    def mark_sent(self, payload: AlertPayload):
        """Records hash into deduplication cache."""
        h = self._compute_hash(payload)
        self._sent_cache[h] = datetime.datetime.now(datetime.timezone.utc).timestamp()

    def format_slack_blocks(self, payload: AlertPayload) -> Dict[str, Any]:
        """Builds Slack Block Kit payload with colored status and breakdown."""
        score_diff = ""
        if payload.previous_score is not None:
            delta = payload.current_score - payload.previous_score
            sign = "+" if delta > 0 else ""
            score_diff = f" (Drift: {sign}{delta} pts from {payload.previous_score})"

        has_critical = any(f.severity == Severity.CRITICAL for f in payload.findings)
        header_emoji = "🚨" if has_critical else ("⚠️" if payload.current_score < 75 else "🛡️")

        critical_count = sum(1 for f in payload.findings if f.severity == Severity.CRITICAL)
        high_count = sum(1 for f in payload.findings if f.severity == Severity.HIGH)

        blocks = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"{header_emoji} Orbit Security Alert: {payload.client_name}",
                    "emoji": True,
                },
            },
            {
                "type": "section",
                "fields": [
                    {
                        "type": "mrkdwn",
                        "text": f"*Target Domain:*\n`{payload.apex_domain}`",
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*Hygiene Score:*\n*{payload.current_score}/100* (Grade: {payload.current_grade}){score_diff}",
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*Critical Findings:*\n{critical_count}",
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*High Risk Findings:*\n{high_count}",
                    },
                ],
            },
            {"type": "divider"},
        ]

        # Add top findings
        if payload.findings:
            findings_text = ""
            for f in payload.findings[:5]:
                severity_icon = "🔴" if f.severity == Severity.CRITICAL else ("🟠" if f.severity == Severity.HIGH else "🟡")
                findings_text += f"{severity_icon} *[{f.severity}]* {f.title} — `{f.target}`\n"
            blocks.append({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Key Security Findings:*\n{findings_text}",
                },
            })

        blocks.append({
            "type": "context",
            "elements": [
                {
                    "type": "mrkdwn",
                    "text": f"Orbit Sentinel Engine // Automated Fleet Patrol // {payload.timestamp[:19]} UTC",
                }
            ],
        })

        return {"blocks": blocks}

    def format_discord_embed(self, payload: AlertPayload) -> Dict[str, Any]:
        """Builds Discord Embed payload."""
        has_critical = any(f.severity == Severity.CRITICAL for f in payload.findings)
        color = 0xEF4444 if has_critical else (0xF59E0B if payload.current_score < 75 else 0x10B981)

        fields = [
            {"name": "Apex Domain", "value": f"`{payload.apex_domain}`", "inline": True},
            {"name": "Hygiene Score", "value": f"**{payload.current_score}/100** ({payload.current_grade})", "inline": True},
            {"name": "Total Findings", "value": str(len(payload.findings)), "inline": True},
        ]

        if payload.findings:
            finding_lines = []
            for f in payload.findings[:5]:
                prefix = "🚨" if f.severity == Severity.CRITICAL else ("⚠️" if f.severity == Severity.HIGH else "ℹ️")
                finding_lines.append(f"{prefix} **[{f.severity}]** {f.title} (`{f.target}`)")
            fields.append({
                "name": "Top Exposure Findings",
                "value": "\n".join(finding_lines),
                "inline": False,
            })

        embed = {
            "title": f"🛡️ Orbit Sentinel Alert: {payload.client_name}",
            "description": f"Automated perimeter scan detected posture update for `{payload.apex_domain}`.",
            "color": color,
            "fields": fields,
            "footer": {
                "text": "Orbit Security // Client Retainer Sentinel",
            },
            "timestamp": payload.timestamp,
        }

        return {"embeds": [embed]}

    def dispatch_webhook(
        self,
        webhook_url: str,
        payload_data: Dict[str, Any],
        timeout_seconds: float = 5.0,
    ) -> bool:
        """Sends JSON payload via HTTP POST to a validated public HTTPS/HTTP webhook endpoint."""
        if not _is_safe_webhook_url(webhook_url):
            logger.warning("Blocked unsafe webhook URL (SSRF / scheme guard): %s", webhook_url)
            return False
        try:
            req = urllib.request.Request(
                webhook_url,
                data=json.dumps(payload_data).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": "OrbitSecurity-Sentinel/1.0"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=timeout_seconds) as response:
                return response.status in (200, 204)
        except urllib.error.HTTPError as e:
            logger.warning(f"Webhook HTTP error {e.code}: {e.reason}")
            return False
        except Exception as e:
            logger.warning(f"Webhook dispatch failed: {str(e)}")
            return False

    def send_alert(
        self,
        payload: AlertPayload,
        slack_webhook_url: Optional[str] = None,
        discord_webhook_url: Optional[str] = None,
        force: bool = False,
    ) -> Dict[str, bool]:
        """Dispatches alerts to configured endpoints with deduplication."""
        results = {"slack": False, "discord": False}

        if not force and self.is_duplicate(payload):
            logger.info(f"Skipping duplicate alert for {payload.apex_domain}")
            return results

        if slack_webhook_url:
            slack_data = self.format_slack_blocks(payload)
            results["slack"] = self.dispatch_webhook(slack_webhook_url, slack_data)

        if discord_webhook_url:
            discord_data = self.format_discord_embed(payload)
            results["discord"] = self.dispatch_webhook(discord_webhook_url, discord_data)

        if results["slack"] or results["discord"]:
            self.mark_sent(payload)

        return results

    def _compute_bounty_hash(self, payload: BountyAlertPayload) -> str:
        """Computes deterministic hash for bounty alert deduplication."""
        raw = f"bounty:{payload.program_id}:{payload.target_domain}:{payload.flaw_type}:{payload.cname_target or ''}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def is_bounty_duplicate(self, payload: BountyAlertPayload) -> bool:
        """Checks if identical bounty alert was dispatched recently."""
        h = self._compute_bounty_hash(payload)
        now = datetime.datetime.now(datetime.timezone.utc).timestamp()
        if h in self._sent_cache:
            if now - self._sent_cache[h] < self.deduplication_ttl:
                return True
        return False

    def mark_bounty_sent(self, payload: BountyAlertPayload):
        """Records bounty hash into deduplication cache."""
        h = self._compute_bounty_hash(payload)
        self._sent_cache[h] = datetime.datetime.now(datetime.timezone.utc).timestamp()

    def format_bounty_slack_blocks(self, payload: BountyAlertPayload) -> Dict[str, Any]:
        """Builds Slack Block Kit payload for cash-bounty takeover findings."""
        copy_cmd = payload.copy_command or f"python scripts/triage_bounties.py --copy {payload.target_domain}"
        blocks = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"🚨 CASH BOUNTY ALERT: Subdomain Takeover on {payload.target_domain}",
                    "emoji": True,
                },
            },
            {
                "type": "section",
                "fields": [
                    {
                        "type": "mrkdwn",
                        "text": f"*Program:*\n*{payload.program_name}*",
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*Max Payout:*\n*${payload.max_bounty:,}*",
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*Provider / Vector:*\n`{payload.provider or 'DNS Takeover'}`",
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*Viability:*\n`{payload.bounty_viability}`",
                    },
                ],
            },
            {"type": "divider"},
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Observed Evidence:*\n```{payload.evidence[:500] if payload.evidence else 'Dangling CNAME / NXDOMAIN observed'}```\n*Triage Action:*\n`{copy_cmd}`",
                },
            },
            {
                "type": "context",
                "elements": [
                    {
                        "type": "mrkdwn",
                        "text": f"Orbit Security // Perimeter Alert Engine // {payload.timestamp[:19]} UTC",
                    }
                ],
            },
        ]
        return {"blocks": blocks}

    def format_bounty_discord_embed(self, payload: BountyAlertPayload) -> Dict[str, Any]:
        """Builds Discord Embed payload for cash-bounty takeover findings."""
        copy_cmd = payload.copy_command or f"python scripts/triage_bounties.py --copy {payload.target_domain}"
        color = 0xEF4444  # Critical red

        fields = [
            {"name": "Program", "value": f"**{payload.program_name}**", "inline": True},
            {"name": "Max Payout", "value": f"**${payload.max_bounty:,}**", "inline": True},
            {"name": "Provider", "value": f"`{payload.provider or 'DNS Takeover'}`", "inline": True},
            {"name": "Target Domain", "value": f"`{payload.target_domain}`", "inline": False},
        ]

        if payload.cname_target:
            fields.append({"name": "Dangling CNAME", "value": f"`{payload.cname_target}`", "inline": True})

        if payload.evidence:
            fields.append({
                "name": "Observed Evidence",
                "value": f"```{payload.evidence[:500]}```",
                "inline": False,
            })

        fields.append({
            "name": "⚡ Triage Action",
            "value": f"`{copy_cmd}`",
            "inline": False,
        })

        embed = {
            "title": f"🚨 CASH BOUNTY ALERT: [P1/P2] Subdomain Takeover on {payload.target_domain}",
            "description": f"Orbit Perimeter Sentinel detected a high-confidence vulnerable target under **{payload.program_name}**.",
            "color": color,
            "fields": fields,
            "footer": {
                "text": "Orbit Security // Perimeter Alert Engine",
            },
            "timestamp": payload.timestamp,
        }

        return {"embeds": [embed]}

    def send_bounty_alert(
        self,
        payload: BountyAlertPayload,
        slack_webhook_url: Optional[str] = None,
        discord_webhook_url: Optional[str] = None,
        force: bool = False,
    ) -> Dict[str, bool]:
        """Dispatches cash bounty alerts to configured endpoints with deduplication."""
        results = {"slack": False, "discord": False}

        if not force and self.is_bounty_duplicate(payload):
            logger.info(f"Skipping duplicate bounty alert for {payload.target_domain}")
            return results

        if slack_webhook_url:
            slack_data = self.format_bounty_slack_blocks(payload)
            results["slack"] = self.dispatch_webhook(slack_webhook_url, slack_data)

        if discord_webhook_url:
            discord_data = self.format_bounty_discord_embed(payload)
            results["discord"] = self.dispatch_webhook(discord_webhook_url, discord_data)

        if results["slack"] or results["discord"]:
            self.mark_bounty_sent(payload)

        return results

    def _compute_drift_hash(self, diff_report: Any) -> str:
        """Compute deterministic hash for fleet drift alert deduplication."""
        fps = sorted(f"{f.domain}:{f.fingerprint}" for f in diff_report.all_new_findings())
        raw = f"drift:{diff_report.total_new}:{diff_report.total_resolved}:{','.join(fps)}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def is_drift_duplicate(self, diff_report: Any) -> bool:
        """Check if an identical drift alert was dispatched within the deduplication TTL."""
        h = self._compute_drift_hash(diff_report)
        now = datetime.datetime.now(datetime.timezone.utc).timestamp()
        return h in self._sent_cache and (now - self._sent_cache[h] < self.deduplication_ttl)

    def mark_drift_sent(self, diff_report: Any) -> None:
        h = self._compute_drift_hash(diff_report)
        self._sent_cache[h] = datetime.datetime.now(datetime.timezone.utc).timestamp()

    def format_drift_slack_blocks(self, diff_report: Any) -> Dict[str, Any]:
        """Build Slack Block Kit payload summarizing fleet baseline drift regressions."""
        crit = int(diff_report.new_by_severity.get("CRITICAL", 0))
        high = int(diff_report.new_by_severity.get("HIGH", 0))
        emoji = "🚨" if crit > 0 else ("⚠️" if diff_report.has_regressions else "✅")
        headline = "Orbit Fleet Drift Alert" if diff_report.has_regressions else "Orbit Fleet Baseline Clean"
        blocks: List[Dict[str, Any]] = [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": f"{emoji} {headline}", "emoji": True},
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Domains Compared:*\n{len(diff_report.domains_compared)}"},
                    {"type": "mrkdwn", "text": f"*Net-New Regressions:*\n*{diff_report.failing_new_count}* ({diff_report.total_new} total)"},
                    {"type": "mrkdwn", "text": f"*Critical / High New:*\n{crit} / {high}"},
                    {"type": "mrkdwn", "text": f"*Resolved Findings:*\n{diff_report.total_resolved}"},
                ],
            },
            {"type": "divider"},
        ]

        new_items = diff_report.all_new_findings()[:8]
        if new_items:
            lines = []
            for f in new_items:
                icon = "🔴" if f.severity == Severity.CRITICAL else ("🟠" if f.severity == Severity.HIGH else "🟡")
                lines.append(f"{icon} *[{f.severity.value}]* {f.title} — `{f.target}` ({f.domain})")
            blocks.append(
                {
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": "*Net-New Fleet Findings:*\n" + "\n".join(lines)},
                }
            )

        blocks.append(
            {
                "type": "context",
                "elements": [
                    {
                        "type": "mrkdwn",
                        "text": f"Orbit Security Baseline Diff // Schema v{diff_report.schema_version} // {diff_report.current_generated_at[:19]} UTC",
                    }
                ],
            }
        )
        return {"blocks": blocks}

    def format_drift_discord_embed(self, diff_report: Any) -> Dict[str, Any]:
        """Build Discord Embed payload summarizing fleet baseline drift."""
        crit = int(diff_report.new_by_severity.get("CRITICAL", 0))
        color = 0xEF4444 if crit > 0 else (0xF59E0B if diff_report.has_regressions else 0x10B981)
        fields: List[Dict[str, Any]] = [
            {"name": "Domains Compared", "value": str(len(diff_report.domains_compared)), "inline": True},
            {"name": "Net-New Findings", "value": f"**{diff_report.failing_new_count}** ({diff_report.total_new} total)", "inline": True},
            {"name": "Resolved", "value": str(diff_report.total_resolved), "inline": True},
        ]
        new_items = diff_report.all_new_findings()[:8]
        if new_items:
            lines = [f"**[{f.severity.value}]** {f.title} (`{f.target}`)" for f in new_items]
            fields.append({"name": "Top Net-New Regressions", "value": "\n".join(lines), "inline": False})

        embed = {
            "title": "🛡️ Orbit Security Fleet Drift Report",
            "description": (
                f"Detected {diff_report.failing_new_count} net-new regression(s) across {len(diff_report.domains_compared)} domain(s)."
                if diff_report.has_regressions
                else f"Zero net-new regressions across {len(diff_report.domains_compared)} domain(s)."
            ),
            "color": color,
            "fields": fields,
            "footer": {"text": f"Orbit Security // Baseline Diff v{diff_report.schema_version}"},
            "timestamp": diff_report.current_generated_at,
        }
        return {"embeds": [embed]}

    def format_drift_generic_webhook(
        self,
        diff_report: Any,
        *,
        event_type: str = "fleet.drift.detected",
    ) -> Dict[str, Any]:
        """Build versioned generic JSON webhook event payload for agency SOAR/SIEM pipelines."""
        data = diff_report.to_dict()
        return {
            "event": event_type,
            "schema_version": data["schema_version"],
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "summary": {
                "has_regressions": data["has_regressions"],
                "min_severity": data["min_severity"],
                "domains_compared": len(data["domains_compared"]),
                "total_new": data["total_new"],
                "failing_new_count": data["failing_new_count"],
                "total_resolved": data["total_resolved"],
                "total_unchanged": data["total_unchanged"],
                "new_by_severity": data["new_by_severity"],
            },
            "added_domains": data["added_domains"],
            "removed_domains": data["removed_domains"],
            "domains": data["domains"],
        }

    def dispatch_signed_webhook(
        self,
        webhook_url: str,
        payload_data: Dict[str, Any],
        *,
        secret: Optional[str] = None,
        event_type: str = "fleet.drift.detected",
        timeout_seconds: float = 5.0,
    ) -> bool:
        """POST JSON payload with SSRF validation and optional HMAC-SHA256 signature headers."""
        if not _is_safe_webhook_url(webhook_url):
            logger.warning("Blocked unsafe webhook URL (SSRF / scheme guard): %s", webhook_url)
            return False

        raw_body = json.dumps(payload_data, separators=(",", ":"), sort_keys=True).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "OrbitSecurity-Sentinel/1.3",
            "X-Orbit-Event": event_type,
        }
        if secret:
            headers.update(sign_webhook_payload(raw_body, secret, event_type=event_type))

        try:
            req = urllib.request.Request(
                webhook_url,
                data=raw_body,
                headers=headers,
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=timeout_seconds) as response:
                return response.status in (200, 201, 202, 204)
        except urllib.error.HTTPError as e:
            logger.warning("Signed webhook HTTP error %s: %s", e.code, e.reason)
            return False
        except Exception as e:
            logger.warning("Signed webhook dispatch failed: %s", e)
            return False

    def send_drift_alert(
        self,
        diff_report: Any,
        *,
        slack_webhook_url: Optional[str] = None,
        discord_webhook_url: Optional[str] = None,
        generic_webhook_url: Optional[str] = None,
        webhook_secret: Optional[str] = None,
        force: bool = False,
    ) -> Dict[str, bool]:
        """Dispatch fleet drift alerts to Slack, Discord, and/or signed generic webhooks."""
        results = {"slack": False, "discord": False, "webhook": False}

        if not force and self.is_drift_duplicate(diff_report):
            logger.info("Skipping duplicate fleet drift alert.")
            return results

        if slack_webhook_url:
            slack_data = self.format_drift_slack_blocks(diff_report)
            results["slack"] = self.dispatch_signed_webhook(
                slack_webhook_url, slack_data, event_type="fleet.drift.detected"
            )

        if discord_webhook_url:
            discord_data = self.format_drift_discord_embed(diff_report)
            results["discord"] = self.dispatch_signed_webhook(
                discord_webhook_url, discord_data, event_type="fleet.drift.detected"
            )

        if generic_webhook_url:
            generic_data = self.format_drift_generic_webhook(diff_report)
            results["webhook"] = self.dispatch_signed_webhook(
                generic_webhook_url,
                generic_data,
                secret=webhook_secret,
                event_type="fleet.drift.detected",
            )

        if any(results.values()):
            self.mark_drift_sent(diff_report)

        return results

    @staticmethod
    def send_windows_toast(title: str, message: str, timeout_seconds: float = 3.0) -> bool:
        """Sends native Windows desktop notification / toast safely via env vars (zero shell interpolation)."""
        if sys.platform != "win32":
            return False

        try:
            ps_cmd = (
                "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null; "
                "$template = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02); "
                "$textNodes = $template.GetElementsByTagName('text'); "
                "$textNodes.Item(0).AppendChild($template.CreateTextNode($env:ORBIT_TOAST_TITLE)) > $null; "
                "$textNodes.Item(1).AppendChild($template.CreateTextNode($env:ORBIT_TOAST_MSG)) > $null; "
                "$toast = [Windows.UI.Notifications.ToastNotification]::new($template); "
                "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('OrbitSecurity').Show($toast);"
            )

            toast_env = dict(os.environ)
            toast_env["ORBIT_TOAST_TITLE"] = str(title)
            toast_env["ORBIT_TOAST_MSG"] = str(message)

            res = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                env=toast_env,
                timeout=timeout_seconds,
            )
            return res.returncode == 0
        except Exception as e:
            logger.debug(f"Windows toast notification skipped or failed: {e}")
            return False

