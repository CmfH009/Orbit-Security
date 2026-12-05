# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Passive HTTP security headers, WAF detection, public secret leaks, third-party scripts, and TLS audit mixin."""

from __future__ import annotations

import datetime
import logging
import re
import socket
import ssl
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

import httpx

from orbit_security.egress_guard import enforce_egress_or_raise
from orbit_security.models import Finding, Severity
from orbit_security.perimeter._hooks import resolve_scanner_attr
from orbit_security.perimeter.safety import (
    PublicHostOnlyRoE,
    async_is_safe_host,
    is_safe_host,
    is_static_hosting_domain,
)

logger = logging.getLogger("orbit_security.scanner")


async def _async_is_safe_host(hostname: str) -> bool:
    fn = resolve_scanner_attr("async_is_safe_host", async_is_safe_host)
    return await fn(hostname)


def _is_safe_host(hostname: str, *, resolve_dns: bool = True) -> bool:
    fn = resolve_scanner_attr("is_safe_host", is_safe_host)
    return fn(hostname, resolve_dns=resolve_dns)


class HttpSurfaceAuditMixin:
    """OWASP headers, WAF/bot posture, public JS/HTML secret leaks, supply-chain scripts, and SSL/TLS checks."""

    async def audit_security_headers(
        self, base_url: str, client: Optional[httpx.AsyncClient] = None
    ) -> List[Finding]:
        parsed_base = urlparse(base_url)
        if parsed_base.hostname and not await _async_is_safe_host(parsed_base.hostname):
            return []

        domain = parsed_base.hostname or ""
        is_static = is_static_hosting_domain(domain)
        findings: List[Finding] = []
        should_close = False
        if client is None:
            client = self.create_http_client()
            should_close = True

        try:
            resp = await client.get(base_url)
            headers = resp.headers

            if "Strict-Transport-Security" not in headers:
                # HSTS is managed at the CDN edge on static hosts; skip entirely.
                if not is_static:
                    findings.append(
                        Finding(
                            title="Missing HSTS Header (HTTP Strict Transport Security)",
                            severity=Severity.MEDIUM,
                            category="Transport Security",
                            description=(
                                "HSTS is not configured. Browsers can be downgraded to unencrypted HTTP via man-in-the-middle attacks."
                            ),
                            remediation="Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` header to web server responses.",
                            target=base_url,
                            evidence="Header 'Strict-Transport-Security' not present.",
                        )
                    )
            else:
                hsts_val = headers.get("Strict-Transport-Security", "").lower()
                if "includesubdomains" not in hsts_val or "preload" not in hsts_val:
                    findings.append(
                        Finding(
                            title="HSTS Header Incomplete (Subdomains or Preload)",
                            severity=Severity.INFO,
                            category="Transport Security",
                            description=(
                                "HSTS header is active but does not declare `includeSubDomains` or `preload`. "
                                "Subdomains may remain susceptible to SSL stripping."
                            ),
                            remediation="Strengthen HSTS header to `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`.",
                            target=base_url,
                            evidence=f"Current HSTS: {headers.get('Strict-Transport-Security')}",
                        )
                    )

            if "Content-Security-Policy" not in headers:
                # CSP is typically managed at the CDN/edge on static hosts; skip entirely.
                if not is_static:
                    findings.append(
                        Finding(
                            title="Missing Content Security Policy (CSP)",
                            severity=Severity.INFO,
                            category="Application Security",
                            description="CSP header is absent. Restricting sources of scripts, images, and frames prevents cross-site scripting (XSS) and data injection.",
                            remediation="Define a baseline `Content-Security-Policy` header allowing only trusted asset origins.",
                            target=base_url,
                            evidence="Header 'Content-Security-Policy' not present.",
                        )
                    )

            if "X-Frame-Options" not in headers:
                # Clickjacking framing policy is managed at the CDN edge on static hosts; skip entirely.
                if not is_static:
                    findings.append(
                        Finding(
                            title="Missing X-Frame-Options (Clickjacking Protection)",
                            severity=Severity.INFO,
                            category="Application Security",
                            description="Missing clickjacking protection. Third-party sites can embed this application inside an iframe to hijack user interactions.",
                            remediation="Set `X-Frame-Options: SAMEORIGIN` or `DENY`.",
                            target=base_url,
                            evidence="Header 'X-Frame-Options' not present.",
                        )
                    )

            if "X-Content-Type-Options" not in headers:
                findings.append(
                    Finding(
                        title="Missing X-Content-Type-Options (MIME Sniffing Defense)",
                        severity=Severity.INFO,
                        category="Application Security",
                        description=(
                            "The `X-Content-Type-Options: nosniff` header is missing. "
                            "Browsers may ignore MIME types and execute non-script assets as executable code."
                        ),
                        remediation="Add `X-Content-Type-Options: nosniff` header to web server configuration.",
                        target=base_url,
                        evidence="Header 'X-Content-Type-Options' not present.",
                    )
                )

            if "Referrer-Policy" not in headers:
                # Referrer policy is typically managed at the CDN edge on static hosts; skip entirely.
                if not is_static:
                    findings.append(
                        Finding(
                            title="Missing Referrer-Policy Header",
                            severity=Severity.INFO,
                            category="Application Security",
                            description=(
                                "No Referrer-Policy header is defined. Browsers may leak confidential URLs "
                                "and query parameters in the Referer header to external destinations."
                            ),
                            remediation="Set `Referrer-Policy: strict-origin-when-cross-origin`.",
                            target=base_url,
                            evidence="Header 'Referrer-Policy' not present.",
                        )
                    )

            if "Permissions-Policy" not in headers:
                findings.append(
                    Finding(
                        title="Missing Permissions-Policy Header",
                        severity=Severity.INFO,
                        category="Application Security",
                        description=(
                            "Permissions-Policy is missing. Modern web applications should explicitly restrict "
                            "unnecessary browser features (camera, microphone, geolocation, payment)."
                        ),
                        remediation="Configure `Permissions-Policy: camera=(), microphone=(), geolocation=()`.",
                        target=base_url,
                        evidence="Header 'Permissions-Policy' not present.",
                    )
                )

            if "Cross-Origin-Opener-Policy" not in headers:
                findings.append(
                    Finding(
                        title="Missing Cross-Origin-Opener-Policy (COOP)",
                        severity=Severity.INFO,
                        category="Application Security",
                        description=(
                            "COOP header is not set. Isolating top-level browsing contexts prevents "
                            "cross-origin Spectre and XS-Leak interactions."
                        ),
                        remediation="Configure `Cross-Origin-Opener-Policy: same-origin` or `same-origin-allow-popups`.",
                        target=base_url,
                        evidence="Header 'Cross-Origin-Opener-Policy' not present.",
                    )
                )

            # Server & Tech Stack Version Disclosure Audit
            server_hdr = headers.get("Server", "")
            powered_by = headers.get("X-Powered-By", "")
            disclosures = []
            if server_hdr and any(c.isdigit() for c in server_hdr):
                disclosures.append(f"Server: {server_hdr}")
            if powered_by and any(c.isdigit() for c in powered_by):
                disclosures.append(f"X-Powered-By: {powered_by}")

            if disclosures:
                findings.append(
                    Finding(
                        title="Server / Tech Stack Version Disclosure",
                        severity=Severity.LOW,
                        category="Information Disclosure",
                        description=(
                            "The web server discloses detailed software or runtime version numbers in response headers. "
                            "Adversaries use these banners to map known CVEs to your environment."
                        ),
                        remediation=(
                            "Suppress detailed version numbers in server headers (e.g. 'ServerTokens Prod' in Apache, "
                            "'server_tokens off;' in Nginx, set 'expose_php = Off' and 'register_argc_argv = Off' in php.ini "
                            "to neutralize pearcmd LFI/RCE vectors, and disable 'X-Powered-By' in runtime configuration)."
                        ),
                        target=base_url,
                        evidence=" | ".join(disclosures),
                    )
                )
        except (ssl.SSLCertVerificationError, httpx.ConnectError) as e:
            err_str = str(e).lower()
            if "certificate" in err_str or "ssl" in err_str or "cert" in err_str:
                findings.append(
                    Finding(
                        title="SSL/TLS Certificate Verification Failure",
                        severity=Severity.HIGH,
                        category="Transport Security",
                        description=f"Automated HTTP TLS handshake failed certificate validation: {e}",
                        remediation="Deploy a valid, unexpired CA-signed SSL/TLS certificate for this domain.",
                        target=base_url,
                        evidence=str(e),
                    )
                )
        except Exception:
            pass
        finally:
            if should_close:
                await client.aclose()

        return findings

    async def detect_waf_and_bot_mitigation(
        self, base_url: str, client: Optional[httpx.AsyncClient] = None
    ) -> Dict[str, Any]:
        """Detects edge WAF / bot-mitigation layers (Cloudflare, AWS WAF, Fastly, Sucuri, Akamai, or HTTP 418 Teapot sinkholes)."""
        result: Dict[str, Any] = {
            "active": False,
            "providers": [],
            "teapot_418_defense": False,
            "status_code": None,
        }
        parsed_base = urlparse(base_url)
        if parsed_base.hostname and not await _async_is_safe_host(parsed_base.hostname):
            return result

        should_close = False
        if client is None:
            client = self.create_http_client()
            should_close = True

        try:
            resp = await client.get(base_url)
            status = getattr(resp, "status_code", None)
            result["status_code"] = status
            raw_headers = getattr(resp, "headers", {}) or {}
            headers = {k.lower(): str(v) for k, v in raw_headers.items()}

            providers = []
            server_val = headers.get("server", "").lower()
            if "cf-ray" in headers or "cloudflare" in server_val:
                providers.append("Cloudflare")
            if "x-sucuri-id" in headers or "sucuri" in server_val:
                providers.append("Sucuri WAF")
            if "x-amz-cf-id" in headers or "x-amzn-requestid" in headers:
                providers.append("AWS CloudFront / WAF")
            if "x-fastly-request-id" in headers or "fastly" in server_val:
                providers.append("Fastly Edge")
            if "x-akamai-transformed" in headers or "akamai" in server_val:
                providers.append("Akamai Edge")
            if "x-vercel-id" in headers or "vercel" in server_val:
                providers.append("Vercel Edge")

            if status == 418:
                result["teapot_418_defense"] = True
                providers.append("HTTP 418 Teapot Bot Sinkhole")

            result["providers"] = providers
            result["active"] = bool(providers)
        except Exception:
            pass
        finally:
            if should_close and client:
                await client.aclose()

        return result

    async def audit_public_secrets(
        self, base_url: str, client: Optional[httpx.AsyncClient] = None
    ) -> List[Finding]:
        """Passively audits client-side JavaScript bundles referenced on the target homepage
        for exposed live API keys, tokens, and secret credentials."""
        parsed = urlparse(base_url)
        if parsed.hostname and not await _async_is_safe_host(parsed.hostname):
            return []

        should_close = False
        if client is None:
            client = self.create_http_client()
            should_close = True

        findings: List[Finding] = []
        try:
            resp = await client.get(base_url, timeout=5.0)
            if resp.status_code != 200 or not resp.text:
                return []

            html_text = resp.text

            script_srcs = re.findall(r"""<script[^>]+src=["']([^"']+)["']""", html_text, re.IGNORECASE)
            target_scripts = []
            for src in script_srcs:
                src_clean = src.strip()
                if not src_clean.endswith(".js") and ".js?" not in src_clean:
                    continue
                if src_clean.startswith("//"):
                    src_url = f"https:{src_clean}"
                elif src_clean.startswith("http://") or src_clean.startswith("https://"):
                    src_url = src_clean
                else:
                    src_url = f"{base_url.rstrip('/')}/{src_clean.lstrip('/')}" if not src_clean.startswith("/") else f"{parsed.scheme}://{parsed.netloc}{src_clean}"

                parsed_src = urlparse(src_url)
                if parsed_src.netloc == parsed.netloc or not parsed_src.netloc:
                    target_scripts.append(src_url)
                if len(target_scripts) >= 5:
                    break

            secret_rules = [
                (
                    "Stripe Live Secret Key",
                    re.compile(r"\b(sk_live_[0-9a-zA-Z]{24,})\b"),
                    Severity.CRITICAL,
                    "Exposed Live Stripe Secret Key in Client-Side JavaScript Bundle",
                    "A production Stripe secret API key was detected in publicly served frontend JavaScript. Attackers can abuse this to create unauthorized charges, issue refunds, or access customer PII.",
                    "Immediately roll the exposed key in the Stripe Dashboard and migrate all payment operations to a server-side endpoint."
                ),
                (
                    "AWS Access Key ID",
                    re.compile(r"\b((?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16})\b"),
                    Severity.HIGH,
                    "Exposed AWS Access Key ID in Public JavaScript Bundle",
                    "An active AWS access key ID was discovered in frontend code. If paired with exposed secrets or permissive IAM policies, cloud infrastructure can be compromised.",
                    "Rotate the IAM credential immediately, audit CloudTrail for unauthorized calls, and use AWS Cognito or STS temporary credentials."
                ),
                (
                    "SendGrid API Key",
                    re.compile(r"\b(SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43})\b"),
                    Severity.CRITICAL,
                    "Exposed SendGrid API Key in Client-Side Code",
                    "A live SendGrid mail API key was found in client-side bundles. Attackers can hijack domain reputation to send phishing campaigns.",
                    "Revoke the SendGrid key in the console and ensure transactional emails are dispatched strictly from backend services."
                ),
                (
                    "GitHub Personal Access Token",
                    re.compile(r"\b(ghp_[0-9a-zA-Z]{36})\b"),
                    Severity.CRITICAL,
                    "Exposed GitHub Personal Access Token in Public Bundle",
                    "A classic GitHub personal access token was identified in production frontend code, risking private repository and CI/CD leakage.",
                    "Revoke the token immediately via GitHub Settings -> Developer Settings -> Personal Access Tokens."
                ),
                (
                    "Slack Incoming Webhook",
                    re.compile(r"(https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+)"),
                    Severity.HIGH,
                    "Exposed Slack Incoming Webhook in Public JavaScript",
                    "An unauthenticated Slack webhook URL was found in public client-side code, allowing third parties to spam or spoof internal company channels.",
                    "Invalidate the webhook in your Slack App configuration and relay notifications through an authenticated backend."
                )
            ]

            for name, pattern, severity, title, desc, remediation in secret_rules:
                match = pattern.search(html_text)
                if match:
                    matched_val = match.group(0)
                    masked = matched_val[:8] + "..." + matched_val[-4:] if len(matched_val) > 12 else "[REDACTED]"
                    findings.append(Finding(
                        title=title,
                        severity=severity,
                        category="Secret Exposure",
                        description=desc,
                        remediation=remediation,
                        target=parsed.hostname or base_url,
                        evidence=f"Detected {name} in inline homepage HTML: {masked}"
                    ))

            for script_url in target_scripts:
                try:
                    js_resp = await client.get(script_url, timeout=4.0)
                    if js_resp.status_code == 200 and js_resp.text:
                        js_code = js_resp.text
                        for name, pattern, severity, title, desc, remediation in secret_rules:
                            match = pattern.search(js_code)
                            if match:
                                matched_val = match.group(0)
                                masked = matched_val[:8] + "..." + matched_val[-4:] if len(matched_val) > 12 else "[REDACTED]"
                                findings.append(Finding(
                                    title=title,
                                    severity=severity,
                                    category="Secret Exposure",
                                    description=desc,
                                    remediation=remediation,
                                    target=script_url,
                                    evidence=f"Detected {name} in public bundle {script_url}: {masked}"
                                ))
                except Exception:
                    continue
        except Exception:
            pass
        finally:
            if should_close and client:
                await client.aclose()

        return findings

    async def audit_third_party_scripts(
        self, base_url: str, client: Optional[httpx.AsyncClient] = None
    ) -> List[Finding]:
        """Passively audits third-party external scripts loaded on the target homepage
        for compromised CDNs (e.g. polyfill.io) and insecure HTTP scripts on HTTPS pages."""
        parsed = urlparse(base_url)
        if parsed.hostname and not await _async_is_safe_host(parsed.hostname):
            return []

        should_close = False
        if client is None:
            client = self.create_http_client()
            should_close = True

        findings: List[Finding] = []
        try:
            resp = await client.get(base_url, timeout=5.0)
            if resp.status_code != 200 or not resp.text:
                return []

            html_text = resp.text
            script_srcs = re.findall(r"""<script[^>]+src=["']([^"']+)["']""", html_text, re.IGNORECASE)

            compromised_domains = ("polyfill.io", "bootcdn.net", "bootcss.com", "staticfile.org")

            for src in script_srcs:
                src_clean = src.strip()
                if base_url.startswith("https://") and src_clean.startswith("http://") and not src_clean.startswith("http://localhost"):
                    findings.append(Finding(
                        title="Insecure Mixed-Content Third-Party Script",
                        severity=Severity.HIGH,
                        category="Supply Chain Security",
                        description=f"Target loads external script '{src_clean}' over unencrypted HTTP on an HTTPS webpage. Attackers capable of adversary-in-the-middle (MitM) inspection can tamper with this script to execute arbitrary JavaScript.",
                        remediation="Update the script URL to use HTTPS or self-host the script asset.",
                        target=parsed.hostname or base_url,
                        evidence=f"Insecure script source: {src_clean}"
                    ))

                src_lower = src_clean.lower()
                for comp in compromised_domains:
                    if comp in src_lower:
                        findings.append(Finding(
                            title=f"Compromised Supply Chain Domain Detected ({comp})",
                            severity=Severity.CRITICAL,
                            category="Supply Chain Security",
                            description=f"Target references script source from '{comp}', a known compromised domain associated with supply chain redirection and malware distribution.",
                            remediation=f"Immediately purge all script tags referencing '{comp}'. Migrate to trusted alternatives such as cdnjs.cloudflare.com or self-host the asset.",
                            target=parsed.hostname or base_url,
                            evidence=f"Flagged supply chain script: {src_clean}"
                        ))
        except Exception:
            pass
        finally:
            if should_close and client:
                await client.aclose()

        return findings


    def audit_ssl(self, domain: str, port: int = 443) -> Optional[Finding]:
        if not _is_safe_host(domain):
            return Finding(
                title="Target Disallowed (SSRF / Internal Target)",
                severity=Severity.HIGH,
                category="Transport Security",
                description=f"Target {domain} resolves to private, loopback, or cloud metadata address.",
                remediation="Only public Internet domains can be audited.",
                target=domain,
                evidence=f"Blocked internal target: {domain}",
            )

        try:
            enforce_egress_or_raise(f"https://{domain}:{port}", PublicHostOnlyRoE())
            context = ssl.create_default_context()
            with socket.create_connection((domain, port), timeout=self.timeout) as sock:  # roe-exempt: raw TLS X.509 handshake gated by enforce_egress_or_raise
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    not_after_str = cert["notAfter"]
                    expiry_date = datetime.datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
                    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
                    days_remaining = (expiry_date - now).days

                    if days_remaining <= 0:
                        return Finding(
                            title="SSL/TLS Certificate Expired",
                            severity=Severity.CRITICAL,
                            category="Transport Security",
                            description=f"The SSL/TLS certificate for {domain} expired {abs(days_remaining)} days ago. Visitors receive security warnings and browsers block access.",
                            remediation="Renew and re-deploy the SSL/TLS certificate immediately.",
                            target=domain,
                            evidence=f"Expired on: {not_after_str}",
                        )
                    elif days_remaining <= 14:
                        return Finding(
                            title=f"SSL/TLS Certificate Expiring Soon ({days_remaining} days left)",
                            severity=Severity.HIGH,
                            category="Transport Security",
                            description=f"Certificate for {domain} expires in {days_remaining} days.",
                            remediation="Ensure automated certificate renewal (Let's Encrypt / Certbot / Cloudflare) is active.",
                            target=domain,
                            evidence=f"Expires on: {not_after_str}",
                        )
            return None
        except Exception as e:
            return Finding(
                title="SSL/TLS Connection Failure",
                severity=Severity.HIGH,
                category="Transport Security",
                description=f"Could not establish a secure SSL/TLS connection to {domain}:{port}.",
                remediation="Verify web server HTTPS binding and certificate validity.",
                target=domain,
                evidence=str(e),
            )

