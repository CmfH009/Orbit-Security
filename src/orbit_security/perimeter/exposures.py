# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Passive security.txt, subdomain takeover, and sensitive-path exposure audit mixin."""

from __future__ import annotations

import logging
from typing import List, Optional
from urllib.parse import urlparse

import dns.resolver
import httpx

from orbit_security.models import Finding, Severity
from orbit_security.perimeter._hooks import resolve_scanner_attr
from orbit_security.perimeter.safety import (
    async_is_safe_host,
    is_static_hosting_domain,
)
from orbit_security.signatures import (
    SAAS_TAKEOVER_SIGNATURES,
    is_ambiguous_cloudfront_error,
)

logger = logging.getLogger("orbit_security.scanner")


async def _async_is_safe_host(hostname: str) -> bool:
    fn = resolve_scanner_attr("async_is_safe_host", async_is_safe_host)
    return await fn(hostname)


class ExposureAuditMixin:
    """Security.txt, subdomain takeover, and exposed-file probes."""

    async def audit_security_txt(
        self, base_url: str, client: Optional[httpx.AsyncClient] = None
    ) -> Optional[Finding]:
        """Audits RFC 9116 Vulnerability Disclosure standard (security.txt)."""
        parsed = urlparse(base_url)
        domain = parsed.hostname or base_url
        if not await _async_is_safe_host(domain):
            return None

        should_close = False
        if client is None:
            client = self.create_http_client()
            should_close = True

        paths = ["/.well-known/security.txt", "/security.txt"]
        found_txt = None

        try:
            for path in paths:
                url = f"{base_url.rstrip('/')}{path}"
                try:
                    resp = await client.get(url)
                    if getattr(resp, "status_code", 0) == 200:
                        content_type = getattr(resp, "headers", {}).get("content-type", "").lower()
                        if "text/html" not in content_type:
                            text = getattr(resp, "text", "")
                            if "contact:" in text.lower():
                                found_txt = text
                                break
                except Exception:
                    continue

            if not found_txt:
                return Finding(
                    title="Missing RFC 9116 Security Disclosure (security.txt)",
                    severity=Severity.INFO,
                    category="Application Security",
                    description=(
                        f"Domain {domain} does not publish a standardized vulnerability disclosure policy "
                        "at `/.well-known/security.txt` per IETF RFC 9116. Ethical security researchers and bug bounty reporters "
                        "lack a designated, confidential channel to report zero-day vulnerabilities."
                    ),
                    remediation=(
                        f"Deploy a `security.txt` file at `https://{domain}/.well-known/security.txt` declaring "
                        f"`Contact: mailto:security@{domain}` and a valid `Expires:` date."
                    ),
                    target=f"{base_url.rstrip('/')}/.well-known/security.txt",
                    evidence="No valid security.txt discovered with Contact: directive.",
                )
            return None
        finally:
            if should_close and client:
                await client.aclose()

    async def check_subdomain_takeover(
        self, subdomain: str, client: Optional[httpx.AsyncClient] = None
    ) -> Optional[Finding]:
        if not await _async_is_safe_host(subdomain):
            return None

        try:
            answers = await self.resolver.resolve(subdomain, "CNAME")
            cnames = [rdata.target.to_text().rstrip(".").lower() for rdata in answers]
        except Exception:
            return None

        if not cnames:
            return None

        for cname in cnames:
            for sig in SAAS_TAKEOVER_SIGNATURES:
                if any(pattern in cname for pattern in sig.cname_patterns):
                    # Check NXDOMAIN vulnerability if specified
                    if getattr(sig, "nxdomain", False):
                        try:
                            await self.resolver.resolve(cname, "A")
                        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                            return Finding(
                                title=f"Dangling CNAME / Subdomain Takeover Risk (NXDOMAIN {sig.name})",
                                severity=Severity.CRITICAL,
                                category="Subdomain & DNS",
                                description=(
                                    f"Subdomain {subdomain} points via CNAME to {cname} ({sig.name}), which does not resolve (NXDOMAIN). "
                                    "An adversary can claim this orphaned cloud resource and seize control of the subdomain."
                                ),
                                remediation=sig.remediation,
                                target=subdomain,
                                evidence=f"CNAME: {cname} | Status: NXDOMAIN (Dangling {sig.name} resource)",
                            )
                        except Exception:
                            pass

                    # Check HTTP fingerprint matching
                    if sig.fingerprints:
                        try:
                            should_close = False
                            if client is None:
                                client = self.create_http_client()
                                should_close = True

                            for proto in ["https", "http"]:
                                try:
                                    url = f"{proto}://{subdomain}"
                                    resp = await client.get(url)
                                    for fp in sig.fingerprints:
                                        if fp.lower() in resp.text.lower():
                                            if is_ambiguous_cloudfront_error(sig.name, cname, resp.text):
                                                continue
                                            return Finding(
                                                title=f"Dangling CNAME / Subdomain Takeover Risk ({sig.name})",
                                                severity=Severity.CRITICAL,
                                                category="Subdomain & DNS",
                                                description=f"Subdomain {subdomain} points via CNAME to {cname} ({sig.name}), but the service account appears deleted or unattached. An adversary can register this endpoint and hijack the subdomain.",
                                                remediation=sig.remediation,
                                                target=subdomain,
                                                evidence=f"CNAME: {cname} | Matched fingerprint: '{fp}' (Status: {resp.status_code})",
                                            )
                                except Exception:
                                    continue
                        finally:
                            if should_close and client:
                                await client.aclose()
        return None

    async def audit_exposures(
        self, base_url: str, client: Optional[httpx.AsyncClient] = None
    ) -> List[Finding]:
        parsed_base = urlparse(base_url)
        if parsed_base.hostname and not await _async_is_safe_host(parsed_base.hostname):
            return []

        domain = parsed_base.hostname or ""
        is_static = is_static_hosting_domain(domain)
        findings: List[Finding] = []
        checks = [
            (
                "/.env",
                ["DB_PASSWORD", "AWS_SECRET_ACCESS_KEY", "SECRET_KEY", "DATABASE_URL", "API_KEY", "REDIS_PASSWORD"],
                "Exposed Environment Secrets (.env)",
                Severity.CRITICAL,
                "The environment secrets file is publicly readable on the web root. Credentials, API keys, and database passwords are exposed.",
                "Immediately block web access to dotfiles (`/.env`) in web server configuration and rotate all exposed credentials.",
            ),
            (
                "/.git/HEAD",
                ["ref: refs/heads/", "ref: refs/tags/"],
                "Exposed Git Repository Metadata (/.git)",
                Severity.CRITICAL,
                "The `.git` metadata folder is publicly accessible, allowing automated tooling to reconstruct full source code and commit history.",
                "Deny access to `/.git` in your web server config or remove the `.git` directory from the production web root.",
            ),
            (
                "/.git/config",
                ["[core]", "[remote \"origin\"]", "url = "],
                "Exposed Git Configuration (/.git/config)",
                Severity.CRITICAL,
                "The internal git configuration file is exposed, disclosing repository origin URLs, tokens, and branch structure.",
                "Block web access to all `.git` paths.",
            ),
            (
                "/wp-config.php.bak",
                ["DB_PASSWORD", "DB_NAME", "table_prefix", "AUTH_KEY"],
                "Exposed WordPress Configuration Backup",
                Severity.CRITICAL,
                "A plaintext backup file of wp-config.php was left on the web server, leaking database credentials and secret authentication keys.",
                "Delete `.bak` and `.old` files from production web server roots immediately.",
            ),
            (
                "/docker-compose.yml",
                ["version:", "services:", "image:", "environment:"],
                "Exposed Docker Compose File",
                Severity.HIGH,
                "A docker-compose file is exposed on the web root, leaking internal container architecture, ports, and environment variables.",
                "Remove container definition files from the public web root.",
            ),
            (
                "/.env.local",
                ["DB_PASSWORD", "AWS_SECRET", "SECRET_KEY", "API_KEY", "DATABASE_URL"],
                "Exposed Local Environment Secrets (.env.local)",
                Severity.CRITICAL,
                "Local environment development file is exposed on the public web root, disclosing secrets and development keys.",
                "Remove `.env.local` from production and block dotfiles in web server configuration.",
            ),
            (
                "/.git/index",
                ["DIRC"],
                "Exposed Git Index Metadata (/.git/index)",
                Severity.CRITICAL,
                "The binary git index file is publicly readable, disclosing the entire project file list and commit tree structure.",
                "Deny access to `/.git` entirely in web server configuration.",
            ),
            (
                "/wp-config.php.old",
                ["DB_PASSWORD", "DB_NAME", "AUTH_KEY", "table_prefix"],
                "Exposed WordPress Configuration Backup (.old)",
                Severity.CRITICAL,
                "An unparsed backup of wp-config.php was left on the web server, exposing database credentials.",
                "Delete `.old` backup files from the production web root.",
            ),
            (
                "/phpinfo.php",
                ["phpinfo()", "PHP Version", "Configuration File (php.ini) Path"],
                "Exposed PHP Diagnostic File (phpinfo)",
                Severity.HIGH,
                "A phpinfo diagnostic file is exposed, disclosing PHP environment variables, server extensions, modules, and paths.",
                "Remove `phpinfo.php` immediately from production.",
            ),
            (
                "/.DS_Store",
                ["Bud1"],
                "Exposed macOS .DS_Store Metadata",
                Severity.LOW,
                "Directory metadata file left by macOS Finder is accessible, revealing internal file and folder names.",
                "Remove .DS_Store files and add them to `.gitignore` and web server block lists.",
            ),
            (
                "/vendor/composer/installed.json",
                ['"packages"', '"name":', '"version":', "phpunit/phpunit"],
                "Exposed PHP Composer Dependency Tree (/vendor/composer/installed.json)",
                Severity.CRITICAL,
                "Composer's internal `installed.json` manifest is publicly accessible inside `/vendor`, disclosing exact PHP library versions and enabling automated scanners to target unpatched RCE gadgets.",
                "Move `/vendor` outside the public web document root (`public/`) or block `/vendor/` in Nginx/Apache.",
            ),
            (
                "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
                ["php://input", "eval(", "PHPUnit"],
                "Exposed PHPUnit RCE Gadget (CVE-2017-9841 / eval-stdin.php)",
                Severity.CRITICAL,
                "PHPUnit's `eval-stdin.php` test runner is publicly exposed inside `/vendor`, allowing unauthenticated Remote Code Execution (RCE) via raw HTTP request bodies.",
                "Immediately block web access to `/vendor/`, remove development dependencies (`composer install --no-dev`) in production, and return HTTP 403/418 on `/vendor/` routes.",
            ),
        ]

        should_close = False
        if client is None:
            client = self.create_http_client()
            should_close = True

        try:
            clean_base = base_url.rstrip("/")
            max_bytes = 128 * 1024  # 128 KB memory streaming cap (tuned for PC specs)

            for path, needles, title, severity, desc, remed in checks:
                # Static hosts (GitHub Pages / Netlify / Vercel / ...) never serve dotfiles,
                # so /.env and /.git/* exposure checks are N/A and skipped to avoid false positives.
                if is_static and (path.startswith("/.env") or path.startswith("/.git") or path.startswith("/vendor/")):
                    continue
                url = f"{clean_base}{path}"
                try:
                    # Handle both real httpx.AsyncClient streaming and mock clients
                    if isinstance(client, httpx.AsyncClient):
                        async with client.stream("GET", url) as resp:
                            if resp.status_code != 200:
                                continue
                            content_type = resp.headers.get("content-type", "").lower()
                            # SPA Guard: Sensitive configuration/dotfiles are never text/html
                            if "text/html" in content_type and not path.endswith((".html", ".htm")):
                                continue

                            chunks = []
                            bytes_read = 0
                            async for chunk in resp.aiter_bytes(chunk_size=8192):
                                chunks.append(chunk)
                                bytes_read += len(chunk)
                                if bytes_read >= max_bytes:
                                    break
                            body_text = b"".join(chunks).decode("utf-8", errors="ignore")
                    else:
                        resp = await client.get(url)
                        if getattr(resp, "status_code", 0) != 200:
                            continue
                        content_type = getattr(resp, "headers", {}).get("content-type", "").lower()
                        if "text/html" in content_type and not path.endswith((".html", ".htm")):
                            continue
                        raw_text = getattr(resp, "text", "")
                        body_text = raw_text[:max_bytes]

                    # HTML Guard: Reject client-side 404 rewrite pages returning HTML doctypes
                    stripped = body_text.strip().lower()
                    if not path.endswith((".html", ".htm")) and (
                        stripped.startswith("<!doctype html") or stripped.startswith("<html")
                    ):
                        continue

                    matched = [n for n in needles if n in body_text]
                    if matched:
                        findings.append(
                            Finding(
                                title=title,
                                severity=severity,
                                category="Exposed Assets",
                                description=desc,
                                remediation=remed,
                                target=url,
                                evidence=f"HTTP 200 OK | Matches: {', '.join(matched)}",
                            )
                        )
                except Exception:
                    continue
        finally:
            if should_close:
                await client.aclose()

        return findings

