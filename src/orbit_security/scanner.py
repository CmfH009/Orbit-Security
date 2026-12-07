# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Orbit Security perimeter scanner orchestrator and backward-compatible public facade."""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any, List, Optional, Set
from urllib.parse import urlparse

import httpx

from orbit_security.dns_cache import get_orbit_async_resolver
from orbit_security.egress_guard import (
    EgressViolationError,
    create_guarded_async_httpx_client,
    enforce_egress_or_raise,
)
from orbit_security.models import AgencyBranding, DomainAuditResult, Finding, Severity
from orbit_security.network_bonding import create_bonded_http_client
from orbit_security.perimeter.cms_kev import (
    CmsAuditReport,
    CmsComponent,
    CmsKevAuditor,
    CmsKevMatch,
    to_mainwp_widget_payload,
)
from orbit_security.perimeter.dns_auth import DnsAuthAuditMixin
from orbit_security.perimeter.exposures import ExposureAuditMixin
from orbit_security.perimeter.http_surface import HttpSurfaceAuditMixin
from orbit_security.perimeter.probes import (
    InMemoryProbeAdapter,
    LivePerimeterProbeAdapter,
    PerimeterProbeAdapter,
    _InMemoryRdata,
    _ProbeResolverShim,
)
from orbit_security.perimeter.safety import (
    PARKED_HTML_FINGERPRINTS,
    RESERVED_TLDS,
    RFC_2606_RESERVED_DOMAINS,
    PublicHostOnlyRoE,
    async_is_safe_host,
    is_parked_or_reserved_domain,
    is_reserved_domain,
    is_safe_host,
    is_safe_ip,
    is_static_hosting_domain,
)
from orbit_security.perimeter.takeover import PassiveTakeoverDetector, TakeoverFinding
from orbit_security.perimeter.tls_monitor import (
    CtDeltaReport,
    CtIssuanceRecord,
    TlsCertificateMonitor,
    TlsCertificateSnapshot,
    audit_crypto_agility_inventory,
    findings_to_sarif,
)
from orbit_security.scoring import STATIC_HOST_SUFFIXES
from orbit_security.signatures import (
    SAAS_TAKEOVER_SIGNATURES,
    SaasSignature,
    is_ambiguous_cloudfront_error,
)

logger = logging.getLogger(__name__)


class OrbitSecurityScanner(DnsAuthAuditMixin, ExposureAuditMixin, HttpSurfaceAuditMixin):
    def __init__(self, timeout: float = 8.0, probe: Optional[PerimeterProbeAdapter] = None):
        self.timeout = timeout
        if probe is None:
            self.resolver = get_orbit_async_resolver(timeout=timeout)
            self.probe: PerimeterProbeAdapter = LivePerimeterProbeAdapter(
                timeout=timeout,
                resolver=self.resolver,
                redirect_hook=self._check_redirect_ssrf,
            )
        else:
            self.probe = probe
            self.resolver = _ProbeResolverShim(probe)

    @staticmethod
    async def _check_redirect_ssrf(response: httpx.Response):
        """Event hook to prevent SSRF via open redirect chains or dangerous URI schemes."""
        if response.is_redirect:
            location = response.headers.get("location")
            if location:
                target_url = str(response.url.join(location))
                parsed = urlparse(target_url)
                if parsed.scheme.lower() not in ("http", "https"):
                    raise httpx.RequestError(
                        f"SSRF blocked: Redirect to non-HTTP(S) scheme '{parsed.scheme}' prohibited."
                    )
                if not parsed.hostname or not await async_is_safe_host(parsed.hostname):
                    raise httpx.RequestError(
                        f"SSRF blocked: Redirect to internal/private host '{parsed.hostname}' prohibited."
                    )

    def create_http_client(
        self, verify_ssl: bool = True, use_proxy: Optional[bool] = None
    ) -> Any:
        """Creates an HTTP client through the configured PerimeterProbeAdapter seam."""
        return self.probe.create_http_client(verify_ssl=verify_ssl, use_proxy=use_proxy)

    async def fetch_subdomains_from_crtsh(
        self, domain: str, client: Optional[httpx.AsyncClient] = None
    ) -> List[str]:
        """Discovers all subdomains registered via Certificate Transparency logs (crt.sh)."""
        if not await async_is_safe_host(domain):
            return []

        if client is None:
            probe_subdomains = await self.probe.fetch_ct_subdomains(domain)
            if probe_subdomains is not None:
                return sorted(set(probe_subdomains))

        discovered: Set[str] = set()
        url = f"https://crt.sh/?q=%.{domain}&output=json"

        should_close = False
        if client is None:
            client = self.create_http_client()
            should_close = True

        try:
            resp = await client.get(url)
            if resp.status_code == 200:
                data = resp.json()
                for entry in data:
                    name_value = entry.get("name_value", "")
                    for raw_name in name_value.split("\n"):
                        clean_name = raw_name.strip().lower()
                        if clean_name.startswith("*."):
                            clean_name = clean_name[2:]
                        if clean_name.endswith(f".{domain}"):
                            discovered.add(clean_name)
        except Exception:
            pass
        finally:
            if should_close:
                await client.aclose()

        return sorted(list(discovered))


    def audit_tls(self, domain: str, port: int = 443) -> List[Finding]:
        """Run enhanced passive TLS expiry, chain, and protocol/cipher inspection."""
        monitor = TlsCertificateMonitor(timeout=min(self.timeout, 5.0))
        return monitor.audit_tls(domain, port=port)

    async def audit_crypto_agility(
        self,
        domain: str,
        *,
        port: int = 443,
        caa_records: Optional[List[str]] = None,
        tls_snapshot: Optional[TlsCertificateSnapshot] = None,
    ) -> List[Finding]:
        """Run RFC 8659 DNS CAA and CNSA 2.0 crypto-agility inventory checks."""
        import dns.resolver

        resolved_caa = caa_records
        if resolved_caa is None:
            try:
                answers = await self.resolver.resolve(domain, "CAA")
                resolved_caa = [str(rdata) for rdata in answers]
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                resolved_caa = []
            except Exception as exc:
                logger.debug("CAA lookup skipped for %s due to transient DNS error: %s", domain, exc)
                resolved_caa = None

        snap = tls_snapshot
        if snap is None:
            monitor = TlsCertificateMonitor(timeout=min(self.timeout, 5.0))
            snap = await asyncio.to_thread(monitor.inspect_tls, domain, port)

        return audit_crypto_agility_inventory(
            domain,
            caa_records=resolved_caa,
            negotiated_group=(snap.negotiated_key_exchange_group or None) if (snap and snap.chain_valid) else None,
            cipher_suite=(snap.cipher_suite or None) if (snap and snap.chain_valid) else None,
        )

    async def audit_ct_delta(
        self,
        domain: str,
        *,
        known_subdomains: Optional[List[str]] = None,
        allowed_issuers: Optional[List[str]] = None,
        client: Optional[httpx.AsyncClient] = None,
    ) -> List[Finding]:
        """Detect unexpected subdomain, wildcard, or CA issuances in CT logs."""
        monitor = TlsCertificateMonitor(timeout=min(self.timeout, 5.0))
        return await monitor.audit_ct_delta(
            domain,
            known_subdomains=known_subdomains,
            allowed_issuers=allowed_issuers,
            client=client,
        )

    async def audit_cms_kev(
        self,
        domain: str,
        *,
        client: Optional[httpx.AsyncClient] = None,
        catalog: Any = None,
    ) -> List[Finding]:
        """Run passive WordPress/CMS exposure checks and CISA KEV advisory correlation."""
        auditor = CmsKevAuditor(timeout=min(self.timeout, 5.0), catalog=catalog)
        return await auditor.audit_domain(domain, client=client)

    async def scan_domain(
        self,
        domain: str,
        subdomains: Optional[List[str]] = None,
        agency_branding: Optional[AgencyBranding] = None,
        use_crtsh: bool = True,
        include_tls_ct: bool = False,
        include_cms_kev: bool = False,
    ) -> DomainAuditResult:
        branding = agency_branding or AgencyBranding()
        result = DomainAuditResult(domain=domain, agency_branding=branding)

        # Pre-flight SSRF Validation
        if not await async_is_safe_host(domain):
            result.findings.append(
                Finding(
                    title="Target Disallowed (SSRF / Internal IP)",
                    severity=Severity.HIGH,
                    category="Input Validation",
                    description=f"Scanning internal, loopback, or cloud metadata target '{domain}' is blocked by Orbit Security SSRF guards.",
                    remediation="Provide a public fully-qualified domain name (FQDN).",
                    target=domain,
                    evidence=f"Target resolves to private or metadata space: {domain}",
                )
            )
            result.calculate_grade_and_score()
            return result

        subs_to_check = set(subdomains or [])

        # Hardened discovery: Certificate Transparency logs with pooled client
        async with self.create_http_client() as shared_client:
            # Reserved (RFC 2606) / parked domains: record a single INFO finding and
            # skip all active checks (mail, exposures, headers, SSL, takeover) so they
            # are never penalized as false positives. The passive OSINT catalog lookup
            # (local file, no network to target) still runs; it adds no findings and
            # cannot affect the score.
            is_parked = await is_parked_or_reserved_domain(domain, client=shared_client)
            if is_parked:
                result.findings.append(
                    Finding(
                        title="Reserved / Parked Domain (No Active Audit)",
                        severity=Severity.INFO,
                        category="Input Validation",
                        description=(
                            f"Domain {domain} is a reserved (RFC 2606) or parked domain. "
                            "No active security audit was performed against it."
                        ),
                        remediation="No remediation required; not an active production target.",
                        target=domain,
                        evidence=f"Domain {domain} matched the reserved/parked domain list.",
                    )
                )

            if not is_parked:
                if use_crtsh:
                    ct_subs = await self.fetch_subdomains_from_crtsh(domain, client=shared_client)
                    for s in ct_subs:
                        subs_to_check.add(s)

                # Baseline common candidates
                default_candidates = [
                    f"staging.{domain}",
                    f"dev.{domain}",
                    f"test.{domain}",
                    f"promo.{domain}",
                    f"blog.{domain}",
                    f"app.{domain}",
                    f"shop.{domain}",
                    f"vpn.{domain}",
                    f"mail.{domain}",
                ]
                for s in default_candidates:
                    subs_to_check.add(s)

                result.subdomains_scanned = sorted(list(subs_to_check))

                # Run mail audits (SPF, DMARC, BIMI, MTA-STS, TLS-RPT)
                dmarc_finding = await self.audit_dmarc(domain)
                if dmarc_finding:
                    result.findings.append(dmarc_finding)

                spf_finding = await self.audit_spf(domain)
                if spf_finding:
                    result.findings.append(spf_finding)

                bimi_finding = await self.audit_bimi(domain)
                if bimi_finding:
                    result.findings.append(bimi_finding)

                mta_sts_finding = await self.audit_mta_sts(domain)
                if mta_sts_finding:
                    result.findings.append(mta_sts_finding)

                tls_rpt_finding = await self.audit_tls_rpt(domain)
                if tls_rpt_finding:
                    result.findings.append(tls_rpt_finding)

                # Audit CAA policy (RFC 8659)
                caa_finding = await self.audit_caa(domain)
                if caa_finding:
                    result.findings.append(caa_finding)

                # Run exposure and header audits on apex domain
                base_url = f"https://{domain}"
                exposure_findings = await self.audit_exposures(base_url, client=shared_client)
                result.findings.extend(exposure_findings)

                header_findings = await self.audit_security_headers(base_url, client=shared_client)
                result.findings.extend(header_findings)

                # Audit RFC 9116 security.txt disclosure
                security_txt_finding = await self.audit_security_txt(base_url, client=shared_client)
                if security_txt_finding:
                    result.findings.append(security_txt_finding)

                # Audit public JavaScript bundles for exposed secrets
                secret_findings = await self.audit_public_secrets(base_url, client=shared_client)
                result.findings.extend(secret_findings)

                # Audit third-party script supply chain & mixed content
                script_findings = await self.audit_third_party_scripts(base_url, client=shared_client)
                result.findings.extend(script_findings)

                # Audit Google & Yahoo bulk sender compliance (avoid double-penalizing _dmarc when audit_dmarc already flagged it)
                bulk_finding = await self.audit_bulk_sender_compliance(domain)
                if bulk_finding and not dmarc_finding:
                    result.findings.append(bulk_finding)

                # Run SSL check on apex in worker thread to prevent event loop blocking
                ssl_finding = await asyncio.to_thread(self.audit_ssl, domain)
                if ssl_finding:
                    result.findings.append(ssl_finding)

                # Run subdomain takeover checks concurrently with bounded semaphore (tuned for 8 logical threads)
                sem = asyncio.Semaphore(8)

                async def bounded_takeover(sub: str):
                    async with sem:
                        return await self.check_subdomain_takeover(sub, client=shared_client)

                takeover_tasks = [bounded_takeover(sub) for sub in result.subdomains_scanned]
                takeover_results = await asyncio.gather(*takeover_tasks, return_exceptions=True)
                for res in takeover_results:
                    if isinstance(res, Finding):
                        result.findings.append(res)

                # Opt-in Stack 5 passive TLS expiry/chain + Certificate Transparency delta monitor
                if include_tls_ct:
                    tls_findings = await asyncio.to_thread(self.audit_tls, domain)
                    result.findings.extend(tls_findings)
                    ct_findings = await self.audit_ct_delta(
                        domain,
                        known_subdomains=result.subdomains_scanned,
                        client=shared_client,
                    )
                    result.findings.extend(ct_findings)

                # Opt-in Stack 5 passive WordPress/CMS exposure + CISA KEV risk mapper
                if include_cms_kev:
                    cms_findings = await self.audit_cms_kev(domain, client=shared_client)
                    result.findings.extend(cms_findings)

            # Passive OSINT intelligence from the public-apis catalog (local file, no network to target)
            try:
                from orbit_security.recon_harvester import PublicAPIsIntelHarvester

                osint_harvester = PublicAPIsIntelHarvester()
                result.osint_intel = osint_harvester.harvest_public_api_intel(domain)
                if result.osint_intel.get("error"):
                    logger.debug("OSINT intel harvest incomplete for %s: %s", domain, result.osint_intel["error"])
            except Exception as e:  # pragma: no cover - catalog import/read failure
                logger.debug("OSINT intel harvest skipped for %s: %s", domain, e)
                result.osint_intel = {"error": str(e), "bridge_available": False}

        result.calculate_grade_and_score()
        return result


# Backward compatibility alias
AgencySentryScanner = OrbitSecurityScanner
