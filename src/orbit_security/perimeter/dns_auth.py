# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Passive DNS email-authentication and transport-policy audit mixin (DMARC/SPF/BIMI/MTA-STS/TLS-RPT/CAA)."""

from __future__ import annotations

import asyncio
import logging
import re
from typing import Optional

import dns.exception

from orbit_security.dns_cache import get_orbit_async_resolver
from orbit_security.models import Finding, Severity
from orbit_security.perimeter._hooks import resolve_scanner_attr
from orbit_security.perimeter.safety import async_is_safe_host, is_static_hosting_domain

logger = logging.getLogger("orbit_security.scanner")


async def _async_is_safe_host(hostname: str) -> bool:
    fn = resolve_scanner_attr("async_is_safe_host", async_is_safe_host)
    return await fn(hostname)


def _get_orbit_async_resolver(*args, **kwargs):
    fn = resolve_scanner_attr("get_orbit_async_resolver", get_orbit_async_resolver)
    return fn(*args, **kwargs)


class DnsAuthAuditMixin:
    """DNS-based email authentication, CAA, and bulk-sender compliance checks."""

    async def audit_dmarc(self, domain: str) -> Optional[Finding]:
        target = f"_dmarc.{domain}"
        try:
            answers = await self.resolver.resolve(target, "TXT")
            records = []
            for rdata in answers:
                # RFC 1035 / RFC 7208: Concatenate multi-chunk TXT records
                full_txt = b"".join(rdata.strings).decode("utf-8", errors="ignore")
                records.append(full_txt)

            dmarc_record = next((r for r in records if r.startswith("v=DMARC1")), None)

            if not dmarc_record:
                labels = domain.split(".")
                is_sub = len(labels) > 2
                org_domain = ".".join(labels[-2:]) if is_sub else domain
                if is_sub:
                    try:
                        org_answers = await self.resolver.resolve(f"_dmarc.{org_domain}", "TXT")
                        org_records = [b"".join(rd.strings).decode("utf-8", errors="ignore") for rd in org_answers]
                        org_dmarc = next((r for r in org_records if r.startswith("v=DMARC1")), None)
                        if org_dmarc:
                            sp_m = re.search(r"(?:^|[;\s])sp\s*=\s*([a-zA-Z]+)", org_dmarc, re.IGNORECASE)
                            p_m = re.search(r"(?:^|[;\s])p\s*=\s*([a-zA-Z]+)", org_dmarc, re.IGNORECASE)
                            effective_policy = (sp_m.group(1) if sp_m else (p_m.group(1) if p_m else "")).lower()
                            if effective_policy in ("reject", "quarantine"):
                                return None
                    except Exception:
                        pass

                if is_static_hosting_domain(domain):
                    return None

                return Finding(
                    title="Missing DMARC Email Protection",
                    severity=Severity.HIGH,
                    category="Email Authentication",
                    description=f"Domain {domain} lacks a valid DMARC record. Attackers can forge emails from this domain to execute phishing attacks.",
                    remediation=f"Add a TXT record for `_dmarc.{domain}` with at least `v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}`.",
                    target=target,
                    evidence="No v=DMARC1 TXT record found.",
                )

            if re.search(r"(?:^|[;\s])p\s*=\s*none\b", dmarc_record, re.IGNORECASE):
                return Finding(
                    title="DMARC Policy in Inactive Monitoring Mode (p=none)",
                    severity=Severity.MEDIUM,
                    category="Email Authentication",
                    description="The DMARC policy is set to `p=none`. Spoofed emails from attackers are still delivered to recipient inboxes without rejection or quarantine.",
                    remediation="Upgrade policy from `p=none` to `p=quarantine` or `p=reject` after reviewing authentication reports.",
                    target=target,
                    evidence=dmarc_record,
                )
            return None
        except (dns.exception.Timeout, asyncio.TimeoutError) as e:
            if is_static_hosting_domain(domain):
                return None
            return Finding(
                title="DNS Resolution Timeout (_dmarc)",
                severity=Severity.LOW,
                category="Email Authentication",
                description=f"DNS query for `_dmarc.{domain}` timed out after {self.timeout}s. Network latency or upstream resolver rate limits prevented verification. Re-scan to verify.",
                remediation="Check authoritative nameserver latency and re-run scan.",
                target=target,
                evidence=f"DNS Timeout: {e}",
            )
        except Exception as e:
            if is_static_hosting_domain(domain):
                return None
            return Finding(
                title="Missing DMARC Email Protection",
                severity=Severity.HIGH,
                category="Email Authentication",
                description=f"No DMARC record found for {domain}. Fraudsters can impersonate your brand in executive or billing phishing schemes.",
                remediation=f"Add a DNS TXT record for `_dmarc.{domain}` with policy `p=quarantine` or `p=reject`.",
                target=target,
                evidence=str(e),
            )

    async def audit_spf(self, domain: str) -> Optional[Finding]:
        try:
            answers = await self.resolver.resolve(domain, "TXT")
            records = []
            for rdata in answers:
                # RFC 1035 / RFC 7208: Concatenate multi-chunk TXT records
                full_txt = b"".join(rdata.strings).decode("utf-8", errors="ignore")
                records.append(full_txt)

            spf_record = next((r for r in records if r.startswith("v=spf1")), None)

            if not spf_record:
                labels = domain.split(".")
                is_sub = len(labels) > 2
                org_domain = ".".join(labels[-2:]) if is_sub else domain
                if is_sub:
                    try:
                        org_answers = await self.resolver.resolve(org_domain, "TXT")
                        org_records = [b"".join(rd.strings).decode("utf-8", errors="ignore") for rd in org_answers]
                        org_spf = next((r for r in org_records if r.startswith("v=spf1")), None)
                        if org_spf and ("-all" in org_spf or "~all" in org_spf):
                            return None
                    except Exception:
                        pass

                if is_static_hosting_domain(domain):
                    return None

                return Finding(
                    title="Missing SPF Record",
                    severity=Severity.HIGH,
                    category="Email Authentication",
                    description=f"Domain {domain} does not have an SPF (Sender Policy Framework) record published.",
                    remediation="Define an authorized list of mail servers using a TXT record `v=spf1 ... -all`.",
                    target=domain,
                    evidence="No v=spf1 TXT record located.",
                )

            if "+all" in spf_record:
                return Finding(
                    title="Dangerously Permissive SPF (+all)",
                    severity=Severity.CRITICAL,
                    category="Email Authentication",
                    description="SPF record explicitly authorizes all IP addresses on the internet to send mail on behalf of this domain.",
                    remediation="Replace `+all` with `~all` or `-all`.",
                    target=domain,
                    evidence=spf_record,
                )
            return None
        except (dns.exception.Timeout, asyncio.TimeoutError) as e:
            if is_static_hosting_domain(domain):
                return None
            return Finding(
                title="DNS Resolution Timeout (SPF)",
                severity=Severity.LOW,
                category="Email Authentication",
                description=f"DNS query for `{domain}` SPF records timed out after {self.timeout}s.",
                remediation="Check authoritative nameserver latency and re-run scan.",
                target=domain,
                evidence=f"DNS Timeout: {e}",
            )
        except Exception as e:
            if is_static_hosting_domain(domain):
                return None
            return Finding(
                title="Missing SPF Record",
                severity=Severity.HIGH,
                category="Email Authentication",
                description=f"Unable to resolve SPF record for {domain}.",
                remediation=f"Publish a TXT record starting with `v=spf1` on {domain}.",
                target=domain,
                evidence=str(e),
            )

    async def audit_bimi(self, domain: str) -> Optional[Finding]:
        """Audits BIMI (Brand Indicators for Message Identification - RFC 8617)."""
        if is_static_hosting_domain(domain):
            return None
        target = f"default._bimi.{domain}"
        try:
            answers = await self.resolver.resolve(target, "TXT")
            records = []
            for rdata in answers:
                full_txt = b"".join(rdata.strings).decode("utf-8", errors="ignore")
                records.append(full_txt)

            bimi_record = next((r for r in records if r.strip().startswith("v=BIMI1")), None)
            if not bimi_record:
                return Finding(
                    title="Missing BIMI Brand Indicator (RFC 8617)",
                    severity=Severity.INFO,
                    category="Email Authentication",
                    description=(
                        f"Domain {domain} does not have a BIMI record configured at `{target}`. "
                        "BIMI displays verified agency/client logos next to emails in Gmail and Apple Mail, "
                        "improving recipient open rates and preventing brand impersonation."
                    ),
                    remediation=f"Publish a TXT record for `{target}` with `v=BIMI1; l=https://{domain}/logo.svg;` once DMARC is enforced.",
                    target=target,
                    evidence="No v=BIMI1 record found.",
                )
            return None
        except (dns.exception.Timeout, asyncio.TimeoutError):
            return None
        except Exception:
            return Finding(
                title="Missing BIMI Brand Indicator (RFC 8617)",
                severity=Severity.INFO,
                category="Email Authentication",
                description=(
                    f"No BIMI record discovered at `{target}`. Implementing BIMI authenticates brand logos "
                    "in supporting inboxes (Gmail, Apple Mail, Yahoo) and prevents visual brand spoofing."
                ),
                remediation=f"Configure a DNS TXT record at `{target}` with `v=BIMI1; l=https://{domain}/logo.svg;`.",
                target=target,
                evidence="No BIMI TXT record located.",
            )

    async def audit_mta_sts(self, domain: str) -> Optional[Finding]:
        """Audits MTA-STS (SMTP Mail Transfer Agent Strict Transport Security - RFC 8461)."""
        if is_static_hosting_domain(domain):
            return None
        target = f"_mta-sts.{domain}"
        try:
            answers = await self.resolver.resolve(target, "TXT")
            records = []
            for rdata in answers:
                full_txt = b"".join(rdata.strings).decode("utf-8", errors="ignore")
                records.append(full_txt)

            sts_record = next((r for r in records if r.strip().startswith("v=STSv1")), None)
            if not sts_record:
                return Finding(
                    title="Missing MTA-STS Transport Security (RFC 8461)",
                    severity=Severity.INFO,
                    category="Email Authentication",
                    description=(
                        f"Domain {domain} lacks an MTA-STS policy at `{target}`. Mail transfer agents can be manipulated "
                        "via downgrade attacks (e.g. STRIPTLS) to deliver mail in unencrypted plaintext."
                    ),
                    remediation=(
                        f"Publish a DNS TXT record at `{target}` with `v=STSv1; id=20260101;` and host your policy file at "
                        f"`https://mta-sts.{domain}/.well-known/mta-sts.txt`."
                    ),
                    target=target,
                    evidence="No v=STSv1 record found.",
                )
            return None
        except (dns.exception.Timeout, asyncio.TimeoutError):
            return None
        except Exception:
            return Finding(
                title="Missing MTA-STS Transport Security (RFC 8461)",
                severity=Severity.INFO,
                category="Email Authentication",
                description=(
                    f"Domain {domain} has no MTA-STS DNS record. Inbound emails remain vulnerable "
                    "to SMTP TLS downgrade attacks and eavesdropping."
                ),
                remediation=f"Publish `_mta-sts.{domain}` TXT record and establish mta-sts.txt policy endpoint.",
                target=target,
                evidence="No MTA-STS record located.",
            )

    async def audit_tls_rpt(self, domain: str) -> Optional[Finding]:
        """Audits TLS-RPT (SMTP TLS Reporting - RFC 8460)."""
        if is_static_hosting_domain(domain):
            return None
        target = f"_smtp._tls.{domain}"
        try:
            answers = await self.resolver.resolve(target, "TXT")
            records = []
            for rdata in answers:
                full_txt = b"".join(rdata.strings).decode("utf-8", errors="ignore")
                records.append(full_txt)

            tls_record = next((r for r in records if r.strip().startswith("v=TLSRPTv1")), None)
            if not tls_record:
                return Finding(
                    title="Missing SMTP TLS Reporting (TLS-RPT RFC 8460)",
                    severity=Severity.INFO,
                    category="Email Authentication",
                    description=(
                        f"Domain {domain} has no TLS-RPT policy at `{target}`. Sending mail servers cannot deliver automated "
                        "diagnostic reports when TLS handshakes fail."
                    ),
                    remediation=f"Publish a TXT record for `{target}` with `v=TLSRPTv1; rua=mailto:tls-reports@{domain}`.",
                    target=target,
                    evidence="No v=TLSRPTv1 record found.",
                )
            return None
        except (dns.exception.Timeout, asyncio.TimeoutError):
            return None
        except Exception:
            return Finding(
                title="Missing SMTP TLS Reporting (TLS-RPT RFC 8460)",
                severity=Severity.INFO,
                category="Email Authentication",
                description=f"No TLS-RPT record found for {domain}. Diagnostic telemetry on MTA transport security is unavailable.",
                remediation=f"Publish `_smtp._tls.{domain}` TXT record with `v=TLSRPTv1; rua=mailto:...`.",
                target=target,
                evidence="No TLS-RPT record located.",
            )

    async def audit_caa(self, domain: str) -> Optional[Finding]:
        """Audits DNS CAA (Certification Authority Authorization - RFC 8659 / RFC 6844)."""
        target = domain
        try:
            answers = await self.resolver.resolve(domain, "CAA")
            records = [str(rdata).strip() for rdata in answers]
            if not records:
                return Finding(
                    title="Missing DNS CAA Policy (RFC 8659)",
                    severity=Severity.INFO,
                    category="Transport Security",
                    description=(
                        f"Domain {domain} does not publish a Certification Authority Authorization (CAA) record. "
                        "Any globally recognized Certificate Authority is permitted to issue SSL/TLS certificates "
                        "for this domain, increasing exposure to rogue or compromised CAs."
                    ),
                    remediation=(
                        f"Publish a DNS CAA record for `{domain}` specifying authorized CAs "
                        f"(e.g. `0 issue \"letsencrypt.org\"`, `0 issuewild \";\"`, `0 iodef \"mailto:security@{domain}\"`)."
                    ),
                    target=target,
                    evidence="No CAA resource records found.",
                )
            return None
        except (dns.exception.Timeout, asyncio.TimeoutError):
            return None
        except Exception:
            return Finding(
                title="Missing DNS CAA Policy (RFC 8659)",
                severity=Severity.INFO,
                category="Transport Security",
                description=(
                    f"Domain {domain} has no DNS CAA policy configured. "
                    "Any globally trusted CA can issue certificates for this domain without restriction."
                ),
                remediation=f"Publish a DNS CAA record for `{domain}` restricting issuance to approved Certificate Authorities.",
                target=target,
                evidence="No CAA records found in DNS zone.",
            )


    async def audit_bulk_sender_compliance(self, domain: str) -> Optional[Finding]:
        """Audits apex domain against Google & Yahoo 2024+ mandatory bulk sender guidelines
        (DMARC quarantine/reject enforcement and valid SPF)."""
        if is_static_hosting_domain(domain):
            return None
        if not await _async_is_safe_host(domain):
            return None

        resolver = _get_orbit_async_resolver()
        dmarc_record = ""
        try:
            answers = await resolver.resolve(f"_dmarc.{domain}", "TXT")
            for rdata in answers:
                txt = "".join(b.decode("utf-8", errors="ignore") for b in rdata.strings)
                if txt.startswith("v=DMARC1"):
                    dmarc_record = txt
                    break
        except Exception:
            pass

        if not dmarc_record:
            return Finding(
                title="Google & Yahoo 2024 Bulk Sender Non-Compliance (Missing DMARC)",
                severity=Severity.MEDIUM,
                category="Email Authentication",
                description=(
                    f"Domain {domain} lacks a published DMARC policy (_dmarc.{domain}). "
                    "Google and Yahoo Mail enforce mandatory DMARC records for bulk senders as of 2024; "
                    "marketing and transactional emails sent from this domain risk aggressive junk filtering or rejection."
                ),
                remediation=(
                    f"Publish a DMARC TXT record at _dmarc.{domain} starting with `v=DMARC1; p=none; rua=mailto:dmarc-reports@{domain}` "
                    "and gradually escalate to `p=quarantine` or `p=reject`."
                ),
                target=f"_dmarc.{domain}",
                evidence="No DMARC record returned via DNS resolution."
            )

        if re.search(r"(?:^|[;\s])p\s*=\s*none\b", dmarc_record, re.IGNORECASE) and not re.search(
            r"(?:^|[;\s])sp\s*=\s*reject\b", dmarc_record, re.IGNORECASE
        ):
            return Finding(
                title="Google & Yahoo 2024 Bulk Sender Risk: Unenforced DMARC Policy (p=none)",
                severity=Severity.LOW,
                category="Email Authentication",
                description=(
                    f"Domain {domain} has DMARC configured with `p=none` (monitoring only). "
                    "While compliant with the minimum 2024 Google/Yahoo entry requirements, `p=none` does not protect "
                    "against domain spoofing and phishing in mail clients."
                ),
                remediation="Review inbound DMARC failure reports and escalate policy from `p=none` to `p=quarantine` or `p=reject`.",
                target=f"_dmarc.{domain}",
                evidence=f"Active DMARC record: {dmarc_record}"
            )

        return None

