# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Passive WordPress/CMS KEV Risk Mapper & MainWP Connector Bridge (Slice 5.3).

Performs strictly read-only passive HTTP GET checks for exposed xmlrpc.php,
wp-json user enumeration, and CMS/plugin/theme fingerprint hints mapped to
CISA KEV advisories with explicit backport/advisory confidence metadata.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import httpx

logger = logging.getLogger("orbit_security.cms_kev")

from orbit_security.cisa_kev import CisaKevCatalog, KevVulnerability, _version_matches_advisory
from orbit_security.egress_guard import create_guarded_async_httpx_client
from orbit_security.models import Finding, Severity
from orbit_security.perimeter.safety import PublicHostOnlyRoE, async_is_safe_host

MAINWP_CMS_CONTRACT_VERSION = "1.0"

_BACKPORT_CONFIDENCE_REASON = (
    "Version inferred passively from public HTML, asset query string, or HTTP header hint; "
    "managed hosts and Linux distributions may backport security patches without altering reported version strings."
)

# Curated CISA KEV advisories for major CMS cores and WordPress plugins with bounded ranges.
# Merged alongside live/fixture CisaKevCatalog entries without overriding explicit catalog items.
CMS_KEV_ADVISORY_INDEX: Tuple[Dict[str, Any], ...] = (
    {
        "cveID": "CVE-2024-10924",
        "vendorProject": "Really Simple Plugins",
        "product": "Really Simple Security (really-simple-ssl)",
        "slugs": ("really-simple-ssl", "really-simple-ssl-pro"),
        "vulnerabilityName": "WordPress Really Simple Security Authentication Bypass",
        "dateAdded": "2024-11-18",
        "shortDescription": "Authentication bypass in Really Simple Security plugin before 9.1.2.",
        "requiredAction": "Upgrade Really Simple Security to 9.1.2 or later.",
        "dueDate": "2024-12-09",
        "knownRansomwareCampaignUse": "Unknown",
        "notes": "Affects 9.0.0-<9.1.2",
    },
    {
        "cveID": "CVE-2024-27956",
        "vendorProject": "ValvePress",
        "product": "WP Automatic (wp-automatic)",
        "slugs": ("wp-automatic",),
        "vulnerabilityName": "WordPress WP Automatic Unauthenticated SQL Injection",
        "dateAdded": "2024-04-29",
        "shortDescription": "Unauthenticated SQL injection in ValvePress WP Automatic plugin prior to 3.92.1.",
        "requiredAction": "Upgrade WP Automatic to 3.92.1 or later and audit admin accounts.",
        "dueDate": "2024-05-20",
        "knownRansomwareCampaignUse": "Unknown",
        "notes": "Affects <3.92.1",
    },
    {
        "cveID": "CVE-2023-32243",
        "vendorProject": "WPDeveloper",
        "product": "Essential Addons for Elementor",
        "slugs": ("essential-addons-for-elementor-lite",),
        "vulnerabilityName": "Essential Addons for Elementor Unauthenticated Privilege Escalation",
        "dateAdded": "2023-05-19",
        "shortDescription": "Unauthenticated privilege escalation in Essential Addons for Elementor 5.4.0 through 5.7.1.",
        "requiredAction": "Upgrade Essential Addons for Elementor to 5.7.2 or later.",
        "dueDate": "2023-06-09",
        "knownRansomwareCampaignUse": "Unknown",
        "notes": "Affects 5.4.0-<5.7.2",
    },
    {
        "cveID": "CVE-2023-6553",
        "vendorProject": "BackupBliss",
        "product": "Backup Migration (backup-backup)",
        "slugs": ("backup-backup",),
        "vulnerabilityName": "WordPress Backup Migration Unauthenticated Remote Code Execution",
        "dateAdded": "2023-12-19",
        "shortDescription": "PHP code injection in Backup Migration plugin versions up to 1.3.7.",
        "requiredAction": "Upgrade Backup Migration to 1.3.8 or later.",
        "dueDate": "2024-01-09",
        "knownRansomwareCampaignUse": "Unknown",
        "notes": "Affects <1.3.8",
    },
    {
        "cveID": "CVE-2023-23752",
        "vendorProject": "Joomla",
        "product": "Joomla! CMS",
        "slugs": ("joomla",),
        "vulnerabilityName": "Joomla! Improper Access Check Information Disclosure",
        "dateAdded": "2023-03-07",
        "shortDescription": "Unauthorized access to webservice endpoints in Joomla! 4.0.0 through 4.2.7.",
        "requiredAction": "Upgrade Joomla! CMS to 4.2.8 or later and rotate exposed credentials.",
        "dueDate": "2023-03-28",
        "knownRansomwareCampaignUse": "Unknown",
        "notes": "Affects 4.0.0-<4.2.8",
    },
    {
        "cveID": "CVE-2018-7600",
        "vendorProject": "Drupal",
        "product": "Drupal Core (Drupalgeddon 2)",
        "slugs": ("drupal",),
        "vulnerabilityName": "Drupal Core Remote Code Execution Vulnerability",
        "dateAdded": "2021-11-03",
        "shortDescription": "Remote code execution in Drupal 7.x prior to 7.58 and 8.x prior to 8.5.1.",
        "requiredAction": "Upgrade Drupal Core to a supported patched release immediately.",
        "dueDate": "2022-05-03",
        "knownRansomwareCampaignUse": "Known",
        "notes": "Affects 7.0.0-<7.58, 8.0.0-<8.5.1",
    },
)

_META_GENERATOR_RE = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']',
    re.IGNORECASE,
)
_META_GENERATOR_REV_RE = re.compile(
    r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+name=["\']generator["\']',
    re.IGNORECASE,
)
_WP_ASSET_RE = re.compile(
    r"/wp-content/(plugins|themes)/([a-zA-Z0-9_\-]+)/([^\"'\s<>]*)",
    re.IGNORECASE,
)
_WP_VER_QUERY_RE = re.compile(r"(?:\?|&(?:amp;)?)ver=([0-9]+(?:\.[0-9]+){1,3})", re.IGNORECASE)
_README_WP_VER_RE = re.compile(r"Version\s+([0-9]+(?:\.[0-9]+){1,3})", re.IGNORECASE)
_VERSION_EXTRACT_RE = re.compile(r"([0-9]+(?:\.[0-9]+){1,3})")


@dataclass
class CmsComponent:
    """Passively fingerprinted CMS core, plugin, or theme component."""

    name: str
    slug: str
    kind: str = "core"  # core | plugin | theme
    version: Optional[str] = None
    source: str = "html_hint"
    confidence: str = "inferred_advisory"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "slug": self.slug,
            "kind": self.kind,
            "version": self.version,
            "source": self.source,
            "confidence": self.confidence,
        }


@dataclass
class CmsKevMatch:
    """CISA KEV risk advisory mapped to a passively detected CMS component."""

    cve_id: str
    component_name: str
    component_slug: str
    detected_version: str
    vendor_project: str
    product: str
    vulnerability_name: str
    required_action: str
    due_date: str = ""
    known_ransomware_use: str = "Unknown"
    confidence: str = "inferred_advisory"
    advisory_only: bool = True
    backport_warning: bool = True
    confidence_reason: str = _BACKPORT_CONFIDENCE_REASON

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "component": self.component_slug,
            "component_name": self.component_name,
            "detected_version": self.detected_version,
            "vendor_project": self.vendor_project,
            "product": self.product,
            "vulnerability_name": self.vulnerability_name,
            "required_action": self.required_action,
            "due_date": self.due_date,
            "known_ransomware_use": self.known_ransomware_use,
            "confidence": self.confidence,
            "advisory_only": self.advisory_only,
            "backport_warning": self.backport_warning,
            "confidence_reason": self.confidence_reason,
        }


@dataclass
class CmsAuditReport:
    """Point-in-time passive WordPress/CMS surface and KEV advisory report."""

    domain: str
    cms_detected: Optional[str] = None
    cms_version: Optional[str] = None
    components: List[CmsComponent] = field(default_factory=list)
    xmlrpc_exposed: bool = False
    wp_json_users_exposed: bool = False
    enumerated_users: List[str] = field(default_factory=list)
    readme_exposed: bool = False
    kev_matches: List[CmsKevMatch] = field(default_factory=list)
    error: str = ""


def _upsert_component(
    store: Dict[str, CmsComponent],
    *,
    name: str,
    slug: str,
    kind: str,
    version: Optional[str],
    source: str,
) -> None:
    clean_slug = slug.strip().lower()
    if not clean_slug:
        return
    existing = store.get(clean_slug)
    if existing is None:
        store[clean_slug] = CmsComponent(
            name=name,
            slug=clean_slug,
            kind=kind,
            version=version,
            source=source,
            confidence="inferred_advisory",
        )
    elif version and not existing.version:
        existing.version = version
        existing.source = source


def extract_cms_fingerprints(
    html: str,
    headers: Mapping[str, str],
) -> Tuple[Optional[str], Optional[str], List[CmsComponent]]:
    """Passively extract CMS core, plugin, and theme hints from HTML and HTTP headers."""
    body = html or ""
    lower_headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    components: Dict[str, CmsComponent] = {}
    cms_name: Optional[str] = None
    cms_version: Optional[str] = None

    generators: List[Tuple[str, str]] = []
    for regex in (_META_GENERATOR_RE, _META_GENERATOR_REV_RE):
        for match in regex.finditer(body):
            generators.append((match.group(1).strip(), "meta_generator"))
    if "x-generator" in lower_headers:
        generators.append((lower_headers["x-generator"].strip(), "x_generator_header"))

    for gen_val, src in generators:
        gen_lower = gen_val.lower()
        ver_match = _VERSION_EXTRACT_RE.search(gen_val)
        ver = ver_match.group(1) if ver_match else None

        if "wordpress" in gen_lower:
            cms_name = "wordpress"
            cms_version = cms_version or ver
            _upsert_component(components, name="WordPress", slug="wordpress", kind="core", version=ver, source=src)
        elif "joomla" in gen_lower:
            cms_name = "joomla"
            cms_version = cms_version or ver
            _upsert_component(components, name="Joomla!", slug="joomla", kind="core", version=ver, source=src)
        elif "drupal" in gen_lower:
            cms_name = "drupal"
            cms_version = cms_version or ver
            _upsert_component(components, name="Drupal", slug="drupal", kind="core", version=ver, source=src)
        elif "ghost" in gen_lower:
            cms_name = "ghost"
            cms_version = cms_version or ver
            _upsert_component(components, name="Ghost", slug="ghost", kind="core", version=ver, source=src)

    # WordPress asset path hints (/wp-content/plugins/<slug>/... and /wp-content/themes/<slug>/...)
    for match in _WP_ASSET_RE.finditer(body):
        asset_kind = "plugin" if match.group(1).lower() == "plugins" else "theme"
        slug = match.group(2).strip().lower()
        rest_url = match.group(3) or ""
        ver_m = _WP_VER_QUERY_RE.search(rest_url)
        ver = ver_m.group(1) if ver_m else None
        if cms_name is None:
            cms_name = "wordpress"
            _upsert_component(
                components,
                name="WordPress",
                slug="wordpress",
                kind="core",
                version=None,
                source="wp_content_path",
            )
        _upsert_component(
            components,
            name=slug.replace("-", " ").title(),
            slug=slug,
            kind=asset_kind,
            version=ver,
            source="asset_query" if ver else "asset_path",
        )

    if cms_name is None:
        body_lower = body.lower()
        if "/wp-includes/" in body_lower or "/wp-content/" in body_lower or "wp-json" in body_lower:
            cms_name = "wordpress"
            _upsert_component(
                components,
                name="WordPress",
                slug="wordpress",
                kind="core",
                version=None,
                source="html_hint",
            )
        elif "cdn.shopify.com" in body_lower or "x-shopid" in lower_headers:
            cms_name = "shopify"
            _upsert_component(components, name="Shopify", slug="shopify", kind="core", version=None, source="html_hint")

    return cms_name, cms_version, list(components.values())


def _to_kev_vuln(raw: Mapping[str, Any]) -> KevVulnerability:
    return KevVulnerability(
        cve_id=str(raw.get("cveID", "")),
        vendor_project=str(raw.get("vendorProject", "")),
        product=str(raw.get("product", "")),
        vulnerability_name=str(raw.get("vulnerabilityName", "")),
        date_added=str(raw.get("dateAdded", "")),
        short_description=str(raw.get("shortDescription", "")),
        required_action=str(raw.get("requiredAction", "")),
        due_date=str(raw.get("dueDate", "")),
        known_ransomware_use=str(raw.get("knownRansomwareCampaignUse", "Unknown")),
        notes=str(raw.get("notes", "")),
    )


def correlate_cms_kev(
    components: Sequence[CmsComponent],
    *,
    catalog: Optional[CisaKevCatalog] = None,
) -> List[CmsKevMatch]:
    """Map versioned CMS components to CISA KEV advisories with backport confidence tags.

    Bare components without a concrete numerical version NEVER produce a KEV match.
    """
    kev_catalog = catalog or CisaKevCatalog()
    advisory_records: List[Tuple[KevVulnerability, Tuple[str, ...]]] = []
    seen_catalog_cves: set[str] = set()

    for vuln in kev_catalog.vulnerabilities.values():
        seen_catalog_cves.add(vuln.cve_id)
        tokens = tuple(
            tok
            for tok in (vuln.vendor_project.lower(), vuln.product.lower())
            if tok
        )
        advisory_records.append((vuln, tokens))

    for raw in CMS_KEV_ADVISORY_INDEX:
        cve_id = str(raw["cveID"])
        if cve_id in seen_catalog_cves:
            continue
        advisory_records.append((_to_kev_vuln(raw), tuple(s.lower() for s in raw.get("slugs", ()))))

    matches: List[CmsKevMatch] = []
    seen_pairs: set[Tuple[str, str]] = set()

    for comp in components:
        if not comp.version:
            continue
        slug_l = comp.slug.lower()
        name_l = comp.name.lower()

        for vuln, match_tokens in advisory_records:
            pair = (vuln.cve_id, slug_l)
            if pair in seen_pairs:
                continue

            haystack = f"{vuln.vendor_project} {vuln.product} {vuln.vulnerability_name}".lower()
            token_hit = (
                slug_l in match_tokens
                or (len(slug_l) >= 4 and slug_l in haystack)
                or (len(name_l) >= 5 and name_l in haystack)
            )
            if not token_hit:
                continue
            if not _version_matches_advisory(comp.version, vuln):
                continue

            seen_pairs.add(pair)
            matches.append(
                CmsKevMatch(
                    cve_id=vuln.cve_id,
                    component_name=comp.name,
                    component_slug=comp.slug,
                    detected_version=comp.version,
                    vendor_project=vuln.vendor_project,
                    product=vuln.product,
                    vulnerability_name=vuln.vulnerability_name,
                    required_action=vuln.required_action or "Upgrade affected CMS component to a patched release.",
                    due_date=vuln.due_date,
                    known_ransomware_use=vuln.known_ransomware_use,
                    confidence="inferred_advisory",
                    advisory_only=True,
                    backport_warning=True,
                    confidence_reason=_BACKPORT_CONFIDENCE_REASON,
                )
            )

    return matches


def evaluate_cms_report(report: CmsAuditReport) -> List[Finding]:
    """Convert a CmsAuditReport into prioritized Orbit Security Findings."""
    findings: List[Finding] = []
    domain = report.domain

    if report.error:
        err_l = report.error.lower()
        if "ssrf" in err_l or "disallowed" in err_l:
            return [
                Finding(
                    title="Target Disallowed (SSRF / Internal Target)",
                    severity=Severity.HIGH,
                    category="CMS Security",
                    description=f"Passive CMS audit blocked for internal, loopback, or metadata target '{domain}'.",
                    remediation="Provide a public Internet FQDN for passive CMS auditing.",
                    target=domain,
                    evidence=report.error,
                )
            ]

    if report.xmlrpc_exposed:
        findings.append(
            Finding(
                title="WordPress xmlrpc.php Endpoint Exposed",
                severity=Severity.MEDIUM,
                category="CMS Security",
                description=(
                    f"Passive GET probe confirmed https://{domain}/xmlrpc.php is enabled and accepts POST requests. "
                    "Exposed XML-RPC endpoints are commonly abused for credential brute-force amplification and DDoS pingbacks."
                ),
                remediation="Disable XML-RPC via web server/WAF rules or remove unused XML-RPC handlers if Jetpack/mobile XML-RPC is not required.",
                target=f"https://{domain}/xmlrpc.php",
                evidence="confidence=observed_surface; xmlrpc.php returned active POST-only XML-RPC banner",
            )
        )

    if report.wp_json_users_exposed:
        sample = ", ".join(report.enumerated_users[:5])
        findings.append(
            Finding(
                title="WordPress REST API User Enumeration Exposed (wp-json)",
                severity=Severity.MEDIUM,
                category="CMS Security",
                description=(
                    f"Passive GET probe to https://{domain}/wp-json/wp/v2/users disclosed "
                    f"{len(report.enumerated_users)} public account slug(s), aiding targeted credential stuffing."
                ),
                remediation="Restrict /wp-json/wp/v2/users to authenticated sessions or filter author REST endpoints at the WAF/theme layer.",
                target=f"https://{domain}/wp-json/wp/v2/users",
                evidence=f"confidence=observed_surface; sample_slugs=[{sample}]",
            )
        )

    if report.readme_exposed and report.cms_version:
        findings.append(
            Finding(
                title="WordPress readme.html Discloses Core Version",
                severity=Severity.LOW,
                category="CMS Security",
                description=f"Publicly accessible https://{domain}/readme.html advertises WordPress version {report.cms_version}.",
                remediation="Block public access to readme.html at the web server or CDN edge.",
                target=f"https://{domain}/readme.html",
                evidence=f"confidence=observed_surface; Version {report.cms_version}",
            )
        )

    for match in report.kev_matches:
        sev = Severity.CRITICAL if match.known_ransomware_use.lower() == "known" else Severity.HIGH
        findings.append(
            Finding(
                title=f"CISA KEV CMS Risk Advisory: {match.cve_id} ({match.component_slug} {match.detected_version}) [Advisory]",
                severity=sev,
                category="CMS KEV Advisory",
                description=(
                    f"Passively inferred component '{match.component_slug}' version {match.detected_version} falls within "
                    f"the vulnerable range for CISA KEV {match.cve_id} ({match.vulnerability_name}). "
                    f"Advisory note: {match.confidence_reason}"
                ),
                remediation=(
                    f"{match.required_action} Confirm the installed package version directly in WordPress/MainWP "
                    "to account for any host-managed backported security patches."
                ),
                target=domain,
                evidence=(
                    f"cve={match.cve_id}; component={match.component_slug}; version={match.detected_version}; "
                    f"confidence={match.confidence}; advisory_only={match.advisory_only}; backport_warning={match.backport_warning}"
                ),
            )
        )

    return findings


def to_mainwp_widget_payload(report: CmsAuditReport) -> Dict[str, Any]:
    """Serialize CmsAuditReport into the MainWP connector widget JSON contract."""
    findings = evaluate_cms_report(report)
    sev_rank = {
        Severity.CRITICAL: 4,
        Severity.HIGH: 3,
        Severity.MEDIUM: 2,
        Severity.LOW: 1,
        Severity.INFO: 0,
    }
    highest = "PASS"
    if findings:
        highest = max(findings, key=lambda f: sev_rank.get(f.severity, 0)).severity.value

    return {
        "contract_version": MAINWP_CMS_CONTRACT_VERSION,
        "domain": report.domain,
        "cms_detected": report.cms_detected or "unknown",
        "cms_version": report.cms_version,
        "xmlrpc_exposed": report.xmlrpc_exposed,
        "wp_json_users_exposed": report.wp_json_users_exposed,
        "enumerated_user_count": len(report.enumerated_users),
        "readme_exposed": report.readme_exposed,
        "plugins_detected": [
            {"slug": c.slug, "version": c.version, "source": c.source, "confidence": c.confidence}
            for c in report.components
            if c.kind == "plugin"
        ],
        "themes_detected": [
            {"slug": c.slug, "version": c.version, "source": c.source, "confidence": c.confidence}
            for c in report.components
            if c.kind == "theme"
        ],
        "kev_advisories": [m.to_dict() for m in report.kev_matches],
        "finding_count": len(findings),
        "highest_severity": highest,
    }


class CmsKevAuditor:
    """Strictly passive WordPress/CMS exposure and CISA KEV advisory auditor."""

    def __init__(
        self,
        timeout: float = 5.0,
        catalog: Optional[CisaKevCatalog] = None,
    ):
        self.timeout = max(0.5, min(float(timeout), 15.0))
        self.catalog = catalog

    async def inspect_domain(
        self,
        domain: str,
        *,
        client: Optional[httpx.AsyncClient] = None,
    ) -> CmsAuditReport:
        clean_domain = (domain or "").strip().lower().rstrip(".")
        if not await async_is_safe_host(clean_domain):
            return CmsAuditReport(
                domain=clean_domain or str(domain),
                error=f"SSRF disallowed: '{domain}' resolves to private, loopback, or metadata space.",
            )

        base_url = f"https://{clean_domain}"
        should_close = False
        if client is None:
            client = create_guarded_async_httpx_client(
                roe_engine=PublicHostOnlyRoE(),
                timeout=self.timeout,
            )
            should_close = True

        report = CmsAuditReport(domain=clean_domain)
        try:
            # 1. Passive homepage GET for CMS/plugin/theme hints
            try:
                home_resp = await client.get(f"{base_url}/", follow_redirects=True)
                cms_name, cms_ver, comps = extract_cms_fingerprints(
                    getattr(home_resp, "text", "") or "",
                    dict(getattr(home_resp, "headers", {}) or {}),
                )
                report.cms_detected = cms_name
                report.cms_version = cms_ver
                report.components = comps
            except Exception as exc:
                logger.warning("CMS/KEV passive homepage probe failed for %s: %s", clean_domain, exc)
                report.error = f"Homepage probe failed: {exc}"
                return report

            # 2. Passive WordPress checks (only run read-only GETs; skip if non-WP CMS clearly identified)
            if report.cms_detected in (None, "wordpress"):
                try:
                    xml_resp = await client.get(f"{base_url}/xmlrpc.php", follow_redirects=False)
                    xml_body = (getattr(xml_resp, "text", "") or "").lower()
                    if (
                        xml_resp.status_code in (200, 405)
                        and ("xml-rpc server accepts post requests only" in xml_body or "xmlrpc" in xml_body)
                    ):
                        report.xmlrpc_exposed = True
                        if report.cms_detected is None:
                            report.cms_detected = "wordpress"
                except Exception:
                    pass

                try:
                    users_resp = await client.get(
                        f"{base_url}/wp-json/wp/v2/users",
                        params={"per_page": 5},
                        follow_redirects=False,
                    )
                    if users_resp.status_code == 200:
                        data = users_resp.json()
                        if isinstance(data, list) and data:
                            slugs = [
                                str(u.get("slug") or u.get("name") or "").strip()
                                for u in data
                                if isinstance(u, Mapping) and (u.get("slug") or u.get("name"))
                            ]
                            if slugs:
                                report.wp_json_users_exposed = True
                                report.enumerated_users = slugs[:5]
                                if report.cms_detected is None:
                                    report.cms_detected = "wordpress"
                except Exception:
                    pass

                if report.cms_detected == "wordpress":
                    try:
                        readme_resp = await client.get(f"{base_url}/readme.html", follow_redirects=False)
                        if readme_resp.status_code == 200:
                            rm_body = getattr(readme_resp, "text", "") or ""
                            if "wordpress" in rm_body.lower():
                                report.readme_exposed = True
                                m = _README_WP_VER_RE.search(rm_body)
                                if m and not report.cms_version:
                                    report.cms_version = m.group(1)
                                    report.components.append(
                                        CmsComponent(
                                            name="WordPress",
                                            slug="wordpress",
                                            kind="core",
                                            version=m.group(1),
                                            source="readme_html",
                                        )
                                    )
                    except Exception:
                        pass

            report.kev_matches = correlate_cms_kev(report.components, catalog=self.catalog)
            return report
        finally:
            if should_close:
                await client.aclose()

    async def audit_domain(
        self,
        domain: str,
        *,
        client: Optional[httpx.AsyncClient] = None,
    ) -> List[Finding]:
        report = await self.inspect_domain(domain, client=client)
        return evaluate_cms_report(report)
