"""Offline TDD tests for Slice 5.3 Passive WordPress/CMS KEV Risk Mapper & MainWP Bridge."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any, Dict, List

import httpx
import pytest

from orbit_security.cisa_kev import CisaKevCatalog
from orbit_security.models import AgencyBranding, DomainAuditResult, Severity
from orbit_security.perimeter.cms_kev import (
    MAINWP_CMS_CONTRACT_VERSION,
    CmsAuditReport,
    CmsComponent,
    CmsKevAuditor,
    correlate_cms_kev,
    evaluate_cms_report,
    extract_cms_fingerprints,
    to_mainwp_widget_payload,
)
from orbit_security.reporter import ReportGenerator, _summarize_security_pillars
from orbit_security.scanner import OrbitSecurityScanner


def _mock_client(routes: Dict[str, tuple[int, Any, Dict[str, str]]]) -> httpx.AsyncClient:
    def _handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path or "/"
        entry = routes.get(path)
        if entry is None:
            return httpx.Response(404, text="Not Found", request=request)
        status, body, headers = entry
        if isinstance(body, (dict, list)):
            return httpx.Response(status, json=body, headers=headers, request=request)
        return httpx.Response(status, text=str(body), headers=headers, request=request)

    return httpx.AsyncClient(transport=httpx.MockTransport(_handler))


def test_extract_cms_fingerprints_detects_wordpress_plugins_themes_and_generators():
    html = """
    <html>
      <head>
        <meta name="generator" content="WordPress 6.4.2" />
        <link rel="stylesheet" href="https://clientwp.com/wp-content/plugins/really-simple-ssl/assets/style.css?ver=9.0.1" />
        <script src="/wp-content/plugins/essential-addons-for-elementor-lite/assets/front.js?ver=5.7.1"></script>
        <link rel="stylesheet" href="/wp-content/themes/astra/style.css?ver=4.6.0" />
        <script src="/wp-content/plugins/unversioned-plugin/app.js"></script>
      </head>
      <body>Welcome</body>
    </html>
    """
    headers = {"X-Powered-By": "PHP/8.2.15", "Server": "nginx"}
    cms_name, cms_ver, components = extract_cms_fingerprints(html, headers)

    assert cms_name == "wordpress"
    assert cms_ver == "6.4.2"
    by_slug = {c.slug: c for c in components}
    assert "wordpress" in by_slug and by_slug["wordpress"].version == "6.4.2"
    assert "really-simple-ssl" in by_slug and by_slug["really-simple-ssl"].version == "9.0.1"
    assert "essential-addons-for-elementor-lite" in by_slug
    assert by_slug["essential-addons-for-elementor-lite"].version == "5.7.1"
    assert "astra" in by_slug and by_slug["astra"].kind == "theme"
    assert "unversioned-plugin" in by_slug and by_slug["unversioned-plugin"].version is None


def test_correlate_cms_kev_tags_advisory_confidence_and_ignores_unversioned_components():
    catalog = CisaKevCatalog(offline_fixture={"vulnerabilities": []})
    components = [
        CmsComponent(
            name="Really Simple Security",
            slug="really-simple-ssl",
            kind="plugin",
            version="9.0.1",
            source="asset_query",
        ),
        CmsComponent(
            name="Essential Addons for Elementor",
            slug="essential-addons-for-elementor-lite",
            kind="plugin",
            version="5.8.0",  # Patched (>= 5.7.2) -> must NOT match
            source="asset_query",
        ),
        CmsComponent(
            name="Backup Migration",
            slug="backup-backup",
            kind="plugin",
            version=None,  # Bare unversioned -> must NEVER trigger false positive
            source="asset_path",
        ),
    ]

    matches = correlate_cms_kev(components, catalog=catalog)
    assert len(matches) == 1
    m = matches[0]
    assert m.cve_id == "CVE-2024-10924"
    assert m.component_slug == "really-simple-ssl"
    assert m.confidence == "inferred_advisory"
    assert m.advisory_only is True
    assert m.backport_warning is True
    assert "backport" in m.confidence_reason.lower()


def test_correlate_cms_kev_matches_joomla_and_drupal_from_headers_and_catalog():
    html = '<meta name="generator" content="Joomla! 4.2.7 - Open Source Content Management">'
    cms_name, cms_ver, comps = extract_cms_fingerprints(html, {})
    assert cms_name == "joomla"
    assert cms_ver == "4.2.7"

    matches = correlate_cms_kev(comps, catalog=CisaKevCatalog(offline_fixture={"vulnerabilities": []}))
    assert any(m.cve_id == "CVE-2023-23752" for m in matches)
    for m in matches:
        assert m.confidence == "inferred_advisory"
        assert m.backport_warning is True


def test_passive_cms_audit_detects_xmlrpc_wp_json_users_kev_and_mainwp_contract(monkeypatch, tmp_path: Path):
    monkeypatch.setattr("orbit_security.perimeter.cms_kev.async_is_safe_host", _always_safe)

    homepage = """
    <html><head>
      <meta name="generator" content="WordPress 6.4.2" />
      <link rel="stylesheet" href="/wp-content/plugins/really-simple-ssl/style.css?ver=9.0.1" />
    </head><body>Agency Site</body></html>
    """
    routes = {
        "/": (200, homepage, {"Content-Type": "text/html"}),
        "/xmlrpc.php": (405, "XML-RPC server accepts POST requests only.", {"Content-Type": "text/plain"}),
        "/wp-json/wp/v2/users": (
            200,
            [{"id": 1, "name": "Site Admin", "slug": "admin"}, {"id": 2, "name": "Editor", "slug": "editor"}],
            {"Content-Type": "application/json"},
        ),
        "/readme.html": (200, "<h1>WordPress</h1><br /> Version 6.4.2", {"Content-Type": "text/html"}),
    }

    auditor = CmsKevAuditor(
        timeout=3.0,
        catalog=CisaKevCatalog(offline_fixture={"vulnerabilities": []}),
    )

    async def _run():
        async with _mock_client(routes) as client:
            return await auditor.inspect_domain("clientwp.example", client=client)

    report = asyncio.run(_run())
    assert isinstance(report, CmsAuditReport)
    assert report.cms_detected == "wordpress"
    assert report.cms_version == "6.4.2"
    assert report.xmlrpc_exposed is True
    assert report.wp_json_users_exposed is True
    assert report.enumerated_users == ["admin", "editor"]
    assert len(report.kev_matches) == 1

    findings = evaluate_cms_report(report)
    titles = [f.title for f in findings]
    assert any("xmlrpc.php" in t.lower() for t in titles)
    assert any("wp-json" in t.lower() for t in titles)
    assert any("CVE-2024-10924" in t and "Advisory" in t for t in titles)

    # Verify executive PDF pillar classification & rendering
    pillars = dict(_summarize_security_pillars(findings))
    assert pillars["Exposed Paths"] in ("CRITICAL", "HIGH", "MEDIUM")
    audit_res = DomainAuditResult(domain="clientwp.example", findings=findings, agency_branding=AgencyBranding())
    audit_res.calculate_grade_and_score()
    pdf_path = tmp_path / "cms_kev.pdf"
    ReportGenerator.generate_pdf(audit_res, str(pdf_path))
    assert pdf_path.is_file() and pdf_path.stat().st_size > 1000

    # Verify MainWP connector JSON contract parity
    widget_payload = to_mainwp_widget_payload(report)
    assert widget_payload["contract_version"] == MAINWP_CMS_CONTRACT_VERSION
    assert widget_payload["domain"] == "clientwp.example"
    assert widget_payload["cms_detected"] == "wordpress"
    assert widget_payload["xmlrpc_exposed"] is True
    assert widget_payload["wp_json_users_exposed"] is True
    assert widget_payload["enumerated_user_count"] == 2
    assert len(widget_payload["kev_advisories"]) == 1
    assert widget_payload["kev_advisories"][0]["advisory_only"] is True
    assert widget_payload["kev_advisories"][0]["backport_warning"] is True
    assert widget_payload["finding_count"] == len(findings)


def test_cms_auditor_blocks_ssrf_targets():
    auditor = CmsKevAuditor(timeout=2.0, catalog=CisaKevCatalog(offline_fixture={"vulnerabilities": []}))
    for blocked in ("127.0.0.1", "169.254.169.254", "localhost", "metadata.google.internal"):
        report = asyncio.run(auditor.inspect_domain(blocked))
        assert report.error and "ssrf" in report.error.lower()
        findings = evaluate_cms_report(report)
        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH
        assert "SSRF" in findings[0].title


def test_scanner_facade_exposes_audit_cms_kev_and_mainwp_php_declares_contract(monkeypatch):
    monkeypatch.setattr("orbit_security.perimeter.cms_kev.async_is_safe_host", _always_safe)
    routes = {
        "/": (200, "<html><body>Plain Static Site</body></html>", {"Content-Type": "text/html"}),
    }

    async def _run():
        scanner = OrbitSecurityScanner(timeout=3.0)
        async with _mock_client(routes) as client:
            return await scanner.audit_cms_kev(
                "clean-site.example",
                client=client,
                catalog=CisaKevCatalog(offline_fixture={"vulnerabilities": []}),
            )

    findings = asyncio.run(_run())
    assert findings == []

    php_path = Path(__file__).resolve().parent.parent / "integrations" / "mainwp-orbit-security" / "orbit-security-mainwp.php"
    php_src = php_path.read_text(encoding="utf-8")
    assert "parse_cms_kev_contract" in php_src
    assert "xmlrpc_exposed" in php_src
    assert "wp_json_users_exposed" in php_src
    assert "kev_advisories" in php_src


async def _always_safe(_host: str) -> bool:
    return True
