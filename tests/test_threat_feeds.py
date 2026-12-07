# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""TDD tests for OSV.dev, ENISA EUVD, VulnCheck KEV, and MultiCatalogThreatIntel."""

from __future__ import annotations

from orbit_security.cisa_kev import CisaKevCatalog
from orbit_security.epss import EpssCorrelator


def test_osv_client_queries_package_and_cve_with_injected_transport():
    from orbit_security.threat_feeds import OsvClient

    calls = []

    def _fake_transport(method, url, headers, payload):
        calls.append((method, url, payload))
        if url.endswith("/v1/query"):
            return 200, {
                "vulns": [
                    {
                        "id": "GHSA-xxxx-yyyy-zzzz",
                        "aliases": ["CVE-2025-12345"],
                        "summary": "Remote code execution in demo-pkg",
                    }
                ]
            }
        if url.endswith("/v1/vulns/CVE-2025-12345"):
            return 200, {
                "id": "CVE-2025-12345",
                "aliases": ["GHSA-xxxx-yyyy-zzzz"],
                "summary": "Demo vuln",
            }
        return 404, {}

    client = OsvClient(transport=_fake_transport)
    vulns = client.query_package("demo-pkg", "PyPI", version="1.2.3")
    assert len(vulns) == 1
    assert vulns[0]["id"] == "GHSA-xxxx-yyyy-zzzz"
    assert calls[0][0] == "POST"
    assert calls[0][2] == {"package": {"name": "demo-pkg", "ecosystem": "PyPI"}, "version": "1.2.3"}

    cve_rec = client.query_cve("CVE-2025-12345")
    assert cve_rec is not None
    assert "GHSA-xxxx-yyyy-zzzz" in cve_rec["aliases"]


def test_euvd_client_parses_exploited_flag():
    from orbit_security.threat_feeds import EuvdClient

    def _fake_transport(method, url, headers, payload):
        if "CVE-2025-77777" in url:
            return 200, {
                "id": "EUVD-2025-77777",
                "aliases": "CVE-2025-77777\nGHSA-1111-2222-3333",
                "exploited": True,
                "baseScore": 9.8,
            }
        return 404, {}

    client = EuvdClient(transport=_fake_transport)
    rec = client.lookup_cve("CVE-2025-77777")
    assert rec is not None
    assert rec["euvd_id"] == "EUVD-2025-77777"
    assert rec["exploited"] is True
    assert client.lookup_cve("CVE-2099-99999") is None


def test_vulncheck_kev_is_optional_when_unconfigured_and_active_with_token():
    from orbit_security.threat_feeds import VulnCheckKevClient

    unconfigured = VulnCheckKevClient(api_key="")
    assert unconfigured.is_configured is False
    assert unconfigured.lookup_cve("CVE-2025-55555") is None

    seen_headers = {}

    def _fake_transport(method, url, headers, payload):
        seen_headers.update(headers)
        return 200, {
            "data": [
                {
                    "cve": ["CVE-2025-55555"],
                    "vendorProject": "EdgeVendor",
                    "product": "Gateway",
                    "knownRansomwareCampaignUse": "Known",
                }
            ]
        }

    configured = VulnCheckKevClient(api_key="vc-test-token", transport=_fake_transport)
    assert configured.is_configured is True
    hit = configured.lookup_cve("CVE-2025-55555")
    assert hit is not None
    assert hit["in_vulncheck_kev"] is True
    assert hit["ransomware_use"] == "Known"
    assert seen_headers.get("Authorization") == "Bearer vc-test-token"


def test_multi_catalog_elevates_non_cisa_kev_exploited_in_euvd_or_vulncheck():
    from orbit_security.threat_feeds import (
        EuvdClient,
        MultiCatalogThreatIntel,
        OsvClient,
        VulnCheckKevClient,
    )

    def _osv(method, url, headers, payload):
        return 200, {"id": "CVE-2025-88888", "aliases": ["GHSA-8888-aaaa-bbbb"], "summary": "RCE"}

    def _euvd(method, url, headers, payload):
        return 200, {"id": "EUVD-2025-88888", "exploited": True, "baseScore": 9.1}

    def _vc(method, url, headers, payload):
        return 200, {"data": [{"cve": ["CVE-2025-88888"], "knownRansomwareCampaignUse": "Known"}]}

    intel = MultiCatalogThreatIntel(
        cisa_kev=CisaKevCatalog(),
        epss=EpssCorrelator(),
        osv=OsvClient(transport=_osv),
        euvd=EuvdClient(transport=_euvd),
        vulncheck=VulnCheckKevClient(api_key="vc-test-token", transport=_vc),
    )

    enriched = intel.enrich_cve("CVE-2025-88888")
    # Not in CISA KEV, yet EUVD + VulnCheck confirm active exploitation -> SSVC Act!
    assert enriched["in_cisa_kev"] is False
    assert enriched["in_euvd_exploited"] is True
    assert enriched["in_vulncheck_kev"] is True
    assert "osv" in enriched["sources_matched"]
    assert "euvd" in enriched["sources_matched"]
    assert "vulncheck_kev" in enriched["sources_matched"]
    assert enriched["ssvc_exploitation"] == "active"
    assert enriched["ssvc_decision"] == "Act"
