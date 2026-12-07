# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Multi-catalog vulnerability intelligence adapters (OSV.dev, ENISA EUVD, VulnCheck KEV).

Complements CISA KEV + FIRST EPSS with keyless open-source ecosystem advisories (OSV.dev),
European Union Vulnerability Database (ENISA EUVD), and an optional env-gated
VulnCheck KEV adapter (`VULNCHECK_API_KEY`), unified under NIST LEV + CISA SSVC triage.
"""

from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

from orbit_security.egress_guard import enforce_egress_or_raise
from orbit_security.perimeter.safety import PublicHostOnlyRoE
from orbit_security.threat_triage import TechnicalImpact, MissionWellbeing, triage_cve

logger = logging.getLogger("orbit_security.threat_feeds")

TransportFn = Callable[[str, str, Dict[str, str], Optional[Dict[str, Any]]], Tuple[int, Any]]

OSV_API_BASE = "https://api.osv.dev"
EUVD_API_BASE = "https://euvdservices.enisa.europa.eu/api"
VULNCHECK_KEV_URL = "https://api.vulncheck.com/v3/index/vulncheck-kev"


def _default_json_transport(
    method: str,
    url: str,
    headers: Dict[str, str],
    payload: Optional[Dict[str, Any]],
    *,
    timeout: float = 8.0,
) -> Tuple[int, Any]:
    """Minimal guarded stdlib HTTPS JSON transport."""
    enforce_egress_or_raise(url, PublicHostOnlyRoE())
    req_headers = {"User-Agent": "OrbitSecurity/1.4", "Accept": "application/json", **headers}
    body: Optional[bytes] = None
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310 - guarded by enforce_egress_or_raise
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        return exc.code, {}


class OsvClient:
    """Keyless OSV.dev / GHSA ecosystem vulnerability client."""

    def __init__(self, *, timeout: float = 8.0, transport: Optional[TransportFn] = None) -> None:
        self.timeout = timeout
        self._transport = transport

    def _call(self, method: str, url: str, payload: Optional[Dict[str, Any]] = None) -> Tuple[int, Any]:
        if self._transport is not None:
            return self._transport(method, url, {}, payload)
        return _default_json_transport(method, url, {}, payload, timeout=self.timeout)

    def query_package(
        self,
        package: str,
        ecosystem: str,
        *,
        version: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Query OSV.dev for known advisories affecting a package/ecosystem."""
        body: Dict[str, Any] = {"package": {"name": package, "ecosystem": ecosystem}}
        if version:
            body["version"] = version
        status, data = self._call("POST", f"{OSV_API_BASE}/v1/query", body)
        if status != 200 or not isinstance(data, dict):
            return []
        vulns = data.get("vulns")
        return list(vulns) if isinstance(vulns, list) else []

    def query_cve(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """Fetch an OSV record for a CVE or GHSA identifier."""
        clean = urllib.parse.quote(cve_id.strip().upper(), safe="-_")
        status, data = self._call("GET", f"{OSV_API_BASE}/v1/vulns/{clean}")
        if status != 200 or not isinstance(data, dict) or not data.get("id"):
            return None
        return data


class EuvdClient:
    """Keyless ENISA European Union Vulnerability Database (EUVD) client."""

    def __init__(self, *, timeout: float = 8.0, transport: Optional[TransportFn] = None) -> None:
        self.timeout = timeout
        self._transport = transport

    def _call(self, url: str) -> Tuple[int, Any]:
        if self._transport is not None:
            return self._transport("GET", url, {}, None)
        return _default_json_transport("GET", url, {}, None, timeout=self.timeout)

    def lookup_cve(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """Look up a CVE in ENISA EUVD and extract exploited/score metadata."""
        clean = urllib.parse.quote(cve_id.strip().upper(), safe="-_")
        status, data = self._call(f"{EUVD_API_BASE}/enisaid?id={clean}")
        if status != 200 or not isinstance(data, dict) or not data.get("id"):
            return None
        raw_aliases = data.get("aliases", "")
        if isinstance(raw_aliases, str):
            aliases = [tok.strip() for tok in raw_aliases.splitlines() if tok.strip()]
        elif isinstance(raw_aliases, list):
            aliases = [str(tok).strip() for tok in raw_aliases if str(tok).strip()]
        else:
            aliases = []
        return {
            "euvd_id": str(data.get("id")),
            "cve_id": cve_id.strip().upper(),
            "exploited": bool(data.get("exploited", False)),
            "base_score": data.get("baseScore"),
            "aliases": aliases,
        }


class VulnCheckKevClient:
    """Optional env-gated VulnCheck KEV client (`VULNCHECK_API_KEY`)."""

    def __init__(
        self,
        *,
        api_key: Optional[str] = None,
        timeout: float = 8.0,
        transport: Optional[TransportFn] = None,
    ) -> None:
        if api_key is None:
            self.api_key = os.environ.get("VULNCHECK_API_KEY", "").strip()
        else:
            self.api_key = api_key.strip()
        self.timeout = timeout
        self._transport = transport

    @property
    def is_configured(self) -> bool:
        return bool(self.api_key)

    def lookup_cve(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """Query VulnCheck KEV for a CVE when configured; returns None if unconfigured."""
        if not self.is_configured:
            return None
        clean = urllib.parse.quote(cve_id.strip().upper(), safe="-_")
        url = f"{VULNCHECK_KEV_URL}?cve={clean}"
        headers = {"Authorization": f"Bearer {self.api_key}"}
        if self._transport is not None:
            status, data = self._transport("GET", url, headers, None)
        else:
            status, data = _default_json_transport("GET", url, headers, None, timeout=self.timeout)
        if status != 200 or not isinstance(data, dict):
            return None
        rows = data.get("data")
        if not isinstance(rows, list) or not rows:
            return None
        top = rows[0] if isinstance(rows[0], dict) else {}
        return {
            "cve_id": cve_id.strip().upper(),
            "in_vulncheck_kev": True,
            "vendor": str(top.get("vendorProject", "unknown")),
            "product": str(top.get("product", "unknown")),
            "ransomware_use": str(top.get("knownRansomwareCampaignUse", "Unknown")),
        }


class MultiCatalogThreatIntel:
    """Unified correlator fusing CISA KEV, FIRST EPSS, NIST LEV, CISA SSVC, OSV, EUVD, and VulnCheck KEV."""

    def __init__(
        self,
        *,
        cisa_kev: Any = None,
        epss: Any = None,
        osv: Optional[OsvClient] = None,
        euvd: Optional[EuvdClient] = None,
        vulncheck: Optional[VulnCheckKevClient] = None,
    ) -> None:
        self.cisa_kev = cisa_kev
        self.epss = epss
        self.osv = osv
        self.euvd = euvd
        self.vulncheck = vulncheck

    def enrich_cve(
        self,
        cve_id: str,
        *,
        automatable: bool = True,
        technical_impact: TechnicalImpact = "total",
        mission_wellbeing: MissionWellbeing = "high",
        days_since_published: int = 30,
    ) -> Dict[str, Any]:
        """Correlate a CVE across all configured catalogs and compute NIST LEV + CISA SSVC."""
        clean = cve_id.strip().upper()
        sources_matched: List[str] = []

        kev_entry = self.cisa_kev.vulnerabilities.get(clean) if self.cisa_kev else None
        in_cisa_kev = kev_entry is not None
        if in_cisa_kev:
            sources_matched.append("cisa_kev")

        epss_rec = self.epss.get_score(clean) if self.epss else None
        epss_score = epss_rec.epss_score if epss_rec else 0.0
        epss_percentile = epss_rec.percentile if epss_rec else 0.0
        if epss_rec is not None:
            sources_matched.append("epss")

        osv_rec = self.osv.query_cve(clean) if self.osv else None
        if osv_rec is not None:
            sources_matched.append("osv")

        euvd_rec = self.euvd.lookup_cve(clean) if self.euvd else None
        in_euvd_exploited = bool(euvd_rec and euvd_rec.get("exploited"))
        if euvd_rec is not None:
            sources_matched.append("euvd")

        vc_rec = self.vulncheck.lookup_cve(clean) if (self.vulncheck and self.vulncheck.is_configured) else None
        in_vulncheck_kev = bool(vc_rec and vc_rec.get("in_vulncheck_kev"))
        if in_vulncheck_kev:
            sources_matched.append("vulncheck_kev")

        lev_assessment, ssvc_decision = triage_cve(
            in_cisa_kev=in_cisa_kev,
            in_vulncheck_kev=in_vulncheck_kev,
            in_euvd_exploited=in_euvd_exploited,
            epss_score=epss_score,
            days_since_published=days_since_published,
            automatable=automatable,
            technical_impact=technical_impact,
            mission_wellbeing=mission_wellbeing,
        )

        return {
            "cve_id": clean,
            "in_cisa_kev": in_cisa_kev,
            "in_vulncheck_kev": in_vulncheck_kev,
            "in_euvd_exploited": in_euvd_exploited,
            "epss_score": epss_score,
            "epss_percentile": epss_percentile,
            "nist_lev": lev_assessment.lev_score,
            "likely_exploited": lev_assessment.likely_exploited,
            "ssvc_exploitation": ssvc_decision.exploitation,
            "ssvc_decision": ssvc_decision.decision,
            "ssvc_rationale": ssvc_decision.rationale,
            "osv_aliases": osv_rec.get("aliases", []) if osv_rec else [],
            "euvd_id": euvd_rec.get("euvd_id") if euvd_rec else None,
            "sources_matched": sources_matched,
        }
