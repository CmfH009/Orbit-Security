# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Orbit Security: Autonomous external perimeter hygiene, subdomain takeover sentinel, and white-label client security auditing."""

from __future__ import annotations

import importlib
import importlib.metadata
from pathlib import Path
from typing import Any


def _resolve_package_version() -> str:
    pyproject = Path(__file__).resolve().parents[2] / "pyproject.toml"
    if pyproject.is_file():
        try:
            import tomllib

            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            ver = str(data.get("project", {}).get("version", "")).strip()
            if ver:
                return ver
        except Exception:
            pass
    try:
        return importlib.metadata.version("orbit-security")
    except Exception:
        return "1.4.0"


__version__: str = _resolve_package_version()

_LAZY_IMPORTS = {
    "AgencyBranding": ("orbit_security.models", "AgencyBranding"),
    "DomainAuditResult": ("orbit_security.models", "DomainAuditResult"),
    "Finding": ("orbit_security.models", "Finding"),
    "Severity": ("orbit_security.models", "Severity"),
    "OrbitSecurityScanner": ("orbit_security.scanner", "OrbitSecurityScanner"),
    "AgencySentryScanner": ("orbit_security.scanner", "AgencySentryScanner"),
    "ReportGenerator": ("orbit_security.reporter", "ReportGenerator"),
    "EmailDispatcher": ("orbit_security.mailer", "EmailDispatcher"),
    "InboxAgent": ("orbit_security.inbox_agent", "InboxAgent"),
    "LeadIntent": ("orbit_security.inbox_agent", "LeadIntent"),
    "GroundTruthGate": ("orbit_security.ground_truth_gate", "GroundTruthGate"),
    "GateVerdict": ("orbit_security.ground_truth_gate", "GateVerdict"),
    "CertificateTransparencyStreamer": ("orbit_security.recon_harvester", "CertificateTransparencyStreamer"),
    "ArchiveHarvester": ("orbit_security.recon_harvester", "ArchiveHarvester"),
    "JsRouteExtractor": ("orbit_security.recon_harvester", "JsRouteExtractor"),
    "CloudBucketTakeoverSentinel": ("orbit_security.cloud_sentinels", "CloudBucketTakeoverSentinel"),
    "GraphQLIntrospectionSentinel": ("orbit_security.cloud_sentinels", "GraphQLIntrospectionSentinel"),
    "CorsMisconfigurationSentinel": ("orbit_security.cloud_sentinels", "CorsMisconfigurationSentinel"),
    "EventShuttleSender": ("orbit_security.event_shuttle", "EventShuttleSender"),
    "EventShuttleReceiver": ("orbit_security.event_shuttle", "EventShuttleReceiver"),
    "ShuttleAuth": ("orbit_security.event_shuttle", "ShuttleAuth"),
    "CertificateTransparencyMonitor": ("orbit_security.cert_transparency", "CertificateTransparencyMonitor"),
    "EpssCorrelator": ("orbit_security.epss", "EpssCorrelator"),
    "EpssRecord": ("orbit_security.epss", "EpssRecord"),
    "LevAssessment": ("orbit_security.threat_triage", "LevAssessment"),
    "SsvcDecision": ("orbit_security.threat_triage", "SsvcDecision"),
    "compute_nist_lev": ("orbit_security.threat_triage", "compute_nist_lev"),
    "evaluate_ssvc": ("orbit_security.threat_triage", "evaluate_ssvc"),
    "triage_cve": ("orbit_security.threat_triage", "triage_cve"),
    "OsvClient": ("orbit_security.threat_feeds", "OsvClient"),
    "EuvdClient": ("orbit_security.threat_feeds", "EuvdClient"),
    "VulnCheckKevClient": ("orbit_security.threat_feeds", "VulnCheckKevClient"),
    "MultiCatalogThreatIntel": ("orbit_security.threat_feeds", "MultiCatalogThreatIntel"),
    "PassiveTakeoverDetector": ("orbit_security.scanner", "PassiveTakeoverDetector"),
    "TakeoverFinding": ("orbit_security.scanner", "TakeoverFinding"),
    "PrivateAlertSentinel": ("orbit_security.private_alerting", "PrivateAlertSentinel"),
    "PrivateDefensiveAlert": ("orbit_security.private_alerting", "PrivateDefensiveAlert"),
    "ReportCriticVerifier": ("orbit_security.report_verifier", "ReportCriticVerifier"),
    "CriticVerificationResult": ("orbit_security.report_verifier", "CriticVerificationResult"),
}

__all__ = ["__version__", *list(_LAZY_IMPORTS.keys())]


def __getattr__(name: str) -> Any:
    if name in _LAZY_IMPORTS:
        module_name, attr_name = _LAZY_IMPORTS[name]
        module = importlib.import_module(module_name)
        val = getattr(module, attr_name)
        globals()[name] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
