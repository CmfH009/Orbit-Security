# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Modular perimeter audit subpackage backing orbit_security.scanner."""

from orbit_security.perimeter.cms_kev import (
    MAINWP_CMS_CONTRACT_VERSION,
    CmsAuditReport,
    CmsComponent,
    CmsKevAuditor,
    CmsKevMatch,
    correlate_cms_kev,
    evaluate_cms_report,
    extract_cms_fingerprints,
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
    build_pqc_client_hello,
    detect_ct_delta,
    evaluate_ct_delta,
    evaluate_tls_snapshot,
    findings_to_sarif,
    parse_crtsh_entries,
    parse_server_hello_key_share_group,
    probe_pqc_key_exchange,
)

__all__ = [
    "CmsAuditReport",
    "CmsComponent",
    "CmsKevAuditor",
    "CmsKevMatch",
    "CtDeltaReport",
    "CtIssuanceRecord",
    "DnsAuthAuditMixin",
    "ExposureAuditMixin",
    "HttpSurfaceAuditMixin",
    "InMemoryProbeAdapter",
    "LivePerimeterProbeAdapter",
    "MAINWP_CMS_CONTRACT_VERSION",
    "PARKED_HTML_FINGERPRINTS",
    "PassiveTakeoverDetector",
    "PerimeterProbeAdapter",
    "PublicHostOnlyRoE",
    "RESERVED_TLDS",
    "RFC_2606_RESERVED_DOMAINS",
    "TakeoverFinding",
    "TlsCertificateMonitor",
    "TlsCertificateSnapshot",
    "_InMemoryRdata",
    "_ProbeResolverShim",
    "async_is_safe_host",
    "audit_crypto_agility_inventory",
    "correlate_cms_kev",
    "detect_ct_delta",
    "evaluate_cms_report",
    "evaluate_ct_delta",
    "evaluate_tls_snapshot",
    "extract_cms_fingerprints",
    "findings_to_sarif",
    "is_parked_or_reserved_domain",
    "is_reserved_domain",
    "is_safe_host",
    "is_safe_ip",
    "is_static_hosting_domain",
    "parse_crtsh_entries",
    "to_mainwp_widget_payload",
]
