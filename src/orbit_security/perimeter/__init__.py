"""Modular perimeter audit subpackage backing orbit_security.scanner."""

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

__all__ = [
    "DnsAuthAuditMixin",
    "ExposureAuditMixin",
    "HttpSurfaceAuditMixin",
    "InMemoryProbeAdapter",
    "LivePerimeterProbeAdapter",
    "PARKED_HTML_FINGERPRINTS",
    "PassiveTakeoverDetector",
    "PerimeterProbeAdapter",
    "PublicHostOnlyRoE",
    "RESERVED_TLDS",
    "RFC_2606_RESERVED_DOMAINS",
    "TakeoverFinding",
    "_InMemoryRdata",
    "_ProbeResolverShim",
    "async_is_safe_host",
    "is_parked_or_reserved_domain",
    "is_reserved_domain",
    "is_safe_host",
    "is_safe_ip",
    "is_static_hosting_domain",
]
