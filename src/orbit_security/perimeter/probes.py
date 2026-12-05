# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""DNS/HTTP/CT probe adapters (live network & deterministic in-memory test harness)."""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Protocol, Tuple, runtime_checkable

import dns.resolver
import httpx

from orbit_security.dns_cache import get_orbit_async_resolver
from orbit_security.egress_guard import create_guarded_async_httpx_client
from orbit_security.network_bonding import create_bonded_http_client
from orbit_security.perimeter._hooks import resolve_scanner_attr
from orbit_security.perimeter.safety import PublicHostOnlyRoE

logger = logging.getLogger("orbit_security.scanner")


@runtime_checkable
class PerimeterProbeAdapter(Protocol):
    """Seam interface for Perimeter Audit DNS, HTTP, and CT-log probing."""

    async def resolve_records(self, qname: str, rdtype: str) -> Any:
        ...

    def create_http_client(
        self, verify_ssl: bool = True, use_proxy: Optional[bool] = None
    ) -> Any:
        ...

    async def fetch_ct_subdomains(self, domain: str) -> Optional[List[str]]:
        ...


class _ProbeResolverShim:
    """Adapts a PerimeterProbeAdapter to the asyncresolver.resolve() surface."""

    def __init__(self, probe: PerimeterProbeAdapter):
        self._probe = probe

    async def resolve(self, qname: str, rdtype: str = "A") -> Any:
        return await self._probe.resolve_records(qname, rdtype)


class LivePerimeterProbeAdapter:
    """Production Perimeter Audit probe backed by dns_cache, network_bonding, and egress_guard."""

    def __init__(
        self,
        timeout: float = 8.0,
        resolver: Optional[Any] = None,
        redirect_hook: Optional[Any] = None,
    ):
        self.timeout = timeout
        self.resolver = resolver or resolve_scanner_attr('get_orbit_async_resolver', get_orbit_async_resolver)(timeout=timeout)
        self.redirect_hook = redirect_hook

    async def resolve_records(self, qname: str, rdtype: str) -> Any:
        return await self.resolver.resolve(qname, rdtype)

    def create_http_client(
        self, verify_ssl: bool = True, use_proxy: Optional[bool] = None
    ) -> httpx.AsyncClient:
        hooks = {"response": [self.redirect_hook]} if self.redirect_hook else None
        return create_bonded_http_client(
            timeout=self.timeout,
            verify_ssl=verify_ssl,
            use_proxy=use_proxy,
            event_hooks=hooks,
        )

    async def fetch_ct_subdomains(self, domain: str) -> Optional[List[str]]:
        return None


class _InMemoryRdata:
    """Minimal dnspython rdata-compatible record for InMemoryProbeAdapter."""

    def __init__(self, value: str, rdtype: str):
        self._value = value
        self._rdtype = rdtype.upper()
        self.strings = [value.encode("utf-8")]
        if self._rdtype == "CNAME":
            self.target = self
        if self._rdtype == "MX":
            parts = value.split(None, 1)
            self.preference = int(parts[0]) if len(parts) == 2 and parts[0].isdigit() else 10
            self.exchange = _InMemoryRdata(parts[1] if len(parts) == 2 else value, "CNAME")

    def to_text(self) -> str:
        return self._value


class InMemoryProbeAdapter:
    """Deterministic in-memory Perimeter Audit probe adapter for tests."""

    def __init__(
        self,
        dns_records: Optional[Dict[Tuple[str, str], List[str]]] = None,
        http_responses: Optional[Dict[str, Tuple[int, str, Dict[str, str]]]] = None,
        ct_subdomains: Optional[Dict[str, List[str]]] = None,
    ):
        self.dns_records: Dict[Tuple[str, str], List[str]] = {
            (q.lower().rstrip("."), r.upper()): list(vals)
            for (q, r), vals in (dns_records or {}).items()
        }
        self.http_responses: Dict[str, Tuple[int, str, Dict[str, str]]] = dict(http_responses or {})
        self.ct_subdomains: Dict[str, List[str]] = dict(ct_subdomains or {})

    async def resolve_records(self, qname: str, rdtype: str) -> List[_InMemoryRdata]:
        key = (qname.lower().rstrip("."), rdtype.upper())
        if key not in self.dns_records:
            raise dns.resolver.NXDOMAIN(qname=qname)
        return [_InMemoryRdata(val, rdtype) for val in self.dns_records[key]]

    def create_http_client(
        self, verify_ssl: bool = True, use_proxy: Optional[bool] = None
    ) -> httpx.AsyncClient:
        responses = self.http_responses

        def _handler(request: httpx.Request) -> httpx.Response:
            url_str = str(request.url)
            if url_str in responses:
                status, body, headers = responses[url_str]
                return httpx.Response(status_code=status, text=body, headers=headers)
            return httpx.Response(status_code=404, text="Not Found")

        return httpx.AsyncClient(transport=httpx.MockTransport(_handler))

    async def fetch_ct_subdomains(self, domain: str) -> Optional[List[str]]:
        return list(self.ct_subdomains.get(domain.lower().rstrip("."), []))


