"""SSRF guards, reserved/parked domain detection, and public-host RoE checks."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
from typing import Any, Optional, Tuple

import httpx

from orbit_security.egress_guard import create_guarded_async_httpx_client
from orbit_security.scoring import STATIC_HOST_SUFFIXES

logger = logging.getLogger("orbit_security.scanner")


def is_static_hosting_domain(domain: str) -> bool:
    clean = (domain or "").strip().lower()
    return clean == "github.io" or any(clean.endswith(s) for s in STATIC_HOST_SUFFIXES)


# RFC 2606 reserved domains / TLDs that are never active production targets.
RFC_2606_RESERVED_DOMAINS = (
    "example.com",
    "example.org",
    "example.net",
    "example.edu",
    "example.int",
    "example.co",
)
RESERVED_TLDS = (".test", ".invalid", ".localhost", ".example")

# Common HTML fingerprints of generic parked / placeholder pages.
PARKED_HTML_FINGERPRINTS = (
    "parked",
    "this domain is registered",
    "buy this domain",
    "domain parked",
    "this domain has been parked",
    "premium domain",
    "available for purchase",
    "under construction",
)


def is_reserved_domain(domain: str) -> bool:
    """True for RFC 2606 reserved domains (example.com, ...) and reserved TLDs (.test, .invalid, ...)."""
    clean = (domain or "").strip().lower().rstrip(".")
    if not clean:
        return False
    if clean in RFC_2606_RESERVED_DOMAINS:
        return True
    labels = clean.split(".")
    if len(labels) >= 2:
        tld = "." + labels[-1]
        if tld in RESERVED_TLDS:
            return True
    return False


async def is_parked_or_reserved_domain(
    domain: str, client: Optional[httpx.AsyncClient] = None
) -> bool:
    """True if the domain is RFC 2606 reserved or serves a generic parked page.

    Reserved domains match without any network traffic. Parked detection fetches
    the homepage and matches against common parked-page HTML fingerprints.
    Network failures are treated as "not parked" so active domains are never
    mistakenly excluded from an audit.
    """
    if is_reserved_domain(domain):
        return True

    clean = (domain or "").strip().lower().rstrip(".")
    if not clean:
        return False

    should_close = False
    if client is None:
        client = create_guarded_async_httpx_client(roe_engine=PublicHostOnlyRoE(), timeout=6.0)
        should_close = True

    try:
        for scheme in ("https", "http"):
            try:
                resp = await client.get(f"{scheme}://{clean}", follow_redirects=True)
                text = getattr(resp, "text", "") or ""
                lowered = text.lower()
                if any(fp in lowered for fp in PARKED_HTML_FINGERPRINTS):
                    return True
            except Exception:
                continue
    finally:
        if should_close:
            await client.aclose()
    return False


def is_safe_ip(ip_str: str) -> bool:
    """Verifies that an IP is a public, routable Internet address.

    Blocks private RFC 1918, loopback, link-local, carrier-grade NAT, multicast,
    and cloud metadata endpoints (AWS, GCP, Azure, Alibaba).
    """
    try:
        ip = ipaddress.ip_address(ip_str.strip())
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            return False
        # Specific cloud metadata IP addresses
        if str(ip) in ("169.254.169.254", "fd00:ec2::254", "100.100.100.200"):
            return False
        return True
    except ValueError:
        return False


def is_safe_host(hostname: str, *, resolve_dns: bool = True) -> bool:
    """Validates that a hostname does not resolve to an internal, loopback, or cloud metadata address."""
    if not hostname:
        return False
    host = hostname.split(":")[0].strip("[]").strip().lower()
    if not host:
        return False

    # Check if host is direct IP
    try:
        ipaddress.ip_address(host)
        return is_safe_ip(host)
    except ValueError:
        pass

    # Block explicit internal/metadata hostnames
    if host in ("localhost", "metadata.google.internal", "instance-data", "metadata"):
        return False
    if host.endswith(".local") or host.endswith(".internal") or host.endswith(".localhost"):
        return False

    if not resolve_dns:
        return True

    try:
        addr_info = socket.getaddrinfo(host, None)
        if not addr_info:
            return False
        for _, _, _, _, sockaddr in addr_info:
            ip = sockaddr[0]
            if not is_safe_ip(ip):
                return False
        return True
    except socket.gaierror:
        # If hostname cannot be resolved, it does not point to an internal IP
        return True
    except Exception:
        return False


class PublicHostOnlyRoE:
    """Zero-Trust RoE adapter restricting non-program utility probes to safe public hosts."""

    def is_target_permitted(self, target: str) -> bool:
        return is_safe_host(target)


async def async_is_safe_host(hostname: str) -> bool:
    """Non-blocking async variant of is_safe_host resolving DNS on the running event loop."""
    if not hostname:
        return False

    host = hostname.split(":")[0].strip("[]").strip().lower()
    if not host:
        return False

    # Check if host is direct IP
    try:
        ipaddress.ip_address(host)
        return is_safe_ip(host)
    except ValueError:
        pass

    if host in ("localhost", "metadata.google.internal", "instance-data", "metadata"):
        return False
    if host.endswith(".local") or host.endswith(".internal") or host.endswith(".localhost"):
        return False

    try:
        loop = asyncio.get_running_loop()
        addr_info = await loop.getaddrinfo(host, None)
        if not addr_info:
            return False
        for _, _, _, _, sockaddr in addr_info:
            ip = sockaddr[0]
            if not is_safe_ip(ip):
                return False
        return True
    except socket.gaierror:
        return True
    except Exception:
        return False


