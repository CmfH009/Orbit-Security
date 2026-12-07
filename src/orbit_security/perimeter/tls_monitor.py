# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Passive TLS Certificate Expiry, Protocol Hygiene & Certificate Transparency Delta Monitor (Slice 5.1).

Performs read-only TLS handshake inspection and passive Certificate Transparency
(crt.sh) log diffing under strict SSRF IP guards and tight batch timeouts.
"""

from __future__ import annotations

import asyncio
import datetime
import os
import socket
import ssl
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

import httpx

from orbit_security.egress_guard import create_guarded_async_httpx_client, enforce_egress_or_raise
from orbit_security.models import Finding, Severity
from orbit_security.perimeter.safety import PublicHostOnlyRoE, async_is_safe_host, is_safe_host

WEAK_TLS_PROTOCOLS = frozenset({"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"})
WEAK_CIPHER_TOKENS = ("RC4", "DES", "3DES", "NULL", "EXPORT", "MD5", "ANON")
PQC_HYBRID_GROUPS: Dict[int, str] = {
    0x11EC: "X25519MLKEM768",
    0x11EB: "SecP256r1MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
}
TLS_NAMED_GROUPS: Dict[int, str] = {
    **PQC_HYBRID_GROUPS,
    0x001D: "X25519",
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
}

TLS_CT_SARIF_RULES: List[Dict[str, Any]] = [
    {
        "id": "ORBIT-TLS-EXPIRY",
        "name": "TlsCertificateExpiry",
        "shortDescription": {"text": "SSL/TLS certificate expired or approaching expiration."},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "ORBIT-TLS-CHAIN",
        "name": "TlsCertificateChainFailure",
        "shortDescription": {"text": "TLS certificate chain validation or handshake failed."},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "ORBIT-TLS-PROTOCOL",
        "name": "DeprecatedTlsProtocol",
        "shortDescription": {"text": "Deprecated SSL/TLS protocol version negotiated."},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "ORBIT-TLS-CIPHER",
        "name": "WeakTlsCipherSuite",
        "shortDescription": {"text": "Weak or legacy TLS cipher suite negotiated."},
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "ORBIT-TLS-PQC",
        "name": "MissingPostQuantumKeyExchange",
        "shortDescription": {
            "text": "TLS endpoint does not negotiate hybrid post-quantum key exchange (X25519MLKEM768)."
        },
        "defaultConfiguration": {"level": "note"},
    },
    {
        "id": "ORBIT-CT-WILDCARD",
        "name": "UnexpectedWildcardCertificate",
        "shortDescription": {"text": "Unexpected wildcard certificate observed in CT logs."},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "ORBIT-CT-DELTA",
        "name": "UnexpectedSubdomainCertificate",
        "shortDescription": {"text": "New or shadow subdomain certificate observed in CT logs."},
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "ORBIT-CT-ISSUER",
        "name": "UnauthorizedCertificateIssuer",
        "shortDescription": {"text": "Certificate issued by CA outside allowed agency issuer list."},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "ORBIT-TLS-GENERAL",
        "name": "TlsPerimeterFinding",
        "shortDescription": {"text": "General TLS or Certificate Transparency perimeter finding."},
        "defaultConfiguration": {"level": "warning"},
    },
]

_SARIF_RULE_INDEX = {rule["id"]: idx for idx, rule in enumerate(TLS_CT_SARIF_RULES)}


@dataclass
class TlsCertificateSnapshot:
    """Point-in-time passive TLS handshake observation."""

    domain: str
    port: int = 443
    subject_cn: str = ""
    issuer_cn: str = ""
    san_dns_names: List[str] = field(default_factory=list)
    not_before: Optional[datetime.datetime] = None
    not_after: Optional[datetime.datetime] = None
    days_remaining: Optional[int] = None
    protocol_version: str = ""
    cipher_suite: str = ""
    chain_valid: bool = True
    error: str = ""
    pqc_supported: Optional[bool] = None
    negotiated_key_exchange_group: str = ""


@dataclass
class CtIssuanceRecord:
    """Normalized Certificate Transparency (crt.sh) log issuance entry."""

    common_name: str
    name_values: List[str] = field(default_factory=list)
    issuer_name: str = ""
    not_before: str = ""
    not_after: str = ""
    entry_timestamp: str = ""
    serial_number: str = ""


@dataclass
class CtDeltaReport:
    """Diff between observed CT log issuances and expected domain/CA baselines."""

    domain: str
    total_records: int
    discovered_subdomains: List[str] = field(default_factory=list)
    baseline_subdomains: List[str] = field(default_factory=list)
    new_subdomains: List[str] = field(default_factory=list)
    unexpected_wildcards: List[str] = field(default_factory=list)
    unexpected_issuers: List[str] = field(default_factory=list)


def _extract_x509_attr(entries: Sequence[Any], target_key: str) -> str:
    for rdn in entries or ():
        for pair in rdn:
            if len(pair) == 2 and pair[0] == target_key:
                return str(pair[1])
    return ""


def _parse_cert_time(raw: Optional[str]) -> Optional[datetime.datetime]:
    if not raw:
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y GMT"):
        try:
            dt = datetime.datetime.strptime(raw.strip(), fmt)
            return dt.replace(tzinfo=datetime.timezone.utc)
        except ValueError:
            continue
    return None


def evaluate_tls_snapshot(
    snapshot: TlsCertificateSnapshot,
    *,
    expiry_warn_days: int = 30,
    expiry_high_days: int = 14,
) -> List[Finding]:
    """Convert a TlsCertificateSnapshot into prioritized Orbit Security Findings."""
    findings: List[Finding] = []
    target = f"{snapshot.domain}:{snapshot.port}" if snapshot.port != 443 else snapshot.domain

    if not snapshot.chain_valid:
        err_lower = snapshot.error.lower()
        if "ssrf" in err_lower or "disallowed" in err_lower:
            return [
                Finding(
                    title="Target Disallowed (SSRF / Internal Target)",
                    severity=Severity.HIGH,
                    category="Transport Security",
                    description=f"TLS inspection blocked for internal, loopback, or metadata target '{snapshot.domain}'.",
                    remediation="Provide a public Internet FQDN for passive TLS monitoring.",
                    target=target,
                    evidence=snapshot.error or f"Blocked host: {snapshot.domain}",
                )
            ]
        if "timed out" in err_lower or "timeout" in err_lower:
            return [
                Finding(
                    title="TLS Handshake Timeout",
                    severity=Severity.MEDIUM,
                    category="Transport Security",
                    description=f"Passive TLS handshake to {target} exceeded the strict batch timeout.",
                    remediation="Verify HTTPS port 443 reachability and edge firewall responsiveness.",
                    target=target,
                    evidence=snapshot.error,
                )
            ]
        findings.append(
            Finding(
                title="TLS Certificate Chain Validation Failure",
                severity=Severity.HIGH,
                category="Transport Security",
                description=f"TLS certificate verification failed for {target}: {snapshot.error or 'untrusted chain'}.",
                remediation="Deploy a valid, CA-signed TLS certificate chain with matching SAN entries and intermediate certificates.",
                target=target,
                evidence=snapshot.error or "chain_valid=False",
            )
        )
        return findings

    if snapshot.days_remaining is not None:
        if snapshot.days_remaining <= 0:
            findings.append(
                Finding(
                    title="SSL/TLS Certificate Expired",
                    severity=Severity.CRITICAL,
                    category="Transport Security",
                    description=(
                        f"The TLS certificate for {target} expired {abs(snapshot.days_remaining)} day(s) ago. "
                        "Browsers block visitors with full-screen security errors."
                    ),
                    remediation="Renew and deploy a valid TLS certificate immediately and verify automated ACME/Certbot renewal.",
                    target=target,
                    evidence=f"Expired ({snapshot.days_remaining}d remaining); issuer={snapshot.issuer_cn or 'unknown'}",
                )
            )
        elif snapshot.days_remaining <= expiry_high_days:
            findings.append(
                Finding(
                    title=f"SSL/TLS Certificate Expiring Soon ({snapshot.days_remaining} days left)",
                    severity=Severity.HIGH,
                    category="Transport Security",
                    description=f"The TLS certificate for {target} expires in {snapshot.days_remaining} day(s).",
                    remediation="Trigger immediate certificate renewal and verify automated renewal hooks before outage occurs.",
                    target=target,
                    evidence=f"{snapshot.days_remaining} days remaining; issuer={snapshot.issuer_cn or 'unknown'}",
                )
            )
        elif snapshot.days_remaining <= expiry_warn_days:
            findings.append(
                Finding(
                    title=f"SSL/TLS Certificate Renewal Window ({snapshot.days_remaining} days left)",
                    severity=Severity.MEDIUM,
                    category="Transport Security",
                    description=f"The TLS certificate for {target} enters its 30-day renewal window ({snapshot.days_remaining} day(s) left).",
                    remediation="Confirm automated certificate renewal (Let's Encrypt / Cloudflare / ACM) is scheduled cleanly.",
                    target=target,
                    evidence=f"{snapshot.days_remaining} days remaining; issuer={snapshot.issuer_cn or 'unknown'}",
                )
            )

    proto = (snapshot.protocol_version or "").strip()
    if proto in WEAK_TLS_PROTOCOLS:
        findings.append(
            Finding(
                title=f"Deprecated TLS Protocol Negotiated ({proto})",
                severity=Severity.HIGH,
                category="Transport Security",
                description=f"Server negotiated deprecated protocol {proto} on {target}, exposing sessions to downgrade attacks.",
                remediation="Disable SSLv3, TLS 1.0, and TLS 1.1; enforce TLS 1.2+ with TLS 1.3 preferred.",
                target=target,
                evidence=f"Negotiated protocol: {proto}",
            )
        )

    cipher = (snapshot.cipher_suite or "").strip()
    if cipher and any(tok in cipher.upper() for tok in WEAK_CIPHER_TOKENS):
        findings.append(
            Finding(
                title=f"Weak TLS Cipher Suite Negotiated ({cipher})",
                severity=Severity.MEDIUM,
                category="Transport Security",
                description=f"Server negotiated weak legacy cipher suite '{cipher}' on {target}.",
                remediation="Configure modern AEAD cipher suites (ECDHE + AES-GCM / ChaCha20-Poly1305) and disable legacy ciphers.",
                target=target,
                evidence=f"Negotiated cipher: {cipher}",
            )
        )

    if snapshot.pqc_supported is False:
        group_label = snapshot.negotiated_key_exchange_group or "classical/none"
        findings.append(
            Finding(
                title="Missing Hybrid Post-Quantum TLS Key Exchange (X25519MLKEM768)",
                severity=Severity.LOW,
                category="Transport Security",
                description=(
                    f"TLS endpoint {target} negotiated classical-only key exchange ({group_label}) instead of "
                    "hybrid post-quantum X25519MLKEM768, leaving sessions exposed to harvest-now-decrypt-later "
                    "collection ahead of 2027 CNSA 2.0 timelines."
                ),
                remediation=(
                    "Enable hybrid post-quantum key agreement (X25519MLKEM768) on your CDN, load balancer, "
                    "or TLS 1.3 reverse proxy (OpenSSL 3.5+, BoringSSL, or Cloudflare PQC)."
                ),
                target=target,
                evidence=f"Negotiated group: {group_label} (expected X25519MLKEM768 / 0x11EC)",
            )
        )

    return findings


def build_pqc_client_hello(hostname: str) -> bytes:
    """Build a passive TLS 1.3 ClientHello offering X25519MLKEM768 with empty key_share.

    Per RFC 8446 Section 4.1.4/4.2.8, sending an empty key_share elicits a ServerHello
    HelloRetryRequest whose key_share extension reports the server's preferred NamedGroup.
    """
    host_b = (hostname or "").strip().lower().rstrip(".").encode("idna")
    sni_entry = b"\x00" + struct.pack("!H", len(host_b)) + host_b
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    ext_sni = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list

    # supported_versions (0x002b): TLS 1.3 (0x0304)
    ext_vers = struct.pack("!HHBH", 0x002B, 3, 2, 0x0304)

    # supported_groups (0x000a): X25519MLKEM768 (0x11EC), X25519 (0x001D), secp256r1 (0x0017)
    groups = struct.pack("!HHH", 0x11EC, 0x001D, 0x0017)
    ext_groups = struct.pack("!HHH", 0x000A, len(groups) + 2, len(groups)) + groups

    # signature_algorithms (0x000d)
    sig_algs = struct.pack("!HHHHHH", 0x0403, 0x0503, 0x0804, 0x0805, 0x0806, 0x0401)
    ext_sigs = struct.pack("!HHH", 0x000D, len(sig_algs) + 2, len(sig_algs)) + sig_algs

    # key_share (0x0033): empty client_shares list to trigger HelloRetryRequest selected_group
    ext_ks = struct.pack("!HHH", 0x0033, 2, 0)

    exts = ext_sni + ext_vers + ext_groups + ext_sigs + ext_ks

    body = b"\x03\x03" + os.urandom(32) + b"\x00"
    ciphers = struct.pack("!HHH", 0x1301, 0x1302, 0x1303)
    body += struct.pack("!H", len(ciphers)) + ciphers
    body += b"\x01\x00"
    body += struct.pack("!H", len(exts)) + exts

    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def parse_server_hello_key_share_group(data: bytes) -> Optional[int]:
    """Extract the 16-bit NamedGroup from a TLS 1.3 ServerHello/HelloRetryRequest key_share."""
    if not data or len(data) < 9 or data[0] != 0x16:
        return None
    rec_len = struct.unpack("!H", data[3:5])[0]
    hs = data[5 : 5 + rec_len]
    if len(hs) < 40 or hs[0] != 0x02:
        return None
    pos = 4 + 2 + 32  # handshake header + legacy_version + random
    if pos >= len(hs):
        return None
    sid_len = hs[pos]
    pos += 1 + sid_len + 2 + 1  # session_id + cipher_suite + compression_method
    if pos + 2 > len(hs):
        return None
    ext_total = struct.unpack("!H", hs[pos : pos + 2])[0]
    pos += 2
    end = min(pos + ext_total, len(hs))
    while pos + 4 <= end:
        etype, elen = struct.unpack("!HH", hs[pos : pos + 4])
        pos += 4
        if pos + elen > end:
            break
        if etype == 0x0033 and elen >= 2:
            return struct.unpack("!H", hs[pos : pos + 2])[0]
        pos += elen
    return None


def probe_pqc_key_exchange(
    domain: str,
    port: int = 443,
    *,
    timeout: float = 4.0,
) -> Tuple[Optional[bool], str]:
    """Passively probe whether *domain* negotiates hybrid post-quantum key exchange.

    Returns ``(True, group_name)`` when a hybrid PQC group is selected,
    ``(False, group_name)`` when classical-only or no PQC group is negotiated,
    and ``(None, "")`` when blocked by SSRF guard or inconclusive due to network errors.
    """
    clean_domain = (domain or "").strip().lower().rstrip(".")
    if not clean_domain or not is_safe_host(clean_domain):
        return (None, "")
    try:
        enforce_egress_or_raise(f"https://{clean_domain}:{port}", PublicHostOnlyRoE())
        client_hello = build_pqc_client_hello(clean_domain)
        with socket.create_connection((clean_domain, port), timeout=timeout) as sock:  # roe-exempt: passive TLS 1.3 ClientHello PQC group probe gated by enforce_egress_or_raise
            sock.sendall(client_hello)
            resp = sock.recv(4096)
    except Exception:
        return (None, "")

    if not resp:
        return (None, "")
    # TLS alert record (0x15): server rejected TLS 1.3 / PQC ClientHello
    if resp[0] == 0x15:
        return (False, "tls1.3-rejected")
    grp = parse_server_hello_key_share_group(resp)
    if grp is None:
        return (False, "none")
    group_name = TLS_NAMED_GROUPS.get(grp, f"0x{grp:04x}")
    return (grp in PQC_HYBRID_GROUPS, group_name)


def parse_crtsh_entries(raw_entries: Sequence[Dict[str, Any]], domain: str) -> List[CtIssuanceRecord]:
    """Normalize raw crt.sh JSON entries scoped to *domain*."""
    clean_domain = (domain or "").strip().lower().rstrip(".")
    records: List[CtIssuanceRecord] = []
    seen_keys: Set[tuple[str, str, str]] = set()

    for entry in raw_entries or ():
        if not isinstance(entry, dict):
            continue
        raw_names = str(entry.get("name_value") or entry.get("common_name") or "")
        names: List[str] = []
        for item in raw_names.splitlines():
            candidate = item.strip().lower().rstrip(".")
            if not candidate:
                continue
            bare = candidate[2:] if candidate.startswith("*.") else candidate
            if bare == clean_domain or bare.endswith(f".{clean_domain}"):
                if candidate not in names:
                    names.append(candidate)
        if not names:
            continue

        cn = str(entry.get("common_name") or names[0]).strip().lower().rstrip(".")
        issuer = str(entry.get("issuer_name") or "").strip()
        serial = str(entry.get("serial_number") or "").strip()
        dedup_key = (cn, serial, ",".join(sorted(names)))
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)

        records.append(
            CtIssuanceRecord(
                common_name=cn,
                name_values=names,
                issuer_name=issuer,
                not_before=str(entry.get("not_before") or ""),
                not_after=str(entry.get("not_after") or ""),
                entry_timestamp=str(entry.get("entry_timestamp") or ""),
                serial_number=serial,
            )
        )

    return records


def detect_ct_delta(
    domain: str,
    records: Sequence[CtIssuanceRecord],
    *,
    known_subdomains: Optional[Iterable[str]] = None,
    allowed_issuers: Optional[Iterable[str]] = None,
) -> CtDeltaReport:
    """Compare observed CT log issuances against known subdomain & CA baselines."""
    clean_domain = (domain or "").strip().lower().rstrip(".")
    baseline_set = {
        s.strip().lower().rstrip(".")
        for s in (known_subdomains or ())
        if s and s.strip()
    }
    allowed_issuer_tokens = [a.strip().lower() for a in (allowed_issuers or ()) if a and a.strip()]

    discovered: Set[str] = set()
    unexpected_wildcards: Set[str] = set()
    unexpected_issuers: Set[str] = set()

    for rec in records:
        for raw_name in rec.name_values:
            clean_name = raw_name.strip().lower().rstrip(".")
            if clean_name.startswith("*."):
                if baseline_set and clean_name not in baseline_set:
                    unexpected_wildcards.add(clean_name)
                bare = clean_name[2:]
            else:
                bare = clean_name
            if bare == clean_domain or bare.endswith(f".{clean_domain}"):
                discovered.add(bare)

        if allowed_issuer_tokens and rec.issuer_name:
            issuer_lower = rec.issuer_name.lower()
            if not any(tok in issuer_lower for tok in allowed_issuer_tokens):
                unexpected_issuers.add(rec.issuer_name)

    baseline_bare = {b[2:] if b.startswith("*.") else b for b in baseline_set}
    new_subdomains = sorted(discovered - baseline_bare) if baseline_bare else []

    return CtDeltaReport(
        domain=clean_domain,
        total_records=len(records),
        discovered_subdomains=sorted(discovered),
        baseline_subdomains=sorted(baseline_bare),
        new_subdomains=new_subdomains,
        unexpected_wildcards=sorted(unexpected_wildcards),
        unexpected_issuers=sorted(unexpected_issuers),
    )


def evaluate_ct_delta(report: CtDeltaReport) -> List[Finding]:
    """Convert CT delta anomalies into actionable Orbit Security Findings."""
    findings: List[Finding] = []

    if report.unexpected_wildcards:
        findings.append(
            Finding(
                title="Unexpected Wildcard Certificate in CT Logs",
                severity=Severity.HIGH,
                category="Certificate Transparency",
                description=(
                    f"Certificate Transparency logs recorded {len(report.unexpected_wildcards)} wildcard certificate(s) "
                    f"for {report.domain} outside the approved baseline."
                ),
                remediation="Verify wildcard certificate ownership immediately, revoke unauthorized certificates, and enforce DNS CAA records.",
                target=report.domain,
                evidence="Wildcards: " + ", ".join(report.unexpected_wildcards[:10]),
            )
        )

    if report.new_subdomains:
        findings.append(
            Finding(
                title="Unexpected Subdomain Certificate Issued in CT Logs",
                severity=Severity.MEDIUM,
                category="Certificate Transparency",
                description=(
                    f"Detected {len(report.new_subdomains)} newly issued subdomain certificate(s) for {report.domain} "
                    "not present in the known domain baseline (potential shadow IT or rogue issuance)."
                ),
                remediation="Inventory newly issued subdomains, add legitimate hosts to the fleet baseline, or revoke unauthorized certs.",
                target=report.domain,
                evidence="New CT subdomains: " + ", ".join(report.new_subdomains[:15]),
            )
        )

    if report.unexpected_issuers:
        findings.append(
            Finding(
                title="Unauthorized Certificate Authority Issuance in CT Logs",
                severity=Severity.HIGH,
                category="Certificate Transparency",
                description=(
                    f"Certificate Transparency logs show certificate(s) for {report.domain} issued by CA(s) "
                    "not listed in the agency's allowed issuer policy."
                ),
                remediation="Audit unexpected CA issuances and publish strict RFC 8659 DNS CAA issue/issuewild records.",
                target=report.domain,
                evidence="Unexpected CAs: " + " | ".join(report.unexpected_issuers[:5]),
            )
        )

    return findings


def audit_crypto_agility_inventory(
    domain: str,
    *,
    caa_records: Optional[List[str]] = None,
    negotiated_group: Optional[str] = None,
    cipher_suite: Optional[str] = None,
) -> List[Finding]:
    """Audit CAA governance and CNSA 2.0 crypto-agility readiness for a domain."""
    clean_domain = (domain or "").strip().lower()
    findings: List[Finding] = []

    if caa_records is not None and len(caa_records) == 0:
        findings.append(
            Finding(
                title="Missing DNS CAA Record (Crypto-Agility Governance)",
                severity=Severity.LOW,
                category="Transport Security",
                description=(
                    "No RFC 8659 DNS CAA records were found. Without CAA, any public CA can issue "
                    "certificates for this domain, weakening governance during PQC transitions."
                ),
                remediation="Publish DNS CAA issue and issuewild records restricting issuance to authorized CAs.",
                target=clean_domain,
                evidence="CAA records: none",
            )
        )

    if negotiated_group is not None and negotiated_group not in PQC_HYBRID_GROUPS.values():
        findings.append(
            Finding(
                title="CNSA 2.0 Crypto-Agility Gap: Classical-Only Key Exchange",
                severity=Severity.LOW,
                category="Transport Security",
                description=(
                    f"Endpoint negotiated classical-only group {negotiated_group} instead of hybrid "
                    "post-quantum X25519MLKEM768, leaving traffic exposed to harvest-now-decrypt-later."
                ),
                remediation="Enable hybrid post-quantum key exchange (X25519MLKEM768) on your CDN or TLS 1.3 proxy.",
                target=clean_domain,
                evidence=f"Negotiated group: {negotiated_group}",
            )
        )

    if cipher_suite is not None and "_256_" not in cipher_suite and "CHACHA20" not in cipher_suite:
        findings.append(
            Finding(
                title="CNSA 2.0 Symmetric Strength Advisory: Non-256-Bit Cipher",
                severity=Severity.INFO,
                category="Transport Security",
                description=(
                    f"Endpoint negotiated {cipher_suite}, which does not meet CNSA 2.0 256-bit "
                    "symmetric AEAD guidance."
                ),
                remediation="Prefer 256-bit AEAD suites such as TLS_AES_256_GCM_SHA384 or TLS_CHACHA20_POLY1305_SHA256.",
                target=clean_domain,
                evidence=f"Negotiated cipher: {cipher_suite}",
            )
        )

    return findings


def _sarif_rule_for_finding(finding: Finding) -> str:
    title = finding.title.lower()
    if "wildcard" in title:
        return "ORBIT-CT-WILDCARD"
    if "certificate authority" in title or "issuer" in title:
        return "ORBIT-CT-ISSUER"
    if "ct log" in title or "certificate transparency" in finding.category.lower():
        return "ORBIT-CT-DELTA"
    if "expired" in title or "expiring" in title or "renewal window" in title:
        return "ORBIT-TLS-EXPIRY"
    if "post-quantum" in title or "pqc" in title or "mlkem" in title or ("cnsa 2.0" in title and "key exchange" in title):
        return "ORBIT-TLS-PQC"
    if "protocol" in title:
        return "ORBIT-TLS-PROTOCOL"
    if "cipher" in title:
        return "ORBIT-TLS-CIPHER"
    if "chain" in title or "timeout" in title or "ssrf" in title:
        return "ORBIT-TLS-CHAIN"
    return "ORBIT-TLS-GENERAL"


def _sarif_level(severity: Severity) -> str:
    if severity in (Severity.CRITICAL, Severity.HIGH):
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


def findings_to_sarif(findings: Sequence[Finding], domain: str) -> Dict[str, Any]:
    """Serialize TLS & CT monitor findings into a GitHub Code Scanning SARIF 2.1.0 report."""
    results: List[Dict[str, Any]] = []
    for f in findings:
        rule_id = _sarif_rule_for_finding(f)
        results.append(
            {
                "ruleId": rule_id,
                "ruleIndex": _SARIF_RULE_INDEX[rule_id],
                "level": _sarif_level(f.severity),
                "message": {
                    "text": f"[{f.severity.value}] {f.title} ({f.target or domain}): {f.description} Evidence: {f.evidence}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": f"perimeter/{(f.target or domain).replace(':', '_')}",
                                "uriBaseId": "%SRCROOT%",
                            },
                            "region": {"startLine": 1, "startColumn": 1},
                        }
                    }
                ],
                "properties": {
                    "category": f.category,
                    "remediation": f.remediation,
                    "severity": f.severity.value,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Orbit Security TLS & CT Monitor",
                        "version": "1.4.0",
                        "informationUri": "https://cmfh009.github.io/Orbit-Security/",
                        "rules": TLS_CT_SARIF_RULES,
                    }
                },
                "results": results,
            }
        ],
    }


class TlsCertificateMonitor:
    """Passive TLS certificate inspector and CT delta monitor with SSRF guards."""

    def __init__(self, timeout: float = 4.0):
        self.timeout = max(0.5, min(float(timeout), 15.0))

    def inspect_tls(
        self,
        domain: str,
        port: int = 443,
        *,
        now: Optional[datetime.datetime] = None,
        check_pqc: bool = True,
    ) -> TlsCertificateSnapshot:
        """Perform a passive verified TLS handshake and extract certificate metadata."""
        clean_domain = (domain or "").strip().lower().rstrip(".")
        if not is_safe_host(clean_domain):
            return TlsCertificateSnapshot(
                domain=clean_domain or str(domain),
                port=port,
                chain_valid=False,
                error=f"SSRF disallowed: '{domain}' resolves to private, loopback, or metadata space.",
            )

        try:
            enforce_egress_or_raise(f"https://{clean_domain}:{port}", PublicHostOnlyRoE())
            ctx = ssl.create_default_context()
            with socket.create_connection((clean_domain, port), timeout=self.timeout) as sock:  # roe-exempt: passive TLS X.509 handshake gated by enforce_egress_or_raise
                with ctx.wrap_socket(sock, server_hostname=clean_domain) as ssock:
                    cert = ssock.getpeercert() or {}
                    proto = ssock.version() or ""
                    cipher_info = ssock.cipher()
                    cipher_name = str(cipher_info[0]) if cipher_info else ""

            not_before = _parse_cert_time(cert.get("notBefore"))
            not_after = _parse_cert_time(cert.get("notAfter"))
            ref_now = now or datetime.datetime.now(datetime.timezone.utc)
            if ref_now.tzinfo is None:
                ref_now = ref_now.replace(tzinfo=datetime.timezone.utc)
            days_left = (not_after - ref_now).days if not_after is not None else None

            sans = [
                str(val).lower()
                for kind, val in (cert.get("subjectAltName") or ())
                if kind == "DNS"
            ]
            pqc_ok: Optional[bool] = None
            kex_group = ""
            if check_pqc:
                pqc_ok, kex_group = probe_pqc_key_exchange(clean_domain, port, timeout=self.timeout)

            return TlsCertificateSnapshot(
                domain=clean_domain,
                port=port,
                subject_cn=_extract_x509_attr(cert.get("subject", ()), "commonName"),
                issuer_cn=_extract_x509_attr(cert.get("issuer", ()), "commonName"),
                san_dns_names=sans,
                not_before=not_before,
                not_after=not_after,
                days_remaining=days_left,
                protocol_version=proto,
                cipher_suite=cipher_name,
                chain_valid=True,
                error="",
                pqc_supported=pqc_ok,
                negotiated_key_exchange_group=kex_group,
            )
        except ssl.SSLCertVerificationError as exc:
            return TlsCertificateSnapshot(
                domain=clean_domain,
                port=port,
                chain_valid=False,
                error=str(exc),
            )
        except (socket.timeout, TimeoutError) as exc:
            return TlsCertificateSnapshot(
                domain=clean_domain,
                port=port,
                chain_valid=False,
                error=f"TLS handshake timed out after {self.timeout:.1f}s: {exc}",
            )
        except Exception as exc:
            return TlsCertificateSnapshot(
                domain=clean_domain,
                port=port,
                chain_valid=False,
                error=str(exc),
            )

    def audit_tls(
        self,
        domain: str,
        port: int = 443,
        *,
        expiry_warn_days: int = 30,
        expiry_high_days: int = 14,
        caa_records: Optional[List[str]] = None,
    ) -> List[Finding]:
        snap = self.inspect_tls(domain, port=port)
        findings = evaluate_tls_snapshot(
            snap,
            expiry_warn_days=expiry_warn_days,
            expiry_high_days=expiry_high_days,
        )
        if snap.chain_valid:
            has_pqc_kex_finding = any(
                "X25519MLKEM768" in f.title or "Key Exchange" in f.title for f in findings
            )
            findings.extend(
                audit_crypto_agility_inventory(
                    snap.domain,
                    caa_records=caa_records,
                    negotiated_group=None if has_pqc_kex_finding else (snap.negotiated_key_exchange_group or None),
                    cipher_suite=snap.cipher_suite or None,
                )
            )
        return findings

    async def audit_tls_batch(
        self,
        domains: Sequence[str],
        *,
        port: int = 443,
        concurrency: int = 8,
        per_host_timeout: Optional[float] = None,
    ) -> Dict[str, List[Finding]]:
        """Audit multiple domains concurrently with strict per-host timeouts."""
        budget = float(per_host_timeout if per_host_timeout is not None else self.timeout)
        sem = asyncio.Semaphore(max(1, concurrency))
        out: Dict[str, List[Finding]] = {}

        async def _check_one(dom: str) -> None:
            async with sem:
                try:
                    snap = await asyncio.wait_for(
                        asyncio.to_thread(self.inspect_tls, dom, port),
                        timeout=budget,
                    )
                    out[dom] = evaluate_tls_snapshot(snap)
                except asyncio.TimeoutError:
                    out[dom] = evaluate_tls_snapshot(
                        TlsCertificateSnapshot(
                            domain=dom,
                            port=port,
                            chain_valid=False,
                            error=f"TLS handshake timed out after {budget:.2f}s.",
                        )
                    )

        await asyncio.gather(*(_check_one(d) for d in domains))
        return out

    async def fetch_ct_records(
        self,
        domain: str,
        client: Optional[httpx.AsyncClient] = None,
    ) -> List[CtIssuanceRecord]:
        """Fetch passive Certificate Transparency records from crt.sh under SSRF guards."""
        clean_domain = (domain or "").strip().lower().rstrip(".")
        if not await async_is_safe_host(clean_domain):
            return []

        url = f"https://crt.sh/?q=%.{clean_domain}&output=json"
        should_close = False
        if client is None:
            client = create_guarded_async_httpx_client(
                roe_engine=PublicHostOnlyRoE(),
                timeout=self.timeout,
            )
            should_close = True

        try:
            resp = await client.get(url)
            if resp.status_code == 200:
                payload = resp.json()
                if isinstance(payload, list):
                    return parse_crtsh_entries(payload, clean_domain)
        except Exception:
            return []
        finally:
            if should_close:
                await client.aclose()
        return []

    async def audit_ct_delta(
        self,
        domain: str,
        *,
        known_subdomains: Optional[Iterable[str]] = None,
        allowed_issuers: Optional[Iterable[str]] = None,
        client: Optional[httpx.AsyncClient] = None,
    ) -> List[Finding]:
        records = await self.fetch_ct_records(domain, client=client)
        report = detect_ct_delta(
            domain,
            records,
            known_subdomains=known_subdomains,
            allowed_issuers=allowed_issuers,
        )
        return evaluate_ct_delta(report)
