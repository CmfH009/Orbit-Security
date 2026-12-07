# Orbit Security Threat Advisory: Frontier AI Cryptography Disclosure & CNSA 2.0 Acceleration

- **Advisory ID**: ORBIT-ADV-2026-1207-PQC
- **Date**: 2026-12-07
- **Severity**: High (Strategic / Architectural Migration — No Active Public Exploit)
- **Category**: Cryptographic Modernization, TLS Perimeter Hygiene, Post-Quantum Cryptography (PQC)
- **Status**: Local Draft (Pending Review / PGP Signing)

## Executive Summary (2-Minute Brief)

In early December 2026, OpenAI and Anthropic independently disclosed theoretical mathematical weaknesses in foundational internet cryptography discovered while stress-testing unreleased frontier models. Both labs reported the findings to the U.S. government, triggering an urgent December 2 NSA advisory ("Immediate Actions to Push Toward Post-Quantum") and a December 2–3 joint industry pledge by OpenAI, Anthropic, Google, Apple, Cloudflare, Amazon, Microsoft, Meta, and Oracle.

There is no active public exploit against RSA-2048, standard elliptic-curve cryptography, or NIST post-quantum standards today. However, AI-assisted mathematical discovery has compressed multi-year post-quantum migration roadmaps into an immediate 2027 operational deadline. Organizations with public TLS perimeters, long-lived certificates, or harvest-now-decrypt-later exposure need to inventory cryptographic dependencies and enable hybrid PQC key agreement now.

## Technical Breakdown & Verified Timeline

1. **Frontier Model Discovery**: Stress-testing of unreleased OpenAI and Anthropic models uncovered theoretical mathematical weaknesses in core cryptographic primitives, alongside Anthropic theoretical research on lattice-based cryptographic structures.
2. **Government Directive (2026-12-02)**: NSA, CISA, and the Office of the National Cyber Director emphasized no immediate widespread threat while instructing National Security System owners and vendors to prioritize Commercial National Security Algorithm Suite 2.0 (CNSA 2.0) compliance, cryptographic inventory, and crypto-agility. Strict NSS acquisition mandates begin in January 2027 with legacy phase-out targeted by 2030.
3. **Industry Acceleration (2026-12-02 to 2026-12-03)**: OpenAI and Anthropic committed to migrating core internal systems to post-quantum standards in the first half of 2027. Cloudflare and major cloud providers pulled internal PQC targets forward to 2027, while browser and CA ecosystems began tightening timelines toward hybrid key exchange such as `X25519MLKEM768`.

## Affected Infrastructure & Exposure Vectors

- **External TLS / HTTPS Perimeters**: Load balancers, CDNs, reverse proxies, and API gateways still negotiating classical-only key exchange (RSA or standalone ECDHE without hybrid ML-KEM).
- **Long-Lived Data & Secrets**: Archived traffic, VPN tunnels, and encrypted backups vulnerable to harvest-now, decrypt-later collection.
- **Hardcoded Cryptographic Dependencies**: Legacy OpenSSL/BoringSSL builds, pinned certificate chains, and custom auth services lacking crypto-agility.

## Actionable Remediation & Verification Commands

### 1. Audit External TLS Endpoints for Hybrid PQC Support (`X25519MLKEM768`)

Use OpenSSL 3.5+ (or a PQC-enabled TLS client) to verify whether your public edge negotiates hybrid post-quantum key exchange:

```bash
openssl s_client -connect example.com:443 -groups X25519MLKEM768:X25519 -brief
```

Confirm the negotiated group reports `X25519MLKEM768` rather than falling back to classical `X25519` or `P-256`.

### 2. Inventory Local Cryptographic Libraries & TLS Configurations

Scan repositories and infrastructure manifests for pinned classical cipher suites, legacy TLS 1.2 fallbacks, or hardcoded key-exchange curves:

```bash
rg -n "TLSv1\.2|ECDHE-RSA|prime256v1|secp256r1|RSA_WITH_" infra/ nginx/ deploy/
```

### 3. Enable Hybrid PQC at the Edge

- **Cloudflare / CDN Edge**: Verify Post-Quantum Key Agreement (`X25519MLKEM768`) is enabled for both client-to-edge and edge-to-origin connections.
- **Nginx / Envoy / Reverse Proxies**: Upgrade to OpenSSL 3.5+ or current BoringSSL and prepend `X25519MLKEM768` to `ssl_ecdh_curve` / TLS group lists while enforcing TLS 1.3.
- **Internal PKI & Acquisition Gate**: Block new deployments that cannot rotate key-exchange and signature algorithms without code rewrites (crypto-agility gate).

## Orbit Security Perimeter Angle

For Orbit Security audits and client retainers, this disclosure provides an immediate, verifiable perimeter check:
- Flag public endpoints that fail `X25519MLKEM768` hybrid handshake negotiation as a 2027 PQC readiness gap.
- Pair existing TLS/HSTS/DNS perimeter scans with a CNSA 2.0 crypto-agility inventory checklist so clients avoid emergency 2027 certificate and edge migrations.

## Source Grounding

- NSA Advisory (2026-12-02): *Immediate Actions to Push Toward Post-Quantum* (CNSA 2.0)
- Joint Industry Statement (2026-12-02/03): OpenAI, Anthropic, Google, Apple, Cloudflare, Amazon, Microsoft, Meta, and Oracle
- Reporting corroborated across Anthropic disclosures, CyberScoop, The Hacker News, SecurityWeek, and Bitsight (December 2026)
