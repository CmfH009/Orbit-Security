# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Offline Ed25519 commercial license verification, key rotation, AGPLv3 attribution,
and deterministic SHA-256 audit provenance receipts for Orbit Security.

Design invariants:
- Audited cryptography library (Ed25519 via OpenSSL/BoringSSL); zero home-rolled crypto.
- Explicit domain separation prefix: ``b"orbit-security-license-v1\\n"``.
- Strict canonical UTF-8 JSON payload verification (sorted keys, compact separators).
- Key-ID (``kid``) rotation keyring; untrusted inline public keys are never accepted.
- Zero phone-home telemetry or network calls.
- Fail-closed: any malformed, tampered, expired, or unverified key stays in free
  AGPL-3.0-or-later mode (all scanning capabilities remain 100% free; Section 7(b)
  attribution stays intact and ``--white-label`` is not unlocked).
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import hmac
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple

from orbit_security import __version__ as ORBIT_VERSION

TOKEN_PREFIX = "ORBIT1"
DOMAIN_SEPARATOR = b"orbit-security-license-v1\n"
DEFAULT_CLOCK_SKEW_SECONDS = 300
MAX_TOKEN_LENGTH = 8192

AGPL_ATTRIBUTION_TEXT = (
    "Powered by Orbit Security (AGPL-3.0-or-later) — https://github.com/CmfH009/Orbit-Security"
)
AGPL_SHORT_ATTRIBUTION = "Powered by Orbit Security (AGPL-3.0-or-later)"

# Canonical commercial tier caps aligned with COMMERCIAL_PRICING_CATALOG ($29 / $59 / $99 + OEM).
TIER_MAX_DOMAINS: Dict[str, int] = {
    "starter": 15,
    "growth": 40,
    "pro": 100,
    "oem": 10000,
}

DEFAULT_COMMERCIAL_FEATURES: Tuple[str, ...] = (
    "commercial_saas",
    "non_agpl",
    "white_label",
)

# Production public keyring indexed by `kid`. Private keys NEVER live in source control;
# operators bind ORBIT_LICENSE_ED25519_PRIVATE_KEY in Cloudflare Workers Secrets and
# pin the corresponding base64 raw 32-byte public key here (or via env keyring overrides).
DEFAULT_PUBLIC_KEYRING: Dict[str, str] = {
    "k1": "+qfq3G/xAADK42rGaZFUkkcaVR42gFAuDTL6DKj4AKQ=",
}

_KID_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


@dataclasses.dataclass(frozen=True)
class LicenseVerificationResult:
    """Immutable result of offline Ed25519 license verification."""

    valid: bool
    mode: str  # "commercial" or "agpl"
    reason: str
    tier: Optional[str] = None
    holder: Optional[str] = None
    email: Optional[str] = None
    max_domains: int = 0
    features: Tuple[str, ...] = ()
    kid: Optional[str] = None
    issued_at: Optional[int] = None
    expires_at: Optional[int] = None
    sub_id: Optional[str] = None
    source: str = "none"

    @property
    def allows_white_label(self) -> bool:
        return self.valid and self.mode == "commercial" and "white_label" in self.features

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "mode": self.mode,
            "license_expression": (
                "LicenseRef-Orbit-Commercial" if self.valid else "AGPL-3.0-or-later"
            ),
            "reason": self.reason,
            "tier": self.tier,
            "holder": self.holder,
            "email": self.email,
            "max_domains": self.max_domains,
            "features": list(self.features),
            "allows_white_label": self.allows_white_label,
            "kid": self.kid,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "sub_id": self.sub_id,
            "source": self.source,
            "tool_version": ORBIT_VERSION,
        }


def _is_exact_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode_strict(segment: str) -> Optional[bytes]:
    if not segment or not _B64URL_RE.match(segment):
        return None
    pad = "=" * ((4 - (len(segment) % 4)) % 4)
    try:
        decoded = base64.urlsafe_b64decode(segment + pad)
    except Exception:
        return None
    if _b64url_encode(decoded) != segment:
        return None
    return decoded


def canonical_json_bytes(obj: Mapping[str, Any]) -> bytes:
    """Serialize a JSON object canonically (sorted keys, compact UTF-8, zero whitespace)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def generate_ed25519_keypair() -> Tuple[str, str]:
    """Generate a fresh Ed25519 keypair returning (pkcs8_private_pem, raw_public_b64)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pub_b64 = base64.b64encode(pub_raw).decode("ascii")
    return priv_pem, pub_b64


def _load_ed25519_public_key(encoded: str) -> Optional[Any]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    raw_text = (encoded or "").strip()
    if not raw_text:
        return None
    if "BEGIN PUBLIC KEY" in raw_text:
        try:
            loaded = serialization.load_pem_public_key(raw_text.encode("ascii"))
            return loaded if isinstance(loaded, Ed25519PublicKey) else None
        except Exception:
            return None
    try:
        pad = "=" * ((4 - (len(raw_text) % 4)) % 4)
        raw_bytes = base64.urlsafe_b64decode(raw_text.replace("+", "-").replace("/", "_") + pad)
        if len(raw_bytes) != 32:
            return None
        return Ed25519PublicKey.from_public_bytes(raw_bytes)
    except Exception:
        return None


def resolve_keyring(
    keyring: Optional[Mapping[str, str]] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, str]:
    """Resolve trusted Ed25519 public keyring from explicit arg, env overrides, and defaults."""
    if keyring is not None:
        return {str(k): str(v) for k, v in keyring.items() if k and v}

    resolved: Dict[str, str] = dict(DEFAULT_PUBLIC_KEYRING)
    env_map = os.environ if env is None else env

    raw_json = str(env_map.get("ORBIT_LICENSE_KEYRING_JSON") or "").strip()
    if raw_json:
        try:
            parsed = json.loads(raw_json)
            if isinstance(parsed, dict):
                for k, v in parsed.items():
                    if isinstance(k, str) and isinstance(v, str) and _KID_RE.match(k):
                        resolved[k] = v.strip()
        except Exception:
            pass

    single_pub = str(env_map.get("ORBIT_LICENSE_PUBLIC_KEY_B64") or "").strip()
    if single_pub:
        single_kid = str(env_map.get("ORBIT_LICENSE_PUBLIC_KEY_KID") or "k1").strip() or "k1"
        if _KID_RE.match(single_kid):
            resolved[single_kid] = single_pub

    return resolved


def mint_license_key(
    *,
    private_key_pem: str,
    kid: str,
    tier: str,
    holder: str,
    email: str = "",
    max_domains: Optional[int] = None,
    features: Optional[Sequence[str]] = None,
    issued_at: Optional[int] = None,
    expires_at: Optional[int] = None,
    validity_days: int = 35,
    sub_id: str = "",
) -> str:
    """Sign a canonical Orbit Security v1 commercial license token using Ed25519."""
    tier_norm = tier.strip().lower()
    if tier_norm not in TIER_MAX_DOMAINS:
        raise ValueError(f"Unsupported license tier: {tier!r}")
    if not _KID_RE.match(kid):
        raise ValueError(f"Invalid key ID: {kid!r}")
    holder_clean = holder.strip()
    if not holder_clean or len(holder_clean) > 160:
        raise ValueError("License holder must be 1..160 characters.")

    now_ts = int(time.time()) if issued_at is None else int(issued_at)
    exp_ts = (now_ts + max(1, int(validity_days)) * 86400) if expires_at is None else int(expires_at)
    if exp_ts <= now_ts:
        raise ValueError("expires_at must be strictly greater than issued_at.")

    domains_cap = TIER_MAX_DOMAINS[tier_norm] if max_domains is None else int(max_domains)
    if domains_cap <= 0:
        raise ValueError("max_domains must be positive.")

    feat_list = sorted({str(f).strip() for f in (features or DEFAULT_COMMERCIAL_FEATURES) if str(f).strip()})

    payload: Dict[str, Any] = {
        "email": str(email or "").strip()[:160],
        "exp": exp_ts,
        "features": feat_list,
        "holder": holder_clean,
        "iat": now_ts,
        "kid": kid,
        "max_domains": domains_cap,
        "sub_id": str(sub_id or "").strip()[:128],
        "tier": tier_norm,
        "v": 1,
    }

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv_loaded = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    if not isinstance(priv_loaded, Ed25519PrivateKey):
        raise ValueError("Private key must be an Ed25519 key.")

    payload_bytes = canonical_json_bytes(payload)
    signature = priv_loaded.sign(DOMAIN_SEPARATOR + payload_bytes)
    return f"{TOKEN_PREFIX}.{_b64url_encode(payload_bytes)}.{_b64url_encode(signature)}"


def verify_license_key(
    token: Optional[str],
    *,
    keyring: Optional[Mapping[str, str]] = None,
    env: Optional[Mapping[str, str]] = None,
    now: Optional[int] = None,
    clock_skew_seconds: int = DEFAULT_CLOCK_SKEW_SECONDS,
    source: str = "explicit",
) -> LicenseVerificationResult:
    """Strictly verify an Orbit Security commercial license key completely offline."""
    if not token or not isinstance(token, str):
        return LicenseVerificationResult(valid=False, mode="agpl", reason="missing_token", source="none")

    cleaned = token.strip()
    if not cleaned or len(cleaned) > MAX_TOKEN_LENGTH:
        return LicenseVerificationResult(valid=False, mode="agpl", reason="malformed_token", source=source)

    parts = cleaned.split(".")
    if len(parts) != 3 or parts[0] != TOKEN_PREFIX:
        return LicenseVerificationResult(valid=False, mode="agpl", reason="invalid_format", source=source)

    raw_payload = _b64url_decode_strict(parts[1])
    raw_sig = _b64url_decode_strict(parts[2])
    if raw_payload is None or raw_sig is None or len(raw_sig) != 64:
        return LicenseVerificationResult(valid=False, mode="agpl", reason="invalid_encoding", source=source)

    try:
        payload = json.loads(raw_payload.decode("utf-8"))
    except Exception:
        return LicenseVerificationResult(valid=False, mode="agpl", reason="invalid_json", source=source)

    if not isinstance(payload, dict):
        return LicenseVerificationResult(valid=False, mode="agpl", reason="invalid_payload_type", source=source)

    # Reject non-canonical JSON (duplicate keys, whitespace smuggling, unsorted keys)
    canonical_bytes = canonical_json_bytes(payload)
    if not hmac.compare_digest(raw_payload, canonical_bytes):
        return LicenseVerificationResult(valid=False, mode="agpl", reason="non_canonical_payload", source=source)

    # Validate payload schema strictly before trusting any fields
    if payload.get("v") != 1 or not _is_exact_int(payload.get("v")):
        return LicenseVerificationResult(valid=False, mode="agpl", reason="unsupported_version", source=source)

    kid = payload.get("kid")
    if not isinstance(kid, str) or not _KID_RE.match(kid):
        return LicenseVerificationResult(valid=False, mode="agpl", reason="invalid_kid", source=source)

    tier = payload.get("tier")
    if not isinstance(tier, str) or tier not in TIER_MAX_DOMAINS:
        return LicenseVerificationResult(valid=False, mode="agpl", reason="invalid_tier", source=source)

    holder = payload.get("holder")
    if not isinstance(holder, str) or not holder.strip() or len(holder) > 160:
        return LicenseVerificationResult(valid=False, mode="agpl", reason="invalid_holder", source=source)

    email = payload.get("email", "")
    if not isinstance(email, str) or len(email) > 160:
        return LicenseVerificationResult(valid=False, mode="agpl", reason="invalid_email", source=source)

    max_domains = payload.get("max_domains")
    if not _is_exact_int(max_domains) or max_domains <= 0:
        return LicenseVerificationResult(valid=False, mode="agpl", reason="invalid_max_domains", source=source)

    features = payload.get("features")
    if not isinstance(features, list) or not all(isinstance(f, str) and f.strip() for f in features):
        return LicenseVerificationResult(valid=False, mode="agpl", reason="invalid_features", source=source)

    iat = payload.get("iat")
    exp = payload.get("exp")
    if not _is_exact_int(iat) or not _is_exact_int(exp) or exp <= iat:
        return LicenseVerificationResult(valid=False, mode="agpl", reason="invalid_timestamps", source=source)

    sub_id = payload.get("sub_id", "")
    if not isinstance(sub_id, str) or len(sub_id) > 128:
        return LicenseVerificationResult(valid=False, mode="agpl", reason="invalid_sub_id", source=source)

    # Look up public key in trusted keyring (never accept inline untrusted keys)
    active_keyring = resolve_keyring(keyring, env=env)
    pub_encoded = active_keyring.get(kid)
    if not pub_encoded:
        return LicenseVerificationResult(valid=False, mode="agpl", reason="unknown_kid", kid=kid, source=source)

    pub_key = _load_ed25519_public_key(pub_encoded)
    if pub_key is None:
        return LicenseVerificationResult(valid=False, mode="agpl", reason="invalid_keyring_entry", kid=kid, source=source)

    # Audited constant-time Ed25519 signature verification with explicit domain separation
    from cryptography.exceptions import InvalidSignature

    try:
        pub_key.verify(raw_sig, DOMAIN_SEPARATOR + raw_payload)
    except InvalidSignature:
        return LicenseVerificationResult(valid=False, mode="agpl", reason="invalid_signature", kid=kid, source=source)
    except Exception:
        return LicenseVerificationResult(valid=False, mode="agpl", reason="verification_error", kid=kid, source=source)

    # Clock skew & expiry checks
    now_ts = int(time.time()) if now is None else int(now)
    skew = max(0, int(clock_skew_seconds))
    if now_ts < (iat - skew):
        return LicenseVerificationResult(
            valid=False, mode="agpl", reason="not_yet_valid", kid=kid, issued_at=iat, expires_at=exp, source=source
        )
    if now_ts > (exp + skew):
        return LicenseVerificationResult(
            valid=False, mode="agpl", reason="expired", kid=kid, issued_at=iat, expires_at=exp, source=source
        )

    return LicenseVerificationResult(
        valid=True,
        mode="commercial",
        reason="ok",
        tier=tier,
        holder=holder.strip(),
        email=email.strip(),
        max_domains=max_domains,
        features=tuple(sorted(set(features))),
        kid=kid,
        issued_at=iat,
        expires_at=exp,
        sub_id=sub_id.strip(),
        source=source,
    )


def resolve_license_token(
    explicit_token: Optional[str] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
    default_file: Optional[Path] = None,
) -> Tuple[Optional[str], str]:
    """Resolve license token with strict precedence: explicit arg > env var > key file."""
    if explicit_token and str(explicit_token).strip():
        return str(explicit_token).strip(), "explicit"

    env_map = os.environ if env is None else env
    env_tok = str(env_map.get("ORBIT_LICENSE_KEY") or "").strip()
    if env_tok:
        return env_tok, "env:ORBIT_LICENSE_KEY"

    file_override = str(env_map.get("ORBIT_LICENSE_FILE") or "").strip()
    key_path = Path(file_override) if file_override else (default_file or (Path.home() / ".orbit-security" / "license.key"))
    try:
        if key_path.is_file():
            content = key_path.read_text(encoding="utf-8").strip()
            if content:
                first_line = content.splitlines()[0].strip()
                if first_line:
                    return first_line, f"file:{key_path}"
    except Exception:
        pass

    return None, "none"


def resolve_license_status(
    explicit_token: Optional[str] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
    keyring: Optional[Mapping[str, str]] = None,
    now: Optional[int] = None,
    default_file: Optional[Path] = None,
) -> LicenseVerificationResult:
    """Resolve and cryptographically verify the active Orbit Security license offline."""
    token, source = resolve_license_token(explicit_token, env=env, default_file=default_file)
    if not token:
        return LicenseVerificationResult(valid=False, mode="agpl", reason="no_license_configured", source="none")
    return verify_license_key(token, keyring=keyring, env=env, now=now, source=source)


def is_white_label_authorized(
    *,
    white_label: bool = False,
    license_status: Optional[LicenseVerificationResult] = None,
) -> bool:
    """Return True strictly when --white-label is requested AND backed by a valid commercial license."""
    return bool(white_label and license_status is not None and license_status.allows_white_label)


def compute_content_sha256(payload: Any) -> str:
    """Compute a deterministic SHA-256 hex digest over canonical JSON content."""
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def build_audit_receipt(
    payload: Mapping[str, Any],
    *,
    license_status: Optional[LicenseVerificationResult] = None,
    white_label: bool = False,
) -> Dict[str, Any]:
    """Build a deterministic SHA-256 provenance receipt for generated audit reports."""
    wl_active = is_white_label_authorized(white_label=white_label, license_status=license_status)
    commercial_active = bool(license_status is not None and license_status.valid)
    digest = compute_content_sha256(payload)
    return {
        "schema": "orbit-audit-receipt/v1",
        "tool": "orbit-security",
        "tool_version": ORBIT_VERSION,
        "license_mode": "commercial" if commercial_active else "agpl-3.0-or-later",
        "white_label": wl_active,
        "license_tier": license_status.tier if commercial_active and license_status else None,
        "license_holder": license_status.holder if commercial_active and license_status else None,
        "sha256": digest,
        "attribution": None if wl_active else AGPL_ATTRIBUTION_TEXT,
    }


def load_notice_text() -> str:
    """Return the repository NOTICE text (falling back to embedded AGPLv3 Section 7(b) notice)."""
    repo_notice = Path(__file__).resolve().parent.parent.parent / "NOTICE"
    if repo_notice.is_file():
        try:
            return repo_notice.read_text(encoding="utf-8")
        except Exception:
            pass
    return (
        "Orbit Security — Dual-License & AGPLv3 Section 7(b) Notice\n"
        "Copyright (c) 2026 Carson (CmfH009)\n"
        "SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial\n\n"
        "Free open-source use under GNU AGPL-3.0-or-later requires preserving Orbit Security\n"
        "attribution notices pursuant to Section 7(b). For white-label removal and commercial\n"
        "SaaS / non-AGPL rights, see LICENSE-COMMERCIAL.md.\n"
    )
