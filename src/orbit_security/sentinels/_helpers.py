# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Shared hostname safety, bucket classification, and facade monkeypatch helpers for cloud sentinels."""

from __future__ import annotations

import re
import sys
import urllib.parse
from typing import List, Tuple

from orbit_security.scanner import is_safe_host as _default_is_safe_host

INTENTIONAL_PUBLIC_BUCKET_PREFIXES: Tuple[str, ...] = ("helm", "charts", "crl", "ocsp", "pki")
_PKI_BUCKET_TOKENS: frozenset[str] = frozenset({"pki", "crl", "ocsp"})
_STATIC_CDN_TELEMETRY_LABEL_RE = re.compile(
    r"^(?:assets|static[a-z0-9_-]*|media|images|files|fp|fp(?=[a-z0-9]{6}$)(?=.*\d)[a-z0-9]{6}|tracking|telemetry|analytics)$"
)
_SENSITIVE_BUCKET_KEY_EXTENSIONS: Tuple[str, ...] = (
    ".sql",
    ".sql.gz",
    ".bak",
    ".backup",
    ".env",
    ".key",
    ".dump",
    ".sqlite",
    ".db",
    ".xlsx",
    ".csv",
    ".pdf",
    ".p12",
    ".pfx",
    ".jks",
)
_SENSITIVE_BUCKET_KEY_KEYWORDS: Tuple[str, ...] = (
    "secret",
    "credential",
    "password",
    "private",
    "confidential",
    "internal",
    "payroll",
    "salary",
    "backup",
    "dump",
    "investor",
    "pitch",
    "seed",
    "audit",
    "finance",
    "token",
    "apikey",
    "api_key",
)


def check_safe_host(host: str, **kwargs) -> bool:
    """Resolve ``is_safe_host`` through the ``cloud_sentinels`` facade when loaded so tests can patch it."""
    facade = sys.modules.get("orbit_security.cloud_sentinels")
    fn = getattr(facade, "is_safe_host", None) if facade is not None else None
    if callable(fn):
        return bool(fn(host, **kwargs))
    return bool(_default_is_safe_host(host, **kwargs))


def _clean_hostname(host: str) -> str:
    clean = (host or "").strip().lower().rstrip(".")
    if "://" in clean:
        clean = urllib.parse.urlparse(clean).hostname or clean
    return clean.split(":")[0]


def _is_pki_bucket_host(host: str) -> bool:
    """Return True for PKI/CA/CRL distribution hostnames (e.g. crl.pki.*, ocsp.*, prod-pki-cloud.*)."""
    clean = _clean_hostname(host)
    if not clean or "." not in clean:
        return False
    labels = clean.split(".")
    sub_labels = labels[:-2] if len(labels) >= 3 else labels[:1]
    for label in sub_labels:
        tokens = [tok for tok in re.split(r"[-_]+", label) if tok]
        if any(tok in _PKI_BUCKET_TOKENS for tok in tokens):
            return True
    return False


def is_intentional_public_bucket_host(host: str) -> bool:
    """Return True for hostnames backed by public-by-design chart/PKI buckets (helm.*, charts.*, crl.*, ocsp.*, *pki*)."""
    clean = _clean_hostname(host)
    if not clean or "." not in clean:
        return False
    first_label = clean.split(".", 1)[0]
    return first_label in INTENTIONAL_PUBLIC_BUCKET_PREFIXES or _is_pki_bucket_host(clean)


def has_sensitive_bucket_keys(xml_body: str, host: str = "") -> Tuple[bool, List[str]]:
    """Inspect XML bucket listing for proven sensitive/non-public object keys."""
    if not xml_body:
        return False, []
    keys = re.findall(r"<Key>(.*?)</Key>", xml_body, re.IGNORECASE)
    if not keys:
        return False, []
    is_pki_host = _is_pki_bucket_host(host)
    matched: List[str] = []
    for key in keys:
        key_clean = key.strip()
        key_low = key_clean.lower()
        if not key_clean or key_clean.endswith("/"):
            continue
        has_ext = any(key_low.endswith(ext) for ext in _SENSITIVE_BUCKET_KEY_EXTENSIONS)
        if not has_ext and key_low.endswith(".pem") and not is_pki_host:
            has_ext = True
        has_kw = any(kw in key_low for kw in _SENSITIVE_BUCKET_KEY_KEYWORDS)
        if has_ext or has_kw:
            matched.append(key_clean)
    return bool(matched), matched


def is_static_cdn_or_telemetry_host(host: str) -> bool:
    """Return True for obvious static/CDN/telemetry hostnames (assets.*, static*.*, media.*, images.*, files.*, fp.*, tracking.*, analytics.*)."""
    clean = _clean_hostname(host)
    if not clean or "." not in clean:
        return False
    first_label = clean.split(".", 1)[0]
    return bool(_STATIC_CDN_TELEMETRY_LABEL_RE.match(first_label))
