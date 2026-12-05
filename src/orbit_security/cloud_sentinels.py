# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Orbit Security: Cloud Perimeter & Misconfiguration Sentinels compatibility facade.

Implementation is decomposed under ``orbit_security.sentinels``:
- ``_helpers.py``: Hostname normalization, PKI/CDN classifiers, and SSRF hook lookup
- ``buckets.py``: ``CloudBucketTakeoverSentinel``
- ``tls_cipher.py``: ``PassiveTlsCipherSentinel``
- ``spf_auth.py``: ``SPFTreeResolver`` and ``EmailAuthPolicyAnalyzer``
- ``api_cors.py``: ``GraphQLIntrospectionSentinel`` and ``CorsMisconfigurationSentinel``
"""

from __future__ import annotations

import logging

from orbit_security.scanner import is_safe_host  # noqa: F401
from orbit_security.sentinels import (  # noqa: F401
    _HAS_DNS_CACHE,
    INTENTIONAL_PUBLIC_BUCKET_PREFIXES,
    _PKI_BUCKET_TOKENS,
    _SENSITIVE_BUCKET_KEY_EXTENSIONS,
    _SENSITIVE_BUCKET_KEY_KEYWORDS,
    _STATIC_CDN_TELEMETRY_LABEL_RE,
    CloudBucketTakeoverSentinel,
    CorsMisconfigurationSentinel,
    EmailAuthPolicyAnalyzer,
    GraphQLIntrospectionSentinel,
    PassiveTlsCipherSentinel,
    SPFLookupStatus,
    SPFNode,
    SPFTreeResolver,
    SPFTreeResult,
    _clean_hostname,
    _is_pki_bucket_host,
    has_sensitive_bucket_keys,
    is_intentional_public_bucket_host,
    is_static_cdn_or_telemetry_host,
)

logger = logging.getLogger("orbit_security.cloud_sentinels")
