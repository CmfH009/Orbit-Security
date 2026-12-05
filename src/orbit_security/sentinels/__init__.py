# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Modular cloud perimeter, TLS, email authentication, GraphQL, and CORS sentinels."""

from __future__ import annotations

from orbit_security.sentinels._helpers import (  # noqa: F401
    INTENTIONAL_PUBLIC_BUCKET_PREFIXES,
    _PKI_BUCKET_TOKENS,
    _SENSITIVE_BUCKET_KEY_EXTENSIONS,
    _SENSITIVE_BUCKET_KEY_KEYWORDS,
    _STATIC_CDN_TELEMETRY_LABEL_RE,
    _clean_hostname,
    _is_pki_bucket_host,
    has_sensitive_bucket_keys,
    is_intentional_public_bucket_host,
    is_static_cdn_or_telemetry_host,
)
from orbit_security.sentinels.api_cors import (  # noqa: F401
    CorsMisconfigurationSentinel,
    GraphQLIntrospectionSentinel,
)
from orbit_security.sentinels.buckets import CloudBucketTakeoverSentinel  # noqa: F401
from orbit_security.sentinels.spf_auth import (  # noqa: F401
    _HAS_DNS_CACHE,
    EmailAuthPolicyAnalyzer,
    SPFLookupStatus,
    SPFNode,
    SPFTreeResolver,
    SPFTreeResult,
)
from orbit_security.sentinels.tls_cipher import PassiveTlsCipherSentinel  # noqa: F401

__all__ = [
    "INTENTIONAL_PUBLIC_BUCKET_PREFIXES",
    "CloudBucketTakeoverSentinel",
    "CorsMisconfigurationSentinel",
    "EmailAuthPolicyAnalyzer",
    "GraphQLIntrospectionSentinel",
    "PassiveTlsCipherSentinel",
    "SPFLookupStatus",
    "SPFNode",
    "SPFTreeResolver",
    "SPFTreeResult",
    "has_sensitive_bucket_keys",
    "is_intentional_public_bucket_host",
    "is_static_cdn_or_telemetry_host",
]
