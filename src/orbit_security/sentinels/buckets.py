# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Cloud storage bucket takeover and open listing sentinel."""

from __future__ import annotations

import logging
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from orbit_security.models import Severity
from orbit_security.sentinels._helpers import (
    check_safe_host,
    has_sensitive_bucket_keys,
    is_intentional_public_bucket_host,
)

logger = logging.getLogger("orbit_security.cloud_sentinels")


class CloudBucketTakeoverSentinel:
    """Detects dangling, unallocated cloud storage buckets referenced by DNS CNAME or endpoints."""

    BUCKET_CNAME_PATTERNS = {
        "AWS S3": [
            r"s3\.amazonaws\.com",
            r"s3-website[.-]",
            r"\.s3\.[a-z0-9-]+\.amazonaws\.com",
            r"\.s3\.amazonaws\.com",
        ],
        "Google Cloud Storage": [
            r"storage\.googleapis\.com",
            r"c\.storage\.googleapis\.com",
        ],
        "Azure Blob Storage": [
            r"blob\.core\.windows\.net",
            r"web\.core\.windows\.net",
        ],
        "DigitalOcean Spaces": [
            r"digitaloceanspaces\.com",
        ],
    }

    TAKEOVER_FINGERPRINTS = {
        "AWS S3": [
            "NoSuchBucket",
            "The specified bucket does not exist",
            "<Code>NoSuchBucket</Code>",
        ],
        "Google Cloud Storage": [
            "NoSuchBucket",
            "The specified bucket does not exist",
        ],
        "Azure Blob Storage": [
            "BlobNotFound",
            "The specified blob does not exist",
            "ServerNotFound",
            "ContainerNotFound",
            "The specified account does not exist",
        ],
        "DigitalOcean Spaces": [
            "NoSuchBucket",
            "The specified bucket does not exist",
        ],
    }

    OPEN_LISTING_FINGERPRINTS = [
        "<ListBucketResult",
        "<ListAllMyBucketsResult",
    ]

    @classmethod
    def identify_provider_from_cname(cls, cname: str) -> Optional[str]:
        """Matches a CNAME target against known cloud storage providers."""
        if not cname:
            return None
        cname_lower = cname.lower().strip().rstrip(".")
        for provider, patterns in cls.BUCKET_CNAME_PATTERNS.items():
            for pat in patterns:
                if re.search(pat, cname_lower):
                    return provider
        return None

    @classmethod
    def probe_http_body(cls, domain_or_url: str, timeout: float = 3.5) -> Tuple[int, str]:
        """Fetches HTTP response status and body safely with SSRF protections."""
        url = domain_or_url if domain_or_url.startswith(("http://", "https://")) else f"https://{domain_or_url}"
        parsed = urllib.parse.urlparse(url)
        host = parsed.netloc.split(":")[0]

        if not check_safe_host(host):
            return (0, "")

        headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) OrbitSecurity/1.0"}
        for scheme in ("https", "http"):
            target = f"{scheme}://{host}"
            try:
                req = urllib.request.Request(target, headers=headers)
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    status = getattr(resp, "status", getattr(resp, "code", 200))
                    body = resp.read(4096).decode("utf-8", errors="ignore")
                    return (status, body)
            except urllib.error.HTTPError as e:
                try:
                    body = e.read(4096).decode("utf-8", errors="ignore")
                    return (e.code, body)
                except Exception:
                    return (e.code, "")
            except Exception:
                continue

        return (0, "")

    @classmethod
    def audit_target(
        cls,
        target_domain: str,
        cname_target: Optional[str] = None,
        mock_body: Optional[str] = None,
        mock_status: Optional[int] = None,
        blackboard: Any = None,
    ) -> Optional[Dict[str, Any]]:
        """Audits target for orphaned cloud storage bucket takeover or public listing."""
        provider = cls.identify_provider_from_cname(cname_target or "")
        body = mock_body
        status = mock_status

        if body is None:
            status, body = cls.probe_http_body(target_domain)

        if not body:
            return None

        result: Optional[Dict[str, Any]] = None

        # Check for Open Public Bucket Listing (Data Exposure)
        for open_fp in cls.OPEN_LISTING_FINGERPRINTS:
            if open_fp.lower() in body.lower():
                is_intentional_public = is_intentional_public_bucket_host(target_domain)
                has_sensitive_keys, matched_keys = has_sensitive_bucket_keys(body, target_domain)
                if is_intentional_public and not has_sensitive_keys:
                    sev = Severity.LOW
                    cvss_score = 3.1
                    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
                    viability = "INFORMATIONAL_LOW"
                    ev_text = (
                        f"Public cloud storage bucket listing is exposed on '{target_domain}'. "
                        f"Signature match: '{open_fp}'. "
                        "[INTENTIONAL_PUBLIC_BUCKET: public-by-design chart/PKI host without proven sensitive object keys]"
                    )
                else:
                    sev = Severity.HIGH
                    cvss_score = 7.5
                    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
                    viability = "HIGH_CONFIDENCE"
                    ev_text = f"Public cloud storage bucket listing is exposed on '{target_domain}'. Signature match: '{open_fp}'."
                    if matched_keys:
                        ev_text += f" Sensitive keys proven: {', '.join(matched_keys[:5])}."
                result = {
                    "vulnerable": True,
                    "flaw_type": "open_cloud_bucket",
                    "provider": provider or "Cloud Storage",
                    "cname_target": cname_target,
                    "target_domain": target_domain,
                    "severity": sev,
                    "cvss_score": cvss_score,
                    "cvss_vector": cvss_vector,
                    "cwe_id": "CWE-284: Improper Access Control",
                    "evidence": ev_text,
                    "remediation": "Disable public READ permissions on the cloud storage bucket and remove 'AllUsers' / 'AllAuthenticatedUsers' ACL grants.",
                    "bounty_viability": viability,
                }
                break

        # Check for Orphaned / Dangling Bucket Takeover
        if result is None:
            providers_to_check = [provider] if provider else list(cls.TAKEOVER_FINGERPRINTS.keys())
            for prov in providers_to_check:
                fps = cls.TAKEOVER_FINGERPRINTS.get(prov, [])
                for fp in fps:
                    if fp.lower() in body.lower():
                        cname_str = f" pointing to '{cname_target}'" if cname_target else ""
                        evidence = (
                            f"Dangling {prov} storage bucket detected on '{target_domain}'{cname_str}. "
                            f"Response body matches unallocated bucket signature: '{fp}'."
                        )
                        remediation = (
                            f"Either create/claim the matching {prov} bucket name in your cloud account to prevent third-party "
                            "registration, or remove the dangling DNS CNAME record."
                        )
                        result = {
                            "vulnerable": True,
                            "flaw_type": "cloud_storage_takeover",
                            "provider": prov,
                            "cname_target": cname_target,
                            "target_domain": target_domain,
                            "severity": Severity.HIGH,
                            "cvss_score": 8.6,
                            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:H/A:N",
                            "cwe_id": "CWE-284: Improper Access Control",
                            "evidence": evidence,
                            "remediation": remediation,
                            "bounty_viability": "HIGH_CONFIDENCE",
                        }
                        break
                if result is not None:
                    break

        if result is not None and blackboard is not None:
            try:
                blackboard.publish(
                    event_type="DANGLING_CLOUD_RESOURCE_DETECTED",
                    payload={
                        "domain": target_domain,
                        "provider": result.get("provider"),
                        "cname_target": cname_target,
                        "flaw_type": result.get("flaw_type"),
                        "severity": str(getattr(result.get("severity"), "value", result.get("severity"))),
                        "evidence": result.get("evidence"),
                    },
                    source="cloud_resource_sweeper",
                    topic="perimeter",
                )
            except Exception as exc:
                logger.debug(f"Blackboard publish error in CloudBucketTakeoverSentinel.audit_target: {exc}")

        return result

    @classmethod
    def sweep_cloud_fleet(
        cls,
        targets: List[Dict[str, Any]],
        blackboard: Any = None,
    ) -> Dict[str, Any]:
        """Autonomous Dangling Cloud Resource Sweeper across a multi-domain fleet (Project #11)."""
        findings: List[Dict[str, Any]] = []
        for item in targets or []:
            domain = str(item.get("domain", "") or "").strip()
            if not domain:
                continue
            cname_target = item.get("cname_target")
            mock_body = item.get("mock_body")
            mock_status = item.get("mock_status")
            res = cls.audit_target(
                target_domain=domain,
                cname_target=cname_target,
                mock_body=mock_body,
                mock_status=mock_status,
                blackboard=blackboard,
            )
            if res and res.get("vulnerable"):
                findings.append(res)

        return {
            "total_swept": len(targets or []),
            "vulnerable_count": len(findings),
            "findings": findings,
        }
