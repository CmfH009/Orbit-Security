# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""GraphQL schema introspection and CORS misconfiguration sentinels."""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional

from orbit_security.models import Severity
from orbit_security.sentinels._helpers import check_safe_host, is_static_cdn_or_telemetry_host

logger = logging.getLogger("orbit_security.cloud_sentinels")


class GraphQLIntrospectionSentinel:
    """Audits targets for publicly accessible GraphQL schema introspection endpoints."""

    COMMON_GRAPHQL_PATHS = [
        "/graphql",
        "/api/graphql",
        "/v1/graphql",
        "/__graphql",
        "/console/graphql",
        "/query",
    ]

    INTROSPECTION_QUERY = json.dumps({"query": "{ __schema { queryType { name } } }"}).encode("utf-8")

    @classmethod
    def audit_target(
        cls,
        target_domain: str,
        timeout: float = 3.5,
        mock_paths: Optional[Dict[str, Dict[str, Any]]] = None,
        blackboard: Any = None,
    ) -> Optional[Dict[str, Any]]:
        """Probes common GraphQL endpoints for active schema introspection."""
        host = target_domain.split(":")[0].strip().lower()
        safe = check_safe_host(host) if mock_paths is None else check_safe_host(host, resolve_dns=False)
        if not safe:
            return None

        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) OrbitSecurity/1.0",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

        result: Optional[Dict[str, Any]] = None

        if mock_paths is not None:
            for path, resp_dict in mock_paths.items():
                data = resp_dict.get("data", {})
                if isinstance(data, dict) and "__schema" in data:
                    result = cls._build_vulnerability(target_domain, path, data)
                    break
        else:
            for path in cls.COMMON_GRAPHQL_PATHS:
                url = f"https://{host}{path}"
                try:
                    req = urllib.request.Request(url, data=cls.INTROSPECTION_QUERY, headers=headers, method="POST")
                    with urllib.request.urlopen(req, timeout=timeout) as resp:
                        if getattr(resp, "status", getattr(resp, "code", 0)) == 200:
                            raw = resp.read().decode("utf-8", errors="ignore")
                            data_json = json.loads(raw)
                            data_obj = data_json.get("data")
                            if isinstance(data_obj, dict) and "__schema" in data_obj:
                                result = cls._build_vulnerability(target_domain, path, data_obj)
                                break
                except urllib.error.HTTPError:
                    continue
                except (urllib.error.URLError, TimeoutError, OSError):
                    break
                except Exception:
                    continue

        if result is not None and blackboard is not None:
            try:
                blackboard.publish(
                    event_type="GRAPHQL_INTROSPECTION_EXPOSED",
                    payload={
                        "domain": target_domain,
                        "endpoint_path": result.get("endpoint_path"),
                        "flaw_type": result.get("flaw_type"),
                        "severity": str(getattr(result.get("severity"), "value", result.get("severity"))),
                        "cvss_score": result.get("cvss_score"),
                        "evidence": result.get("evidence"),
                    },
                    source="graphql_introspection_sentinel",
                    topic="perimeter",
                )
            except Exception as exc:
                logger.debug(f"Blackboard publish error in GraphQLIntrospectionSentinel: {exc}")

        return result

    @classmethod
    def _build_vulnerability(cls, target_domain: str, path: str, schema_data: Dict[str, Any]) -> Dict[str, Any]:
        query_type = schema_data.get("__schema", {}).get("queryType", {}).get("name", "Query")
        evidence = (
            f"Production GraphQL schema introspection is enabled at 'https://{target_domain}{path}'. "
            f"Root Query type '{query_type}' and full schema definition retrieved via public POST request."
        )
        remediation = (
            "Disable schema introspection in production deployments. For Apollo Server, set `introspection: false`. "
            "For GraphQL Yoga or Envelop, enable the `useDisableIntrospection()` plugin for unauthenticated requests."
        )
        return {
            "vulnerable": True,
            "flaw_type": "graphql_introspection",
            "provider": "GraphQL",
            "target_domain": target_domain,
            "endpoint_path": path,
            "severity": Severity.MEDIUM,
            "cvss_score": 5.3,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "cwe_id": "CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
            "evidence": evidence,
            "remediation": remediation,
            "bounty_viability": "HIGH_CONFIDENCE",
        }


class CorsMisconfigurationSentinel:
    """Audits HTTP APIs for arbitrary origin reflection and credential exposure."""

    TEST_ORIGIN = "https://untrusted-adversary.com"
    NULL_ORIGIN = "null"

    @classmethod
    def probe_cors_headers(
        cls, url: str, origin: str, timeout: float = 3.5
    ) -> Dict[str, str]:
        """Sends an OPTIONS / GET request with an arbitrary Origin header and records CORS responses."""
        parsed = urllib.parse.urlparse(url)
        host = parsed.netloc.split(":")[0]
        if not check_safe_host(host):
            return {}

        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) OrbitSecurity/1.0",
            "Origin": origin,
        }
        res_headers: Dict[str, str] = {}

        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                for k, v in resp.headers.items():
                    res_headers[k.lower()] = v
        except urllib.error.HTTPError as e:
            for k, v in e.headers.items():
                res_headers[k.lower()] = v
        except Exception:
            pass

        return res_headers

    @classmethod
    def audit_target(
        cls,
        target_domain: str,
        timeout: float = 3.5,
        mock_responses: Optional[Dict[str, Dict[str, str]]] = None,
        blackboard: Any = None,
        authenticated_proof: bool = False,
    ) -> Optional[Dict[str, Any]]:
        """Audits domain for arbitrary CORS reflection with credentials."""
        host = target_domain.split(":")[0].strip().lower()
        safe = check_safe_host(host) if mock_responses is None else check_safe_host(host, resolve_dns=False)
        if not safe:
            return None

        url = f"https://{host}"
        result: Optional[Dict[str, Any]] = None
        is_static_cdn = is_static_cdn_or_telemetry_host(host)

        if mock_responses is not None:
            headers_origin = mock_responses.get(cls.TEST_ORIGIN, {})
        else:
            headers_origin = cls.probe_cors_headers(url, cls.TEST_ORIGIN, timeout=timeout)

        acao_origin = headers_origin.get("access-control-allow-origin", "").strip()
        acac_origin = headers_origin.get("access-control-allow-credentials", "").strip().lower()

        if acao_origin == cls.TEST_ORIGIN and acac_origin == "true":
            evidence = (
                f"Vulnerable CORS policy on '{target_domain}': Server blindly reflects untrusted Origin '{cls.TEST_ORIGIN}' "
                "in Access-Control-Allow-Origin while setting Access-Control-Allow-Credentials to true. "
                "Any third-party website can forge cross-origin requests with user session cookies and read responses."
            )
            remediation = (
                "Do not dynamically reflect untrusted Origin header values. Validate incoming Origin headers against an explicit, "
                "strict server-side whitelist before echoing in Access-Control-Allow-Origin. Never enable Access-Control-Allow-Credentials "
                "for untrusted or dynamic origins."
            )
            if authenticated_proof:
                sev, cvss_score, cvss_vec, viability = (
                    Severity.HIGH,
                    8.1,
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
                    "HIGH_CONFIDENCE",
                )
            elif is_static_cdn:
                sev, cvss_score, cvss_vec, viability = (
                    Severity.LOW,
                    3.7,
                    "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                    "INFORMATIONAL_LOW",
                )
                evidence += " [STATIC_CDN_TELEMETRY_HOST: unauthenticated CORS reflection on static/CDN/telemetry host]"
            else:
                sev, cvss_score, cvss_vec, viability = (
                    Severity.MEDIUM,
                    5.4,
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
                    "CONDITIONAL",
                )
                evidence += " [TIER_2_NEEDS_AUTH_PROOF: unauthenticated CORS reflection; verify with authenticated session/cookie replay proving sensitive user data exposure]"
            result = {
                "vulnerable": True,
                "flaw_type": "cors_arbitrary_origin_with_credentials",
                "provider": "API Gateway CORS",
                "target_domain": target_domain,
                "severity": sev,
                "cvss_score": cvss_score,
                "cvss_vector": cvss_vec,
                "cwe_id": "CWE-942: Permissive Cross-domain Policy with Untrusted Domains",
                "evidence": evidence,
                "remediation": remediation,
                "bounty_viability": viability,
                "authenticated_proof": authenticated_proof,
            }

        if result is None:
            if mock_responses is not None:
                headers_null = mock_responses.get(cls.NULL_ORIGIN, {})
            elif headers_origin:
                headers_null = cls.probe_cors_headers(url, cls.NULL_ORIGIN, timeout=timeout)
            else:
                headers_null = {}

            acao_null = headers_null.get("access-control-allow-origin", "").strip()
            acac_null = headers_null.get("access-control-allow-credentials", "").strip().lower()

            if acao_null == "null" and acac_null == "true":
                evidence = (
                    f"Dangerous CORS policy on '{target_domain}': Server explicitly trusts Origin 'null' "
                    "with Access-Control-Allow-Credentials set to true. "
                    "Sandboxed iframes (e.g. <iframe sandbox='allow-scripts'>) and local file contexts send Origin: null, "
                    "allowing attackers to bypass same-origin protections."
                )
                remediation = (
                    "Remove 'null' from trusted origin lists. 'null' origins can be easily generated by sandboxed iframes and "
                    "attacker-controlled data URI contexts."
                )
                if authenticated_proof:
                    sev, cvss_score, cvss_vec, viability = (
                        Severity.HIGH,
                        7.1,
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N",
                        "HIGH_CONFIDENCE",
                    )
                elif is_static_cdn:
                    sev, cvss_score, cvss_vec, viability = (
                        Severity.LOW,
                        3.7,
                        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                        "INFORMATIONAL_LOW",
                    )
                    evidence += " [STATIC_CDN_TELEMETRY_HOST: unauthenticated CORS reflection on static/CDN/telemetry host]"
                else:
                    sev, cvss_score, cvss_vec, viability = (
                        Severity.MEDIUM,
                        5.4,
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
                        "CONDITIONAL",
                    )
                    evidence += " [TIER_2_NEEDS_AUTH_PROOF: unauthenticated CORS reflection; verify with authenticated session/cookie replay proving sensitive user data exposure]"
                result = {
                    "vulnerable": True,
                    "flaw_type": "cors_null_origin_with_credentials",
                    "provider": "API Gateway CORS",
                    "target_domain": target_domain,
                    "severity": sev,
                    "cvss_score": cvss_score,
                    "cvss_vector": cvss_vec,
                    "cwe_id": "CWE-942: Permissive Cross-domain Policy with Untrusted Domains",
                    "evidence": evidence,
                    "remediation": remediation,
                    "bounty_viability": viability,
                    "authenticated_proof": authenticated_proof,
                }

        if result is None and acao_origin == "*":
            result = {
                "vulnerable": True,
                "flaw_type": "cors_wildcard_origin",
                "provider": "API Gateway CORS",
                "target_domain": target_domain,
                "severity": Severity.LOW,
                "cvss_score": 3.7,
                "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                "cwe_id": "CWE-942: Permissive Cross-domain Policy with Untrusted Domains",
                "evidence": f"Domain '{target_domain}' publishes wildcard Access-Control-Allow-Origin: * on endpoint.",
                "remediation": "Restrict Access-Control-Allow-Origin to authorized domain list if this endpoint handles authenticated user data.",
                "bounty_viability": "INFORMATIONAL_LOW",
            }

        if result is not None and blackboard is not None:
            try:
                blackboard.publish(
                    event_type="CORS_MISCONFIGURATION_DETECTED",
                    payload={
                        "domain": target_domain,
                        "flaw_type": result.get("flaw_type"),
                        "severity": str(getattr(result.get("severity"), "value", result.get("severity"))),
                        "cvss_score": result.get("cvss_score"),
                        "evidence": result.get("evidence"),
                    },
                    source="cors_misconfiguration_sentinel",
                    topic="perimeter",
                )
            except Exception as exc:
                logger.debug(f"Blackboard publish error in CorsMisconfigurationSentinel: {exc}")

        return result
