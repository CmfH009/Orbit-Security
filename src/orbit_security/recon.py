#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Orbit Recon (orbit_security.recon)

Autonomous Attack Surface, DNS Hygiene & Perimeter Reconnaissance Engine & CLI.
Part of the Orbit Security Intelligence Suite (https://cmfh009.github.io/Orbit-Security/).
"""

import argparse
import json
import socket
import sys
from dataclasses import asdict
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse


try:
    import dns.resolver
    from orbit_security.dns_cache import get_orbit_sync_resolver

    HAS_DNS = True
except ImportError:
    HAS_DNS = False

try:
    import httpx

    HAS_HTTPX = True
except ImportError:
    import urllib.request

    HAS_HTTPX = False

from orbit_security.egress_guard import (
    EgressViolationError,
    create_guarded_httpx_client,
    enforce_egress_or_raise,
)
from orbit_security.scanner import PublicHostOnlyRoE, is_safe_host
from orbit_security.signatures import SAAS_TAKEOVER_SIGNATURES
from orbit_security.remediation import DnsRemediationGenerator
from orbit_security.input_sanitizer import sanitize_domain, SecurityValidationError
from orbit_security.cisa_kev import CisaKevCatalog
from orbit_security.epss import EpssCorrelator
from orbit_security.scanner import PassiveTakeoverDetector
from orbit_security.scoring import (
    MISSING_HEADER_TITLES,
    TAKEOVER_CLASS_KEY,
    TAKEOVER_TITLE,
    ScoreItem,
    Severity,
    exposure_severity,
    is_static_hosting_domain,
    missing_header_severity,
    score_findings,
)

CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"

BANNER = f"""{CYAN}{BOLD}
  ___       _     _ _     ____                      
 / _ \\ _ __| |__ (_) |_  |  _ \\ ___  ___ ___  _ __  
| | | | '__| '_ \\| | __| | |_) / _ \\/ __/ _ \\| '_ \\ 
| |_| | |  | |_) | | |_  |  _ <  __/ (_| (_) | | | |
 \\___/|_|  |_.__/|_|\\__| |_| \\_\\___|\\___\\___/|_| |_|
{DIM}  Autonomous Perimeter Hygiene & Attack Surface Scout{RESET}
"""

SENSITIVE_PATHS = [
    ("/.git/HEAD", "ref: refs/heads/"),
    ("/.git/config", "[core]"),
    ("/.env", "DB_PASSWORD"),
    ("/.env.local", "API_KEY"),
    ("/wp-config.php.bak", "DB_NAME"),
    ("/wp-config.php.old", "DB_NAME"),
    ("/phpinfo.php", "phpinfo()"),
    ("/.DS_Store", "\x00\x00\x00\x01Bud1"),
    ("/vendor/composer/installed.json", '"packages"'),
    ("/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "php://input"),
]

SECURITY_HEADERS = [
    ("Strict-Transport-Security", "Enforces encrypted HTTPS connections (HSTS)"),
    ("Content-Security-Policy", "Prevents XSS, data injection, and malicious frames"),
    ("X-Frame-Options", "Mitigates Clickjacking attacks"),
    ("X-Content-Type-Options", "Prevents MIME-sniffing exploits"),
    ("Referrer-Policy", "Controls referrer leakage to external origins"),
    ("Permissions-Policy", "Restricts camera, microphone, and geolocation APIs"),
    ("Cross-Origin-Opener-Policy", "Isolates browsing contexts against Spectre/XS-Leaks"),
]


def resolve_dns(domain: str) -> Dict[str, Any]:
    res: Dict[str, Any] = {
        "cname": None,
        "a_records": [],
        "mx_records": [],
        "dmarc_record": None,
        "bimi_record": None,
        "mta_sts_record": None,
        "caa_records": [],
        "dangling_risk": False,
        "matched_service": None,
        "remediation": None,
    }

    if not is_safe_host(domain):
        res["error"] = "Target domain resolves to private, loopback, or cloud metadata address (SSRF blocked)."
        return res

    if HAS_DNS:
        resolver = get_orbit_sync_resolver(timeout=4.0)

        try:
            answers = resolver.resolve(domain, "CNAME")
            for rdata in answers:
                res["cname"] = str(rdata.target).rstrip(".")
        except Exception:
            pass

        try:
            answers = resolver.resolve(domain, "A")
            for rdata in answers:
                res["a_records"].append(str(rdata))
        except Exception:
            pass

        try:
            answers = resolver.resolve(domain, "MX")
            for rdata in answers:
                res["mx_records"].append(str(rdata.exchange).rstrip("."))
        except Exception:
            pass

        try:
            answers = resolver.resolve(f"_dmarc.{domain}", "TXT")
            for rdata in answers:
                res["dmarc_record"] = b"".join(rdata.strings).decode("utf-8", errors="ignore")
                break
        except Exception:
            pass

        labels = domain.split(".")
        is_sub = len(labels) > 2
        org_domain = ".".join(labels[-2:]) if is_sub else domain
        is_static = is_static_hosting_domain(domain)

        if not res.get("dmarc_record") and is_sub:
            try:
                org_answers = resolver.resolve(f"_dmarc.{org_domain}", "TXT")
                for rdata in org_answers:
                    res["dmarc_record"] = b"".join(rdata.strings).decode("utf-8", errors="ignore")
                    break
            except Exception:
                pass

        if not res.get("dmarc_record") and (is_static or not res["mx_records"]):
            if is_sub:
                try:
                    org_txt = resolver.resolve(org_domain, "TXT")
                    for rdata in org_txt:
                        t = b"".join(rdata.strings).decode("utf-8", errors="ignore")
                        if t.startswith("v=spf1") and ("-all" in t or "~all" in t):
                            res["dmarc_record"] = f"Protected: RFC 7505 Non-Sending Host (Isolated via {org_domain} -all)"
                            break
                except Exception:
                    pass
            if not res.get("dmarc_record") and is_static:
                res["dmarc_record"] = "Protected: RFC 7505 Non-Sending Host"

        try:
            answers = resolver.resolve(f"default._bimi.{domain}", "TXT")
            for rdata in answers:
                res["bimi_record"] = b"".join(rdata.strings).decode("utf-8", errors="ignore")
                break
        except Exception:
            pass

        try:
            answers = resolver.resolve(f"_mta-sts.{domain}", "TXT")
            for rdata in answers:
                res["mta_sts_record"] = b"".join(rdata.strings).decode("utf-8", errors="ignore")
                break
        except Exception:
            pass

        try:
            answers = resolver.resolve(domain, "CAA")
            for rdata in answers:
                res["caa_records"].append(str(rdata))
        except Exception:
            pass
    else:
        try:
            ips = socket.gethostbyname_ex(domain)[2]
            res["a_records"] = ips
        except Exception:
            pass

    if res["cname"]:
        cname_lower = res["cname"].lower()
        for saas in SAAS_TAKEOVER_SIGNATURES:
            if any(pattern in cname_lower for pattern in saas.cname_patterns):
                res["matched_service"] = saas.name
                res["remediation"] = saas.remediation
                if not res["a_records"]:
                    res["dangling_risk"] = True
                break

    return res


def check_headers_and_exposures(domain: str) -> Dict[str, Any]:
    report: Dict[str, Any] = {
        "status_code": None,
        "headers_found": {},
        "missing_headers": [],
        "exposures": [],
    }

    if not is_safe_host(domain):
        report["error"] = "Target domain resolves to private, loopback, or cloud metadata address (SSRF blocked)."
        for h_name, h_desc in SECURITY_HEADERS:
            report["missing_headers"].append({"header": h_name, "description": h_desc})
        return report

    url = f"https://{domain}"
    headers_dict = {}

    try:
        if HAS_HTTPX:
            with create_guarded_httpx_client(
                roe_engine=PublicHostOnlyRoE(),
                timeout=6.0,
                follow_redirects=True,
                verify=False,
            ) as client:
                try:
                    resp = client.get(url)
                    report["status_code"] = resp.status_code
                    report["body_snippet"] = resp.text[:4096] if resp.text else ""
                    headers_dict = {k.lower(): v for k, v in resp.headers.items()}
                except EgressViolationError as e:
                    report["error"] = str(e)
                    for h_name, h_desc in SECURITY_HEADERS:
                        report["missing_headers"].append({"header": h_name, "description": h_desc})
                    return report
                except Exception as e:
                    report["error"] = str(e)

                for path, signature in SENSITIVE_PATHS:
                    try:
                        probe_url = f"https://{domain}{path}"
                        probe = client.get(probe_url)
                        if probe.status_code == 200:
                            content_type = probe.headers.get("content-type", "").lower()
                            # SPA Guard: Skip client-side HTML fallbacks
                            if "text/html" in content_type and not path.endswith((".html", ".htm")):
                                continue
                            body = probe.text[: 256 * 1024]
                            stripped = body.strip().lower()
                            if stripped.startswith("<!doctype html") or stripped.startswith("<html"):
                                continue

                            if signature in body:
                                report["exposures"].append({"path": path, "status": 200, "verified": True})
                    except EgressViolationError as e:
                        report["error"] = str(e)
                        break
                    except Exception:
                        pass
        else:
            enforce_egress_or_raise(url, PublicHostOnlyRoE())
            req = urllib.request.Request(url, headers={"User-Agent": "Orbit-Recon/1.0"})
            with urllib.request.urlopen(req, timeout=6.0) as resp:  # roe-exempt: urllib fallback gated by enforce_egress_or_raise
                report["status_code"] = resp.status
                body_raw = resp.read(4096)
                report["body_snippet"] = body_raw.decode("utf-8", errors="replace")
                headers_dict = {k.lower(): v for k, v in resp.headers.items()}
    except Exception as e:
        report["error"] = str(e)

    for h_name, h_desc in SECURITY_HEADERS:
        val = headers_dict.get(h_name.lower())
        if val:
            report["headers_found"][h_name] = val
        else:
            report["missing_headers"].append({"header": h_name, "description": h_desc})

    return report


def build_score_items(
    dns_data: Dict[str, Any], web_data: Dict[str, Any], domain: str = ""
) -> List[ScoreItem]:
    """Translate a raw recon posture into the shared scoring vocabulary.

    The Recon CLI and the audit deliverable must agree, so the same titles,
    severities and class keys that `orbit_security.scanner` produces are used
    here (see `orbit_security.scoring`).
    """
    items: List[ScoreItem] = []

    # Dangling CNAME / subdomain takeover -> CRITICAL, one shared class so
    # dozens of dangling hosts cannot compound into a false "F".
    if dns_data.get("dangling_risk"):
        items.append(
            ScoreItem(
                title=TAKEOVER_TITLE,
                severity=Severity.CRITICAL,
                category="Subdomain & DNS",
                class_key=TAKEOVER_CLASS_KEY,
            )
        )

    # Publicly reachable secret files keep their true severity.
    for exposure in web_data.get("exposures") or []:
        path = str(exposure.get("path", "")) if isinstance(exposure, dict) else str(exposure)
        items.append(
            ScoreItem(
                title=f"Exposed Sensitive Asset ({path})",
                severity=exposure_severity(path),
                category="Exposed Assets",
                class_key=f"exposed-asset:{path}",
            )
        )

    # Missing HTTP security headers: only a missing HSTS is a scored risk
    # (MEDIUM); every other header is a best-practice hygiene item (INFO).
    for header in web_data.get("missing_headers") or []:
        name = str(header.get("header", "")) if isinstance(header, dict) else str(header)
        items.append(
            ScoreItem(
                title=MISSING_HEADER_TITLES.get(name, f"Missing {name} Header"),
                severity=missing_header_severity(name, domain),
                category="Application Security",
            )
        )

    return items


def calculate_score(dns_data: Dict[str, Any], web_data: Dict[str, Any], domain: str = "") -> int:
    """Score a raw recon posture with the shared exploitability model.

    Scoring rules live in `orbit_security.scoring` and are identical to the
    ones used by `DomainAuditResult.calculate_grade_and_score()`:

    * a dangling CNAME is CRITICAL, exposed secrets keep their real severity;
    * missing best-practice headers (CSP, X-Frame-Options, ...) are hygiene
      and never cost score - only a missing HSTS does (MEDIUM);
    * repeats of the same finding class are discounted and capped;
    * zero CRITICAL and zero HIGH findings never scores below 60 (grade C).
    """
    return score_findings(build_score_items(dns_data, web_data, domain=domain)).score


def calculate_grade(dns_data: Dict[str, Any], web_data: Dict[str, Any], domain: str = "") -> str:
    """Grade letter for a raw recon posture (same ladder as the deliverable)."""
    return score_findings(build_score_items(dns_data, web_data, domain=domain)).grade


def build_remediation_plan(domain: str, dns_res: Dict[str, Any], web_res: Dict[str, Any]) -> Dict[str, Any]:
    """Generates actionable DNS records, Terraform HCL, and server configs to fix detected vulnerabilities."""
    plan: Dict[str, Any] = {
        "domain": domain,
        "items": [],
        "has_actions": False,
    }

    # 1. Dangling CNAME Takeover
    if dns_res.get("dangling_risk"):
        matched_service = dns_res.get("matched_service", "Unknown SaaS")
        cname = dns_res.get("cname", "unknown")
        takeover_info = DnsRemediationGenerator.generate_takeover_remediation(
            subdomain=domain,
            saas_provider=matched_service,
            cname_target=cname,
        )
        plan["items"].append({
            "type": "takeover",
            "title": f"Dangling CNAME Takeover ({matched_service})",
            "details": takeover_info,
        })
        plan["has_actions"] = True

    # 2. Missing DMARC
    if not dns_res.get("dmarc_record"):
        dmarc_snippets = DnsRemediationGenerator.generate_dmarc_fix(
            domain=domain,
            policy="quarantine",
            report_email=f"dmarc@{domain}",
        )
        cf_snippet = next((s for s in dmarc_snippets if s.provider == "Cloudflare"), dmarc_snippets[0])
        plan["items"].append({
            "type": "dmarc",
            "title": "Missing DMARC Email Anti-Spoofing Record",
            "provider": "Cloudflare",
            "dns_record": {
                "type": "TXT",
                "host": "_dmarc",
                "value": cf_snippet.record_value.strip('"'),
            },
            "terraform": cf_snippet.terraform_hcl,
        })
        plan["has_actions"] = True

    # 3. Missing Security Headers
    missing_headers = web_res.get("missing_headers", [])
    if missing_headers:
        nginx_lines = []
        for mh in missing_headers:
            h_name = mh["header"]
            if h_name == "Strict-Transport-Security":
                nginx_lines.append('add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;')
            elif h_name == "X-Content-Type-Options":
                nginx_lines.append('add_header X-Content-Type-Options "nosniff" always;')
            elif h_name == "X-Frame-Options":
                nginx_lines.append('add_header X-Frame-Options "SAMEORIGIN" always;')
            elif h_name == "Referrer-Policy":
                nginx_lines.append('add_header Referrer-Policy "strict-origin-when-cross-origin" always;')
            elif h_name == "Content-Security-Policy":
                nginx_lines.append("add_header Content-Security-Policy \"default-src 'self' https: data: 'unsafe-inline';\" always;")

        plan["items"].append({
            "type": "headers",
            "title": f"Missing {len(missing_headers)} Recommended HTTP Security Headers",
            "nginx_config": "\n".join(nginx_lines),
        })
        plan["has_actions"] = True

    return plan


def run_recon(
    target: str,
    json_output: bool = False,
    remediate: bool = False,
    export_fixpack: bool = False,
    output_dir: Optional[str] = None,
) -> Dict[str, Any]:
    raw_domain = target.replace("http://", "").replace("https://", "").split("/")[0].strip()
    try:
        domain = sanitize_domain(raw_domain)
    except SecurityValidationError as sve:
        if not json_output:
            print(f"{RED}{BOLD}[SECURITY VALIDATION REJECTED]{RESET} '{raw_domain}': {sve}")
        return {"target": raw_domain, "error": str(sve), "score": 0, "grade": "F", "dns": {}, "perimeter": {}}

    dns_res = resolve_dns(domain)
    web_res = check_headers_and_exposures(domain)
    score = calculate_score(dns_res, web_res, domain=domain)
    grade = calculate_grade(dns_res, web_res, domain=domain)

    # CISA KEV (Known Exploited Vulnerabilities) 0-Day Correlation
    kev_catalog = CisaKevCatalog()
    kev_matches = kev_catalog.correlate_server_headers(web_res.get("headers_found", {}), domain=domain)

    # EPSS (Exploit Prediction Scoring System) Weaponization Forecast
    epss_correlator = EpssCorrelator()
    kev_cve_ids = [m.cve_id for m in kev_matches if getattr(m, "cve_id", None)]
    fused_intel = epss_correlator.correlate_with_cisa_kev(kev_cve_ids, cisa_kev_catalog=kev_catalog, domain=domain) if kev_cve_ids else []

    # Passive Dangling CNAME Subdomain Takeover Analysis
    takeover_detector = PassiveTakeoverDetector()
    takeover_findings = takeover_detector.evaluate_dns_records(
        domain=domain,
        records=dns_res,
        body_snippet=web_res.get("body_snippet") or web_res.get("error") or "",
        is_nxdomain=bool(dns_res.get("cname") and not dns_res.get("a_records")),
    )

    results = {
        "target": domain,
        "score": score,
        "grade": grade,
        "dns": dns_res,
        "perimeter": web_res,
        "cisa_kev_matches": [asdict(m) for m in kev_matches],
        "epss_fusion": fused_intel,
        "takeover_findings": [asdict(f) for f in takeover_findings],
    }

    if remediate:
        results["remediation"] = build_remediation_plan(domain, dns_res, web_res)

    if export_fixpack:
        from pathlib import Path
        from orbit_security.client_bundle_exporter import ClientBundleExporter

        if not is_safe_host(domain):
            if not json_output:
                print(f"{RED}{BOLD}[SSRF BLOCKED]{RESET} Cannot export fixpack for internal/loopback host '{domain}'")
            results["error"] = f"Target domain '{domain}' resolves to private, loopback, or cloud metadata address (SSRF blocked)."
        else:
            out_p = Path(output_dir) if output_dir else None
            fixpack_findings: List[Dict[str, Any]] = list(results.get("takeover_findings") or [])
            if dns_res.get("dangling_risk") and not fixpack_findings:
                fixpack_findings.append({
                    "title": "Dangling CNAME Subdomain Takeover",
                    "subdomain": domain,
                    "cname_target": dns_res.get("cname"),
                })
            try:
                fp_dict = ClientBundleExporter.export_dns_fixpack(
                    domain=domain,
                    findings=fixpack_findings or None,
                    output_dir=out_p,
                    as_dict=True,
                )
                if isinstance(fp_dict, dict) and "zip_path" in fp_dict:
                    fp_dict = dict(fp_dict)
                    fp_dict["zip_path"] = str(fp_dict["zip_path"])
                results["fixpack"] = fp_dict
            except Exception as e:
                results["error"] = str(e)

    if json_output:
        print(json.dumps(results, indent=2))
        return results

    print(BANNER)
    print(f"{BOLD}Target:{RESET} {domain}")

    score_color = GREEN if score >= 85 else (YELLOW if score >= 60 else RED)
    print(
        f"{BOLD}Hygiene Score:{RESET} {score_color}{score}/100{RESET} "
        f"{BOLD}Grade:{RESET} {score_color}{grade}{RESET}\n"
    )

    print(f"{CYAN}{BOLD}--- [1] DNS & Perimeter Routing ---{RESET}")
    print(f"  A Records   : {', '.join(dns_res['a_records']) or 'None detected'}")
    print(f"  CNAME Target: {dns_res['cname'] or 'Direct A/AAAA'}")
    if dns_res.get("matched_service"):
        print(f"  Service     : {dns_res['matched_service']}")
    if dns_res.get("dangling_risk"):
        print(f"  {RED}{BOLD}[!] CRITICAL: Dangling CNAME detected! Potential Subdomain Takeover.{RESET}")
        if dns_res.get("remediation"):
            print(f"  {YELLOW}Remediation : {dns_res['remediation']}{RESET}")
    else:
        print(f"  {GREEN}[✓] Subdomain routing stable.{RESET}")

    caa_count = len(dns_res.get("caa_records", []))
    if caa_count > 0:
        print(f"  CAA Policy  : {GREEN}[PASS]{RESET} {caa_count} record(s) configured")
    else:
        print(f"  CAA Policy  : {YELLOW}[WARN]{RESET} Missing DNS CAA record (RFC 8659)")

    is_static = is_static_hosting_domain(domain)
    print(f"\n{CYAN}{BOLD}--- [2] Email & Phishing Defense ---{RESET}")
    dmarc_str = f"{GREEN}[PASS]{RESET} {dns_res['dmarc_record'][:35]}..." if dns_res.get("dmarc_record") else f"{RED}[FAIL]{RESET} Missing DMARC"
    bimi_str = (
        f"{GREEN}[PASS]{RESET} Active"
        if dns_res.get("bimi_record")
        else (f"{GREEN}[PASS]{RESET} N/A (Static Web Host — No Mail)" if (is_static or not dns_res.get("mx_records")) else f"{YELLOW}[OPPORTUNITY]{RESET} Missing BIMI Brand Logo")
    )
    mta_sts_str = (
        f"{GREEN}[PASS]{RESET} Enforced"
        if dns_res.get("mta_sts_record")
        else (f"{GREEN}[PASS]{RESET} N/A (Static Web Host — No MTA)" if (is_static or not dns_res.get("mx_records")) else f"{YELLOW}[WARN]{RESET} Missing MTA-STS Encryption")
    )
    print(f"  DMARC Policy: {dmarc_str}")
    print(f"  BIMI Trust  : {bimi_str}")
    print(f"  MTA-STS TLS : {mta_sts_str}")

    print(f"\n{CYAN}{BOLD}--- [3] HTTP Security Headers ---{RESET}")
    for h, v in web_res.get("headers_found", {}).items():
        val_str = f"{v[:45]}..." if len(v) > 45 else v
        print(f"  {GREEN}[PASS]{RESET} {BOLD}{h}:{RESET} {DIM}{val_str}{RESET}")
    for m in web_res.get("missing_headers", []):
        print(f"  {YELLOW}[WARN]{RESET} Missing {BOLD}{m['header']}{RESET} — {m['description']}")

    print(f"\n{CYAN}{BOLD}--- [4] Public Endpoint Exposures ---{RESET}")
    if web_res.get("exposures"):
        for exp in web_res["exposures"]:
            print(f"  {RED}[CRITICAL EXPOSURE]{RESET} Publicly accessible {exp['path']}")
    else:
        print(f"  {GREEN}[✓] Zero sensitive config files (.git, .env) publicly exposed.{RESET}")

    print(f"\n{CYAN}{BOLD}--- [5] CISA Known Exploited Vulnerabilities (0-Day Radar) ---{RESET}")
    if kev_matches:
        for km in kev_matches:
            print(f"  {RED}{BOLD}[CRITICAL CISA KEV MATCH]{RESET} {km.cve_id} — {km.vulnerability_name}")
            print(f"    {YELLOW}Action Required:{RESET} {km.required_action} (Due: {km.due_date})")
            if km.known_ransomware_use == "Known":
                print(f"    {RED}{BOLD}🚨 Known Ransomware Campaign Use{RESET}")
    else:
        print(f"  {GREEN}[✓] Zero matching CISA Known Exploited Vulnerabilities in server banners.{RESET}")

    if remediate:
        rem_plan = results.get("remediation", {})
        print(f"\n{CYAN}{BOLD}--- [6] Automated Remediation & IaC Snippets ---{RESET}")
        if not rem_plan.get("has_actions"):
            print(f"  {GREEN}[✓] Perimeter pristine. No DNS or header remediation needed.{RESET}")
        else:
            for item in rem_plan.get("items", []):
                print(f"\n  {YELLOW}{BOLD}[ACTION: {item['title']}]{RESET}")
                if item["type"] == "takeover":
                    print(f"  {RED}Immediate Action:{RESET} {item['details']['action_immediate']}")
                    print(f"  {DIM}Decommission    :{RESET} {item['details']['option_decommission']}")
                    print(f"  {DIM}Verify command  :{RESET} {item['details']['cli_verification']}")
                elif item["type"] == "dmarc":
                    print(f"  {BOLD}Cloudflare DNS Record:{RESET}")
                    print(f"    Type: {item['dns_record']['type']} | Host: {item['dns_record']['host']} | Value: {item['dns_record']['value']}")
                    print(f"  {BOLD}Terraform HCL:{RESET}")
                    for line in item["terraform"].split("\n"):
                        print(f"    {DIM}{line}{RESET}")
                elif item["type"] == "headers":
                    print(f"  {BOLD}Nginx Server Configuration Snippet:{RESET}")
                    for line in item["nginx_config"].split("\n"):
                        print(f"    {DIM}{line}{RESET}")

    if export_fixpack and results.get("fixpack"):
        fix_p = results.get("fixpack", {})
        print(f"\n{CYAN}{BOLD}--- [7] 1-Click DNS Fix Pack Archive ---{RESET}")
        print(f"  {GREEN}[✓] Generated fix pack:{RESET} {fix_p.get('fixpack_path')}")
        print(f"  {DIM}Files in bundle: {', '.join(fix_p.get('files', []))}{RESET}")
        print(f"  {DIM}SHA256: {fix_p.get('sha256')}{RESET}")

    print(f"\n{DIM}Generated by Orbit Security — Continuous Zero-Drift Perimeter Sentinel{RESET}")
    print(f"{DIM}Learn more & automated reporting: https://cmfh009.github.io/Orbit-Security/{RESET}\n")

    return results


def run_bulk_recon(
    targets: List[str],
    json_output: bool = False,
    markdown_path: Optional[str] = None,
    fail_on_critical: bool = False,
    remediate: bool = False,
    export_fixpack: bool = False,
    output_dir: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Runs reconnaissance across multiple target domains concurrently/sequentially."""
    results = []
    has_critical_failure = False

    if not json_output:
        print(BANNER)
        print(f"{BOLD}Executing Bulk Perimeter Audit across {len(targets)} domains...{RESET}\n")

    for target in targets:
        raw_domain = target.replace("http://", "").replace("https://", "").split("/")[0].strip()
        if not raw_domain or raw_domain.startswith("#"):
            continue

        try:
            domain = sanitize_domain(raw_domain)
        except SecurityValidationError as sve:
            if not json_output:
                print(f"  • {RED}{BOLD}[REJECTED INPUT]{RESET} '{raw_domain}': {sve}")
            results.append({
                "target": raw_domain,
                "error": str(sve),
                "score": 0,
                "grade": "F",
                "dns": {},
                "perimeter": {"headers_found": {}, "exposures": []},
                "cisa_kev_matches": [],
                "has_takeover": False,
                "has_exposure": False,
                "has_kev": False,
            })
            continue

        dns_res = resolve_dns(domain)
        web_res = check_headers_and_exposures(domain)
        score = calculate_score(dns_res, web_res, domain=domain)
        grade = calculate_grade(dns_res, web_res, domain=domain)

        # CISA KEV Correlation
        kev_catalog = CisaKevCatalog()
        kev_matches = kev_catalog.correlate_server_headers(web_res.get("headers_found", {}), domain=domain)

        has_takeover = bool(dns_res.get("dangling_risk"))
        has_exposure = bool(web_res.get("exposures"))
        has_kev = bool(kev_matches)
        if has_takeover or has_exposure or has_kev:
            has_critical_failure = True

        res = {
            "target": domain,
            "score": score,
            "grade": grade,
            "dns": dns_res,
            "perimeter": web_res,
            "cisa_kev_matches": [asdict(m) for m in kev_matches],
            "has_takeover": has_takeover,
            "has_exposure": has_exposure,
            "has_kev": has_kev,
        }
        if remediate:
            res["remediation"] = build_remediation_plan(domain, dns_res, web_res)
        if export_fixpack:
            from pathlib import Path
            from orbit_security.client_bundle_exporter import ClientBundleExporter

            if not is_safe_host(domain):
                if not json_output:
                    print(f"  • {RED}{BOLD}[SSRF BLOCKED]{RESET} Cannot export fixpack for '{domain}'")
                res["error"] = f"Target domain '{domain}' resolves to private, loopback, or cloud metadata address (SSRF blocked)."
            else:
                out_p = Path(output_dir) if output_dir else None
                bulk_findings: List[Dict[str, Any]] = []
                if dns_res.get("dangling_risk"):
                    bulk_findings.append({
                        "title": "Dangling CNAME Subdomain Takeover",
                        "subdomain": domain,
                        "cname_target": dns_res.get("cname"),
                    })
                try:
                    fp_dict = ClientBundleExporter.export_dns_fixpack(
                        domain=domain,
                        findings=bulk_findings or None,
                        output_dir=out_p,
                        as_dict=True,
                    )
                    if isinstance(fp_dict, dict) and "zip_path" in fp_dict:
                        fp_dict = dict(fp_dict)
                        fp_dict["zip_path"] = str(fp_dict["zip_path"])
                    res["fixpack"] = fp_dict
                except Exception as e:
                    res["error"] = str(e)
        results.append(res)

        if not json_output:
            score_color = GREEN if score >= 85 else (YELLOW if score >= 60 else RED)
            crit_badge = f" {RED}{BOLD}[CRITICAL DRIFT]{RESET}" if (has_takeover or has_exposure) else ""
            print(
                f"  • {BOLD}{domain:30}{RESET} Score: {score_color}{score:3}/100{RESET} "
                f"({score_color}{grade}{RESET}){crit_badge}"
            )

    if markdown_path:
        md_lines = [
            "# Orbit Security: Bulk Perimeter Audit Matrix",
            f"**Audit Timestamp:** {socket.gethostname()} | **Total Targets:** {len(results)}\n",
            "| Target Domain | Score | Grade | Routing / CNAME | Security Headers | Critical Exposures | CISA KEV (0-Day) |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
        for r in results:
            cname = r.get("dns", {}).get("cname") or "Apex Direct"
            if r.get("has_takeover"):
                cname = f"🚨 **Dangling CNAME ({r['dns'].get('matched_service', 'SaaS')})**"
            h_count = f"{len(r.get('perimeter', {}).get('headers_found', {}))}/{len(SECURITY_HEADERS)}"
            exposures = r.get("perimeter", {}).get("exposures", [])
            exp_text = f"🚨 {len(exposures)} exposed" if r.get("has_exposure") else "Clean"
            kev_text = f"🚨 **{len(r.get('cisa_kev_matches', []))} KEV Match**" if r.get("has_kev") else "Clean"
            md_lines.append(
                f"| `{r['target']}` | **{r['score']}/100** | **{r['grade']}** | {cname} | {h_count} | {exp_text} | {kev_text} |"
            )

        md_content = "\n".join(md_lines) + "\n"
        with open(markdown_path, "w", encoding="utf-8") as f:
            f.write(md_content)
        if not json_output:
            print(f"\n{GREEN}[✓] Markdown Audit Matrix exported to:{RESET} {markdown_path}")

    if json_output:
        print(json.dumps(results, indent=2))

    if fail_on_critical and has_critical_failure:
        print(f"\n{RED}{BOLD}[!] CI/CD Failure: Critical vulnerabilities (takeover or exposed secrets) detected.{RESET}")
        sys.exit(1)

    return results


def main():
    parser = argparse.ArgumentParser(
        description="Orbit Recon — Autonomous External Perimeter Reconnaissance"
    )
    parser.add_argument("target", nargs="?", default=None, help="Target domain (e.g. agency.com or client.agency.com)")
    parser.add_argument("--target", "-t", dest="target_opt", default=None, help="Target domain")
    parser.add_argument("--domain", "-d", dest="domain_opt", default=None, help="Target domain (alias for target)")
    parser.add_argument("--targets-file", "-f", help="Text file with domains to scan (one per line)")
    parser.add_argument("--markdown", "-m", help="Path to export Markdown fleet matrix")
    parser.add_argument("--json", action="store_true", help="Output results in JSON format")
    parser.add_argument(
        "--fail-on-critical",
        action="store_true",
        help="Exit with code 1 if critical takeover or secret exposure detected (CI/CD sentinel mode)",
    )
    parser.add_argument(
        "--remediate",
        "-r",
        action="store_true",
        help="Generate ready-to-paste DNS records, Terraform HCL, and server remediation snippets",
    )
    parser.add_argument(
        "--export-fixpack",
        action="store_true",
        help="Generate 1-click DNS fix pack ZIP archive (.tf, .zone, security.txt)",
    )
    parser.add_argument(
        "--output-dir",
        default=None,
        help="Destination directory for exported fix pack",
    )
    args = parser.parse_args()

    effective_target = args.target or args.target_opt or args.domain_opt

    if args.targets_file:
        with open(args.targets_file, "r", encoding="utf-8") as f:
            domains = [line.strip() for line in f if line.strip() and not line.strip().startswith("#")]
        bulk_res = run_bulk_recon(
            targets=domains,
            json_output=args.json,
            markdown_path=args.markdown,
            fail_on_critical=args.fail_on_critical,
            remediate=args.remediate,
            export_fixpack=args.export_fixpack,
            output_dir=args.output_dir,
        )
        if args.export_fixpack and any("error" in r for r in bulk_res):
            sys.exit(1)
    elif effective_target:
        if args.markdown:
            bulk_res = run_bulk_recon(
                targets=[effective_target],
                json_output=args.json,
                markdown_path=args.markdown,
                fail_on_critical=args.fail_on_critical,
                remediate=args.remediate,
                export_fixpack=args.export_fixpack,
                output_dir=args.output_dir,
            )
            if any("error" in r for r in bulk_res):
                sys.exit(1)
        else:
            res = run_recon(
                effective_target,
                json_output=args.json,
                remediate=args.remediate,
                export_fixpack=args.export_fixpack,
                output_dir=args.output_dir,
            )
            if "error" in res or (args.export_fixpack and (not res.get("fixpack") or not res.get("fixpack", {}).get("ok"))):
                sys.exit(1)
            if args.fail_on_critical:
                has_takeover = bool(res.get("dns", {}).get("dangling_risk"))
                has_exposure = bool(res.get("perimeter", {}).get("exposures"))
                if has_takeover or has_exposure:
                    print(f"{RED}{BOLD}[!] CI/CD Failure: Critical posture risk detected.{RESET}")
                    sys.exit(1)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()

