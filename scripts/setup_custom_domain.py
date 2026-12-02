"""Orbit Security Custom Domain, Cloudflare Proxy & Security Headers Automation.

Configures:
1. docs/CNAME for GitHub Pages (and GitHub Pages API binding)
2. DNS verification for GitHub Pages A and CNAME records
3. Cloudflare Zone DNS + Response Header Transform Rules (closes the 6 GitHub Pages HTTP header warnings)
"""

from __future__ import annotations

import argparse
import json
import os
import socket
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx
from dotenv import load_dotenv

load_dotenv()

REPO_ROOT = Path(__file__).resolve().parent.parent
TRANSFORM_RULES_FILE = REPO_ROOT / "infra" / "cloudflare_transform_rules.json"

GITHUB_PAGES_IPS = [
    "185.199.108.153",
    "185.199.109.153",
    "185.199.110.153",
    "185.199.111.153",
]


def load_transform_rules(path: Path = TRANSFORM_RULES_FILE) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def print_dns_guide(domain: str) -> None:
    print("\n=======================================================")
    print(f" DNS CONFIGURATION GUIDE FOR: {domain}")
    print("=======================================================")
    print("Add the following records in Cloudflare (Proxied / Orange Cloud ON):")
    print("\n[Record Type: A] (Apex / Root Domain: @)")
    for ip in GITHUB_PAGES_IPS:
        print(f"  Type: A     | Name: @   | Value: {ip} | Proxied: True")
    print("\n[Record Type: CNAME] (Subdomain: www)")
    print("  Type: CNAME | Name: www | Value: cmfh009.github.io | Proxied: True")
    print("=======================================================\n")


def apply_cloudflare_zone_config(
    domain: str,
    *,
    token: Optional[str] = None,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Configure proxied DNS records and Response Header Transform Rules on Cloudflare."""
    rules_payload = load_transform_rules()
    cf_token = (token if token is not None else os.getenv("CLOUDFLARE_API_TOKEN", "")).strip()
    if dry_run or not cf_token:
        reason = "dry_run" if dry_run else "missing_cloudflare_token"
        print(f"[DRY-RUN] Cloudflare zone setup for {domain} ({reason}):")
        print(f"  - DNS A records (proxied=True): {GITHUB_PAGES_IPS}")
        print("  - DNS CNAME www -> cmfh009.github.io (proxied=True)")
        headers = list(rules_payload["rules"][0]["action_parameters"]["headers"].keys())
        print(f"  - Transform Rule headers ({len(headers)}): {', '.join(headers)}")
        return {"ok": True, "mode": reason, "headers": headers}

    cf_headers = {
        "Authorization": f"Bearer {cf_token}",
        "Content-Type": "application/json",
    }
    zones_resp = httpx.get(
        f"https://api.cloudflare.com/client/v4/zones?name={domain}",
        headers=cf_headers,
        timeout=15.0,
    )
    zones_data = zones_resp.json()
    zones: List[Dict[str, Any]] = zones_data.get("result") or []
    if not zones:
        print(f"[!] Cloudflare zone '{domain}' not found under CLOUDFLARE_API_TOKEN.")
        return {"ok": False, "error": "zone_not_found", "domain": domain}

    zone_id = zones[0]["id"]
    print(f"[+] Found Cloudflare zone {domain} (id={zone_id})")

    for ip in GITHUB_PAGES_IPS:
        httpx.post(
            f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records",
            headers=cf_headers,
            json={"type": "A", "name": domain, "content": ip, "ttl": 1, "proxied": True},
            timeout=15.0,
        )
    httpx.post(
        f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records",
        headers=cf_headers,
        json={"type": "CNAME", "name": f"www.{domain}", "content": "cmfh009.github.io", "ttl": 1, "proxied": True},
        timeout=15.0,
    )

    ruleset_url = (
        f"https://api.cloudflare.com/client/v4/zones/{zone_id}"
        "/rulesets/phases/http_response_headers_transform/entrypoint"
    )
    rs_resp = httpx.put(ruleset_url, headers=cf_headers, json=rules_payload, timeout=15.0)
    if rs_resp.status_code in (200, 201):
        print(f"[+] Applied 6 Cloudflare HTTP security response headers on {domain}.")
        return {"ok": True, "zone_id": zone_id, "status_code": rs_resp.status_code}

    print(f"[!] Cloudflare Transform Rules API returned {rs_resp.status_code}: {rs_resp.text}")
    return {"ok": False, "zone_id": zone_id, "status_code": rs_resp.status_code}


def configure_domain(
    domain: str,
    verify_dns: bool = True,
    cloudflare_headers: bool = False,
    dry_run: bool = False,
) -> None:
    domain = domain.strip().lower()
    cname_path = REPO_ROOT / "docs" / "CNAME"

    if dry_run:
        print(f"[DRY-RUN] Would write {cname_path} -> {domain}")
    else:
        cname_path.write_text(domain + "\n", encoding="utf-8")
        print(f"[+] Configured CNAME file: {cname_path} -> {domain}")

    if verify_dns and not dry_run:
        print(f"[*] Checking DNS resolution for {domain}...")
        try:
            resolved_ips = socket.gethostbyname_ex(domain)[2]
            print(f"    Resolved IPs: {resolved_ips}")
            matches = set(resolved_ips).intersection(set(GITHUB_PAGES_IPS))
            if matches:
                print(f"    [+] Resolves to GitHub Pages ({len(matches)} matching IPs).")
            else:
                print("    [!] Domain resolves via proxy or non-Pages IP (expected if Cloudflare Proxied is ON).")
        except Exception as exc:
            print(f"    [!] DNS lookup failed ({exc}). Records may not have propagated yet.")

    token = os.getenv("GITHUB_TOKEN")
    if token and not dry_run:
        headers = {
            "Authorization": f"token {token}",
            "Accept": "application/vnd.github.v3+json",
        }
        url = "https://api.github.com/repos/CmfH009/Orbit-Security/pages"
        try:
            r = httpx.put(url, headers=headers, json={"cname": domain}, timeout=10.0)
            if r.status_code in (200, 204):
                print(f"[+] GitHub Pages API updated: Custom domain bound to {domain}")
            else:
                print(f"[!] GitHub API response ({r.status_code}): {r.text}")
        except Exception as exc:
            print(f"[!] GitHub API call error: {exc}")

    if cloudflare_headers:
        apply_cloudflare_zone_config(domain, dry_run=dry_run)

    print_dns_guide(domain)


def main() -> None:
    parser = argparse.ArgumentParser(description="Configure custom domain for Orbit Security")
    parser.add_argument("domain", nargs="?", default="orbitsecurity.ai", help="Domain to configure")
    parser.add_argument("--no-verify", action="store_true", help="Skip DNS lookup check")
    parser.add_argument(
        "--cloudflare-headers",
        action="store_true",
        help="Apply Cloudflare proxied DNS + Response Header Transform Rules",
    )
    parser.add_argument("--dry-run", action="store_true", help="Preview CNAME and Cloudflare changes without writing")
    args = parser.parse_args()

    configure_domain(
        args.domain,
        verify_dns=not args.no_verify,
        cloudflare_headers=args.cloudflare_headers,
        dry_run=args.dry_run,
    )


if __name__ == "__main__":
    main()
