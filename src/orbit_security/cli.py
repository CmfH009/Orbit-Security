# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Orbit Security CLI entrypoint, parser builder, and backward-compatible handler facade."""

from __future__ import annotations

import argparse
import asyncio
import sys

from rich.console import Console

from orbit_security.cli_handlers import (  # noqa: F401
    _extract_cname_target,
    _is_unresolvable_cname_target,
    generate_takeover_poc_proof,
    handle_diff,
    handle_direct_fixpack,
    handle_edge_ops,
    handle_email_audit,
    handle_license,
    handle_monthly_dispatch,
    handle_pr_gate,
    handle_radar,
    handle_radar_telemetry,
    handle_remediate,
    handle_sherlock_osint,
    handle_takeover_poc,
    handle_triage,
    handle_tui,
    run_scan,
)
from orbit_security.scanner import OrbitSecurityScanner  # noqa: F401

console = Console()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Orbit Security: White-Label Attack Surface & Subdomain Hygiene Sentinel"
    )
    parser.add_argument(
        "--domain", "-d", dest="domain", default=None, help="Target apex domain (e.g. acmebrand.com)"
    )
    parser.add_argument(
        "--target", "-t", dest="target", default=None, help="Target apex domain (alias for --domain)"
    )
    parser.add_argument(
        "--export-fixpack",
        action="store_true",
        help="Generate 1-click DNS fix pack ZIP archive (.tf, .zone, security.txt)",
    )
    parser.add_argument(
        "--output-dir",
        dest="output_dir",
        default=None,
        help="Destination directory for exported fix pack",
    )
    parser.add_argument(
        "--policy",
        dest="policy",
        choices=["quarantine", "reject", "none"],
        default="quarantine",
        help="DMARC policy for remediation fixes (default: quarantine)",
    )
    parser.add_argument(
        "--email",
        dest="email",
        default=None,
        help="DMARC / security.txt contact email",
    )

    subparsers = parser.add_subparsers(dest="command", required=False)

    # Scan command
    scan_parser = subparsers.add_parser("scan", help="Scan a domain and generate white-label security audit reports")
    scan_parser.add_argument("domain", help="Target apex domain (e.g. acmebrand.com)")
    scan_parser.add_argument("--subdomains", help="Comma-separated subdomains to inspect")
    scan_parser.add_argument("--agency-name", default="Apex Digital Studio", help="Agency name for co-branded report")
    scan_parser.add_argument("--agency-email", default="ops@apexdigital.io", help="Agency support email")
    scan_parser.add_argument("--agency-website", default="https://apexdigital.io", help="Agency website URL")
    scan_parser.add_argument("--output-pdf", help="Destination path for PDF report (e.g. audit.pdf)")
    scan_parser.add_argument("--output-md", help="Destination path for Markdown report (e.g. audit.md)")
    scan_parser.add_argument("--output-json", help="Destination path for versioned JSON baseline snapshot")
    scan_parser.add_argument(
        "--tls-ct",
        action="store_true",
        help="Enable opt-in passive TLS expiry/chain and Certificate Transparency delta checks",
    )
    scan_parser.add_argument(
        "--cms-kev",
        action="store_true",
        help="Enable opt-in passive WordPress/CMS exposure and CISA KEV risk mapping",
    )
    scan_parser.add_argument(
        "--export-fixpack",
        action="store_true",
        help="Generate 1-click DNS fix pack ZIP archive (.tf, .zone, security.txt)",
    )
    scan_parser.add_argument("--output-dir", help="Destination directory for exported fix pack")
    scan_parser.add_argument(
        "--white-label",
        action="store_true",
        help="Remove AGPLv3 Section 7(b) Orbit Security attribution (requires a valid Commercial License Key)",
    )
    scan_parser.add_argument(
        "--license-key",
        default=None,
        help="Optional offline Ed25519 Commercial License Key (overrides ORBIT_LICENSE_KEY / ~/.orbit-security/license.key)",
    )

    # TUI command
    tui_parser = subparsers.add_parser(
        "tui", help="Render 84-column Retro TUI ASCII Cockpit dashboard for SSH/Termux"
    )
    tui_parser.add_argument("--width", type=int, default=84, help="Terminal frame width (default: 84)")

    # Radar command
    radar_parser = subparsers.add_parser(
        "radar", help="Refresh and inspect compacted CISA KEV + EPSS + SSVC intelligence feed"
    )
    radar_parser.add_argument("--limit", type=int, default=15, help="Rows to display (default: 15)")
    radar_parser.add_argument("--json", action="store_true", help="Output raw compacted JSON")

    # Triage command
    triage_parser = subparsers.add_parser(
        "triage", help="Correlate a CVE across CISA KEV, EPSS, NIST LEV, CISA SSVC, OSV, EUVD, and VulnCheck KEV"
    )
    triage_parser.add_argument("cve_id", help="CVE identifier (e.g. CVE-2026-00001)")
    triage_parser.add_argument("--days", type=int, default=30, help="Days since CVE publication for NIST LEV windowing (default: 30)")
    triage_parser.add_argument("--offline", action="store_true", help="Skip live OSV/EUVD/VulnCheck network queries")
    triage_parser.add_argument("--json", action="store_true", help="Output structured JSON triage payload")

    # Email-audit command
    email_parser = subparsers.add_parser(
        "email-audit", help="Audit domain SPF, DMARC, and DKIM spoofing posture"
    )
    email_parser.add_argument("domain", help="Target domain to audit")
    email_parser.add_argument("--spf", default="v=spf1 include:_spf.google.com ~all", help="Optional SPF record override")
    email_parser.add_argument("--dmarc", default="v=DMARC1; p=quarantine; pct=100", help="Optional DMARC record override")

    # PR-gate command
    subparsers.add_parser(
        "pr-gate", help="Run AST Code Sentinel and CISA KEV Pull Request Security Gate"
    )

    # Radar-telemetry command
    telem_parser = subparsers.add_parser(
        "radar-telemetry", help="Inspect and tail live inbound domain queries from ORBIT Radar Terminal"
    )
    telem_parser.add_argument("--tail", action="store_true", help="Live stream inbound radar queries")
    telem_parser.add_argument("--stats", action="store_true", help="Display aggregate domain query statistics")
    telem_parser.add_argument("--limit", type=int, default=20, help="Number of queries to list (default: 20)")
    telem_parser.add_argument("--json", action="store_true", help="Output queries as JSON")
    telem_parser.add_argument("--probe", help="Emit a test domain query")
    telem_parser.add_argument("--serve", action="store_true", help="Run standalone telemetry ingestion server")
    telem_parser.add_argument("--port", type=int, default=9095, help="Port for server (default: 9095)")

    # Remediate command
    rem_parser = subparsers.add_parser("remediate", help="Generate instant 1-click DNS remediation package & PDF")
    rem_parser.add_argument("domain", help="Target domain to remediate")
    rem_parser.add_argument("--output-dir", help="Directory to save generated remediation artifacts")
    rem_parser.add_argument("--policy", choices=["quarantine", "reject"], default="quarantine", help="DMARC policy")
    rem_parser.add_argument("--email", help="DMARC/security.txt reporting email")
    rem_parser.add_argument(
        "--export-fixpack",
        action="store_true",
        help="Generate 1-click DNS fix pack ZIP archive (.tf, .zone, security.txt)",
    )
    rem_parser.add_argument("--no-pdf", dest="pdf", action="store_false", help="Disable executive remediation PDF generation")
    rem_parser.set_defaults(pdf=True)

    # Takeover-poc command
    poc_parser = subparsers.add_parser(
        "takeover-poc", help="Generate safe non-destructive curl verification proof and remediation instructions"
    )
    poc_parser.add_argument("subdomain", help="Target subdomain to verify (e.g. shop.example.com)")
    poc_parser.add_argument("--cname", "--cname-target", dest="cname_target", default=None, help="Known CNAME target (e.g. shops.myshopify.com)")
    poc_parser.add_argument("--provider", default="Unknown", help="SaaS provider name (e.g. Shopify, GitHub Pages, AWS S3)")
    poc_parser.add_argument("--json", action="store_true", help="Output raw JSON proof")

    # Sherlock OSINT command
    sherlock_parser = subparsers.add_parser(
        "sherlock-osint", help="Run authorized executive/brand handle OSINT via local Sherlock CLI"
    )
    sherlock_parser.add_argument("usernames", nargs="+", help="Authorized handle(s) or brand name(s)")
    sherlock_parser.add_argument("--site", action="append", dest="sites", default=[], help="Restrict scan to site(s)")
    sherlock_parser.add_argument("--timeout", type=int, default=15, help="Per-request socket timeout (seconds)")
    sherlock_parser.add_argument("--local", action="store_true", help="Use bundled Sherlock manifest")
    sherlock_parser.add_argument("--json", action="store_true", help="Output raw JSON report")

    # Baseline diff command (Slice 5.2)
    diff_parser = subparsers.add_parser(
        "diff", help="Diff two JSON scan snapshots against a fleet baseline and dispatch drift alerts"
    )
    diff_parser.add_argument("baseline", help="Path to baseline JSON snapshot")
    diff_parser.add_argument("current", help="Path to current scan JSON snapshot")
    diff_parser.add_argument(
        "--fail-on",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "NONE"],
        default="LOW",
        help="Minimum net-new finding severity that exits non-zero (default: LOW; NONE disables non-zero exit)",
    )
    diff_parser.add_argument("--json", action="store_true", help="Print machine-readable JSON diff to stdout")
    diff_parser.add_argument("--output-json", help="Write JSON diff report to file")
    diff_parser.add_argument("--output-md", help="Write Markdown diff report to file")
    diff_parser.add_argument("--write-baseline", help="Promote current snapshot to a normalized baseline file")
    diff_parser.add_argument("--slack-webhook", help="Slack incoming webhook URL for drift alerts")
    diff_parser.add_argument("--discord-webhook", help="Discord webhook URL for drift alerts")
    diff_parser.add_argument("--webhook-url", help="Generic JSON webhook URL for signed drift alerts")
    diff_parser.add_argument("--webhook-secret", help="HMAC-SHA256 signing secret for generic drift webhooks")
    diff_parser.add_argument("--notify-on-clean", action="store_true", help="Dispatch webhooks even when zero regressions occur")

    # Monthly white-label PDF dispatch command (Slice 5.5.a)
    md_parser = subparsers.add_parser(
        "monthly-dispatch",
        help="Run scheduled 1st-of-month white-label executive PDF dispatch across active fleet clients",
    )
    md_parser.add_argument("--clients-file", help="Path to clients.json fleet registry (defaults to repo data/clients.json)")
    md_parser.add_argument("--output-dir", default="reports/monthly_dispatch", help="Directory for generated PDFs, ledger, and audit log")
    md_parser.add_argument("--ledger", help="Optional override path for monthly idempotency ledger JSON")
    md_parser.add_argument("--audit-log", help="Optional override path for JSONL dispatch audit log")
    md_parser.add_argument("--date", help="Optional UTC reference date override (YYYY-MM-DD)")
    md_parser.add_argument("--agency-name", default="Apex Digital Studio", help="Agency name for co-branded PDFs")
    md_parser.add_argument("--agency-email", default="ops@apexdigital.io", help="Agency support email for co-branded PDFs")
    md_parser.add_argument("--agency-website", default="https://apexdigital.io", help="Agency website URL for co-branded PDFs")
    md_parser.add_argument("--dry-run", action="store_true", help="Generate PDFs and audit log without recording sent state")
    md_parser.add_argument("--force", action="store_true", help="Bypass 1st-of-month calendar guard and already-sent ledger skips")
    md_parser.add_argument("--json", action="store_true", help="Print machine-readable JSON dispatch summary to stdout")
    md_parser.add_argument("--output-json", help="Write JSON dispatch summary to file")
    md_parser.add_argument("--white-label", action="store_true", help="Remove AGPLv3 attribution (requires valid Commercial License Key)")
    md_parser.add_argument("--license-key", default=None, help="Optional offline Ed25519 Commercial License Key")

    # License inspection, offline verification & AGPLv3 notice command (v1.4.0 Phase 3)
    lic_parser = subparsers.add_parser(
        "license",
        help="Inspect active license status, verify an offline Ed25519 Commercial License Key, or print AGPLv3 notice",
    )
    lic_parser.add_argument("token", nargs="?", default=None, help="Optional Commercial License Key token to verify")
    lic_parser.add_argument("--show", action="store_true", help="Display active license mode and metadata")
    lic_parser.add_argument("--verify", action="store_true", help="Cryptographically verify license key offline (exits 0 valid, 1 invalid)")
    lic_parser.add_argument("--notice", action="store_true", help="Print AGPLv3 Section 7(b) attribution and third-party NOTICE text")
    lic_parser.add_argument("--license-key", default=None, help="Explicit Commercial License Key token")
    lic_parser.add_argument("--json", action="store_true", help="Print machine-readable JSON license verification output")

    # Edge KV fulfillment sync & funnel telemetry summary command
    edge_parser = subparsers.add_parser(
        "edge-ops",
        help="Inspect ORBIT_FUNNEL_KV / ORBIT_STRIPE_KV telemetry or idempotently stage paid subscriber fulfillment",
    )
    edge_parser.add_argument("--telemetry", action="store_true", help="Print read-only funnel and Stripe KV conversion summary (default)")
    edge_parser.add_argument("--sync", action="store_true", help="Sync paid KV licenses into local subscriber records, portal, SLA PDF, and staged welcome email")
    edge_parser.add_argument("--dry-run", action="store_true", help="Preview fulfillment sync without writing local files")
    edge_parser.add_argument("--workspace-root", default=None, help="Optional workspace root override for fulfillment sync")
    edge_parser.add_argument("--staging-dir", default=None, help="Optional staging directory for portals and welcome email drafts")
    edge_parser.add_argument("--wrangler-toml", default=None, help="Optional path to wrangler.toml")
    edge_parser.add_argument("--json", action="store_true", help="Print machine-readable JSON output")

    return parser


_DISPATCH = {
    "tui": handle_tui,
    "radar": handle_radar,
    "triage": handle_triage,
    "email-audit": handle_email_audit,
    "pr-gate": handle_pr_gate,
    "radar-telemetry": handle_radar_telemetry,
    "remediate": handle_remediate,
    "takeover-poc": handle_takeover_poc,
    "sherlock-osint": handle_sherlock_osint,
    "diff": handle_diff,
    "monthly-dispatch": handle_monthly_dispatch,
    "license": handle_license,
    "edge-ops": handle_edge_ops,
}


def main():
    parser = build_parser()
    args = parser.parse_args()

    # Direct or root-level fix pack export invocation (when not running scan)
    if getattr(args, "export_fixpack", False) and getattr(args, "command", None) != "scan":
        return handle_direct_fixpack(args)

    if not args.command:
        target_domain = getattr(args, "domain", None) or getattr(args, "target", None)
        if target_domain:
            args.command = "scan"
            args.domain = target_domain
            args.subdomains = getattr(args, "subdomains", None)
            args.agency_name = getattr(args, "agency_name", "Apex Digital Studio")
            args.agency_email = getattr(args, "agency_email", "ops@apexdigital.io")
            args.agency_website = getattr(args, "agency_website", "https://apexdigital.io")
            args.output_pdf = getattr(args, "output_pdf", None)
            args.output_md = getattr(args, "output_md", None)
            asyncio.run(run_scan(args))
            return 0
        parser.print_help()
        sys.exit(1)

    if args.command == "scan":
        asyncio.run(run_scan(args))
        return 0

    handler = _DISPATCH.get(args.command)
    if handler:
        return handler(args)
    return 0


def main_recon():
    from orbit_security.recon import main as recon_main

    recon_main()


if __name__ == "__main__":
    main()
