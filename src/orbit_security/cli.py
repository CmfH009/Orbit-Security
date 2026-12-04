from __future__ import annotations

import argparse
import asyncio
import datetime
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from orbit_security.models import AgencyBranding, Severity
from orbit_security.reporter import ReportGenerator
from orbit_security.scanner import OrbitSecurityScanner

console = Console()


def _extract_cname_target(f: Any, default_sub: str = "") -> Optional[str]:
    """Extracts dangling CNAME target host from finding dicts or model objects."""
    from orbit_security.client_bundle_exporter import _finding_get
    tgt = _finding_get(f, "cname_target")
    if tgt and str(tgt).strip().lower().rstrip(".") != default_sub.lower().rstrip("."):
        return str(tgt).strip().rstrip(".")

    evidence = str(_finding_get(f, "evidence", "") or "")
    description = str(_finding_get(f, "description", "") or "")
    combined = f"{evidence} {description}"

    patterns = [
        r"CNAME:\s*([^\s\|;'\"]+)",
        r"points\s+via\s+CNAME\s+to\s+([^\s\(;'\"]+)",
        r"CNAME\s+points\s+to\s+([^\s\|;'\"]+)",
        r"[Dd]angling\s+CNAME\s+['\"`]?([a-zA-Z0-9\._-]+)['\"`]?",
        r"CNAME\s+['\"`]?([a-zA-Z0-9\._-]+)['\"`]?\s+resolving\s+to\s+NXDOMAIN",
    ]
    for pat in patterns:
        m = re.search(pat, combined)
        if m:
            cand = m.group(1).strip().strip("'\"`").rstrip(".")
            if cand and cand.lower().rstrip(".") != default_sub.lower().rstrip(".") and "." in cand:
                return cand

    fallback = _finding_get(f, "target")
    return str(fallback).strip().rstrip(".") if fallback else None


async def run_scan(args):
    console.print(
        Panel.fit(
            f"[bold cyan]Orbit Security[/bold cyan] — [yellow]External Attack Surface & Subdomain Hygiene Sentinel[/yellow]\n"
            f"[dim]Auditing target:[/dim] [bold white]{args.domain}[/bold white]",
            border_style="cyan"
        )
    )

    branding = AgencyBranding(
        agency_name=args.agency_name,
        support_email=args.agency_email,
        website=args.agency_website or "https://apexdigital.io"
    )

    subdomains = []
    if args.subdomains:
        subdomains = [s.strip() for s in args.subdomains.split(",") if s.strip()]

    scanner = OrbitSecurityScanner()
    with console.status(f"[bold green]Running deterministic perimeter checks on {args.domain}...[/bold green]"):
        result = await scanner.scan_domain(args.domain, subdomains=subdomains, agency_branding=branding)

    # Render Terminal Results
    score_color = "green" if result.score >= 88 else ("yellow" if result.score >= 70 else "red")

    summary_table = Table(title=f"Perimeter Audit Summary: {result.domain}", border_style="dim")
    summary_table.add_column("Metric", style="bold cyan")
    summary_table.add_column("Value", style="bold white")

    summary_table.add_row("Security Score", f"[{score_color}]{result.score} / 100[/{score_color}]")
    summary_table.add_row("Executive Grade", f"[{score_color}]{result.grade}[/{score_color}]")
    summary_table.add_row("Subdomains Scanned", str(len(result.subdomains_scanned)))
    summary_table.add_row("Total Findings", str(len(result.findings)))
    console.print(summary_table)

    if result.findings:
        findings_table = Table(title="Detected Vulnerabilities & Perimeter Gaps", border_style="red")
        findings_table.add_column("Severity", style="bold", width=12)
        findings_table.add_column("Category", style="cyan", width=20)
        findings_table.add_column("Title & Target", style="white")
        findings_table.add_column("Remediation", style="green")

        for f in result.findings:
            sev_badge = {
                Severity.CRITICAL: "[bold red]CRITICAL[/bold red]",
                Severity.HIGH: "[bold orange3]HIGH[/bold orange3]",
                Severity.MEDIUM: "[bold yellow]MEDIUM[/bold yellow]",
                Severity.LOW: "[bold blue]LOW[/bold blue]",
                Severity.INFO: "[dim]INFO[/dim]",
            }.get(f.severity, f.severity.value)

            findings_table.add_row(
                sev_badge,
                f.category,
                f"[bold]{f.title}[/bold]\n[dim]{f.target}[/dim]",
                f.remediation
            )
        console.print(findings_table)
    else:
        console.print("[bold green]✔ Zero perimeter vulnerabilities detected. Domain is hardened.[/bold green]")

    # Render Passive OSINT Intelligence summary
    osint = result.osint_intel or {}
    if osint.get("bridge_available"):
        osint_table = Table(
            title="Passive OSINT Intelligence (public-apis catalog)", border_style="dim"
        )
        osint_table.add_column("Metric", style="bold cyan")
        osint_table.add_column("Value", style="bold white")
        osint_table.add_row("Catalog APIs Indexed", str(osint.get("total_catalog_apis", 0)))
        osint_table.add_row("Security / OSINT Endpoints", str(osint.get("security_osint_count", 0)))
        osint_table.add_row("Domain Matches", str(len(osint.get("domain_matches", []))))
        osint_table.add_row("Pivot Domains", str(len(osint.get("pivot_domains", []))))
        console.print(osint_table)

        matches = osint.get("domain_matches", [])
        if matches:
            match_table = Table(title="OSINT Domain Matches", border_style="green")
            match_table.add_column("API", style="bold white", width=28)
            match_table.add_column("Category", style="cyan", width=20)
            match_table.add_column("Link", style="dim")
            for m in matches[:10]:
                match_table.add_row(
                    m.get("name", ""),
                    m.get("category", ""),
                    m.get("link", ""),
                )
            console.print(match_table)

    # Export Reports
    if args.output_pdf:
        ReportGenerator.generate_pdf(result, args.output_pdf)
        console.print(f"[bold green]✔ White-label PDF audit generated:[/bold green] [underline]{os.path.abspath(args.output_pdf)}[/underline]")

    if args.output_md:
        md_content = ReportGenerator.generate_markdown(result)
        with open(args.output_md, "w", encoding="utf-8") as f:
            f.write(md_content)
        console.print(f"[bold green]✔ Markdown audit generated:[/bold green] [underline]{os.path.abspath(args.output_md)}[/underline]")

    # Export 1-Click DNS Fix Pack if requested
    if getattr(args, "export_fixpack", False):
        from orbit_security.client_bundle_exporter import ClientBundleExporter, _finding_get
        from orbit_security.input_sanitizer import sanitize_domain, SecurityValidationError
        from orbit_security.scanner import is_safe_host

        try:
            clean_domain = sanitize_domain(args.domain)
            if not is_safe_host(clean_domain):
                console.print(f"[bold red]✘ Target resolves to loopback/private/internal host (SSRF blocked): '{clean_domain}'[/bold red]")
            else:
                findings_payload = []
                raw_findings = []
                if hasattr(result, "takeover_findings") and result.takeover_findings:
                    raw_findings = list(result.takeover_findings)
                elif hasattr(result, "findings") and result.findings:
                    for f in result.findings:
                        t = str(_finding_get(f, "title", "")).upper()
                        cat = str(_finding_get(f, "category", "")).upper()
                        tgt = _finding_get(f, "cname_target")
                        if "TAKEOVER" in t or "CNAME" in t or "TAKEOVER" in cat or tgt:
                            raw_findings.append(f)

                for i, f in enumerate(raw_findings):
                    f_id = _finding_get(f, "id") or f"FIND-{i+1}"
                    f_title = _finding_get(f, "title") or "Subdomain Takeover"
                    f_sub = _finding_get(f, "subdomain") or _finding_get(f, "domain") or _finding_get(f, "target") or clean_domain
                    f_prov = _finding_get(f, "saas_provider") or _finding_get(f, "provider") or "Unknown"
                    f_tgt = _extract_cname_target(f, default_sub=f_sub)
                    sev_val = _finding_get(f, "severity", "CRITICAL")
                    f_sev = sev_val.value if hasattr(sev_val, "value") else str(sev_val)
                    f_desc = _finding_get(f, "description", "Vulnerable dangling CNAME")

                    findings_payload.append({
                        "id": f_id,
                        "title": f_title,
                        "subdomain": f_sub,
                        "saas_provider": f_prov,
                        "cname_target": f_tgt,
                        "severity": f_sev,
                        "category": "DNS",
                        "description": f_desc,
                    })
                out_dir = Path(args.output_dir) if getattr(args, "output_dir", None) else None
                policy = getattr(args, "policy", "quarantine")
                email = getattr(args, "agency_email", None)
                res = ClientBundleExporter.export_dns_fixpack(
                    domain=clean_domain,
                    findings=findings_payload if findings_payload else None,
                    output_dir=out_dir,
                    policy=policy,
                    contact_email=email,
                    as_dict=True,
                )
                zip_path = res["fixpack_path"]
                console.print(f"[bold green]✔ 1-Click DNS Fix Pack successfully generated:[/bold green] [underline]{zip_path}[/underline]")
        except Exception as exc:
            console.print(f"[bold red]✘ Failed to generate 1-Click DNS Fix Pack: {exc}[/bold red]")


def _is_unresolvable_cname_target(cname_target: str) -> bool:
    """Returns True when a CNAME target cannot resolve on the public DNS.

    Reserved/private-use TLDs (RFC 2606, RFC 6762), malformed names, and the
    synthetic ``*.unresolved.cname`` placeholder all indicate that no live SaaS
    edge exists. The playground must degrade to a safe-harbor demonstration
    instead of emitting a curl command against a host that will never answer.
    """
    target = (cname_target or "").strip().rstrip(".").lower()
    if not target or len(target) > 253 or "." not in target:
        return True
    if any(ch.isspace() for ch in target):
        return True
    reserved_suffixes = (
        ".local",
        ".localhost",
        ".invalid",
        ".test",
        ".example",
        ".unresolved.cname",
    )
    return target.endswith(reserved_suffixes)


def generate_takeover_poc_proof(subdomain: str, cname_target: str, provider: str = "Unknown") -> Dict[str, Any]:
    """Generates a harmless, non-destructive proof-of-concept verification script and remediation block."""
    from orbit_security.signatures import SAAS_TAKEOVER_SIGNATURES

    cname_target = (cname_target or "").strip()
    fallback_assigned = _is_unresolvable_cname_target(cname_target)
    if not cname_target:
        cname_target = f"{subdomain}.unresolved.cname"

    matched_sig = next(
        (s for s in SAAS_TAKEOVER_SIGNATURES if (provider and provider.lower() != "unknown" and (s.saas_provider.lower() in provider.lower() or provider.lower() in s.saas_provider.lower())) or any(c in cname_target for c in s.cname_fingerprints)),
        None,
    )
    expected_status = matched_sig.status_code if matched_sig else 404
    pattern = matched_sig.response_fingerprints[0] if (matched_sig and matched_sig.response_fingerprints) else "Not Found"

    curl_cmd = f'curl -sI -k -H "Host: {subdomain}" "https://{cname_target}"'
    safe_harbor_notice = "Non-destructive passive audit verification only. Do not claim unauthorized resources."
    if fallback_assigned:
        safe_harbor_notice += (
            f" CNAME target '{cname_target}' did not resolve; a placeholder was assigned for "
            "safe-harbor demonstration only. Re-run DNS discovery before any verification attempt."
        )

    return {
        "subdomain": subdomain,
        "cname_target": cname_target,
        "provider": matched_sig.saas_provider if matched_sig else provider,
        "expected_status": expected_status,
        "signature_pattern": pattern,
        "curl_command": curl_cmd,
        "remediation": f"Delete DNS record '{subdomain} CNAME {cname_target}' immediately or claim in {matched_sig.saas_provider if matched_sig else provider}.",
        "fallback_assigned": fallback_assigned,
        "safe_harbor_notice": safe_harbor_notice,
    }


def main():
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
    scan_parser.add_argument(
        "--export-fixpack",
        action="store_true",
        help="Generate 1-click DNS fix pack ZIP archive (.tf, .zone, security.txt)",
    )
    scan_parser.add_argument("--output-dir", help="Destination directory for exported fix pack")

    # TUI command (Project #29: Retro 80x24 ASCII TUI Cockpit)
    tui_parser = subparsers.add_parser(
        "tui", help="Render 84-column Retro TUI ASCII Cockpit dashboard for SSH/Termux"
    )
    tui_parser.add_argument("--width", type=int, default=84, help="Terminal frame width (default: 84)")

    # Radar command (Project #3: Compacted CISA KEV + EPSS Public Intelligence Feed)
    radar_parser = subparsers.add_parser(
        "radar", help="Refresh and inspect compacted CISA KEV + EPSS intelligence feed"
    )
    radar_parser.add_argument("--limit", type=int, default=15, help="Rows to display (default: 15)")
    radar_parser.add_argument("--json", action="store_true", help="Output raw compacted JSON")

    # Email-audit command (Project #22: Autonomous SPF/DKIM/DMARC Spoofing Analyzer)
    email_parser = subparsers.add_parser(
        "email-audit", help="Audit domain SPF, DMARC, and DKIM spoofing posture"
    )
    email_parser.add_argument("domain", help="Target domain to audit")
    email_parser.add_argument("--spf", default="v=spf1 include:_spf.google.com ~all", help="Optional SPF record override")
    email_parser.add_argument("--dmarc", default="v=DMARC1; p=quarantine; pct=100", help="Optional DMARC record override")

    # PR-gate command (Project #13 & #24: AST Code Sentinel + CISA KEV PR Security Reviewer)
    pr_gate_parser = subparsers.add_parser(
        "pr-gate", help="Run AST Code Sentinel and CISA KEV Pull Request Security Gate"
    )

    # Radar-telemetry command: Real-time domain query telemetry and observation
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

    # Remediate command (Task 3: Instant 1-click DNS remediation package & PDF)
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

    # Takeover-poc command (Task 4: Subdomain Takeover Exploit Proof-of-Concept Playground)
    poc_parser = subparsers.add_parser(
        "takeover-poc", help="Generate safe non-destructive curl verification proof and remediation instructions"
    )
    poc_parser.add_argument("subdomain", help="Target subdomain to verify (e.g. shop.example.com)")
    poc_parser.add_argument("--cname", "--cname-target", dest="cname_target", default=None, help="Known CNAME target (e.g. shops.myshopify.com)")
    poc_parser.add_argument("--provider", default="Unknown", help="SaaS provider name (e.g. Shopify, GitHub Pages, AWS S3)")
    poc_parser.add_argument("--json", action="store_true", help="Output raw JSON proof")

    sherlock_parser = subparsers.add_parser(
        "sherlock-osint", help="Run authorized executive/brand handle OSINT via local Sherlock CLI"
    )
    sherlock_parser.add_argument("usernames", nargs="+", help="Authorized handle(s) or brand name(s)")
    sherlock_parser.add_argument("--site", action="append", dest="sites", default=[], help="Restrict scan to site(s)")
    sherlock_parser.add_argument("--timeout", type=int, default=15, help="Per-request socket timeout (seconds)")
    sherlock_parser.add_argument("--local", action="store_true", help="Use bundled Sherlock manifest")
    sherlock_parser.add_argument("--json", action="store_true", help="Output raw JSON report")

    args = parser.parse_args()

    # Direct or root-level fix pack export invocation (when not running scan)
    if getattr(args, "export_fixpack", False) and getattr(args, "command", None) != "scan":
        target_domain = getattr(args, "domain", None) or getattr(args, "target", None)
        if not target_domain and getattr(args, "command", None) == "remediate":
            target_domain = getattr(args, "domain", None)

        if not target_domain:
            console.print("[bold red]✘ Error: --domain (or --target) is required when using --export-fixpack.[/bold red]")
            sys.exit(1)

        from orbit_security.client_bundle_exporter import ClientBundleExporter
        from orbit_security.input_sanitizer import sanitize_domain, SecurityValidationError
        from orbit_security.scanner import is_safe_host

        try:
            clean_domain = sanitize_domain(target_domain)
        except SecurityValidationError as sve:
            console.print(f"[bold red]✘ Security validation rejected '{target_domain}': {sve}[/bold red]")
            sys.exit(1)

        if not is_safe_host(clean_domain):
            console.print(f"[bold red]✘ Target resolves to loopback/private/internal host (SSRF blocked): '{clean_domain}'[/bold red]")
            sys.exit(1)

        out_dir = Path(args.output_dir) if getattr(args, "output_dir", None) else None
        policy = getattr(args, "policy", "quarantine")
        email = getattr(args, "email", None)

        try:
            res = ClientBundleExporter.export_dns_fixpack(
                domain=clean_domain,
                output_dir=out_dir,
                policy=policy,
                contact_email=email,
                as_dict=True,
            )
        except Exception as exc:
            console.print(f"[bold red]✘ Failed to generate 1-Click DNS Fix Pack: {exc}[/bold red]")
            sys.exit(1)

        zip_path = res["fixpack_path"]
        console.print(f"[bold green]✔ 1-Click DNS Fix Pack successfully generated:[/bold green] [underline]{zip_path}[/underline]")
        console.print(f"  • Domain:       {clean_domain}")
        console.print(f"  • Files:        {', '.join(res.get('files', []))}")
        console.print(f"  • SHA256:       {res.get('sha256', '')}")
        return 0

    if not args.command:
        # Check if root-level --domain / --target was passed without subcommand -> run scan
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
    elif args.command == "tui":
        from orbit_security.blackboard import get_blackboard
        bb = get_blackboard()
        print(bb.render_retro_tui_dashboard(width=args.width))
        return 0
    elif args.command == "radar":
        import json as _json
        from orbit_security.tools.compact_radar_feed import DEFAULT_OUTPUT_FILE, compact_radar_dataset
        if DEFAULT_OUTPUT_FILE.exists():
            feed = _json.loads(DEFAULT_OUTPUT_FILE.read_text(encoding="utf-8"))
        else:
            from orbit_security.cisa_kev import CisaKevCatalog
            feed = compact_radar_dataset(cisa_kev_data=CisaKevCatalog().catalog_data or {}, epss_data={})
        if args.json:
            print(_json.dumps(feed, indent=2))
            return 0
        entries = feed.get("vulnerabilities", [])[: args.limit]
        table = Table(title=f"Orbit CISA KEV + EPSS Compact Radar ({feed.get('total_tracked', len(entries))} total)", border_style="cyan")
        table.add_column("CVE ID", style="bold red")
        table.add_column("Vendor / Product", style="white")
        table.add_column("EPSS", style="bold yellow")
        table.add_column("Due Date", style="magenta")
        for item in entries:
            table.add_row(
                str(item.get("cve", "")),
                f"{item.get('vendor', '')} {item.get('product', '')}".strip(),
                f"{float(item.get('epss', 0.0)) * 100:.1f}%",
                str(item.get("due_date", "N/A")),
            )
        console.print(table)
        return 0
    elif args.command == "email-audit":
        from orbit_security.cloud_sentinels import EmailAuthPolicyAnalyzer
        res = EmailAuthPolicyAnalyzer.analyze_email_security_posture(
            domain=args.domain,
            spf_record=args.spf,
            dmarc_record=args.dmarc,
            dkim_selectors={},
        )
        table = Table(title=f"Email Spoofing Posture Audit: {args.domain}", border_style="cyan")
        table.add_column("Field", style="bold cyan")
        table.add_column("Value", style="bold white")
        table.add_row("Spoofable", str(res.get("spoofable")))
        table.add_row("Severity", str(res.get("severity")))
        table.add_row("SPF Lookups", str(res.get("spf_lookup_count", 0)))
        table.add_row("Findings", ", ".join(f["code"] for f in res.get("findings", [])) or "NONE")
        console.print(table)
        return 0
    elif args.command == "pr-gate":
        import subprocess
        from orbit_security.ast_sentinel import ASTCodeSentinel
        from orbit_security.github_sentinel import GitHubPRAuditor
        src_dir = Path(__file__).resolve().parent
        sentinel = ASTCodeSentinel(workspace_root=src_dir.parent.parent)
        ast_res = sentinel.inspect_directory(src_dir)
        try:
            diff_out = subprocess.run(
                ["git", "-C", str(src_dir.parent.parent), "diff", "HEAD~1..HEAD"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            ).stdout
        except Exception:
            diff_out = ""
        kev_res = GitHubPRAuditor().audit_pr_against_cisa_kev(diff_out)
        console.print(
            f"[bold green]✔ AST Sentinel:[/bold green] {ast_res.get('files_scanned', 0)} files scanned, "
            f"{ast_res.get('total_missing_imports', 0)} issues | "
            f"[bold cyan]CISA KEV PR Gate:[/bold cyan] {kev_res.get('verdict')}"
        )
        return 0 if (ast_res.get("ok") and kev_res.get("passed")) else 1
    elif args.command == "radar-telemetry":
        from orbit_security.radar_telemetry import (
            RadarTelemetryService,
            run_server,
            run_stats,
            run_tail,
        )
        import json as _json

        if args.probe:
            service = RadarTelemetryService()
            res = service.record_query({"domain": args.probe, "trigger_source": "cli_probe"})
            print(_json.dumps(res, indent=2))
            return 0
        if args.serve:
            run_server(port=args.port)
            return 0
        if args.tail:
            run_tail()
            return 0
        if args.stats:
            run_stats()
            return 0

        service = RadarTelemetryService()
        queries = service.get_recent_queries(limit=args.limit)
        if args.json:
            print(_json.dumps(queries, indent=2))
            return 0

        table = Table(title=f"Recent ORBIT Radar Queries ({len(queries)} shown)", border_style="cyan")
        table.add_column("Timestamp", style="dim")
        table.add_column("Grade", style="bold")
        table.add_column("Score", style="yellow")
        table.add_column("Domain", style="bold cyan")
        table.add_column("Trigger", style="magenta")
        table.add_column("DMARC", style="white")
        table.add_column("SPF", style="white")
        for q in queries:
            score_s = f"{q.get('score')}/100" if q.get("score") is not None else "--"
            grade_s = q.get("grade") or "--"
            ts = q.get("timestamp", "")[:19].replace("T", " ")
            table.add_row(
                ts,
                grade_s,
                score_s,
                q.get("domain", ""),
                q.get("trigger_source", ""),
                q.get("dmarc_status") or "--",
                q.get("spf_status") or "--",
            )
        console.print(table)
        return 0
    elif args.command == "remediate":
        from orbit_security.remediation import DnsRemediationGenerator
        out_dir = Path(args.output_dir) if args.output_dir else None
        res = DnsRemediationGenerator.generate_full_package(
            domain=args.domain,
            output_dir=out_dir,
            policy=args.policy,
            report_email=args.email,
            generate_pdf=args.pdf,
        )
        print(f"[+] Remediation package generated for {args.domain} in {res['output_dir']}:")
        print(f"    - BIND Zone:      {res['zone_file']}")
        print(f"    - Terraform:      {res['terraform_file']}")
        print(f"    - security.txt:   {res['security_txt']}")
        if res.get("pdf_file"):
            print(f"    - Executive PDF:  {res['pdf_file']}")
        return 0
    elif args.command == "takeover-poc":
        import json as _json
        cname_target = args.cname_target
        if not cname_target:
            try:
                import dns.resolver
                answers = dns.resolver.resolve(args.subdomain, "CNAME")
                if answers:
                    cname_target = str(answers[0].target).rstrip(".")
            except Exception:
                pass
        if not cname_target:
            cname_target = f"{args.subdomain}.unresolved.cname"

        poc = generate_takeover_poc_proof(args.subdomain, cname_target=cname_target, provider=args.provider)
        if args.json:
            print(_json.dumps(poc, indent=2))
            return 0

        if poc.get("fallback_assigned"):
            console.print(
                f"[bold yellow]⚠ CNAME target '{poc['cname_target']}' did not resolve.[/bold yellow] "
                "[yellow]Placeholder assigned for safe-harbor demonstration only — re-run DNS discovery before verification.[/yellow]"
            )

        console.print(
            Panel.fit(
                f"[bold cyan]Orbit Security[/bold cyan] — [yellow]Subdomain Takeover Exploit Proof-of-Concept Playground[/yellow]\n"
                f"[dim]Subdomain:[/dim] [bold white]{poc['subdomain']}[/bold white] | [dim]CNAME Target:[/dim] [bold cyan]{poc['cname_target']}[/bold cyan] | [dim]Provider:[/dim] [bold magenta]{poc['provider']}[/bold magenta]",
                border_style="cyan",
            )
        )
        table = Table(title="Safe Non-Destructive Verification Proof & Remediation", border_style="cyan")
        table.add_column("Property", style="bold cyan")
        table.add_column("Value", style="bold white")
        table.add_row("Subdomain", poc["subdomain"])
        table.add_row("CNAME Target", poc["cname_target"])
        table.add_row("Provider", poc["provider"])
        table.add_row("Expected Status", str(poc["expected_status"]))
        table.add_row("Signature Pattern", poc["signature_pattern"])
        table.add_row("Verification POC", f"[bold green]{poc['curl_command']}[/bold green]")
        table.add_row("Remediation", f"[bold yellow]{poc['remediation']}[/bold yellow]")
        table.add_row("Safe Harbor", f"[dim]{poc['safe_harbor_notice']}[/dim]")
        console.print(table)
        return 0
    elif args.command == "sherlock-osint":
        import json as _json
        from orbit_security.sherlock_osint import run_sherlock_osint

        res = run_sherlock_osint(
            args.usernames,
            sites=args.sites or None,
            timeout=args.timeout,
            local_only=args.local,
        )
        payload = res.to_dict()
        if args.json:
            print(_json.dumps(payload, indent=2))
            return 0 if res.available else 1

        table = Table(title="Sherlock OSINT Authorized Handle Footprint", border_style="cyan")
        table.add_column("Handle", style="bold white")
        table.add_column("Site", style="cyan")
        table.add_column("Profile URL", style="green")
        table.add_column("HTTP", style="dim")
        for item in payload["findings"]:
            table.add_row(
                item["username"],
                item["site"],
                item["url_user"],
                str(item.get("http_status") or "-"),
            )
        console.print(table)
        if payload["errors"]:
            console.print(f"[yellow]Warnings: {payload['errors']}[/yellow]")
        return 0 if res.available else 1


def main_recon():
    from orbit_security.recon import main as recon_main
    recon_main()


if __name__ == "__main__":
    main()

