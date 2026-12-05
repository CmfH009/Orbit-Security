# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Scan execution and 1-click DNS Fix Pack export CLI handlers."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Any, Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from orbit_security.licensing import (
    AGPL_ATTRIBUTION_TEXT,
    is_white_label_authorized,
    resolve_license_status,
)
from orbit_security.models import AgencyBranding, Severity
from orbit_security.reporter import ReportGenerator
from orbit_security.scanner import OrbitSecurityScanner

console = Console()


def _resolve_scanner_cls():
    cli_mod = sys.modules.get("orbit_security.cli")
    return getattr(cli_mod, "OrbitSecurityScanner", OrbitSecurityScanner) if cli_mod is not None else OrbitSecurityScanner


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
            border_style="cyan",
        )
    )

    branding = AgencyBranding(
        agency_name=args.agency_name,
        support_email=args.agency_email,
        website=args.agency_website or "https://apexdigital.io",
    )

    subdomains = []
    if args.subdomains:
        subdomains = [s.strip() for s in args.subdomains.split(",") if s.strip()]

    scanner_cls = _resolve_scanner_cls()
    scanner = scanner_cls()
    scan_kwargs: dict[str, Any] = {}
    if getattr(args, "tls_ct", False):
        scan_kwargs["include_tls_ct"] = True
    if getattr(args, "cms_kev", False):
        scan_kwargs["include_cms_kev"] = True
    with console.status(f"[bold green]Running deterministic perimeter checks on {args.domain}...[/bold green]"):
        result = await scanner.scan_domain(
            args.domain,
            subdomains=subdomains,
            agency_branding=branding,
            **scan_kwargs,
        )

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
                f.remediation,
            )
        console.print(findings_table)
    else:
        console.print("[bold green]✔ Zero perimeter vulnerabilities detected. Domain is hardened.[/bold green]")

    # Render Passive OSINT Intelligence summary
    osint = result.osint_intel or {}
    if osint.get("bridge_available"):
        osint_table = Table(title="Passive OSINT Intelligence (public-apis catalog)", border_style="dim")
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
                match_table.add_row(m.get("name", ""), m.get("category", ""), m.get("link", ""))
            console.print(match_table)

    # Resolve offline Ed25519 license status (all scanning remains 100% free under AGPL-3.0-or-later)
    requested_wl = bool(getattr(args, "white_label", False))
    license_status = resolve_license_status(explicit_token=getattr(args, "license_key", None))
    wl_authorized = is_white_label_authorized(white_label=requested_wl, license_status=license_status)
    if requested_wl and not wl_authorized:
        console.print(
            f"[yellow]ℹ --white-label requires a valid Commercial License Key ({license_status.reason}); "
            f"continuing scan in free AGPL-3.0-or-later mode with Orbit Security attribution (see LICENSE-COMMERCIAL.md).[/yellow]"
        )

    # Export Reports
    if args.output_pdf:
        ReportGenerator.generate_pdf(
            result,
            args.output_pdf,
            white_label=wl_authorized,
            license_status=license_status,
        )
        label = "White-label PDF audit" if wl_authorized else "PDF audit"
        console.print(f"[bold green]✔ {label} generated:[/bold green] [underline]{os.path.abspath(args.output_pdf)}[/underline]")

    if args.output_md:
        md_content = ReportGenerator.generate_markdown(
            result,
            white_label=wl_authorized,
            license_status=license_status,
        )
        with open(args.output_md, "w", encoding="utf-8") as f:
            f.write(md_content)
        console.print(f"[bold green]✔ Markdown audit generated:[/bold green] [underline]{os.path.abspath(args.output_md)}[/underline]")

    if getattr(args, "output_json", None):
        from orbit_security.baseline_diff import save_baseline_snapshot, snapshot_from_audit_results

        snap = snapshot_from_audit_results(
            [result],
            white_label=wl_authorized,
            license_status=license_status,
        )
        save_baseline_snapshot(args.output_json, snap)
        console.print(f"[bold green]✔ JSON baseline snapshot saved:[/bold green] [underline]{os.path.abspath(args.output_json)}[/underline]")

    if not wl_authorized:
        console.print(f"[dim]{AGPL_ATTRIBUTION_TEXT}[/dim]")

    # Export 1-Click DNS Fix Pack if requested
    if getattr(args, "export_fixpack", False):
        from orbit_security.client_bundle_exporter import ClientBundleExporter, _finding_get
        from orbit_security.input_sanitizer import sanitize_domain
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


def handle_direct_fixpack(args) -> int:
    """Handle direct root-level or remediate --export-fixpack invocation."""
    target_domain = getattr(args, "domain", None) or getattr(args, "target", None)
    if not target_domain and getattr(args, "command", None) == "remediate":
        target_domain = getattr(args, "domain", None)

    if not target_domain:
        console.print("[bold red]✘ Error: --domain (or --target) is required when using --export-fixpack.[/bold red]")
        sys.exit(1)

    from orbit_security.client_bundle_exporter import ClientBundleExporter
    from orbit_security.input_sanitizer import SecurityValidationError, sanitize_domain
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
