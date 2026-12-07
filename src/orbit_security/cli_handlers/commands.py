# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""CLI command handlers for remediate, takeover-poc, pr-gate, radar, email-audit, telemetry, tui, and osint."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any, Dict

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()


def _is_unresolvable_cname_target(cname_target: str) -> bool:
    """Returns True when a CNAME target cannot resolve on the public DNS."""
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
        (
            s
            for s in SAAS_TAKEOVER_SIGNATURES
            if (
                provider
                and provider.lower() != "unknown"
                and (s.saas_provider.lower() in provider.lower() or provider.lower() in s.saas_provider.lower())
            )
            or any(c in cname_target for c in s.cname_fingerprints)
        ),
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


def handle_tui(args) -> int:
    from orbit_security.blackboard import get_blackboard

    bb = get_blackboard()
    print(bb.render_retro_tui_dashboard(width=args.width))
    return 0


def handle_radar(args) -> int:
    from orbit_security.tools.compact_radar_feed import DEFAULT_OUTPUT_FILE, compact_radar_dataset

    if DEFAULT_OUTPUT_FILE.exists():
        feed = json.loads(DEFAULT_OUTPUT_FILE.read_text(encoding="utf-8"))
    else:
        from orbit_security.cisa_kev import CisaKevCatalog

        feed = compact_radar_dataset(cisa_kev_data=CisaKevCatalog().catalog_data or {}, epss_data={})
    if args.json:
        print(json.dumps(feed, indent=2))
        return 0
    entries = feed.get("vulnerabilities", [])[: args.limit]
    table = Table(title=f"Orbit CISA KEV + EPSS + SSVC Compact Radar ({feed.get('total_tracked', len(entries))} total)", border_style="cyan")
    table.add_column("CVE ID", style="bold red")
    table.add_column("Vendor / Product", style="white")
    table.add_column("EPSS", style="bold yellow")
    table.add_column("SSVC", style="bold green")
    table.add_column("Due Date", style="magenta")
    for item in entries:
        table.add_row(
            str(item.get("cve", "")),
            f"{item.get('vendor', '')} {item.get('product', '')}".strip(),
            f"{float(item.get('epss', 0.0)) * 100:.1f}%",
            str(item.get("ssvc_decision", "N/A")),
            str(item.get("due_date", "N/A")),
        )
    console.print(table)
    return 0


def handle_triage(args) -> int:
    """Correlate a CVE across CISA KEV, EPSS, NIST LEV, CISA SSVC, OSV, EUVD, and optional VulnCheck KEV."""
    from orbit_security.cisa_kev import CisaKevCatalog
    from orbit_security.epss import EpssCorrelator
    from orbit_security.threat_feeds import (
        EuvdClient,
        MultiCatalogThreatIntel,
        OsvClient,
        VulnCheckKevClient,
    )

    offline = bool(getattr(args, "offline", False))
    intel = MultiCatalogThreatIntel(
        cisa_kev=CisaKevCatalog(),
        epss=EpssCorrelator(),
        osv=None if offline else OsvClient(),
        euvd=None if offline else EuvdClient(),
        vulncheck=None if offline else VulnCheckKevClient(),
    )
    res = intel.enrich_cve(
        args.cve_id,
        days_since_published=int(getattr(args, "days", 30)),
    )
    if getattr(args, "json", False):
        print(json.dumps(res, indent=2))
        return 0

    table = Table(title=f"Orbit Multi-Catalog Threat Triage: {res['cve_id']}", border_style="cyan")
    table.add_column("Signal", style="bold cyan")
    table.add_column("Value", style="bold white")
    table.add_row("SSVC Decision", f"{res['ssvc_decision']} ({res['ssvc_exploitation']})")
    table.add_row("NIST LEV", f"{res['nist_lev'] * 100:.2f}% (likely={res['likely_exploited']})")
    table.add_row("EPSS (30d)", f"{res['epss_score'] * 100:.2f}% (pct={res['epss_percentile'] * 100:.1f}%)")
    table.add_row("CISA KEV", str(res["in_cisa_kev"]))
    table.add_row("ENISA EUVD Exploited", str(res["in_euvd_exploited"]))
    table.add_row("VulnCheck KEV", str(res["in_vulncheck_kev"]))
    table.add_row("Sources Matched", ", ".join(res["sources_matched"]) or "none")
    console.print(table)
    return 0


def handle_email_audit(args) -> int:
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


def handle_pr_gate(args) -> int:
    from orbit_security.ast_sentinel import ASTCodeSentinel
    from orbit_security.github_sentinel import GitHubPRAuditor

    src_dir = Path(__file__).resolve().parent.parent
    repo_root = src_dir.parent.parent
    sentinel = ASTCodeSentinel(workspace_root=repo_root)
    ast_res = sentinel.inspect_directory(src_dir)
    try:
        diff_out = subprocess.run(
            ["git", "-C", str(repo_root), "diff", "HEAD~1..HEAD"],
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


def handle_radar_telemetry(args) -> int:
    from orbit_security.radar_telemetry import (
        RadarTelemetryService,
        run_server,
        run_stats,
        run_tail,
    )

    if args.probe:
        service = RadarTelemetryService()
        res = service.record_query({"domain": args.probe, "trigger_source": "cli_probe"})
        print(json.dumps(res, indent=2))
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
        print(json.dumps(queries, indent=2))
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


def handle_remediate(args) -> int:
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


def handle_takeover_poc(args) -> int:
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
        print(json.dumps(poc, indent=2))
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


def handle_sherlock_osint(args) -> int:
    from orbit_security.sherlock_osint import run_sherlock_osint

    res = run_sherlock_osint(
        args.usernames,
        sites=args.sites or None,
        timeout=args.timeout,
        local_only=args.local,
    )
    payload = res.to_dict()
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0 if res.available else 1

    table = Table(title="Sherlock OSINT Authorized Handle Footprint", border_style="cyan")
    table.add_column("Handle", style="bold white")
    table.add_column("Site", style="cyan")
    table.add_column("Profile URL", style="green")
    table.add_column("HTTP", style="dim")
    for item in payload["findings"]:
        table.add_row(item["username"], item["site"], item["url_user"], str(item.get("http_status") or "-"))
    console.print(table)
    if payload["errors"]:
        console.print(f"[yellow]Warnings: {payload['errors']}[/yellow]")
    return 0 if res.available else 1
