# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""White-label HTML and Markdown executive report generators for client remediation bundles."""

from __future__ import annotations

import datetime
import html
from typing import Any, Dict, List, Optional

from orbit_security.bundling.helpers import _finding_get, _sanitize_hex_color


class BundleReportsMixin:
    """Provides branded HTML and GFM Markdown report generation for ``ClientBundleExporter``."""

    def generate_html_report(
        self,
        agency_name: str,
        tagline: str,
        primary_color: str,
        accent_color: str,
        domains: List[str],
        findings: List[Dict[str, Any]],
        support_email: str = "security@agency.example.com",
        tier: str = "Scale Retainer",
        generated_at: Optional[str] = None,
        *,
        white_label: bool = False,
        license_status: Optional[Any] = None,
    ) -> str:
        """Generates a responsive executive HTML audit report with CSS custom variables for agency branding."""
        from orbit_security.licensing import build_audit_receipt

        receipt = build_audit_receipt(
            {"agency_name": agency_name, "domains": sorted(domains), "findings": findings},
            license_status=license_status,
            white_label=white_label,
        )
        now_str = generated_at or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        pri = _sanitize_hex_color(primary_color, "#0B132B")
        acc = _sanitize_hex_color(accent_color, "#48CAE4")

        crit_count = sum(1 for f in findings if str(_finding_get(f, "severity", "")).upper() == "CRITICAL")
        high_count = sum(1 for f in findings if str(_finding_get(f, "severity", "")).upper() == "HIGH")
        med_count = sum(1 for f in findings if str(_finding_get(f, "severity", "")).upper() in ("MEDIUM", "MODERATE"))

        if crit_count > 0:
            grade = "C"
            score = 72
        elif high_count > 0:
            grade = "B"
            score = 84
        elif med_count > 0:
            grade = "A-"
            score = 90
        else:
            grade = "A+"
            score = 98

        domain_items_html = "".join(
            f'<span class="domain-pill">{html.escape(d)}</span>' for d in domains
        )

        findings_html = ""
        for i, f in enumerate(findings, 1):
            sev = str(_finding_get(f, "severity", "MEDIUM")).upper()
            sev_class = "badge-crit" if sev == "CRITICAL" else ("badge-high" if sev == "HIGH" else "badge-med")
            cat = html.escape(str(_finding_get(f, "category", "Perimeter")))
            title = html.escape(str(_finding_get(f, "title", f"Security Advisory #{i}")))
            sub = html.escape(
                str(_finding_get(f, "subdomain") or _finding_get(f, "domain") or _finding_get(f, "target") or (domains[0] if domains else "Apex"))
            )
            desc = html.escape(str(_finding_get(f, "description", "Vulnerability detected on target asset.")))
            rem = html.escape(str(_finding_get(f, "remediation") or "Apply DNS/Cloud remediation configuration included in this bundle."))

            findings_html += f"""
            <div class="finding-card">
              <div class="finding-header">
                <div>
                  <span class="sev-badge {sev_class}">{sev}</span>
                  <span class="cat-badge">{cat}</span>
                  <h3 class="finding-title">{title}</h3>
                </div>
                <code class="target-host">{sub}</code>
              </div>
              <p class="finding-desc">{desc}</p>
              <div class="finding-remediation">
                <strong>Remediation Action:</strong> {rem}
              </div>
            </div>
            """

        if not findings_html:
            findings_html = """
            <div class="finding-card">
              <div class="finding-header">
                <span class="sev-badge badge-med">BASELINE</span>
                <h3 class="finding-title">Baseline Perimeter Hardening</h3>
              </div>
              <p class="finding-desc">No active critical exploits detected. Enforce proactive SPF, DMARC reject policies, CAA, and S3 bucket protection.</p>
            </div>
            """

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Executive Security Remediation Audit — {html.escape(agency_name)}</title>
  <style>
    :root {{
      --primary: {pri};
      --card-bg: {pri};
      --accent: {acc};
      --bg-dark: #0A0E17;
      --surface: #111827;
      --surface-border: rgba(255, 255, 255, 0.1);
      --text: #F8FAFC;
      --text-muted: #94A3B8;
      --danger: #EF4444;
      --warning: #F59E0B;
      --success: #10B981;
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      background: var(--bg-dark);
      color: var(--text);
      line-height: 1.6;
      padding: 40px 20px;
    }}
    .container {{
      max-width: 960px;
      margin: 0 auto;
    }}
    .header {{
      background: var(--card-bg);
      border: 1px solid var(--surface-border);
      border-radius: 12px;
      padding: 32px;
      margin-bottom: 24px;
      box-shadow: 0 10px 25px rgba(0, 0, 0, 0.5);
    }}
    .badge-tier {{
      display: inline-block;
      background: var(--accent);
      color: #000;
      font-size: 0.75rem;
      font-weight: 700;
      text-transform: uppercase;
      padding: 4px 10px;
      border-radius: 9999px;
      letter-spacing: 0.05em;
      margin-bottom: 12px;
    }}
    .title {{
      font-size: 1.85rem;
      font-weight: 800;
      margin-bottom: 6px;
    }}
    .tagline {{
      color: var(--text-muted);
      font-size: 1rem;
      margin-bottom: 16px;
    }}
    .meta-row {{
      display: flex;
      flex-wrap: wrap;
      gap: 20px;
      font-size: 0.85rem;
      color: var(--text-muted);
      border-top: 1px solid var(--surface-border);
      padding-top: 16px;
    }}
    .meta-item strong {{ color: var(--text); }}
    .score-card {{
      display: grid;
      grid-template-columns: 140px 1fr;
      gap: 24px;
      background: var(--surface);
      border: 1px solid var(--surface-border);
      border-radius: 12px;
      padding: 24px;
      margin-bottom: 24px;
      align-items: center;
    }}
    .grade-box {{
      background: rgba(0, 0, 0, 0.4);
      border: 2px solid var(--accent);
      border-radius: 12px;
      text-align: center;
      padding: 16px;
    }}
    .grade-val {{
      font-size: 2.75rem;
      font-weight: 900;
      color: var(--accent);
      line-height: 1;
    }}
    .score-val {{
      font-size: 0.85rem;
      color: var(--text-muted);
      margin-top: 4px;
    }}
    .stat-pills {{
      display: flex;
      flex-wrap: wrap;
      gap: 12px;
    }}
    .stat-pill {{
      flex: 1;
      min-width: 120px;
      background: rgba(255, 255, 255, 0.04);
      border: 1px solid var(--surface-border);
      border-radius: 8px;
      padding: 12px;
    }}
    .stat-pill .num {{ font-size: 1.4rem; font-weight: 700; }}
    .stat-pill .label {{ font-size: 0.75rem; color: var(--text-muted); text-transform: uppercase; }}
    .section-title {{
      font-size: 1.25rem;
      font-weight: 700;
      margin: 28px 0 16px;
      display: flex;
      align-items: center;
      gap: 8px;
    }}
    .section-title::before {{
      content: "";
      width: 4px;
      height: 18px;
      background: var(--accent);
      border-radius: 2px;
    }}
    .domain-pills {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 24px;
    }}
    .domain-pill {{
      background: var(--surface);
      border: 1px solid var(--surface-border);
      color: var(--accent);
      padding: 6px 14px;
      border-radius: 6px;
      font-family: monospace;
      font-size: 0.88rem;
    }}
    .finding-card {{
      background: var(--surface);
      border: 1px solid var(--surface-border);
      border-radius: 8px;
      padding: 20px;
      margin-bottom: 16px;
    }}
    .finding-header {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      margin-bottom: 10px;
      gap: 12px;
    }}
    .finding-title {{
      font-size: 1.1rem;
      font-weight: 600;
      display: inline;
      margin-left: 8px;
    }}
    .target-host {{
      background: rgba(0, 0, 0, 0.3);
      padding: 4px 8px;
      border-radius: 4px;
      color: var(--accent);
      font-size: 0.85rem;
    }}
    .sev-badge {{
      display: inline-block;
      font-size: 0.7rem;
      font-weight: 700;
      padding: 2px 8px;
      border-radius: 4px;
    }}
    .badge-crit {{ background: var(--danger); color: #FFF; }}
    .badge-high {{ background: #DC2626; color: #FFF; }}
    .badge-med {{ background: var(--warning); color: #000; }}
    .cat-badge {{
      display: inline-block;
      background: rgba(255, 255, 255, 0.1);
      font-size: 0.7rem;
      padding: 2px 8px;
      border-radius: 4px;
      margin-left: 4px;
    }}
    .finding-desc {{
      color: var(--text-muted);
      font-size: 0.92rem;
      margin-bottom: 12px;
    }}
    .finding-remediation {{
      background: rgba(0, 0, 0, 0.25);
      border-left: 3px solid var(--accent);
      padding: 10px 14px;
      font-size: 0.88rem;
      border-radius: 0 4px 4px 0;
    }}
    .footer {{
      margin-top: 40px;
      text-align: center;
      font-size: 0.8rem;
      color: var(--text-muted);
      border-top: 1px solid var(--surface-border);
      padding-top: 20px;
    }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div class="badge-tier">{html.escape(tier)}</div>
      <h1 class="title">Client Perimeter Remediation Bundle</h1>
      <div class="tagline">{html.escape(agency_name)} &bull; {html.escape(tagline)}</div>
      <div class="meta-row">
        <div class="meta-item"><strong>Generated:</strong> {now_str}</div>
        <div class="meta-item"><strong>Contact:</strong> {html.escape(support_email)}</div>
        <div class="meta-item"><strong>Status:</strong> Active Managed Retainer</div>
      </div>
    </div>

    <div class="score-card">
      <div class="grade-box">
        <div class="grade-val">{grade}</div>
        <div class="score-val">Score: {score}/100</div>
      </div>
      <div class="stat-pills">
        <div class="stat-pill">
          <div class="num" style="color: var(--danger);">{crit_count}</div>
          <div class="label">Critical Risks</div>
        </div>
        <div class="stat-pill">
          <div class="num" style="color: #F87171;">{high_count}</div>
          <div class="label">High Risks</div>
        </div>
        <div class="stat-pill">
          <div class="num" style="color: var(--warning);">{med_count}</div>
          <div class="label">Medium Risks</div>
        </div>
        <div class="stat-pill">
          <div class="num">{len(domains)}</div>
          <div class="label">Client Domains</div>
        </div>
      </div>
    </div>

    <h2 class="section-title">Covered Client Domains</h2>
    <div class="domain-pills">
      {domain_items_html}
    </div>

    <h2 class="section-title">Perimeter Vulnerabilities & Action Items</h2>
    {findings_html}

    <div class="footer">
      {"Confidential security report prepared by " + html.escape(agency_name) + "." if receipt["white_label"] else f"{html.escape(receipt['attribution'] or '')} for {html.escape(agency_name)}."}<br>
      Audit Receipt SHA-256: <code>{receipt['sha256'][:16]}</code> &bull; Deliverables include Terraform HCL, AWS CloudFormation, BIND zone records, and .orbit.yml sentinels.
      <!-- {receipt['schema']} sha256={receipt['sha256']} -->
    </div>
  </div>
</body>
</html>"""

    def generate_markdown_report(
        self,
        agency_name: str,
        primary_color: str,
        accent_color: str,
        domains: List[str],
        findings: List[Dict[str, Any]],
        tier: str = "Scale Retainer",
        generated_at: Optional[str] = None,
        *,
        white_label: bool = False,
        license_status: Optional[Any] = None,
    ) -> str:
        """Generates a clean GFM markdown executive summary audit report."""
        from orbit_security.licensing import build_audit_receipt

        receipt = build_audit_receipt(
            {"agency_name": agency_name, "domains": sorted(domains), "findings": findings},
            license_status=license_status,
            white_label=white_label,
        )
        now_str = generated_at or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        pri = _sanitize_hex_color(primary_color, "#0B132B")
        acc = _sanitize_hex_color(accent_color, "#48CAE4")

        crit_count = sum(1 for f in findings if str(_finding_get(f, "severity", "")).upper() == "CRITICAL")
        high_count = sum(1 for f in findings if str(_finding_get(f, "severity", "")).upper() == "HIGH")
        grade = "C" if crit_count > 0 else ("B" if high_count > 0 else "A")

        lines = [
            f"# Orbit Security Executive Remediation Report — {agency_name}",
            "",
            f"**Agency Partner**: {agency_name}  ",
            f"**Retainer Tier**: {tier}  ",
            f"**Audit Timestamp**: {now_str}  ",
            f"**Brand Primary Color**: `{pri}`  ",
            f"**Brand Accent Color**: `{acc}`  ",
            f"**Executive Security Grade**: **{grade}**  ",
            "",
            "## 1. Monitored Client Perimeter Targets",
            "",
        ]

        for d in domains:
            lines.append(f"- `{d}`")

        lines.extend([
            "",
            "## 2. Identified Vulnerabilities & Remediation Steps",
            "",
            "| # | Severity | Category | Target | Finding | Recommended Action |",
            "|---|---|---|---|---|---|",
        ])

        if not findings:
            lines.append("| 1 | INFO | Baseline | Perimeter | Proactive hardening required | Apply SPF -all, DMARC reject, and S3 bucket protection |")
        else:
            for idx, f in enumerate(findings, 1):
                sev = str(_finding_get(f, "severity", "MEDIUM")).upper()
                cat = str(_finding_get(f, "category", "DNS"))
                tgt = str(_finding_get(f, "subdomain") or _finding_get(f, "domain") or _finding_get(f, "target") or (domains[0] if domains else "Apex"))
                title = str(_finding_get(f, "title", f"Finding {idx}"))
                rem = str(_finding_get(f, "remediation") or "Apply Terraform/CloudFormation configuration in this bundle.")
                lines.append(f"| {idx} | **{sev}** | {cat} | `{tgt}` | {title} | {rem} |")

        lines.extend([
            "",
            "## 3. Included Infrastructure & Automation Deliverables",
            "",
            "1. `remediation/remediation.tf`: Terraform HCL for Cloudflare and AWS Route 53 DNS records + AWS S3 bucket security blocks (`aws_s3_bucket_public_access_block`, `aws_s3_bucket_versioning`).",
            "2. `remediation/remediation.cfn.yaml`: AWS CloudFormation YAML template with `AWS::Route53::RecordSet` and `AWS::S3::Bucket` security policies.",
            "3. `remediation/remediation.zone`: BIND RFC 1035 zone file for 1-click import into DNS management consoles.",
            "4. `.orbit.yml`: Declarative Orbit Security sentinel configuration for continuous drift detection and perimeter defense.",
            "5. `bundle_manifest.json`: Cryptographic SHA-256 verification hashes for all bundle assets.",
            "",
            "---",
            f"*Confidential security documentation prepared for {agency_name}.*",
            f"*Audit Receipt SHA-256:* `{receipt['sha256']}` (`{receipt['schema']}`)",
        ])
        if receipt["attribution"]:
            lines.append(f"\n{receipt['attribution']}")

        return "\n".join(lines) + "\n"
