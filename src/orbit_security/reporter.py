# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
import html
import os
from typing import Iterable, List, Optional, Tuple

from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    HRFlowable,
    KeepTogether,
    Image as RLImage
)

from orbit_security.licensing import (
    AGPL_ATTRIBUTION_TEXT,
    AGPL_SHORT_ATTRIBUTION,
    LicenseVerificationResult,
    build_audit_receipt,
    is_white_label_authorized,
)
from orbit_security.models import DomainAuditResult, Finding, Severity


def _audit_receipt_for_domain(
    audit: DomainAuditResult,
    *,
    white_label: bool = False,
    license_status: Optional[LicenseVerificationResult] = None,
) -> dict:
    payload = {
        "domain": audit.domain,
        "score": int(audit.score),
        "grade": str(audit.grade),
        "subdomains_scanned": sorted(str(s) for s in audit.subdomains_scanned),
        "findings": [
            {
                "severity": f.severity.value if hasattr(f.severity, "value") else str(f.severity),
                "category": f.category,
                "title": f.title,
                "target": f.target,
            }
            for f in audit.findings
        ],
    }
    return build_audit_receipt(payload, license_status=license_status, white_label=white_label)


_PILLAR_DEFINITIONS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("DNS Takeover", ("dns", "cname", "takeover", "subdomain", "caa")),
    ("Email Auth", ("email", "dmarc", "spf", "dkim", "bimi", "mta-sts", "spoof")),
    ("Transport & TLS", ("transport", "hsts", "tls", "https", "redirect", "cors", "header", "protocol", "cipher")),
    ("SSL Certificate", ("ssl", "cert", "expir", "certificate transparency", "ct log")),
    ("Exposed Paths", ("secret", ".env", ".git", "exposed", "backup", "actuator", "bucket", "storage", "cms", "wordpress", "xmlrpc", "wp-json", "kev")),
)

_SEVERITY_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


def _format_count(count: int, singular: str, plural: Optional[str] = None) -> str:
    """Return a grammatically accurate singular/plural count phrase."""
    label = singular if count == 1 else (plural or f"{singular}s")
    return f"{count} {label}"


def _normalize_hex_color(raw: Optional[str], fallback: str) -> colors.Color:
    """Parse a hex color string safely with fallback."""
    val = (raw or fallback).strip()
    if not val.startswith("#"):
        val = f"#{val}"
    try:
        return colors.HexColor(val)
    except Exception:
        return colors.HexColor(fallback)


def _agency_initials(agency_name: str) -> str:
    """Derive a clean two-letter monogram from an agency name."""
    words = [w for w in (agency_name or "").strip().split() if w and w[0].isalnum()]
    if len(words) >= 2:
        return f"{words[0][0]}{words[1][0]}".upper()
    if len(words) == 1:
        cleaned = "".join(ch for ch in words[0] if ch.isalnum())
        return (cleaned[:2] or "OR").upper()
    return "OR"


def _build_agency_emblem(branding: object) -> RLImage | Drawing:
    """Build a custom agency logo image or a white-label vector monogram badge."""
    logo_path = getattr(branding, "logo_path", None)
    if logo_path and os.path.isfile(str(logo_path)):
        return RLImage(str(logo_path), width=36, height=36)

    agency_name = str(getattr(branding, "agency_name", "Orbit Security"))
    primary_col = _normalize_hex_color(getattr(branding, "primary_color", "#0F172A"), "#0F172A")
    accent_col = _normalize_hex_color(getattr(branding, "accent_color", "#2563EB"), "#2563EB")

    drawing = Drawing(36, 36)
    drawing.add(Rect(0, 0, 36, 36, rx=7, ry=7, fillColor=primary_col, strokeColor=accent_col, strokeWidth=1))
    drawing.add(
        String(
            18,
            13,
            _agency_initials(agency_name),
            textAnchor="middle",
            fontName="Helvetica-Bold",
            fontSize=13,
            fillColor=colors.white,
        )
    )
    return drawing


def _pqc_readiness_label(findings: Iterable[Finding]) -> str:
    """Return a concise post-quantum TLS readiness label from audit findings."""
    for f in findings:
        title = str(getattr(f, "title", "") or "")
        evidence = str(getattr(f, "evidence", "") or "")
        if "X25519MLKEM768" in title or "ORBIT-TLS-PQC" in title or "ORBIT-TLS-PQC" in evidence:
            return "Classical Only (X25519MLKEM768 missing)"
    return "Hybrid PQC Ready (X25519MLKEM768)"


def _summarize_security_pillars(findings: Iterable[Finding]) -> List[Tuple[str, str]]:
    """Map findings onto core perimeter pillars, returning PASS or highest severity per pillar."""
    worst: dict[str, Tuple[int, str]] = {}
    for finding in findings:
        haystack = f"{finding.category} {finding.title}".lower()
        rank = _SEVERITY_RANK.get(finding.severity, 0)
        sev_label = finding.severity.value
        for pillar_name, keywords in _PILLAR_DEFINITIONS:
            if any(kw in haystack for kw in keywords):
                prev = worst.get(pillar_name)
                if prev is None or rank > prev[0]:
                    worst[pillar_name] = (rank, sev_label)
    return [(name, worst[name][1] if name in worst else "PASS") for name, _ in _PILLAR_DEFINITIONS]


def _build_page_footer_drawer(footer_text: str):
    """Return a ReportLab canvas callback that pins a hairline footer and page number."""
    def _draw_footer(canvas, doc) -> None:
        canvas.saveState()
        page_width = doc.pagesize[0]
        left_x = doc.leftMargin
        right_x = page_width - doc.rightMargin
        canvas.setStrokeColor(colors.HexColor("#CBD5E1"))
        canvas.setLineWidth(0.6)
        canvas.line(left_x, 34, right_x, 34)
        canvas.setFillColor(colors.HexColor("#64748B"))
        canvas.setFont("Helvetica", 7.5)
        canvas.drawString(left_x, 22, footer_text[:115])
        canvas.drawRightString(right_x, 22, f"Page {doc.page}")
        canvas.restoreState()

    return _draw_footer


def _build_report_header(
    agency_name: str,
    agency_tagline: str,
    right_title: str,
    right_subtitle: str,
    emblem: RLImage | Drawing,
    primary_col: colors.Color,
    accent_col: colors.Color,
) -> Table:
    """Build a crisp white-label header row prioritizing sender brand on the left."""
    agency_style = ParagraphStyle(
        "HeaderAgency",
        fontName="Helvetica-Bold",
        fontSize=12,
        leading=15,
        textColor=primary_col,
    )
    tagline_style = ParagraphStyle(
        "HeaderTagline",
        fontName="Helvetica",
        fontSize=8.5,
        leading=11,
        textColor=colors.HexColor("#64748B"),
    )
    right_title_style = ParagraphStyle(
        "HeaderRightTitle",
        fontName="Helvetica-Bold",
        fontSize=8.5,
        leading=11,
        alignment=2,
        textColor=accent_col,
    )
    right_sub_style = ParagraphStyle(
        "HeaderRightSub",
        fontName="Helvetica",
        fontSize=8,
        leading=11,
        alignment=2,
        textColor=colors.HexColor("#64748B"),
    )

    header_data = [
        [
            emblem,
            [Paragraph(agency_name, agency_style), Paragraph(agency_tagline, tagline_style)],
            [Paragraph(right_title, right_title_style), Paragraph(right_subtitle, right_sub_style)],
        ]
    ]
    t_header = Table(header_data, colWidths=[46, 264, 230])
    t_header.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (0, 0), 0),
        ("RIGHTPADDING", (-1, 0), (-1, 0), 0),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
    ]))
    return t_header


class ReportGenerator:
    @staticmethod
    def generate_markdown(
        audit: DomainAuditResult,
        *,
        white_label: bool = False,
        license_status: Optional[LicenseVerificationResult] = None,
    ) -> str:
        b = audit.agency_branding
        receipt = _audit_receipt_for_domain(audit, white_label=white_label, license_status=license_status)
        lines = [
            f"# 🛡️ Client Security & Domain Health Audit",
            f"**Audited Target:** `{audit.domain}`  ",
            f"**Prepared By:** {b.agency_name} ({b.agency_tagline})  ",
            f"**Audit Date:** {audit.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')}  ",
            f"**Executive Grade:** **{audit.grade}** (Score: {audit.score}/100)",
            "",
            "---",
            "",
            "## 1. Executive Summary",
            f"This perimeter hygiene audit analyzed domain records, transport security, email authentication, and publicly exposed server paths for **{audit.domain}**.",
            "",
            f"- **Security Score:** `{audit.score} / 100`",
            f"- **Overall Assessment:** `{audit.grade}`",
            f"- **Total Findings:** `{len(audit.findings)}`",
            f"- **Subdomains Probed:** `{len(audit.subdomains_scanned)}`",
            f"- **PQC Readiness:** `{_pqc_readiness_label(audit.findings)}`",
            "",
            "---",
            "",
            "## 2. Findings & Recommended Actions",
            "",
        ]

        if not audit.findings:
            lines.append("✅ **No critical perimeter vulnerabilities or security regressions detected.**")
        else:
            for i, f in enumerate(audit.findings, start=1):
                badge = {
                    Severity.CRITICAL: "🔴 **CRITICAL**",
                    Severity.HIGH: "🟠 **HIGH**",
                    Severity.MEDIUM: "🟡 **MEDIUM**",
                    Severity.LOW: "🔵 **LOW**",
                    Severity.INFO: "⚪ **INFO**",
                }.get(f.severity, f.severity.value)

                lines.append(f"### {i}. {f.title} ({badge})")
                lines.append(f"- **Category:** {f.category}")
                lines.append(f"- **Target / Endpoint:** `{f.target}`")
                lines.append(f"- **Risk Description:** {f.description}")
                if f.evidence:
                    lines.append(f"- **Evidence Detected:** `{f.evidence}`")
                lines.append(f"- **Recommended Remediation:** {f.remediation}")
                lines.append("")

        # Section 3: Passive OSINT Intelligence
        osint = audit.osint_intel or {}
        if osint.get("bridge_available"):
            lines.extend([
                "---",
                "",
                "## 3. Passive OSINT Intelligence",
                f"This audit cross-referenced the target against the public-apis catalog "
                f"({osint.get('total_catalog_apis', 0)} indexed APIs) for security and OSINT-relevant "
                f"endpoints ({osint.get('security_osint_count', 0)} in security categories).",
                "",
            ])
            matches = osint.get("domain_matches", [])
            if matches:
                lines.append(f"### Domain-Relevant OSINT Endpoints ({len(matches)})")
                lines.append("")
                for m in matches[:10]:
                    lines.append(
                        f"- **{m.get('name', '')}** ({m.get('category', '')}) — {m.get('link', '')}"
                    )
                lines.append("")
            pivot = osint.get("pivot_domains", [])
            if pivot:
                lines.append(f"### Pivot Domains ({len(pivot)})")
                lines.append("")
                lines.append(", ".join(f"`{d}`" for d in pivot[:20]))
                lines.append("")

        # Section 4 (or 3 when Passive OSINT is absent): Agency Care Plan Value Breakdown
        care_plan_section_num = 4 if osint.get("bridge_available") else 3
        lines.extend([
            "---",
            "",
            f"## {care_plan_section_num}. Retainer & Infrastructure Care Plan Recommendations",
            f"As part of your managed web operations with **{b.agency_name}**, we recommend the following ongoing safeguards:",
            "- **Continuous Subdomain Sentinel:** Automated monitoring against dangling DNS takeovers as SaaS trials (Unbounce, Webflow, Shopify, Azure) expire.",
            "- **Google & Yahoo Bulk Sender Protection:** Active enforcement of DMARC (`p=quarantine`/`p=reject`), SPF, and MTA-STS TLS encryption to preserve 100% primary inbox deliverability.",
            "- **BIMI Verified Brand Logo:** Publishing BIMI (RFC 8617) to display authenticated client logos in Gmail and Apple Mail.",
            "- **Zero-Exposure Secret Hygiene:** Automated surveillance preventing accidental public exposure of `.env`, `.git`, or database backups.",
            "",
            "---",
            "",
            f"### Managed Service Contact",
            f"For automated remediation or questions regarding this audit, please contact **{b.agency_name}** at [{b.support_email}](mailto:{b.support_email}) or visit [{b.website}]({b.website}).",
            "",
            "---",
            "",
            "### Audit Provenance Receipt",
            f"- **Receipt SHA-256:** `{receipt['sha256']}`",
            f"- **License Mode:** `{receipt['license_mode']}`",
        ])
        if receipt["attribution"]:
            lines.append(f"- **Attribution:** {receipt['attribution']}")

        return "\n".join(lines)

    @staticmethod
    def generate_pdf(
        audit: DomainAuditResult,
        output_path: str,
        *,
        white_label: bool = False,
        license_status: Optional[LicenseVerificationResult] = None,
    ):
        b = audit.agency_branding
        receipt = _audit_receipt_for_domain(audit, white_label=white_label, license_status=license_status)
        doc = SimpleDocTemplate(
            output_path,
            pagesize=letter,
            rightMargin=36,
            leftMargin=36,
            topMargin=36,
            bottomMargin=48,
        )

        styles = getSampleStyleSheet()

        primary_col = _normalize_hex_color(b.primary_color, "#0F172A")
        accent_col = _normalize_hex_color(b.accent_color, "#2563EB")

        title_style = ParagraphStyle(
            "DocTitle",
            parent=styles["Heading1"],
            fontSize=21,
            leading=25,
            textColor=primary_col,
            fontName="Helvetica-Bold",
        )
        subtitle_style = ParagraphStyle(
            "DocSubTitle",
            parent=styles["Normal"],
            fontSize=9.5,
            leading=13,
            textColor=colors.HexColor("#64748B"),
            fontName="Helvetica",
        )
        h2_style = ParagraphStyle(
            "H2Style",
            parent=styles["Heading2"],
            fontSize=13,
            leading=17,
            textColor=primary_col,
            fontName="Helvetica-Bold",
            spaceBefore=12,
            spaceAfter=5,
        )
        body_style = ParagraphStyle(
            "Body",
            parent=styles["Normal"],
            fontSize=9,
            leading=13,
            textColor=colors.HexColor("#334155"),
            fontName="Helvetica",
        )
        finding_title_style = ParagraphStyle(
            "FindingTitle",
            parent=styles["Heading3"],
            fontSize=10.5,
            leading=14,
            fontName="Helvetica-Bold",
            textColor=colors.HexColor("#0F172A"),
        )

        story = []

        safe_agency = html.escape(str(b.agency_name))
        safe_tagline = html.escape(str(b.agency_tagline))
        safe_domain = html.escape(str(audit.domain))
        safe_email = html.escape(str(b.support_email))
        safe_website = html.escape(str(b.website))

        emblem = _build_agency_emblem(b)
        t_header = _build_report_header(
            agency_name=safe_agency,
            agency_tagline=safe_tagline,
            right_title="MONTHLY DOMAIN &amp; SECURITY AUDIT",
            right_subtitle="Confidential Client Deliverable",
            emblem=emblem,
            primary_col=primary_col,
            accent_col=accent_col,
        )
        story.append(t_header)
        story.append(HRFlowable(width="100%", thickness=1.5, color=primary_col, spaceBefore=8, spaceAfter=12))

        # Title & Target Box
        story.append(Paragraph(f"Perimeter Health Audit: {safe_domain}", title_style))
        story.append(
            Paragraph(
                f"Generated on {audit.timestamp.strftime('%B %d, %Y at %H:%M UTC')} | Confidential Client Report",
                subtitle_style,
            )
        )
        story.append(Spacer(1, 10))

        # Scorecard Banner
        grade_bg = colors.HexColor("#10B981") if audit.score >= 88 else (
            colors.HexColor("#F59E0B") if audit.score >= 70 else colors.HexColor("#EF4444")
        )
        endpoints_label = _format_count(len(audit.subdomains_scanned), "endpoint")
        findings_label = _format_count(len(audit.findings), "item")

        score_data = [
            [
                [
                    Paragraph(
                        f"<font size=28 color='white'><b>{html.escape(str(audit.grade))}</b></font>",
                        ParagraphStyle("GradeNum", alignment=1, leading=32),
                    ),
                    Paragraph(
                        "<font size=7.5 color='white'><b>OVERALL GRADE</b></font>",
                        ParagraphStyle("GradeCap", alignment=1, leading=10),
                    ),
                ],
                Paragraph(
                    f"<b>Security Hygiene Score:</b> {audit.score} / 100<br/>"
                    f"<b>Monitored Apex:</b> {safe_domain}<br/>"
                    f"<b>Subdomains Scanned:</b> {endpoints_label}<br/>"
                    f"<b>Identified Findings:</b> {findings_label}<br/>"
                    f"<b>PQC Readiness:</b> {html.escape(_pqc_readiness_label(audit.findings))}",
                    body_style,
                ),
                Paragraph(
                    f"<b>Retainer Status:</b> Active Protection<br/>"
                    f"<b>Next Audit:</b> 1st of Next Month<br/>"
                    f"<b>Support:</b> {safe_email}<br/>"
                    f"<b>Web:</b> {safe_website}",
                    body_style,
                ),
            ]
        ]
        t_score = Table(score_data, colWidths=[100, 230, 210])
        t_score.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, 0), grade_bg),
            ("BACKGROUND", (1, 0), (-1, 0), colors.HexColor("#F8FAFC")),
            ("BOX", (0, 0), (-1, 0), 0.75, colors.HexColor("#CBD5E1")),
            ("LINEAFTER", (1, 0), (1, 0), 0.75, colors.HexColor("#E2E8F0")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 9),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
            ("LEFTPADDING", (0, 0), (-1, -1), 10),
            ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ]))
        story.append(t_score)
        story.append(Spacer(1, 10))

        # Coverage Proof Strip across 5 core perimeter pillars
        pillars = _summarize_security_pillars(audit.findings)
        pillar_label_style = ParagraphStyle(
            "PillarLbl", fontName="Helvetica-Bold", fontSize=7.5, leading=10, alignment=1, textColor=colors.HexColor("#475569")
        )
        pillar_cells = []
        pillar_styles = [
            ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
            ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]
        for col_idx, (p_name, p_status) in enumerate(pillars):
            if p_status == "PASS":
                bg_hex, fg_hex = "#ECFDF5", "#047857"
            elif p_status in ("CRITICAL", "HIGH"):
                bg_hex, fg_hex = "#FEF2F2", "#B91C1C"
            else:
                bg_hex, fg_hex = "#FFFBEB", "#B45309"
            status_style = ParagraphStyle(
                f"PillarSt{col_idx}",
                fontName="Helvetica-Bold",
                fontSize=8,
                leading=11,
                alignment=1,
                textColor=colors.HexColor(fg_hex),
            )
            pillar_cells.append([Paragraph(p_name, pillar_label_style), Paragraph(p_status, status_style)])
            pillar_styles.append(("BACKGROUND", (col_idx, 0), (col_idx, 0), colors.HexColor(bg_hex)))

        t_pillars = Table([pillar_cells], colWidths=[108, 108, 108, 108, 108])
        t_pillars.setStyle(TableStyle(pillar_styles))
        story.append(t_pillars)
        story.append(Spacer(1, 12))

        # Section: Findings
        story.append(Paragraph("Perimeter Findings & Remediation Items", h2_style))
        story.append(HRFlowable(width="100%", thickness=0.75, color=colors.HexColor("#CBD5E1"), spaceBefore=2, spaceAfter=8))

        if not audit.findings:
            story.append(Paragraph("<b>No critical vulnerabilities or regressions detected during this billing cycle.</b>", body_style))
        else:
            for idx, f in enumerate(audit.findings, 1):
                sev_color = {
                    Severity.CRITICAL: colors.HexColor("#DC2626"),
                    Severity.HIGH: colors.HexColor("#EA580C"),
                    Severity.MEDIUM: colors.HexColor("#D97706"),
                    Severity.LOW: colors.HexColor("#2563EB"),
                    Severity.INFO: colors.HexColor("#64748B"),
                }.get(f.severity, colors.black)

                safe_title = html.escape(str(f.title))
                safe_category = html.escape(str(f.category))
                safe_target = html.escape(str(f.target))
                safe_desc = html.escape(str(f.description))
                safe_evidence = html.escape(str(f.evidence)) if f.evidence else ""
                safe_remediation = html.escape(str(f.remediation))

                detail_html = (
                    f"<b>Target:</b> <font face='Courier'>{safe_target}</font><br/>"
                    f"<b>Details:</b> {safe_desc}<br/>"
                    f"{f'<b>Evidence:</b> <font face=\"Courier\">{safe_evidence}</font><br/>' if safe_evidence else ''}"
                    f"<b>Remediation:</b> {safe_remediation}"
                )
                item_table_data = [
                    [
                        Paragraph(
                            f"<font color='white'><b>{f.severity.value}</b></font>",
                            ParagraphStyle("SevBadge", alignment=1, fontSize=8, leading=11),
                        ),
                        Paragraph(f"<b>{idx}. {safe_title}</b> <font color='#64748B'>[{safe_category}]</font>", finding_title_style),
                    ],
                    [
                        Paragraph(detail_html, body_style),
                        "",
                    ],
                ]

                t_finding = Table(item_table_data, colWidths=[72, 468])
                t_finding.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (0, 0), sev_color),
                    ("BACKGROUND", (1, 0), (1, 0), colors.HexColor("#F1F5F9")),
                    ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#FFFFFF")),
                    ("SPAN", (0, 1), (1, 1)),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#CBD5E1")),
                    ("LINEABOVE", (0, 1), (-1, 1), 0.5, colors.HexColor("#E2E8F0")),
                    ("LINEBEFORE", (0, 0), (0, -1), 3, sev_color),
                    ("TOPPADDING", (0, 0), (-1, 0), 6),
                    ("BOTTOMPADDING", (0, 0), (-1, 0), 6),
                    ("TOPPADDING", (0, 1), (-1, 1), 7),
                    ("BOTTOMPADDING", (0, 1), (-1, 1), 8),
                    ("LEFTPADDING", (0, 0), (-1, -1), 9),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 9),
                ]))

                story.append(KeepTogether([t_finding, Spacer(1, 8)]))

        # PDF Section: Passive OSINT Intelligence
        osint = audit.osint_intel or {}
        if osint.get("bridge_available"):
            story.append(Spacer(1, 4))
            story.append(Paragraph("Passive OSINT Intelligence (public-apis catalog)", h2_style))
            story.append(HRFlowable(width="100%", thickness=0.75, color=colors.HexColor("#CBD5E1"), spaceBefore=2, spaceAfter=8))

            osint_summary = (
                f"This audit cross-referenced the target against the public-apis catalog "
                f"({osint.get('total_catalog_apis', 0)} indexed APIs) for security and OSINT-relevant "
                f"endpoints ({osint.get('security_osint_count', 0)} in security categories)."
            )
            story.append(Paragraph(osint_summary, body_style))
            story.append(Spacer(1, 6))

            matches = osint.get("domain_matches", [])
            if matches:
                story.append(Paragraph(f"Domain-Relevant OSINT Endpoints ({len(matches)})", ParagraphStyle(
                    "OsintSubH", parent=styles["Heading3"], fontSize=11, leading=14,
                    fontName="Helvetica-Bold", textColor=colors.HexColor("#0F172A"), spaceBefore=6, spaceAfter=4
                )))
                match_rows = [[Paragraph("API", ParagraphStyle("OsintH", fontName="Helvetica-Bold", fontSize=8.5)),
                               Paragraph("Category", ParagraphStyle("OsintH", fontName="Helvetica-Bold", fontSize=8.5)),
                               Paragraph("Link", ParagraphStyle("OsintH", fontName="Helvetica-Bold", fontSize=8.5))]]
                for m in matches[:10]:
                    match_rows.append([
                        Paragraph(html.escape(str(m.get("name", ""))), body_style),
                        Paragraph(html.escape(str(m.get("category", ""))), body_style),
                        Paragraph(html.escape(str(m.get("link", ""))), body_style),
                    ])
                t_osint = Table(match_rows, colWidths=[140, 120, 280])
                t_osint.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F8FAFC")),
                    ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
                    ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#E2E8F0")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]))
                story.append(t_osint)
                story.append(Spacer(1, 6))

            pivot = osint.get("pivot_domains", [])
            if pivot:
                pivot_text = ", ".join(f"<font face='Courier'>{html.escape(str(d))}</font>" for d in pivot[:20])
                story.append(Paragraph(f"Pivot Domains ({len(pivot)})", ParagraphStyle(
                    "OsintSubH2", parent=styles["Heading3"], fontSize=11, leading=14,
                    fontName="Helvetica-Bold", textColor=colors.HexColor("#0F172A"), spaceBefore=6, spaceAfter=4
                )))
                story.append(Paragraph(pivot_text, body_style))

        # Retainer & Infrastructure Care Plan Recommendations
        care_plan_intro = Paragraph(
            f"As part of managed web operations with <b>{safe_agency}</b>, we recommend enrolling in the "
            "Continuous Security &amp; Infrastructure Care Plan covering:",
            body_style,
        )

        care_plan_items = [
            ("Continuous Subdomain Sentinel", "Automated monitoring preventing dangling DNS takeovers as SaaS trials (Unbounce, Webflow, Shopify, Azure) expire."),
            ("Google & Yahoo Bulk Sender Protection", "Active enforcement of DMARC (escalating p=none to p=quarantine/p=reject), SPF alignment, and MTA-STS TLS encryption to preserve 100% primary inbox deliverability."),
            ("Third-Party Supply-Chain & CDN Surveillance", "Real-time auditing of external script dependencies to block compromised CDN assets (e.g., polyfill.io, bootcdn.net) and eliminate insecure mixed content."),
            ("JavaScript Bundle Secret Harvesting Protection", "Continuous passive inspection of client-side assets to catch leaked API keys, tokens (Stripe, AWS, SendGrid, GitHub PAT, Slack), and sensitive endpoints prior to public exploitation."),
            ("BIMI & Brand Trust Verification", "Publishing BIMI (RFC 8617) to display verified brand logos directly in Gmail, Yahoo, and Apple Mail client inboxes.")
        ]

        care_title_style = ParagraphStyle(
            "CareH", fontName="Helvetica-Bold", fontSize=8.2, leading=10.5, textColor=primary_col
        )
        care_desc_style = ParagraphStyle(
            "CareDesc", parent=body_style, fontSize=8.2, leading=10.5
        )
        care_rows = [
            [
                Paragraph(f"• {html.escape(c_title)}", care_title_style),
                Paragraph(html.escape(c_desc), care_desc_style),
            ]
            for c_title, c_desc in care_plan_items
        ]

        t_care = Table(care_rows, colWidths=[175, 365])
        t_care.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
            ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#E2E8F0")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(
            KeepTogether([
                Spacer(1, 6),
                Paragraph("Retainer &amp; Infrastructure Care Plan Recommendations", h2_style),
                HRFlowable(width="100%", thickness=0.75, color=colors.HexColor("#CBD5E1"), spaceBefore=2, spaceAfter=6),
                care_plan_intro,
                Spacer(1, 5),
                t_care,
            ])
        )

        wl_active = is_white_label_authorized(white_label=white_label, license_status=license_status)
        if wl_active:
            footer_str = (
                f"Confidential Report by {b.agency_name} ({b.support_email}) | Receipt {receipt['sha256'][:12]}"
            )
        else:
            footer_str = (
                f"{AGPL_SHORT_ATTRIBUTION} | {b.agency_name} | Receipt {receipt['sha256'][:12]}"
            )
        footer_drawer = _build_page_footer_drawer(footer_str)
        doc.build(story, onFirstPage=footer_drawer, onLaterPages=footer_drawer)
        return output_path

    @staticmethod
    def generate_white_label_fleet_pdf(
        agency: object,
        output_path: str,
        kev_epss_highlights: list | None = None,
        *,
        white_label: bool = False,
        license_status: Optional[LicenseVerificationResult] = None,
    ) -> str:
        """Generates a multi-domain White-Label Executive Fleet Posture PDF for an AgencyRetainer (Project #4)."""
        import datetime as _dt

        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        doc = SimpleDocTemplate(
            output_path,
            pagesize=letter,
            rightMargin=36,
            leftMargin=36,
            topMargin=36,
            bottomMargin=48,
        )

        styles = getSampleStyleSheet()
        primary_col = _normalize_hex_color(getattr(agency, "primary_color", "#0B132B"), "#0B132B")
        accent_col = _normalize_hex_color(getattr(agency, "accent_color", "#48CAE4"), "#48CAE4")

        agency_name = html.escape(str(getattr(agency, "agency_name", "Agency Partner")))
        agency_tagline = html.escape(str(getattr(agency, "agency_tagline", "Managed Web & Security Operations")))
        support_email = html.escape(str(getattr(agency, "support_email", "security@agency.example.com")))
        website = html.escape(str(getattr(agency, "website", "https://agency.example.com")))
        tier_obj = getattr(agency, "tier", "Scale")
        tier_label = html.escape(str(getattr(tier_obj, "value", tier_obj)))
        sla_guarantee = html.escape(str(getattr(agency, "sla_guarantee", "99.9% Perimeter Uptime & <15-Min Takeover Alert Guarantee")))

        title_style = ParagraphStyle(
            "FleetTitle",
            parent=styles["Heading1"],
            fontSize=20,
            leading=24,
            textColor=primary_col,
            fontName="Helvetica-Bold",
        )
        subtitle_style = ParagraphStyle(
            "FleetSubTitle",
            parent=styles["Normal"],
            fontSize=9.5,
            leading=13,
            textColor=colors.HexColor("#64748B"),
            fontName="Helvetica",
        )
        h2_style = ParagraphStyle(
            "FleetH2",
            parent=styles["Heading2"],
            fontSize=13,
            leading=17,
            textColor=primary_col,
            fontName="Helvetica-Bold",
            spaceBefore=12,
            spaceAfter=6,
        )
        body_style = ParagraphStyle(
            "FleetBody",
            parent=styles["Normal"],
            fontSize=9,
            leading=13,
            textColor=colors.HexColor("#334155"),
            fontName="Helvetica",
        )
        th_style = ParagraphStyle(
            "FleetTH",
            parent=styles["Normal"],
            fontSize=8.5,
            leading=11,
            fontName="Helvetica-Bold",
            textColor=colors.white,
        )

        story = []

        emblem = _build_agency_emblem(agency)
        t_header = _build_report_header(
            agency_name=agency_name,
            agency_tagline=agency_tagline,
            right_title="WHITE-LABEL FLEET POSTURE BRIEF",
            right_subtitle=f"{tier_label} Retainer Tier",
            emblem=emblem,
            primary_col=primary_col,
            accent_col=accent_col,
        )
        story.append(t_header)
        story.append(HRFlowable(width="100%", thickness=1.5, color=primary_col, spaceBefore=8, spaceAfter=12))

        now_str = _dt.datetime.now(_dt.timezone.utc).strftime("%B %d, %Y at %H:%M UTC")
        story.append(Paragraph(f"Executive Multi-Domain Security Posture: {agency_name}", title_style))
        story.append(Paragraph(f"Compiled {now_str} | SLA: {sla_guarantee}", subtitle_style))
        story.append(Spacer(1, 10))

        client_domains = list(getattr(agency, "client_domains", []) or [])
        total_domains = len(client_domains)
        avg_score = int(sum(getattr(d, "last_score", 100) for d in client_domains) / total_domains) if total_domains else 100
        fleet_grade = "A+" if avg_score >= 95 else ("A" if avg_score >= 88 else ("B" if avg_score >= 75 else ("C" if avg_score >= 60 else ("D" if avg_score >= 45 else "F"))))
        crit_total = sum(int(getattr(d, "critical_findings", 0)) for d in client_domains)
        high_total = sum(int(getattr(d, "high_findings", 0)) for d in client_domains)

        grade_bg = colors.HexColor("#10B981") if avg_score >= 88 else (
            colors.HexColor("#F59E0B") if avg_score >= 70 else colors.HexColor("#EF4444")
        )
        summary_data = [
            [
                Paragraph(
                    f"<font size=26 color='white'><b>{fleet_grade}</b></font><br/><font size=8 color='white'>FLEET GRADE</font>",
                    ParagraphStyle("FleetGradeCell", alignment=1),
                ),
                Paragraph(
                    f"<b>Portfolio Average Score:</b> {avg_score} / 100<br/>"
                    f"<b>Enrolled Client Perimeters:</b> {total_domains} domains<br/>"
                    f"<b>Critical / High Findings:</b> {crit_total} Critical, {high_total} High<br/>"
                    f"<b>Scoring Model:</b> R1-R5 Exploitability-Aware Engine",
                    body_style,
                ),
                Paragraph(
                    f"<b>Managed By:</b> {agency_name}<br/>"
                    f"<b>Operations Desk:</b> {support_email}<br/>"
                    f"<b>Portal Web:</b> {website}<br/>"
                    f"<b>Billing Cycle:</b> Active Retainer",
                    body_style,
                ),
            ]
        ]
        t_summary = Table(summary_data, colWidths=[100, 240, 200])
        t_summary.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, 0), grade_bg),
            ("BACKGROUND", (1, 0), (-1, 0), colors.HexColor("#F8FAFC")),
            ("BOX", (0, 0), (-1, 0), 1, colors.HexColor("#E2E8F0")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("PADDING", (0, 0), (-1, -1), 8),
        ]))
        story.append(t_summary)
        story.append(Spacer(1, 14))

        # Section 1: Enrolled Client Domain Matrix
        story.append(Paragraph("1. Enrolled Client Domain Posture & Trend Telemetry", h2_style))
        story.append(HRFlowable(width="100%", thickness=0.75, color=colors.HexColor("#CBD5E1"), spaceBefore=2, spaceAfter=8))

        rows = [[
            Paragraph("Client & Domain", th_style),
            Paragraph("Score / Grade", th_style),
            Paragraph("Delta Trend", th_style),
            Paragraph("Crit / High", th_style),
            Paragraph("Status", th_style),
        ]]
        for site in client_domains:
            c_name = html.escape(str(getattr(site, "client_name", "")))
            c_dom = html.escape(str(getattr(site, "domain", "")))
            s_val = int(getattr(site, "last_score", 100))
            g_val = html.escape(str(getattr(site, "last_grade", "A+")))
            crit_v = int(getattr(site, "critical_findings", 0))
            high_v = int(getattr(site, "high_findings", 0))
            trend = site.get_score_trend() if hasattr(site, "get_score_trend") else "baseline"
            delta_val = getattr(site, "score_delta", None)
            if trend == "baseline" or delta_val is None:
                trend_str = "Baseline"
            elif delta_val > 0:
                trend_str = f"Improved (+{delta_val})"
            elif delta_val < 0:
                trend_str = f"Declined ({delta_val})"
            else:
                trend_str = "Stable (0)"

            status_label = "SECURE" if s_val >= 88 and crit_v == 0 else ("WARNING" if s_val >= 70 and crit_v == 0 else "AT RISK")
            rows.append([
                Paragraph(f"<b>{c_name}</b><br/><font face='Courier' size=8>{c_dom}</font>", body_style),
                Paragraph(f"<b>{s_val}/100</b> ({g_val})", body_style),
                Paragraph(trend_str, body_style),
                Paragraph(f"{crit_v} Crit / {high_v} High", body_style),
                Paragraph(f"<b>{status_label}</b>", body_style),
            ])

        t_fleet = Table(rows, colWidths=[180, 90, 95, 95, 80])
        t_fleet.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), primary_col),
            ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F8FAFC")),
            ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#E2E8F0")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("PADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(t_fleet)
        story.append(Spacer(1, 14))

        # Section 2: CISA KEV + EPSS Threat Intelligence Highlights
        if kev_epss_highlights:
            story.append(Paragraph("2. Active CISA KEV & 30-Day EPSS Threat Radar Watchlist", h2_style))
            story.append(HRFlowable(width="100%", thickness=0.75, color=colors.HexColor("#CBD5E1"), spaceBefore=2, spaceAfter=8))
            kev_rows = [[
                Paragraph("CVE Advisory", th_style),
                Paragraph("Vendor / Product", th_style),
                Paragraph("30-Day EPSS", th_style),
                Paragraph("Classification", th_style),
            ]]
            for item in kev_epss_highlights[:8]:
                cve_id = html.escape(str(item.get("cve", "CVE-UNKNOWN")))
                vendor = html.escape(str(item.get("vendor", "Vendor")))
                product = html.escape(str(item.get("product", "Product")))
                epss_pct = f"{float(item.get('epss', 0.0)) * 100:.1f}%"
                cls_tag = "CISA KEV (Active Exploit)" if item.get("is_cisa_kev") else "High-Velocity EPSS"
                kev_rows.append([
                    Paragraph(f"<font face='Courier'><b>{cve_id}</b></font>", body_style),
                    Paragraph(f"{vendor} — {product}", body_style),
                    Paragraph(f"<b>{epss_pct}</b>", body_style),
                    Paragraph(cls_tag, body_style),
                ])
            t_kev = Table(kev_rows, colWidths=[120, 180, 90, 150])
            t_kev.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), primary_col),
                ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F8FAFC")),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#E2E8F0")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]))
            story.append(t_kev)
            story.append(Spacer(1, 12))

        fleet_receipt = build_audit_receipt(
            {
                "agency": str(getattr(agency, "agency_name", "Agency Partner")),
                "domains": sorted(str(getattr(c, "domain", c)) for c in (getattr(agency, "clients", []) or [])),
            },
            license_status=license_status,
            white_label=white_label,
        )
        if fleet_receipt["white_label"]:
            fleet_footer = (
                f"Confidential Deliverable by {getattr(agency, 'agency_name', 'Agency Partner')} "
                f"({getattr(agency, 'support_email', 'security@agency.example.com')}) | Receipt {fleet_receipt['sha256'][:12]}"
            )
        else:
            fleet_footer = (
                f"{AGPL_SHORT_ATTRIBUTION} | {getattr(agency, 'agency_name', 'Agency Partner')} | Receipt {fleet_receipt['sha256'][:12]}"
            )
        footer_drawer = _build_page_footer_drawer(fleet_footer)
        doc.build(story, onFirstPage=footer_drawer, onLaterPages=footer_drawer)
        return output_path
