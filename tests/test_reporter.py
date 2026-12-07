import os
import tempfile
import pytest
from orbit_security.models import DomainAuditResult, Finding, Severity, AgencyBranding
from orbit_security.reporter import ReportGenerator


def test_markdown_report_generation():
    audit = DomainAuditResult(domain="clientcorp.com")
    audit.findings.append(
        Finding(
            title="Dangling CNAME / Subdomain Takeover Risk (Unbounce)",
            severity=Severity.CRITICAL,
            category="Subdomain & DNS",
            description="Subdomain promo.clientcorp.com points to unclaimed Unbounce page",
            remediation="Delete CNAME record in DNS",
            target="promo.clientcorp.com",
            evidence="CNAME unbouncepages.com"
        )
    )
    audit.calculate_grade_and_score()

    md = ReportGenerator.generate_markdown(audit)
    assert "# 🛡️ Client Security & Domain Health Audit" in md
    assert "clientcorp.com" in md
    assert "CRITICAL" in md
    assert "promo.clientcorp.com" in md


def test_pdf_report_generation():
    audit = DomainAuditResult(
        domain="clientcorp.com",
        agency_branding=AgencyBranding(
            agency_name="Quantum Web Agency",
            agency_tagline="Enterprise Development & Care Plans",
            support_email="security@quantumagency.com",
            website="https://quantumagency.com"
        )
    )
    audit.findings.append(
        Finding(
            title="Missing DMARC Email Protection",
            severity=Severity.HIGH,
            category="Email Authentication",
            description="No DMARC policy found",
            remediation="Add TXT record for _dmarc.clientcorp.com",
            target="_dmarc.clientcorp.com",
            evidence="No TXT record found"
        )
    )
    audit.calculate_grade_and_score()

    with tempfile.TemporaryDirectory() as tmpdir:
        pdf_path = os.path.join(tmpdir, "test_audit.pdf")
        ReportGenerator.generate_pdf(audit, pdf_path)
        assert os.path.exists(pdf_path)
        assert os.path.getsize(pdf_path) > 1000  # Non-trivial PDF generated


def test_pdf_white_label_emblem_and_pillar_summary_helpers(tmp_path):
    from reportlab.graphics.shapes import Drawing
    from reportlab.platypus import Image as RLImage
    from orbit_security.reporter import (
        _agency_initials,
        _build_agency_emblem,
        _format_count,
        _summarize_security_pillars,
    )

    assert _format_count(0, "item") == "0 items"
    assert _format_count(1, "item") == "1 item"
    assert _format_count(3, "endpoint") == "3 endpoints"

    assert _agency_initials("Apex Digital Studio") == "AD"
    assert _agency_initials("Orbit") == "OR"

    # Without logo_path, a white-label vector monogram Drawing is generated (never leaking vendor logo)
    emblem = _build_agency_emblem(
        AgencyBranding(agency_name="Quantum Web Agency", primary_color="#0F172A"),
    )
    assert isinstance(emblem, Drawing)

    # With an explicit existing logo_path, an RLImage is used
    from PIL import Image as PILImage
    custom_logo = tmp_path / "agency.png"
    PILImage.new("RGB", (64, 64), color=(15, 23, 42)).save(custom_logo)
    img_emblem = _build_agency_emblem(
        AgencyBranding(agency_name="Quantum Web Agency", logo_path=str(custom_logo)),
    )
    assert isinstance(img_emblem, RLImage)

    findings = [
        Finding(
            title="Missing HSTS Header",
            severity=Severity.MEDIUM,
            category="Transport Security",
            description="No HSTS header",
            remediation="Add HSTS",
            target="https://clientcorp.com",
        ),
        Finding(
            title="DMARC Policy p=none",
            severity=Severity.HIGH,
            category="Email Authentication",
            description="Monitoring only",
            remediation="Set p=quarantine",
            target="_dmarc.clientcorp.com",
        ),
    ]
    pillars = dict(_summarize_security_pillars(findings))
    assert pillars["DNS Takeover"] == "PASS"
    assert pillars["Email Auth"] == "HIGH"
    assert pillars["Transport & TLS"] == "MEDIUM"
    assert pillars["SSL Certificate"] == "PASS"
    assert pillars["Exposed Paths"] == "PASS"


def test_pdf_contains_pinned_footer_and_pillar_matrix(tmp_path):
    import base64
    import re
    import zlib

    audit = DomainAuditResult(
        domain="example.com",
        subdomains_scanned=["www.example.com"],
        agency_branding=AgencyBranding(agency_name="Northstar Digital"),
    )
    audit.findings.append(
        Finding(
            title="Missing HSTS Header",
            severity=Severity.MEDIUM,
            category="Transport Security",
            description="Strict-Transport-Security header not set.",
            remediation="Add Strict-Transport-Security header.",
            target="https://example.com",
        )
    )
    audit.calculate_grade_and_score()

    pdf_path = tmp_path / "layout_check.pdf"
    ReportGenerator.generate_pdf(audit, str(pdf_path))
    raw = pdf_path.read_bytes()

    # Decode ReportLab ASCII85 + FlateDecode content streams to inspect rendered text
    chunks = []
    for m in re.finditer(rb"stream\r?\n(.*?)endstream", raw, re.DOTALL):
        stream_bytes = m.group(1).strip()
        a85_payload = stream_bytes[:-2] if stream_bytes.endswith(b"~>") else stream_bytes
        try:
            decoded = base64.a85decode(a85_payload, adobe=False, ignorechars=b" \r\n\t")
            chunks.append(zlib.decompress(decoded).decode("latin1", errors="ignore"))
            continue
        except Exception:
            pass
        try:
            chunks.append(zlib.decompress(stream_bytes).decode("latin1", errors="ignore"))
        except Exception:
            pass
    rendered = "\n".join(chunks)

    assert "1 endpoint" in rendered
    assert "1 item" in rendered
    assert "1 items" not in rendered
    assert "Page 1" in rendered
    assert "DNS Takeover" in rendered
    assert "Email Auth" in rendered
    assert "Northstar Digital" in rendered


def test_pqc_readiness_in_summary_and_pdf(tmp_path):
    import base64
    import re
    import zlib
    from orbit_security.reporter import _pqc_readiness_label

    assert _pqc_readiness_label([]) == "Hybrid PQC Ready (X25519MLKEM768)"

    pqc_finding = Finding(
        title="Missing Hybrid Post-Quantum TLS Key Exchange (X25519MLKEM768)",
        severity=Severity.LOW,
        category="Transport Security",
        description="TLS endpoint does not negotiate X25519MLKEM768.",
        remediation="Enable X25519MLKEM768 on your CDN or TLS 1.3 proxy.",
        target="https://clientcorp.com",
        evidence="Negotiated group: X25519 (expected X25519MLKEM768 / 0x11EC)",
    )
    assert _pqc_readiness_label([pqc_finding]) == "Classical Only (X25519MLKEM768 missing)"

    audit = DomainAuditResult(domain="clientcorp.com")
    audit.findings.append(pqc_finding)
    audit.calculate_grade_and_score()

    md = ReportGenerator.generate_markdown(audit)
    assert "PQC Readiness:" in md
    assert "Classical Only (X25519MLKEM768 missing)" in md

    pdf_path = tmp_path / "pqc_audit.pdf"
    ReportGenerator.generate_pdf(audit, str(pdf_path))
    raw = pdf_path.read_bytes()
    chunks = []
    for m in re.finditer(rb"stream\r?\n(.*?)endstream", raw, re.DOTALL):
        stream_bytes = m.group(1).strip()
        a85_payload = stream_bytes[:-2] if stream_bytes.endswith(b"~>") else stream_bytes
        try:
            decoded = base64.a85decode(a85_payload, adobe=False, ignorechars=b" \r\n\t")
            chunks.append(zlib.decompress(decoded).decode("latin1", errors="ignore"))
            continue
        except Exception:
            pass
        try:
            chunks.append(zlib.decompress(stream_bytes).decode("latin1", errors="ignore"))
        except Exception:
            pass
    rendered = "\n".join(chunks)
    assert "PQC Readiness:" in rendered
    assert "Classical Only" in rendered
