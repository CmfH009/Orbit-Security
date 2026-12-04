"""Offline TDD tests for Slice 5.5 Task 5.5.a — 1st-of-Month White-Label PDF Dispatch Runner."""

from __future__ import annotations

import asyncio
import datetime
import json
from pathlib import Path
from unittest.mock import AsyncMock

from orbit_security.fleet import (
    ClientTarget,
    FleetRegistry,
    FleetSentinel,
    MonthlyDispatchSummary,
    is_first_of_month,
)
from orbit_security.models import AgencyBranding, DomainAuditResult, Finding, Severity


def _make_sentinel(tmp_path: Path) -> FleetSentinel:
    registry = FleetRegistry(data_path=tmp_path / "clients.json")
    registry.add_client(
        ClientTarget(
            client_id="acme",
            client_name="Acme Digital",
            apex_domain="acme.example",
            contact_email="cto@acme.example",
            status="active",
        )
    )
    registry.add_client(
        ClientTarget(
            client_id="paused-co",
            client_name="Paused Co",
            apex_domain="paused.example",
            contact_email="ops@paused.example",
            status="paused",
        )
    )
    sentinel = FleetSentinel(registry=registry)

    async def _fake_scan(domain: str, subdomains=None, agency_branding=None, use_crtsh=True):
        res = DomainAuditResult(
            domain=domain,
            findings=[
                Finding(
                    title="Missing DMARC Policy",
                    severity=Severity.HIGH,
                    category="Email Auth",
                    description="No DMARC record",
                    remediation="Publish p=quarantine",
                    target=f"_dmarc.{domain}",
                )
            ],
            agency_branding=agency_branding or AgencyBranding(),
        )
        res.calculate_grade_and_score()
        return res

    sentinel.scanner.scan_domain = AsyncMock(side_effect=_fake_scan)
    return sentinel


def test_is_first_of_month_guard():
    assert is_first_of_month(datetime.date(2026, 12, 1)) is True
    assert is_first_of_month(datetime.date(2026, 12, 4)) is False


def test_monthly_dispatch_skips_non_first_day_unless_forced(tmp_path: Path):
    sentinel = _make_sentinel(tmp_path)
    out_dir = tmp_path / "reports"
    audit_log = tmp_path / "audit.jsonl"

    summary = asyncio.run(
        sentinel.run_monthly_dispatch(
            output_dir=out_dir,
            reference_date=datetime.date(2026, 12, 4),
            force=False,
            dry_run=True,
            audit_log_path=audit_log,
        )
    )
    assert isinstance(summary, MonthlyDispatchSummary)
    assert summary.first_of_month_check_passed is False
    assert summary.skipped_count == 1
    assert summary.dry_run_count == 0
    assert summary.dispatched_count == 0
    assert summary.records[0].status == "skipped_not_first_of_month"
    assert audit_log.is_file()
    sentinel.scanner.scan_domain.assert_not_called()


def test_monthly_dispatch_dry_run_generates_pdf_and_audit_log_without_delivering(tmp_path: Path):
    sentinel = _make_sentinel(tmp_path)
    out_dir = tmp_path / "reports"
    audit_log = tmp_path / "audit.jsonl"
    delivered = []

    def _deliver(client, pdf_path, audit_result):
        delivered.append((client.client_id, pdf_path))
        return True

    summary = asyncio.run(
        sentinel.run_monthly_dispatch(
            output_dir=out_dir,
            reference_date=datetime.date(2026, 12, 1),
            dry_run=True,
            delivery_fn=_deliver,
            audit_log_path=audit_log,
        )
    )
    assert summary.first_of_month_check_passed is True
    assert summary.dry_run is True
    assert summary.dry_run_count == 1
    assert summary.dispatched_count == 0
    assert delivered == []
    rec = summary.records[0]
    assert rec.status == "dry_run"
    assert rec.pdf_path and Path(rec.pdf_path).is_file()
    assert rec.pdf_sha256 and len(rec.pdf_sha256) == 64

    lines = [json.loads(line) for line in audit_log.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) == 1
    assert lines[0]["dry_run"] is True
    assert lines[0]["billing_period"] == "2026-12"


def test_monthly_dispatch_live_is_idempotent_per_month_and_surfaces_delivery_failures(tmp_path: Path):
    sentinel = _make_sentinel(tmp_path)
    out_dir = tmp_path / "reports"
    ledger = tmp_path / "ledger.json"
    calls = []

    def _flaky_deliver(client, pdf_path, audit_result):
        calls.append(client.client_id)
        if len(calls) == 1:
            raise RuntimeError("SMTP relay 554 unavailable")
        return True

    # 1. Failed delivery must surface failure and NOT record sent in ledger
    first = asyncio.run(
        sentinel.run_monthly_dispatch(
            output_dir=out_dir,
            reference_date=datetime.date(2026, 12, 1),
            dry_run=False,
            ledger_path=ledger,
            delivery_fn=_flaky_deliver,
        )
    )
    assert first.failed_count == 1
    assert first.dispatched_count == 0
    assert "SMTP relay 554" in first.records[0].error

    # 2. Retry succeeds and records in ledger
    second = asyncio.run(
        sentinel.run_monthly_dispatch(
            output_dir=out_dir,
            reference_date=datetime.date(2026, 12, 1),
            dry_run=False,
            ledger_path=ledger,
            delivery_fn=_flaky_deliver,
        )
    )
    assert second.dispatched_count == 1
    assert second.failed_count == 0
    assert second.records[0].status == "dispatched"

    # 3. Third run in the same month skips already-sent client without double-sending
    third = asyncio.run(
        sentinel.run_monthly_dispatch(
            output_dir=out_dir,
            reference_date=datetime.date(2026, 12, 1),
            dry_run=False,
            ledger_path=ledger,
            delivery_fn=_flaky_deliver,
        )
    )
    assert third.skipped_count == 1
    assert third.dispatched_count == 0
    assert third.records[0].status == "skipped_already_sent"
    assert len(calls) == 2
