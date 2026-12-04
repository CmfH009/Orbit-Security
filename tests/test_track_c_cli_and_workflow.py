"""TDD suite for Track C: opt-in --tls-ct / --cms-kev scan flags, monthly-dispatch CLI, and workflow wrapper."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import yaml

from orbit_security import cli
from orbit_security.cli_handlers.scan_cmd import run_scan
from orbit_security.fleet import ClientTarget, FleetRegistry
from orbit_security.models import AgencyBranding, DomainAuditResult, Finding, Severity
from orbit_security.perimeter.probes import InMemoryProbeAdapter
from orbit_security.scanner import OrbitSecurityScanner

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "orbit-monthly-pdf-dispatch.yml"


class TestScanOptInFlags:
    def test_parser_defaults_and_opt_in_flags(self):
        parser = cli.build_parser()
        default_args = parser.parse_args(["scan", "example.com"])
        assert default_args.tls_ct is False
        assert default_args.cms_kev is False

        opted_args = parser.parse_args(["scan", "example.com", "--tls-ct", "--cms-kev"])
        assert opted_args.tls_ct is True
        assert opted_args.cms_kev is True

    def test_scan_domain_skips_opt_in_engines_by_default(self):
        scanner = OrbitSecurityScanner(probe=InMemoryProbeAdapter())
        with (
            patch("orbit_security.scanner.async_is_safe_host", new=AsyncMock(return_value=True)),
            patch("orbit_security.scanner.is_parked_or_reserved_domain", new=AsyncMock(return_value=False)),
            patch.object(scanner, "audit_dmarc", new=AsyncMock(return_value=None)),
            patch.object(scanner, "audit_spf", new=AsyncMock(return_value=None)),
            patch.object(scanner, "audit_bimi", new=AsyncMock(return_value=None)),
            patch.object(scanner, "audit_mta_sts", new=AsyncMock(return_value=None)),
            patch.object(scanner, "audit_tls_rpt", new=AsyncMock(return_value=None)),
            patch.object(scanner, "audit_caa", new=AsyncMock(return_value=None)),
            patch.object(scanner, "audit_exposures", new=AsyncMock(return_value=[])),
            patch.object(scanner, "audit_security_headers", new=AsyncMock(return_value=[])),
            patch.object(scanner, "audit_security_txt", new=AsyncMock(return_value=None)),
            patch.object(scanner, "audit_public_secrets", new=AsyncMock(return_value=[])),
            patch.object(scanner, "audit_third_party_scripts", new=AsyncMock(return_value=[])),
            patch.object(scanner, "audit_bulk_sender_compliance", new=AsyncMock(return_value=None)),
            patch.object(scanner, "audit_ssl", return_value=None),
            patch.object(scanner, "check_subdomain_takeover", new=AsyncMock(return_value=None)),
            patch.object(scanner, "audit_tls", return_value=[]) as mock_tls,
            patch.object(scanner, "audit_ct_delta", new=AsyncMock(return_value=[])) as mock_ct,
            patch.object(scanner, "audit_cms_kev", new=AsyncMock(return_value=[])) as mock_cms,
        ):
            result = asyncio.run(scanner.scan_domain("acme-live.test", use_crtsh=False))
            assert result.score == 100
            mock_tls.assert_not_called()
            mock_ct.assert_not_called()
            mock_cms.assert_not_called()

    def test_scan_domain_runs_tls_ct_and_cms_kev_when_opted_in(self):
        scanner = OrbitSecurityScanner(probe=InMemoryProbeAdapter())
        tls_finding = Finding(
            title="TLS Certificate Expiring Soon (9 days)",
            severity=Severity.HIGH,
            category="TLS & Certificate Transparency",
            description="Leaf certificate expires in 9 days.",
            remediation="Renew certificate immediately.",
            target="acme-live.test",
            evidence="notAfter within 9d",
        )
        ct_finding = Finding(
            title="Unexpected Shadow Subdomain in CT Logs",
            severity=Severity.MEDIUM,
            category="TLS & Certificate Transparency",
            description="New cert issued for shadow.acme-live.test.",
            remediation="Verify issuance authorization.",
            target="shadow.acme-live.test",
            evidence="crt.sh delta",
        )
        cms_finding = Finding(
            title="WordPress XML-RPC Endpoint Exposed",
            severity=Severity.MEDIUM,
            category="CMS & KEV Exposure",
            description="xmlrpc.php responded publicly.",
            remediation="Block xmlrpc.php at WAF/web server.",
            target="https://acme-live.test/xmlrpc.php",
            evidence="HTTP 405 XML-RPC",
        )

        with (
            patch("orbit_security.scanner.async_is_safe_host", new=AsyncMock(return_value=True)),
            patch("orbit_security.scanner.is_parked_or_reserved_domain", new=AsyncMock(return_value=False)),
            patch.object(scanner, "audit_dmarc", new=AsyncMock(return_value=None)),
            patch.object(scanner, "audit_spf", new=AsyncMock(return_value=None)),
            patch.object(scanner, "audit_bimi", new=AsyncMock(return_value=None)),
            patch.object(scanner, "audit_mta_sts", new=AsyncMock(return_value=None)),
            patch.object(scanner, "audit_tls_rpt", new=AsyncMock(return_value=None)),
            patch.object(scanner, "audit_caa", new=AsyncMock(return_value=None)),
            patch.object(scanner, "audit_exposures", new=AsyncMock(return_value=[])),
            patch.object(scanner, "audit_security_headers", new=AsyncMock(return_value=[])),
            patch.object(scanner, "audit_security_txt", new=AsyncMock(return_value=None)),
            patch.object(scanner, "audit_public_secrets", new=AsyncMock(return_value=[])),
            patch.object(scanner, "audit_third_party_scripts", new=AsyncMock(return_value=[])),
            patch.object(scanner, "audit_bulk_sender_compliance", new=AsyncMock(return_value=None)),
            patch.object(scanner, "audit_ssl", return_value=None),
            patch.object(scanner, "check_subdomain_takeover", new=AsyncMock(return_value=None)),
            patch.object(scanner, "audit_tls", return_value=[tls_finding]) as mock_tls,
            patch.object(scanner, "audit_ct_delta", new=AsyncMock(return_value=[ct_finding])) as mock_ct,
            patch.object(scanner, "audit_cms_kev", new=AsyncMock(return_value=[cms_finding])) as mock_cms,
        ):
            result = asyncio.run(
                scanner.scan_domain(
                    "acme-live.test",
                    use_crtsh=False,
                    include_tls_ct=True,
                    include_cms_kev=True,
                )
            )
            mock_tls.assert_called_once_with("acme-live.test")
            mock_ct.assert_awaited_once()
            mock_cms.assert_awaited_once()
            titles = {f.title for f in result.findings}
            assert tls_finding.title in titles
            assert ct_finding.title in titles
            assert cms_finding.title in titles
            assert result.score < 100

    def test_run_scan_forwards_opt_in_flags_and_writes_json_snapshot(self, tmp_path):
        out_json = tmp_path / "snap.json"
        captured_kwargs = {}

        class FakeScanner:
            async def scan_domain(self, domain, subdomains=None, agency_branding=None, **kwargs):
                captured_kwargs.update(kwargs)
                res = DomainAuditResult(
                    domain=domain,
                    agency_branding=agency_branding or AgencyBranding(),
                    findings=[
                        Finding(
                            title="TLS Certificate Expiring Soon (7 days)",
                            severity=Severity.HIGH,
                            category="TLS & Certificate Transparency",
                            description="Expiring leaf cert.",
                            remediation="Renew cert.",
                            target=domain,
                            evidence="7d remaining",
                        )
                    ],
                )
                res.calculate_grade_and_score()
                return res

        parser = cli.build_parser()
        args = parser.parse_args(
            ["scan", "acme-live.test", "--tls-ct", "--cms-kev", "--output-json", str(out_json)]
        )
        with patch.object(cli, "OrbitSecurityScanner", FakeScanner):
            asyncio.run(run_scan(args))

        assert captured_kwargs == {"include_tls_ct": True, "include_cms_kev": True}
        payload = json.loads(out_json.read_text(encoding="utf-8"))
        assert payload["schema_version"] == "1.0"
        assert payload["domains"]["acme-live.test"]["findings"][0]["title"] == "TLS Certificate Expiring Soon (7 days)"

    def test_run_scan_preserves_legacy_mock_signature_when_flags_off(self):
        called = {}

        class LegacyMockScanner:
            async def scan_domain(self, domain, subdomains=None, agency_branding=None):
                called["domain"] = domain
                res = DomainAuditResult(domain=domain, agency_branding=agency_branding or AgencyBranding())
                res.calculate_grade_and_score()
                return res

        parser = cli.build_parser()
        args = parser.parse_args(["scan", "legacy.test"])
        with patch.object(cli, "OrbitSecurityScanner", LegacyMockScanner):
            asyncio.run(run_scan(args))

        assert called["domain"] == "legacy.test"


class TestMonthlyDispatchCli:
    def _seed_registry(self, tmp_path: Path) -> Path:
        reg_path = tmp_path / "clients.json"
        reg = FleetRegistry(data_path=reg_path)
        reg.add_client(
            ClientTarget(
                client_id="acme-001",
                client_name="Acme Studio",
                apex_domain="acme-studio.example",
                contact_email="ops@acme-studio.example",
                status="active",
            )
        )
        return reg_path

    def test_parser_builds_monthly_dispatch_subcommand(self):
        parser = cli.build_parser()
        args = parser.parse_args(
            [
                "monthly-dispatch",
                "--output-dir",
                "out/monthly",
                "--date",
                "2026-12-01",
                "--dry-run",
                "--force",
                "--json",
            ]
        )
        assert args.command == "monthly-dispatch"
        assert args.output_dir == "out/monthly"
        assert args.date == "2026-12-01"
        assert args.dry_run is True
        assert args.force is True
        assert args.json is True

    def test_monthly_dispatch_respects_calendar_guard_on_non_first_day(self, tmp_path, capsys):
        reg_path = self._seed_registry(tmp_path)
        out_dir = tmp_path / "reports"
        summary_file = tmp_path / "summary.json"

        parser = cli.build_parser()
        args = parser.parse_args(
            [
                "monthly-dispatch",
                "--clients-file",
                str(reg_path),
                "--output-dir",
                str(out_dir),
                "--date",
                "2026-12-15",
                "--json",
                "--output-json",
                str(summary_file),
            ]
        )
        rc = cli.handle_monthly_dispatch(args)
        assert rc == 0
        data = json.loads(capsys.readouterr().out)
        assert data["first_of_month_check_passed"] is False
        assert data["skipped_count"] == 1
        assert data["dispatched_count"] == 0
        assert summary_file.is_file()
        assert Path(data["audit_log_path"]).is_file()

    def test_monthly_dispatch_dry_run_and_idempotent_live_run(self, tmp_path, capsys):
        reg_path = self._seed_registry(tmp_path)
        out_dir = tmp_path / "reports"
        ledger_path = tmp_path / "ledger.json"

        async def fake_scan_domain(self, domain, subdomains=None, agency_branding=None, **kwargs):
            res = DomainAuditResult(domain=domain, agency_branding=agency_branding or AgencyBranding())
            res.calculate_grade_and_score()
            return res

        parser = cli.build_parser()
        with patch.object(OrbitSecurityScanner, "scan_domain", new=fake_scan_domain):
            dry_args = parser.parse_args(
                [
                    "monthly-dispatch",
                    "--clients-file",
                    str(reg_path),
                    "--output-dir",
                    str(out_dir),
                    "--ledger",
                    str(ledger_path),
                    "--date",
                    "2026-12-01",
                    "--dry-run",
                    "--json",
                ]
            )
            assert cli.handle_monthly_dispatch(dry_args) == 0
            dry_data = json.loads(capsys.readouterr().out)
            assert dry_data["dry_run"] is True
            assert dry_data["dry_run_count"] == 1
            pdf_file = Path(dry_data["records"][0]["pdf_path"])
            assert pdf_file.is_file() and pdf_file.read_bytes().startswith(b"%PDF")
            assert not ledger_path.exists()

            live_args = parser.parse_args(
                [
                    "monthly-dispatch",
                    "--clients-file",
                    str(reg_path),
                    "--output-dir",
                    str(out_dir),
                    "--ledger",
                    str(ledger_path),
                    "--date",
                    "2026-12-01",
                    "--json",
                ]
            )
            assert cli.handle_monthly_dispatch(live_args) == 0
            live_data = json.loads(capsys.readouterr().out)
            assert live_data["dispatched_count"] == 1
            assert ledger_path.is_file()

            # Second run in same billing period skips already-sent client
            assert cli.handle_monthly_dispatch(live_args) == 0
            repeat_data = json.loads(capsys.readouterr().out)
            assert repeat_data["skipped_count"] == 1
            assert repeat_data["dispatched_count"] == 0

    def test_monthly_dispatch_rejects_invalid_date(self, tmp_path):
        parser = cli.build_parser()
        args = parser.parse_args(
            ["monthly-dispatch", "--output-dir", str(tmp_path), "--date", "not-a-date"]
        )
        assert cli.handle_monthly_dispatch(args) == 2

    def test_monthly_dispatch_exits_1_when_client_fails(self, tmp_path, capsys):
        reg_path = self._seed_registry(tmp_path)
        out_dir = tmp_path / "reports"

        async def broken_scan(self, domain, subdomains=None, agency_branding=None, **kwargs):
            raise RuntimeError("simulated scan crash")

        parser = cli.build_parser()
        args = parser.parse_args(
            [
                "monthly-dispatch",
                "--clients-file",
                str(reg_path),
                "--output-dir",
                str(out_dir),
                "--date",
                "2026-12-01",
                "--json",
            ]
        )
        with patch.object(OrbitSecurityScanner, "scan_domain", new=broken_scan):
            rc = cli.handle_monthly_dispatch(args)
        assert rc == 1
        data = json.loads(capsys.readouterr().out)
        assert data["failed_count"] == 1


class TestMonthlyDispatchWorkflow:
    def test_workflow_schedule_security_and_structure(self):
        assert WORKFLOW_PATH.is_file(), "Missing scheduled monthly PDF dispatch workflow"
        raw_text = WORKFLOW_PATH.read_text(encoding="utf-8")
        wf = yaml.safe_load(raw_text)

        # PyYAML parses top-level `on:` as boolean True in YAML 1.1
        triggers = wf.get("on") or wf.get(True)
        assert triggers is not None
        schedules = triggers.get("schedule") or []
        assert any(str(s.get("cron", "")).split()[2] == "1" for s in schedules), (
            "Workflow must schedule on the 1st day of the month"
        )
        dispatch_inputs = (triggers.get("workflow_dispatch") or {}).get("inputs") or {}
        assert "dry_run" in dispatch_inputs
        assert "force" in dispatch_inputs
        assert "reference_date" in dispatch_inputs

        assert wf.get("permissions") == {"contents": "read"}

        jobs = wf.get("jobs") or {}
        assert len(jobs) >= 1
        all_steps = [step for job in jobs.values() for step in (job.get("steps") or [])]
        run_blocks = [str(s.get("run", "")) for s in all_steps if s.get("run")]
        assert any("monthly-dispatch" in r for r in run_blocks)
        assert any(str(s.get("uses", "")).startswith("actions/upload-artifact@v7") for s in all_steps)

        # Prevent GitHub Actions script injection: never interpolate inputs directly in run scripts.
        for block in run_blocks:
            assert "${{ inputs." not in block
            assert "${{ github.event.inputs." not in block
