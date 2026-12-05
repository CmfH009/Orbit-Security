# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Orbit Security Fleet Management & Multi-Client Retainer Registry (fleet.py).

Provides persistent client target management, scheduled continuous surveillance,
score drift detection, and automated monthly executive PDF generation.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import datetime
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional

from orbit_security._runtime_paths import resolve_isolated_data_path
from orbit_security.blackboard import TOPIC_TELEMETRY, Blackboard, get_blackboard
from orbit_security.models import AgencyBranding, DomainAuditResult, Finding, Severity
from orbit_security.reporter import ReportGenerator
from orbit_security.scanner import OrbitSecurityScanner
from orbit_security.scoring import coerce_severity, score_findings

DEFAULT_FLEET_DATA_PATH = Path(__file__).resolve().parent.parent.parent / "data" / "clients.json"


@dataclass
class ClientTarget:
    client_id: str
    client_name: str
    apex_domain: str
    subdomains: List[str] = field(default_factory=list)
    contact_email: Optional[str] = None
    agency_id: str = "orbit-core"
    retainer_plan: str = "Growth"  # Growth ($59/mo), Scale ($149/mo), Enterprise ($399/mo)
    status: str = "active"  # active, paused, archived
    last_scanned: Optional[str] = None
    last_score: Optional[int] = None
    last_grade: Optional[str] = None
    created_at: str = field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat()
    )


class FleetRegistry:
    def __init__(self, data_path: Optional[Path] = None):
        self.data_path = resolve_isolated_data_path(data_path, DEFAULT_FLEET_DATA_PATH)
        self.clients: Dict[str, ClientTarget] = {}
        self.load()

    def load(self):
        """Loads client registry from disk."""
        if not self.data_path.exists():
            self.clients = {}
            return

        try:
            with open(self.data_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                self.clients = {
                    item["client_id"]: ClientTarget(**item) for item in data.get("clients", [])
                }
        except Exception:
            self.clients = {}

    def save(self):
        """Persists client registry to disk atomically."""
        self.data_path.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "version": "1.0",
            "updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "clients": [asdict(client) for client in self.clients.values()],
        }
        temp_path = self.data_path.with_suffix(".tmp")
        with open(temp_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        temp_path.replace(self.data_path)

    def add_client(self, client: ClientTarget) -> ClientTarget:
        self.clients[client.client_id] = client
        self.save()
        return client

    def get_client(self, client_id: str) -> Optional[ClientTarget]:
        return self.clients.get(client_id)

    def list_active(self) -> List[ClientTarget]:
        return [c for c in self.clients.values() if c.status == "active"]

    def update_scan_metrics(self, client_id: str, score: int, grade: str):
        if client_id in self.clients:
            client = self.clients[client_id]
            client.last_score = score
            client.last_grade = grade
            client.last_scanned = datetime.datetime.now(datetime.timezone.utc).isoformat()
            self.save()


@dataclass
class DriftEvent:
    client_id: str
    client_name: str
    domain: str
    old_score: Optional[int]
    new_score: int
    score_change: int
    critical_findings: int
    high_findings: int
    findings: List[Finding] = field(default_factory=list)
    timestamp: str = field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat()
    )


def is_first_of_month(reference_date: Optional[datetime.date] = None) -> bool:
    """Return True when reference_date (default UTC today) falls on day 1 of the month."""
    ref = reference_date or datetime.datetime.now(datetime.timezone.utc).date()
    return ref.day == 1


@dataclass
class MonthlyDispatchRecord:
    """Per-client audit log entry for automated 1st-of-month executive PDF dispatch."""

    client_id: str
    client_name: str
    apex_domain: str
    billing_period: str
    status: str  # dry_run | dispatched | skipped_already_sent | skipped_not_first_of_month | failed
    pdf_path: Optional[str] = None
    pdf_sha256: Optional[str] = None
    recipient_email: Optional[str] = None
    score: Optional[int] = None
    grade: Optional[str] = None
    error: str = ""
    timestamp: str = field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat()
    )


@dataclass
class MonthlyDispatchSummary:
    """Aggregate summary of a 1st-of-month batch executive PDF generation & delivery run."""

    billing_period: str
    dry_run: bool
    first_of_month_check_passed: bool
    total_active_clients: int
    dispatched_count: int
    dry_run_count: int
    skipped_count: int
    failed_count: int
    audit_log_path: Optional[str] = None
    records: List[MonthlyDispatchRecord] = field(default_factory=list)
    timestamp: str = field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat()
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "billing_period": self.billing_period,
            "dry_run": self.dry_run,
            "first_of_month_check_passed": self.first_of_month_check_passed,
            "total_active_clients": self.total_active_clients,
            "dispatched_count": self.dispatched_count,
            "dry_run_count": self.dry_run_count,
            "skipped_count": self.skipped_count,
            "failed_count": self.failed_count,
            "audit_log_path": self.audit_log_path,
            "timestamp": self.timestamp,
            "records": [asdict(r) for r in self.records],
        }


def _load_dispatch_ledger(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        return {"sent": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("sent"), dict):
            return data
    except Exception:
        pass
    return {"sent": {}}


def _save_dispatch_ledger(path: Path, ledger: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(ledger, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


class FleetSentinel:
    def __init__(
        self,
        registry: Optional[FleetRegistry] = None,
        scanner: Optional[OrbitSecurityScanner] = None,
        blackboard: Optional[Blackboard] = None,
    ):
        self.registry = registry or FleetRegistry()
        self.scanner = scanner or OrbitSecurityScanner()
        self.blackboard = blackboard

    def record_score_delta(
        self,
        client_id: str,
        findings: Iterable[Any],
        broadcast: bool = True,
        override_score: Optional[int] = None,
        override_grade: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Calculates scoring parity delta via score_findings, updates client metrics,
        and broadcasts 'fleet_score_delta' event to blackboard.
        """
        client = self.registry.get_client(client_id)
        if not client:
            raise ValueError(f"Client '{client_id}' not found in registry")

        findings_list = list(findings or [])
        old_score = client.last_score
        audit_score = score_findings(findings_list)
        new_score = override_score if override_score is not None else audit_score.score
        grade = override_grade if override_grade is not None else audit_score.grade

        critical_findings = sum(
            1 for f in findings_list if coerce_severity(getattr(f, "severity", None)) == Severity.CRITICAL
        )
        high_findings = sum(
            1 for f in findings_list if coerce_severity(getattr(f, "severity", None)) == Severity.HIGH
        )

        score_change = (new_score - old_score) if old_score is not None else 0

        self.registry.update_scan_metrics(client_id, new_score, grade)

        delta_record = {
            "client_id": client_id,
            "client_name": client.client_name,
            "domain": client.apex_domain,
            "old_score": old_score,
            "new_score": new_score,
            "score_change": score_change,
            "critical_findings": critical_findings,
            "high_findings": high_findings,
            "grade": grade,
        }

        if broadcast:
            try:
                bb = self.blackboard or get_blackboard()
                bb.publish(
                    event_type="fleet_score_delta",
                    payload=delta_record,
                    source="FleetSentinel",
                    topic=TOPIC_TELEMETRY,
                )
            except Exception:
                pass

        return {
            "client_id": client_id,
            "client_name": client.client_name,
            "domain": client.apex_domain,
            "old_score": old_score,
            "new_score": new_score,
            "score_change": score_change,
            "critical_findings": critical_findings,
            "high_findings": high_findings,
            "grade": grade,
        }

    async def scan_client(
        self, client: ClientTarget, agency_branding: Optional[AgencyBranding] = None
    ) -> DomainAuditResult:
        branding = agency_branding or AgencyBranding(
            agency_name=f"{client.client_name} Perimeter Security",
            support_email=client.contact_email or "security@orbitsecurity.io",
        )
        result = await self.scanner.scan_domain(
            domain=client.apex_domain,
            subdomains=client.subdomains,
            agency_branding=branding,
        )
        return result

    async def run_daily_drift_sweep(
        self, agency_branding: Optional[AgencyBranding] = None
    ) -> List[DriftEvent]:
        """Runs automated perimeter hygiene scan across all active fleet clients,
        identifying posture regressions and critical findings.
        """
        active_clients = self.registry.list_active()
        drift_events: List[DriftEvent] = []

        for client in active_clients:
            audit_result = await self.scan_client(client, agency_branding)

            override_score = None
            override_grade = None
            if hasattr(audit_result, "score") and hasattr(audit_result, "findings"):
                computed = score_findings(audit_result.findings)
                if audit_result.score != computed.score and audit_result.score != 100:
                    override_score = audit_result.score
                    override_grade = audit_result.grade

            delta = self.record_score_delta(
                client.client_id,
                audit_result.findings,
                broadcast=True,
                override_score=override_score,
                override_grade=override_grade,
            )

            if delta["score_change"] < -5 or delta["critical_findings"] > 0:
                drift_events.append(
                    DriftEvent(
                        client_id=client.client_id,
                        client_name=client.client_name,
                        domain=client.apex_domain,
                        old_score=delta["old_score"],
                        new_score=delta["new_score"],
                        score_change=delta["score_change"],
                        critical_findings=delta["critical_findings"],
                        high_findings=delta["high_findings"],
                        findings=audit_result.findings,
                    )
                )

        return drift_events

    async def run_monthly_report_batch(
        self,
        output_dir: Path,
        agency_branding: Optional[AgencyBranding] = None,
    ) -> List[Path]:
        """Generates executive co-branded PDF audits for all active fleet clients."""
        output_dir.mkdir(parents=True, exist_ok=True)
        generated_reports: List[Path] = []
        month_stamp = datetime.datetime.now().strftime("%Y-%m")

        for client in self.registry.list_active():
            audit_result = await self.scan_client(client, agency_branding)
            self.registry.update_scan_metrics(
                client.client_id, audit_result.score, audit_result.grade
            )

            report_filename = f"{client.client_id}_{month_stamp}_audit.pdf"
            pdf_path = output_dir / report_filename

            ReportGenerator.generate_pdf(audit_result, str(pdf_path))
            generated_reports.append(pdf_path)

        return generated_reports

    async def run_monthly_dispatch(
        self,
        output_dir: Path,
        agency_branding: Optional[AgencyBranding] = None,
        *,
        reference_date: Optional[datetime.date] = None,
        force: bool = False,
        dry_run: bool = False,
        ledger_path: Optional[Path] = None,
        audit_log_path: Optional[Path] = None,
        delivery_fn: Optional[Callable[[ClientTarget, Path, DomainAuditResult], bool]] = None,
        white_label: bool = False,
        license_status: Optional[Any] = None,
    ) -> MonthlyDispatchSummary:
        """Execute scheduled 1st-of-month white-label PDF batch generation and idempotent delivery.

        Enforces the 1st-of-month calendar guard unless force=True, skips clients already
        dispatched in the current YYYY-MM billing period, supports non-destructive dry-run
        auditing, and appends structured JSONL audit receipts.
        """
        ref_date = reference_date or datetime.datetime.now(datetime.timezone.utc).date()
        billing_period = ref_date.strftime("%Y-%m")
        active_clients = self.registry.list_active()
        first_day_ok = is_first_of_month(ref_date)

        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        resolved_ledger = Path(ledger_path) if ledger_path is not None else (output_dir / "monthly_dispatch_ledger.json")
        resolved_audit_log = (
            Path(audit_log_path)
            if audit_log_path is not None
            else (output_dir / f"monthly_dispatch_audit_{billing_period}.jsonl")
        )

        records: List[MonthlyDispatchRecord] = []
        if not first_day_ok and not force:
            for client in active_clients:
                records.append(
                    MonthlyDispatchRecord(
                        client_id=client.client_id,
                        client_name=client.client_name,
                        apex_domain=client.apex_domain,
                        billing_period=billing_period,
                        status="skipped_not_first_of_month",
                        recipient_email=client.contact_email,
                    )
                )
            summary = MonthlyDispatchSummary(
                billing_period=billing_period,
                dry_run=dry_run,
                first_of_month_check_passed=False,
                total_active_clients=len(active_clients),
                dispatched_count=0,
                dry_run_count=0,
                skipped_count=len(records),
                failed_count=0,
                audit_log_path=str(resolved_audit_log),
                records=records,
            )
            resolved_audit_log.parent.mkdir(parents=True, exist_ok=True)
            with open(resolved_audit_log, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(summary.to_dict()) + "\n")
            return summary

        ledger = _load_dispatch_ledger(resolved_ledger)
        sent_map: Dict[str, Any] = ledger.setdefault("sent", {})

        dispatched_count = 0
        dry_run_count = 0
        skipped_count = 0
        failed_count = 0

        for client in active_clients:
            ledger_key = f"{billing_period}:{client.client_id}"
            if not force and ledger_key in sent_map:
                skipped_count += 1
                prev = sent_map[ledger_key]
                records.append(
                    MonthlyDispatchRecord(
                        client_id=client.client_id,
                        client_name=client.client_name,
                        apex_domain=client.apex_domain,
                        billing_period=billing_period,
                        status="skipped_already_sent",
                        pdf_path=prev.get("pdf_path"),
                        pdf_sha256=prev.get("pdf_sha256"),
                        recipient_email=client.contact_email,
                        score=prev.get("score"),
                        grade=prev.get("grade"),
                    )
                )
                continue

            try:
                audit_result = await self.scan_client(client, agency_branding)
                pdf_path = output_dir / f"{client.client_id}_{billing_period}_audit.pdf"
                ReportGenerator.generate_pdf(
                    audit_result,
                    str(pdf_path),
                    white_label=white_label,
                    license_status=license_status,
                )
                pdf_sha = hashlib.sha256(pdf_path.read_bytes()).hexdigest()

                if dry_run:
                    dry_run_count += 1
                    records.append(
                        MonthlyDispatchRecord(
                            client_id=client.client_id,
                            client_name=client.client_name,
                            apex_domain=client.apex_domain,
                            billing_period=billing_period,
                            status="dry_run",
                            pdf_path=str(pdf_path),
                            pdf_sha256=pdf_sha,
                            recipient_email=client.contact_email,
                            score=audit_result.score,
                            grade=audit_result.grade,
                        )
                    )
                    continue

                delivered_ok = True
                if delivery_fn is not None:
                    delivered_ok = bool(delivery_fn(client, pdf_path, audit_result))

                if not delivered_ok:
                    failed_count += 1
                    records.append(
                        MonthlyDispatchRecord(
                            client_id=client.client_id,
                            client_name=client.client_name,
                            apex_domain=client.apex_domain,
                            billing_period=billing_period,
                            status="failed",
                            pdf_path=str(pdf_path),
                            pdf_sha256=pdf_sha,
                            recipient_email=client.contact_email,
                            score=audit_result.score,
                            grade=audit_result.grade,
                            error="Delivery callback returned False.",
                        )
                    )
                    continue

                self.registry.update_scan_metrics(client.client_id, audit_result.score, audit_result.grade)
                sent_map[ledger_key] = {
                    "client_id": client.client_id,
                    "billing_period": billing_period,
                    "pdf_path": str(pdf_path),
                    "pdf_sha256": pdf_sha,
                    "score": audit_result.score,
                    "grade": audit_result.grade,
                    "dispatched_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                }
                _save_dispatch_ledger(resolved_ledger, ledger)

                dispatched_count += 1
                records.append(
                    MonthlyDispatchRecord(
                        client_id=client.client_id,
                        client_name=client.client_name,
                        apex_domain=client.apex_domain,
                        billing_period=billing_period,
                        status="dispatched",
                        pdf_path=str(pdf_path),
                        pdf_sha256=pdf_sha,
                        recipient_email=client.contact_email,
                        score=audit_result.score,
                        grade=audit_result.grade,
                    )
                )
            except Exception as exc:
                failed_count += 1
                records.append(
                    MonthlyDispatchRecord(
                        client_id=client.client_id,
                        client_name=client.client_name,
                        apex_domain=client.apex_domain,
                        billing_period=billing_period,
                        status="failed",
                        recipient_email=client.contact_email,
                        error=str(exc),
                    )
                )

        summary = MonthlyDispatchSummary(
            billing_period=billing_period,
            dry_run=dry_run,
            first_of_month_check_passed=first_day_ok,
            total_active_clients=len(active_clients),
            dispatched_count=dispatched_count,
            dry_run_count=dry_run_count,
            skipped_count=skipped_count,
            failed_count=failed_count,
            audit_log_path=str(resolved_audit_log),
            records=records,
        )
        resolved_audit_log.parent.mkdir(parents=True, exist_ok=True)
        with open(resolved_audit_log, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(summary.to_dict()) + "\n")
        return summary
