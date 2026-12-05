# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Versioned flat JSON fleet baseline snapshot schema and diff engine (Slice 5.2).

Compares current Orbit Security scan snapshots against a known fleet baseline to
surface net-new regressions, resolved findings, and score drift without alert fatigue.
"""

from __future__ import annotations

import datetime
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Union

from orbit_security.models import DomainAuditResult, Finding, Severity

BASELINE_SCHEMA_VERSION = "1.0"
_SUPPORTED_MAJOR_VERSIONS = frozenset({"1"})

SEVERITY_ORDER: Dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def parse_severity(raw: Union[str, Severity, None], default: Severity = Severity.INFO) -> Severity:
    """Coerce a raw string or Severity enum into a valid Severity."""
    if isinstance(raw, Severity):
        return raw
    if not raw:
        return default
    token = str(raw).strip().upper()
    if token.startswith("SEVERITY."):
        token = token.split(".", 1)[1]
    try:
        return Severity(token)
    except ValueError:
        return default


def _normalize_domain(domain: str) -> str:
    return (domain or "").strip().lower().rstrip(".")


def _normalize_token(value: str) -> str:
    return " ".join((value or "").strip().lower().split()).rstrip(".")


def _extract_attr(obj: Any, key: str, default: Any = "") -> Any:
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def finding_fingerprint(domain: str, finding: Union[Finding, Mapping[str, Any]]) -> str:
    """Compute a deterministic SHA-256 fingerprint for a finding within a domain."""
    dom = _normalize_domain(domain)
    sev = parse_severity(_extract_attr(finding, "severity", Severity.INFO)).value
    cat = _normalize_token(str(_extract_attr(finding, "category", "general") or "general"))
    title = _normalize_token(str(_extract_attr(finding, "title", "") or ""))
    target = _normalize_token(str(_extract_attr(finding, "target", dom) or dom))
    canonical = f"{dom}|{sev}|{cat}|{title}|{target}"
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    return f"orbit-{digest}"


@dataclass(frozen=True)
class NormalizedFinding:
    """Flat, JSON-safe finding entry stored inside versioned fleet baselines."""

    fingerprint: str
    domain: str
    severity: Severity
    category: str
    title: str
    target: str
    description: str = ""
    remediation: str = ""
    evidence: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "severity": self.severity.value,
            "category": self.category,
            "title": self.title,
            "target": self.target,
            "description": self.description,
            "remediation": self.remediation,
            "evidence": self.evidence,
        }

    def to_model(self) -> Finding:
        return Finding(
            title=self.title,
            severity=self.severity,
            category=self.category,
            description=self.description or self.title,
            remediation=self.remediation or "Review and remediate finding.",
            target=self.target or self.domain,
            evidence=self.evidence,
        )

    @classmethod
    def from_raw(cls, domain: str, raw: Union[Finding, Mapping[str, Any]]) -> "NormalizedFinding":
        dom = _normalize_domain(domain)
        sev = parse_severity(_extract_attr(raw, "severity", Severity.INFO))
        cat = str(_extract_attr(raw, "category", "DNS Security") or "DNS Security").strip()
        title = str(_extract_attr(raw, "title", "") or "").strip()
        target = str(_extract_attr(raw, "target", dom) or dom).strip()
        description = str(_extract_attr(raw, "description", "") or "").strip()
        remediation = str(_extract_attr(raw, "remediation", "") or "").strip()
        evidence = str(_extract_attr(raw, "evidence", "") or "").strip()
        explicit_fp = str(_extract_attr(raw, "fingerprint", "") or "").strip()
        fp = explicit_fp or finding_fingerprint(
            dom,
            {"severity": sev, "category": cat, "title": title, "target": target},
        )
        return cls(
            fingerprint=fp,
            domain=dom,
            severity=sev,
            category=cat,
            title=title,
            target=target,
            description=description,
            remediation=remediation,
            evidence=evidence,
        )


@dataclass
class DomainDiff:
    """Per-domain delta between a baseline snapshot and a current snapshot."""

    domain: str
    previous_score: Optional[int]
    current_score: Optional[int]
    previous_grade: Optional[str]
    current_grade: Optional[str]
    new_findings: List[NormalizedFinding] = field(default_factory=list)
    resolved_findings: List[NormalizedFinding] = field(default_factory=list)
    unchanged_findings: List[NormalizedFinding] = field(default_factory=list)

    @property
    def score_delta(self) -> Optional[int]:
        if self.previous_score is None or self.current_score is None:
            return None
        return self.current_score - self.previous_score

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain,
            "previous_score": self.previous_score,
            "current_score": self.current_score,
            "score_delta": self.score_delta,
            "previous_grade": self.previous_grade,
            "current_grade": self.current_grade,
            "new_count": len(self.new_findings),
            "resolved_count": len(self.resolved_findings),
            "unchanged_count": len(self.unchanged_findings),
            "new_findings": [f.to_dict() for f in self.new_findings],
            "resolved_findings": [f.to_dict() for f in self.resolved_findings],
            "unchanged_findings": [f.to_dict() for f in self.unchanged_findings],
        }


@dataclass
class FleetDiffReport:
    """Structured fleet-level drift report comparing baseline vs current snapshots."""

    schema_version: str
    baseline_generated_at: str
    current_generated_at: str
    min_severity: Severity
    domains_compared: List[str] = field(default_factory=list)
    added_domains: List[str] = field(default_factory=list)
    removed_domains: List[str] = field(default_factory=list)
    domain_diffs: Dict[str, DomainDiff] = field(default_factory=dict)
    total_new: int = 0
    total_resolved: int = 0
    total_unchanged: int = 0
    failing_new_count: int = 0
    new_by_severity: Dict[str, int] = field(default_factory=dict)
    has_regressions: bool = False

    def all_new_findings(self, *, min_severity: Optional[Severity] = None) -> List[NormalizedFinding]:
        threshold = SEVERITY_ORDER[min_severity] if min_severity is not None else -1
        items: List[NormalizedFinding] = []
        for dom in sorted(self.domain_diffs):
            for f in self.domain_diffs[dom].new_findings:
                if SEVERITY_ORDER[f.severity] >= threshold:
                    items.append(f)
        items.sort(key=lambda item: (-SEVERITY_ORDER[item.severity], item.domain, item.title))
        return items

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "baseline_generated_at": self.baseline_generated_at,
            "current_generated_at": self.current_generated_at,
            "min_severity": self.min_severity.value,
            "has_regressions": self.has_regressions,
            "failing_new_count": self.failing_new_count,
            "total_new": self.total_new,
            "total_resolved": self.total_resolved,
            "total_unchanged": self.total_unchanged,
            "new_by_severity": dict(self.new_by_severity),
            "domains_compared": list(self.domains_compared),
            "added_domains": list(self.added_domains),
            "removed_domains": list(self.removed_domains),
            "domains": {dom: diff.to_dict() for dom, diff in self.domain_diffs.items()},
        }

    def to_markdown(self) -> str:
        status = "REGRESSION DETECTED" if self.has_regressions else "NO REGRESSIONS"
        lines = [
            f"# Orbit Security Fleet Baseline Diff ({status})",
            "",
            f"- **Schema Version:** `{self.schema_version}`",
            f"- **Domains Compared:** {len(self.domains_compared)}",
            f"- **Net-New Findings:** {self.total_new} (Failing >= {self.min_severity.value}: {self.failing_new_count})",
            f"- **Resolved Findings:** {self.total_resolved}",
            f"- **Unchanged Findings:** {self.total_unchanged}",
        ]
        if self.added_domains:
            lines.append(f"- **Added Domains:** {', '.join(self.added_domains)}")
        if self.removed_domains:
            lines.append(f"- **Removed Domains:** {', '.join(self.removed_domains)}")
        lines.append("")

        for dom in sorted(self.domain_diffs):
            diff = self.domain_diffs[dom]
            delta_str = ""
            if diff.score_delta is not None:
                sign = "+" if diff.score_delta > 0 else ""
                delta_str = f" ({sign}{diff.score_delta} pts)"
            lines.append(
                f"## {dom} — Score: {diff.current_score if diff.current_score is not None else 'N/A'} "
                f"({diff.current_grade or 'N/A'}){delta_str}"
            )
            if diff.new_findings:
                lines.append("### Net-New Findings")
                for f in diff.new_findings:
                    lines.append(f"- **[{f.severity.value}]** {f.title} (`{f.target}`) — {f.remediation or f.description}")
            if diff.resolved_findings:
                lines.append("### Resolved Findings")
                for f in diff.resolved_findings:
                    lines.append(f"- ~~[{f.severity.value}] {f.title} (`{f.target}`)~~")
            if not diff.new_findings and not diff.resolved_findings:
                lines.append("_No finding changes detected._")
            lines.append("")

        return "\n".join(lines).strip() + "\n"


def snapshot_from_audit_results(
    results: Sequence[DomainAuditResult],
    *,
    generated_at: Optional[str] = None,
    white_label: bool = False,
    license_status: Optional[Any] = None,
) -> Dict[str, Any]:
    """Convert one or more DomainAuditResult models into a versioned flat JSON snapshot."""
    from orbit_security.licensing import build_audit_receipt

    ts = generated_at or datetime.datetime.now(datetime.timezone.utc).isoformat()
    domains: Dict[str, Any] = {}
    for res in results:
        dom = _normalize_domain(res.domain)
        if not dom:
            continue
        seen: Dict[str, NormalizedFinding] = {}
        for f in res.findings:
            nf = NormalizedFinding.from_raw(dom, f)
            seen[nf.fingerprint] = nf
        domains[dom] = {
            "score": int(res.score),
            "grade": str(res.grade),
            "subdomains_scanned": sorted({_normalize_domain(s) for s in res.subdomains_scanned if s}),
            "findings": [
                nf.to_dict()
                for nf in sorted(seen.values(), key=lambda x: (-SEVERITY_ORDER[x.severity], x.title, x.target))
            ],
        }
    receipt = build_audit_receipt(
        {"schema_version": BASELINE_SCHEMA_VERSION, "domains": domains},
        license_status=license_status,
        white_label=white_label,
    )
    return {
        "schema_version": BASELINE_SCHEMA_VERSION,
        "generated_at": ts,
        "tool": "orbit-security",
        "domains": domains,
        "audit_receipt": receipt,
    }


def _validate_schema_version(raw_version: Any) -> str:
    ver = str(raw_version or BASELINE_SCHEMA_VERSION).strip()
    major = ver.split(".", 1)[0]
    if major not in _SUPPORTED_MAJOR_VERSIONS:
        raise ValueError(
            f"Unsupported baseline schema_version '{ver}'. Supported major versions: {sorted(_SUPPORTED_MAJOR_VERSIONS)}"
        )
    return ver


def normalize_snapshot(raw: Any) -> Dict[str, Any]:
    """Validate and normalize a fleet snapshot dict, single-domain audit dict, or list of audits."""
    if isinstance(raw, DomainAuditResult):
        return snapshot_from_audit_results([raw])

    if isinstance(raw, list):
        if all(isinstance(item, DomainAuditResult) for item in raw):
            return snapshot_from_audit_results(raw)
        domains_map: Dict[str, Any] = {}
        for item in raw:
            if not isinstance(item, Mapping) or not item.get("domain"):
                raise ValueError("List snapshot entries must be domain audit objects with a 'domain' field.")
            single = normalize_snapshot(item)
            domains_map.update(single["domains"])
        return {
            "schema_version": BASELINE_SCHEMA_VERSION,
            "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "tool": "orbit-security",
            "domains": domains_map,
        }

    if not isinstance(raw, Mapping):
        raise ValueError("Baseline snapshot must be a JSON object or list of domain audits.")

    if "schema_version" in raw:
        _validate_schema_version(raw.get("schema_version"))

    generated_at = str(
        raw.get("generated_at")
        or raw.get("timestamp")
        or datetime.datetime.now(datetime.timezone.utc).isoformat()
    )

    raw_domains: Dict[str, Any] = {}
    if isinstance(raw.get("domains"), Mapping):
        raw_domains = dict(raw["domains"])
    elif raw.get("domain"):
        dom_key = _normalize_domain(str(raw["domain"]))
        raw_domains = {dom_key: dict(raw)}
    else:
        raise ValueError("Snapshot JSON must contain either a 'domains' mapping or a single 'domain' field.")

    normalized_domains: Dict[str, Any] = {}
    for raw_dom, entry in raw_domains.items():
        if not isinstance(entry, Mapping):
            raise ValueError(f"Invalid domain snapshot entry for '{raw_dom}': expected object.")
        dom = _normalize_domain(str(raw_dom))
        if not dom:
            continue
        raw_findings = entry.get("findings") or []
        if not isinstance(raw_findings, Iterable) or isinstance(raw_findings, (str, bytes)):
            raise ValueError(f"Invalid findings list for domain '{dom}'.")
        dedup: Dict[str, NormalizedFinding] = {}
        for rf in raw_findings:
            nf = NormalizedFinding.from_raw(dom, rf)
            dedup[nf.fingerprint] = nf
        score_raw = entry.get("score")
        score_val = int(score_raw) if score_raw is not None else None
        grade_raw = entry.get("grade")
        grade_val = str(grade_raw) if grade_raw is not None else None
        subs_raw = entry.get("subdomains_scanned") or []
        normalized_domains[dom] = {
            "score": score_val,
            "grade": grade_val,
            "subdomains_scanned": sorted({_normalize_domain(str(s)) for s in subs_raw if s}),
            "findings": [
                nf.to_dict()
                for nf in sorted(dedup.values(), key=lambda x: (-SEVERITY_ORDER[x.severity], x.title, x.target))
            ],
        }

    result_snapshot: Dict[str, Any] = {
        "schema_version": BASELINE_SCHEMA_VERSION,
        "generated_at": generated_at,
        "tool": str(raw.get("tool") or "orbit-security"),
        "domains": normalized_domains,
    }
    if isinstance(raw.get("audit_receipt"), Mapping):
        result_snapshot["audit_receipt"] = dict(raw["audit_receipt"])
    return result_snapshot


def save_baseline_snapshot(path: Union[str, Path], snapshot: Mapping[str, Any]) -> Path:
    """Validate and atomically write a versioned flat JSON baseline snapshot."""
    normalized = normalize_snapshot(snapshot)
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(normalized, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    return dest


def load_baseline_snapshot(path: Union[str, Path]) -> Dict[str, Any]:
    """Load and validate a versioned JSON baseline snapshot from disk."""
    src = Path(path)
    if not src.is_file():
        raise FileNotFoundError(f"Baseline snapshot file not found: {src}")
    try:
        raw = json.loads(src.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in snapshot '{src}': {exc}") from exc
    return normalize_snapshot(raw)


def diff_snapshots(
    baseline: Mapping[str, Any],
    current: Mapping[str, Any],
    *,
    min_severity: Optional[Severity] = Severity.LOW,
) -> FleetDiffReport:
    """Compute net-new regressions, resolved findings, and score deltas across a fleet."""
    base_norm = normalize_snapshot(baseline)
    curr_norm = normalize_snapshot(current)

    base_domains = base_norm["domains"]
    curr_domains = curr_norm["domains"]
    all_domains = sorted(set(base_domains.keys()) | set(curr_domains.keys()))
    added_domains = sorted(set(curr_domains.keys()) - set(base_domains.keys()))
    removed_domains = sorted(set(base_domains.keys()) - set(curr_domains.keys()))

    threshold_sev = min_severity if min_severity is not None else Severity.LOW
    threshold_rank = SEVERITY_ORDER[threshold_sev]

    domain_diffs: Dict[str, DomainDiff] = {}
    new_by_severity: Dict[str, int] = {sev.value: 0 for sev in Severity}
    total_new = 0
    total_resolved = 0
    total_unchanged = 0
    failing_new_count = 0

    for dom in all_domains:
        b_entry = base_domains.get(dom)
        c_entry = curr_domains.get(dom)

        b_map: Dict[str, NormalizedFinding] = {}
        if b_entry:
            for rf in b_entry.get("findings", []):
                nf = NormalizedFinding.from_raw(dom, rf)
                b_map[nf.fingerprint] = nf

        c_map: Dict[str, NormalizedFinding] = {}
        if c_entry:
            for rf in c_entry.get("findings", []):
                nf = NormalizedFinding.from_raw(dom, rf)
                c_map[nf.fingerprint] = nf

        new_list = sorted(
            (c_map[fp] for fp in c_map if fp not in b_map),
            key=lambda x: (-SEVERITY_ORDER[x.severity], x.title, x.target),
        )
        resolved_list = sorted(
            (b_map[fp] for fp in b_map if fp not in c_map),
            key=lambda x: (-SEVERITY_ORDER[x.severity], x.title, x.target),
        )
        unchanged_list = sorted(
            (c_map[fp] for fp in c_map if fp in b_map),
            key=lambda x: (-SEVERITY_ORDER[x.severity], x.title, x.target),
        )

        for nf in new_list:
            new_by_severity[nf.severity.value] += 1
            if SEVERITY_ORDER[nf.severity] >= threshold_rank:
                failing_new_count += 1

        total_new += len(new_list)
        total_resolved += len(resolved_list)
        total_unchanged += len(unchanged_list)

        domain_diffs[dom] = DomainDiff(
            domain=dom,
            previous_score=b_entry.get("score") if b_entry else None,
            current_score=c_entry.get("score") if c_entry else None,
            previous_grade=b_entry.get("grade") if b_entry else None,
            current_grade=c_entry.get("grade") if c_entry else None,
            new_findings=new_list,
            resolved_findings=resolved_list,
            unchanged_findings=unchanged_list,
        )

    return FleetDiffReport(
        schema_version=BASELINE_SCHEMA_VERSION,
        baseline_generated_at=base_norm["generated_at"],
        current_generated_at=curr_norm["generated_at"],
        min_severity=threshold_sev,
        domains_compared=all_domains,
        added_domains=added_domains,
        removed_domains=removed_domains,
        domain_diffs=domain_diffs,
        total_new=total_new,
        total_resolved=total_resolved,
        total_unchanged=total_unchanged,
        failing_new_count=failing_new_count,
        new_by_severity=new_by_severity,
        has_regressions=failing_new_count > 0,
    )
