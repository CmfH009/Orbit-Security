# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Client remediation ZIP bundle and 1-click DNS fixpack exporter orchestrator."""

from __future__ import annotations

import datetime
import hashlib
import json
import logging
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from orbit_security._runtime_paths import resolve_isolated_data_path
from orbit_security.agency_retainer import AgencyRetainer, AgencyRetainerManager
from orbit_security.bundling.helpers import (
    DEFAULT_REPO_ROOT,
    _hybrid_method,
    _sanitize_hex_color,
    atomic_write_zip_and_manifest,
)
from orbit_security.bundling.iac_fixpacks import BundleIacFixpacksMixin
from orbit_security.bundling.reports import BundleReportsMixin

logger = logging.getLogger("orbit_security.client_bundle_exporter")


class ClientBundleExporter(BundleReportsMixin, BundleIacFixpacksMixin):
    """Generates atomic, white-labeled client remediation ZIP bundles for agency retainers."""

    def __init__(
        self,
        workspace_root: Optional[Path] = None,
        bundles_dir: Optional[Path] = None,
        retainer_manager: Optional[AgencyRetainerManager] = None,
    ):
        if workspace_root is None:
            self.workspace_root = DEFAULT_REPO_ROOT
            self.bundles_dir = resolve_isolated_data_path(
                bundles_dir, self.workspace_root / "data" / "client_bundles"
            )
            self.retainer_manager = retainer_manager or AgencyRetainerManager()
        else:
            self.workspace_root = Path(workspace_root)
            self.bundles_dir = (
                Path(bundles_dir) if bundles_dir else self.workspace_root / "data" / "client_bundles"
            )
            self.retainer_manager = retainer_manager or AgencyRetainerManager(
                data_path=self.workspace_root / "data" / "agency_retainers.json"
            )
        self.bundles_dir.mkdir(parents=True, exist_ok=True)

    def export_bundle(
        self,
        agency_slug: str,
        agency_name: Optional[str] = None,
        domains: Optional[List[str]] = None,
        findings: Optional[List[Dict[str, Any]]] = None,
        primary_color: Optional[str] = None,
        accent_color: Optional[str] = None,
        support_email: Optional[str] = None,
        tagline: Optional[str] = None,
        tier: Optional[str] = None,
        output_dir: Optional[Path] = None,
    ) -> Dict[str, Any]:
        """Atomically compiles and exports the complete white-label remediation ZIP bundle."""
        clean_slug = re.sub(r"[^a-zA-Z0-9_-]", "", agency_slug.lower().strip())
        if not clean_slug:
            clean_slug = "agency"

        ret: Optional[AgencyRetainer] = None
        if self.retainer_manager and hasattr(self.retainer_manager, "agencies"):
            ret = self.retainer_manager.agencies.get(clean_slug) or self.retainer_manager.agencies.get(agency_slug)

        ret_name = ret.agency_name if ret else None
        if ret_name and ret_name.lower().replace(" ", "-") == clean_slug:
            ret_name = clean_slug.replace("-", " ").replace("_", " ").title()
        resolved_name = agency_name or ret_name or clean_slug.replace("-", " ").replace("_", " ").title()
        resolved_primary = _sanitize_hex_color(primary_color or (ret.primary_color if ret else None), "#0B132B")
        resolved_accent = _sanitize_hex_color(accent_color or (ret.accent_color if ret else None), "#48CAE4")
        resolved_email = support_email or (ret.support_email if ret else f"security@{clean_slug}.example.com")
        resolved_tagline = tagline or (ret.agency_tagline if ret else "Managed Web & Security Operations")
        resolved_tier = tier or (ret.tier.value if ret and hasattr(ret.tier, "value") else "Scale Retainer")

        resolved_domains = list(domains) if domains else []
        if not resolved_domains and ret and ret.client_domains:
            for cd in ret.client_domains:
                d_name = getattr(cd, "domain", cd) if not isinstance(cd, str) else cd
                if d_name and d_name not in resolved_domains:
                    resolved_domains.append(d_name)
        if not resolved_domains:
            resolved_domains = [f"{clean_slug}.com"]

        resolved_findings = list(findings) if findings is not None else []
        if not resolved_findings:
            resolved_findings = [
                {
                    "id": "FIND-BASE-01",
                    "title": "Strict DMARC Policy Enforcement",
                    "subdomain": f"_dmarc.{resolved_domains[0]}",
                    "severity": "HIGH",
                    "category": "Email",
                    "description": "Enforce strict p=reject or p=quarantine to prevent unauthorized sender spoofing.",
                    "remediation": "Deploy TXT record _dmarc with p=reject.",
                },
                {
                    "id": "FIND-BASE-02",
                    "title": "Strict SPF Hard-Fail Enforcement",
                    "subdomain": resolved_domains[0],
                    "severity": "MEDIUM",
                    "category": "Email",
                    "description": "Transition SPF record from permissive ~all to strict -all.",
                    "remediation": "Update apex TXT SPF record to include authorized relays and terminate with -all.",
                },
                {
                    "id": "FIND-BASE-03",
                    "title": "Cloud S3 Storage Bucket Hardening",
                    "subdomain": f"assets.{resolved_domains[0]}",
                    "bucket_name": f"{clean_slug}-static-assets",
                    "severity": "HIGH",
                    "category": "Cloud",
                    "description": "Block all public ACLs and bucket policies; enforce versioning and AES256 server-side encryption.",
                    "remediation": "Apply aws_s3_bucket_public_access_block and aws_s3_bucket_versioning.",
                },
            ]

        target_dir = Path(output_dir) if output_dir else self.bundles_dir
        agency_bundle_dir = target_dir / clean_slug
        agency_bundle_dir.mkdir(parents=True, exist_ok=True)
        final_zip_path = agency_bundle_dir / f"{clean_slug}_remediation_bundle.zip"

        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

        with tempfile.TemporaryDirectory() as tmp_stage:
            stage_path = Path(tmp_stage)
            reports_dir = stage_path / "reports"
            remediation_dir = stage_path / "remediation"
            reports_dir.mkdir(parents=True, exist_ok=True)
            remediation_dir.mkdir(parents=True, exist_ok=True)

            html_path = reports_dir / "executive_summary.html"
            html_path.write_text(
                self.generate_html_report(
                    agency_name=resolved_name,
                    tagline=resolved_tagline,
                    primary_color=resolved_primary,
                    accent_color=resolved_accent,
                    domains=resolved_domains,
                    findings=resolved_findings,
                    support_email=resolved_email,
                    tier=resolved_tier,
                    generated_at=now_iso,
                ),
                encoding="utf-8",
            )

            md_path = reports_dir / "executive_summary.md"
            md_path.write_text(
                self.generate_markdown_report(
                    agency_name=resolved_name,
                    primary_color=resolved_primary,
                    accent_color=resolved_accent,
                    domains=resolved_domains,
                    findings=resolved_findings,
                    tier=resolved_tier,
                    generated_at=now_iso,
                ),
                encoding="utf-8",
            )

            tf_path = remediation_dir / "remediation.tf"
            tf_path.write_text(
                self.generate_terraform_snippets(
                    domains=resolved_domains,
                    findings=resolved_findings,
                    agency_slug=clean_slug,
                ),
                encoding="utf-8",
            )

            cfn_path = remediation_dir / "remediation.cfn.yaml"
            cfn_path.write_text(
                self.generate_cloudformation_snippets(
                    domains=resolved_domains,
                    findings=resolved_findings,
                    agency_slug=clean_slug,
                ),
                encoding="utf-8",
            )

            zone_path = remediation_dir / "remediation.zone"
            zone_path.write_text(
                self.generate_zone_file(
                    domains=resolved_domains,
                    findings=resolved_findings,
                    agency_name=resolved_name,
                ),
                encoding="utf-8",
            )

            orbit_path = stage_path / ".orbit.yml"
            orbit_path.write_text(
                self.generate_orbit_sentinel_config(
                    agency_slug=clean_slug,
                    agency_name=resolved_name,
                    domains=resolved_domains,
                    tier=resolved_tier,
                    support_email=resolved_email,
                ),
                encoding="utf-8",
            )

            files_to_hash = [
                ("reports/executive_summary.html", html_path),
                ("reports/executive_summary.md", md_path),
                ("remediation/remediation.tf", tf_path),
                ("remediation/remediation.cfn.yaml", cfn_path),
                ("remediation/remediation.zone", zone_path),
                (".orbit.yml", orbit_path),
            ]

            file_entries: List[Dict[str, Any]] = []
            for rel_name, f_path in files_to_hash:
                raw_bytes = f_path.read_bytes()
                file_entries.append({
                    "path": rel_name,
                    "sha256": hashlib.sha256(raw_bytes).hexdigest(),
                    "size_bytes": len(raw_bytes),
                })

            manifest_dict = {
                "agency_slug": clean_slug,
                "agency_name": resolved_name,
                "tier": resolved_tier,
                "primary_color": resolved_primary,
                "accent_color": resolved_accent,
                "domains": resolved_domains,
                "findings_count": len(resolved_findings),
                "generated_at": now_iso,
                "bundle_name": f"{clean_slug}_remediation_bundle.zip",
                "files": file_entries,
            }
            manifest_bytes = json.dumps(manifest_dict, indent=2).encode("utf-8")
            (stage_path / "bundle_manifest.json").write_bytes(manifest_bytes)
            file_entries.append({
                "path": "bundle_manifest.json",
                "sha256": hashlib.sha256(manifest_bytes).hexdigest(),
                "size_bytes": len(manifest_bytes),
            })

            bundle_sha256 = atomic_write_zip_and_manifest(
                stage_path=stage_path,
                target_dir=agency_bundle_dir,
                final_zip_path=final_zip_path,
                sidecar_manifest_path=agency_bundle_dir / "bundle_manifest.json",
                manifest_dict=manifest_dict,
                temp_prefix=f"{clean_slug}_bundle",
                integrity_error_msg="Generated zip failed integrity verification",
                sort_filenames=False,
            )

        all_file_names = [e["path"] for e in file_entries]
        logger.info(
            f"Successfully exported atomic remediation bundle for {clean_slug}: "
            f"{final_zip_path} (SHA256: {bundle_sha256[:12]}...)"
        )

        return {
            "ok": True,
            "bundle_path": str(final_zip_path),
            "sha256": bundle_sha256,
            "files": all_file_names,
            "agency_slug": clean_slug,
            "agency_name": resolved_name,
            "generated_at": now_iso,
        }

    @_hybrid_method
    def export_dns_fixpack(
        self,
        domain: str,
        findings: Optional[List[Dict[str, Any]]] = None,
        output_dir: Optional[Path] = None,
        contact_email: Optional[str] = None,
        policy: str = "quarantine",
        report_email: Optional[str] = None,
        spf_record: Optional[str] = None,
        ca_list: Optional[List[str]] = None,
        as_dict: bool = False,
    ) -> Path | Dict[str, Any]:
        """Generates an atomic 1-click DNS fix pack ZIP bundle for the given domain."""
        from orbit_security.input_sanitizer import SecurityValidationError, sanitize_domain
        from orbit_security.remediation import DnsRemediationGenerator
        from orbit_security.scanner import is_safe_host

        try:
            clean_domain = sanitize_domain(str(domain))
        except SecurityValidationError as sve:
            raise SecurityValidationError(f"Invalid domain for fix pack export: '{domain}': {sve}") from sve

        if not is_safe_host(clean_domain):
            raise SecurityValidationError(f"SSRF blocked: Host '{clean_domain}' is not a safe target")

        domain_slug = re.sub(r"[^a-zA-Z0-9_-]", "_", clean_domain)
        fixpack_dir = Path(output_dir).resolve() if output_dir else (self.bundles_dir / domain_slug).resolve()

        final_zip_path = (fixpack_dir / f"{domain_slug}_dns_fixpack.zip").resolve()
        try:
            final_zip_path.relative_to(fixpack_dir)
        except ValueError:
            raise SecurityValidationError(f"Path traversal detected: {final_zip_path} escapes {fixpack_dir}")

        fixpack_dir.mkdir(parents=True, exist_ok=True)
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

        effective_report_email = report_email or contact_email
        tf_content = DnsRemediationGenerator.generate_dns_fixes_tf(
            domain=clean_domain,
            findings=findings,
            policy=policy,
            report_email=effective_report_email,
            spf_record=spf_record,
            ca_list=ca_list,
        )
        zone_content = DnsRemediationGenerator.generate_zone_file(
            domain=clean_domain,
            findings=findings,
            policy=policy,
            report_email=effective_report_email,
            spf_record=spf_record,
            ca_list=ca_list,
        )
        sec_txt = DnsRemediationGenerator.generate_security_txt(
            domain=clean_domain,
            contact_email=contact_email,
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            stage_path = Path(tmpdir).resolve()
            zone_filename = os.path.basename(f"{clean_domain}.zone")
            zone_file = (stage_path / zone_filename).resolve()
            try:
                zone_file.relative_to(stage_path)
            except ValueError:
                raise SecurityValidationError(f"Zone file path escapes staging directory: {zone_file}")

            (stage_path / "dns_fixes.tf").write_text(tf_content, encoding="utf-8")
            zone_file.write_text(zone_content, encoding="utf-8")
            (stage_path / "security.txt").write_text(sec_txt, encoding="utf-8")

            file_entries = []
            for item in sorted(stage_path.iterdir()):
                if item.is_file():
                    content = item.read_bytes()
                    file_entries.append({
                        "path": item.name,
                        "sha256": hashlib.sha256(content).hexdigest(),
                        "size_bytes": len(content),
                    })

            manifest_dict = {
                "domain": clean_domain,
                "generated_at": now_iso,
                "bundle_name": f"{domain_slug}_dns_fixpack.zip",
                "files": file_entries,
            }
            manifest_bytes = json.dumps(manifest_dict, indent=2).encode("utf-8")
            (stage_path / "fixpack_manifest.json").write_bytes(manifest_bytes)
            file_entries.append({
                "path": "fixpack_manifest.json",
                "sha256": hashlib.sha256(manifest_bytes).hexdigest(),
                "size_bytes": len(manifest_bytes),
            })

            bundle_sha256 = atomic_write_zip_and_manifest(
                stage_path=stage_path,
                target_dir=fixpack_dir,
                final_zip_path=final_zip_path,
                sidecar_manifest_path=fixpack_dir / "fixpack_manifest.json",
                manifest_dict=manifest_dict,
                temp_prefix=f"{domain_slug}_fixpack",
                integrity_error_msg="Generated fixpack zip failed integrity verification",
                sort_filenames=True,
            )

        all_file_names = [e["path"] for e in file_entries]
        logger.info(
            f"Successfully exported atomic DNS fix pack for {clean_domain}: "
            f"{final_zip_path} (SHA256: {bundle_sha256[:12]}...)"
        )

        if as_dict:
            return {
                "ok": True,
                "fixpack_path": str(final_zip_path),
                "zip_path": final_zip_path,
                "sha256": bundle_sha256,
                "files": all_file_names,
                "domain": clean_domain,
                "generated_at": now_iso,
            }
        return final_zip_path
