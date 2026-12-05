# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Thread-safe radar telemetry recorder, OSINT enrichment orchestrator, and deliverable reader."""

from __future__ import annotations

import datetime
import hashlib
import json
import logging
import os
import re
import sys
import threading
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from orbit_security.radar_lead_enricher import DEFAULT_ENRICHED_LEADS_FILE, RadarLeadEnricher
from orbit_security.radar_proposal_stager import DEFAULT_CAMPAIGNS_DIR, RadarRetainerProposalStager
from orbit_security.telemetry.formatting import (
    DATA_DIR,
    DOMAIN_REGEX,
    REPO_ROOT,
    RESTRICTED_DOMAINS,
    RadarQueryRecord,
    anonymize_client_ip,
    format_discord_radar_embed,
    get_effective_data_dir,
    parse_user_agent_summary,
)
from orbit_security.telemetry.onboarding_store import OnboardingAndFunnelMixin

logger = logging.getLogger("orbit_security.radar_telemetry")
DEFAULT_QUERIES_FILE = get_effective_data_dir() / "radar_queries.jsonl"


class RadarTelemetryService(OnboardingAndFunnelMixin):
    """Thread-safe telemetry recorder, OSINT enricher, and proposal stager for perimeter radar probes."""

    def __init__(
        self,
        queries_file: Optional[Path] = None,
        leads_file: Optional[Path] = None,
        campaigns_dir: Optional[Path] = None,
        dedup_window_seconds: float = 3.0,
        radar_webhook_url: Optional[str] = None,
        slack_webhook_url: Optional[str] = None,
        onboarding_file: Optional[Path] = None,
    ):
        effective_data = get_effective_data_dir()
        self.queries_file = Path(queries_file) if queries_file else (effective_data / "radar_queries.jsonl")
        self.queries_file.parent.mkdir(parents=True, exist_ok=True)
        self.onboarding_file = Path(onboarding_file) if onboarding_file else (self.queries_file.parent / "agency_onboardings.json")
        self.funnel_file = self.queries_file.parent / "funnel_events.jsonl"
        self.dedup_window_seconds = dedup_window_seconds
        self.radar_webhook_url = radar_webhook_url
        self.slack_webhook_url = slack_webhook_url
        self._lock = threading.Lock()
        self._recent_probes_cache: Dict[str, float] = {}
        leads_path = leads_file or (effective_data / "radar_enriched_leads.json" if effective_data != DATA_DIR else DEFAULT_ENRICHED_LEADS_FILE)
        campaigns_path = campaigns_dir or (effective_data / "campaigns" if effective_data != DATA_DIR else DEFAULT_CAMPAIGNS_DIR)
        self.enricher = RadarLeadEnricher(leads_file=leads_path)
        self.proposal_stager = RadarRetainerProposalStager(campaigns_dir=campaigns_path)

    @staticmethod
    def normalize_domain(domain_raw: str) -> str:
        """Sanitizes raw input string to lowercase fully qualified domain name."""
        if not domain_raw or not isinstance(domain_raw, str):
            return ""
        clean = domain_raw.strip().lower()
        clean = re.sub(r"^https?://", "", clean)
        clean = re.sub(r"/.*$", "", clean)
        clean = re.sub(r"\?.*$", "", clean)
        clean = re.sub(r":\d+$", "", clean)
        clean = clean.rstrip(".")
        return clean

    @classmethod
    def is_valid_domain(cls, domain: str) -> bool:
        if not domain or len(domain) > 253:
            return False
        if not DOMAIN_REGEX.match(domain):
            return False
        parts = domain.split(".")
        if any(p in RESTRICTED_DOMAINS for p in parts):
            return False
        if domain.endswith((".local", ".internal", ".localhost", ".localdomain", ".test", ".example", ".invalid", ".home.arpa", ".lan", ".arpa")):
            return False
        return True

    def _is_duplicate(
        self,
        domain: str,
        session_id: str,
        now_epoch: float,
        trigger_source: str = "radar_submit",
    ) -> bool:
        cache_key = f"{domain}:{session_id or 'none'}:{trigger_source}"
        last_time = self._recent_probes_cache.get(cache_key, 0.0)
        if len(self._recent_probes_cache) > 200:
            self._recent_probes_cache = {
                k: v for k, v in self._recent_probes_cache.items()
                if (now_epoch - v) < self.dedup_window_seconds * 2
            }
        if (now_epoch - last_time) < self.dedup_window_seconds:
            return True
        self._recent_probes_cache[cache_key] = now_epoch
        return False

    def record_query(
        self,
        event_data: Dict[str, Any],
        client_ip: str = "",
        enrich_async: bool = True,
        network_probe: bool = True,
        background_enrich: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """Validates, records, enriches, stages retainer deliverables, and dispatches webhook alerts."""
        raw_input = str(event_data.get("domain") or event_data.get("target") or event_data.get("raw_input") or "").strip()
        domain = self.normalize_domain(raw_input)

        if not self.is_valid_domain(domain):
            return {
                "ok": False,
                "error": f"Invalid or restricted domain target: '{raw_input}'",
                "domain": domain,
            }

        now = datetime.datetime.now(datetime.timezone.utc)
        now_epoch = now.timestamp()
        session_id = str(event_data.get("session_id") or "")[:64]
        trigger_source = str(event_data.get("trigger_source") or "radar_submit")[:32]

        audit = event_data.get("audit_result") or {}
        score = audit.get("score") if audit.get("score") is not None else event_data.get("score")
        if score is not None:
            try:
                score = max(0, min(100, int(score)))
            except (ValueError, TypeError):
                score = None

        grade = audit.get("grade") or event_data.get("grade")
        if grade:
            grade = str(grade)[:4].upper()

        risk_label = audit.get("risk_label") or event_data.get("risk_label")
        dmarc_status = audit.get("dmarc_status") or event_data.get("dmarc_status")
        spf_status = audit.get("spf_status") or event_data.get("spf_status")
        cname_status = audit.get("cname_status") or event_data.get("cname_status")
        is_nxdomain = bool(audit.get("is_nxdomain") or event_data.get("is_nxdomain"))
        is_lookup_failed = bool(audit.get("is_lookup_failed") or event_data.get("is_lookup_failed"))
        contact_email = self.sanitize_email(
            event_data.get("contact_email") or audit.get("contact_email")
        )

        safe_ip = anonymize_client_ip(client_ip)
        hash_seed = f"{domain}:{now_epoch}:{session_id}:{safe_ip}:{trigger_source}"
        query_id = f"rad_{int(now_epoch)}_{hashlib.sha256(hash_seed.encode('utf-8')).hexdigest()[:8]}"

        record = RadarQueryRecord(
            id=query_id,
            domain=domain,
            raw_input=raw_input,
            timestamp=now.isoformat(),
            timestamp_epoch=now_epoch,
            trigger_source=trigger_source,
            score=score,
            grade=grade,
            risk_label=str(risk_label)[:32] if risk_label else None,
            dmarc_status=str(dmarc_status)[:16] if dmarc_status else None,
            spf_status=str(spf_status)[:16] if spf_status else None,
            cname_status=str(cname_status)[:16] if cname_status else None,
            is_nxdomain=is_nxdomain,
            is_lookup_failed=is_lookup_failed,
            session_id=session_id or None,
            source_url=str(event_data.get("source_url") or "")[:256] or None,
            referrer=str(event_data.get("referrer") or "")[:256] or None,
            user_agent=str(event_data.get("user_agent") or "")[:256] or None,
            screen_resolution=str(event_data.get("screen_resolution") or "")[:32] or None,
            client_ip=str(safe_ip)[:64] if safe_ip else None,
            contact_email=contact_email,
        )

        record_dict = record.to_dict()

        with self._lock:
            is_dup = self._is_duplicate(domain, session_id, now_epoch, trigger_source=trigger_source)
            if not is_dup:
                try:
                    with open(self.queries_file, "a", encoding="utf-8") as fh:
                        fh.write(json.dumps(record_dict) + "\n")
                except Exception as ex:
                    logger.warning(f"Failed to append radar query to {self.queries_file}: {ex}")

        self._publish_to_blackboard(record_dict)

        if background_enrich is False:
            pass
        elif enrich_async and background_enrich is not False:
            threading.Thread(
                target=self._enrich_stage_and_alert,
                args=(record_dict, network_probe),
                daemon=True,
            ).start()
        else:
            self._enrich_stage_and_alert(record_dict, network_probe=network_probe)

        return {
            "ok": True,
            "id": query_id,
            "domain": domain,
            "score": record_dict.get("score"),
            "grade": record_dict.get("grade"),
            "contact_email": contact_email,
            "recorded_at": now.isoformat(),
            "trigger_source": trigger_source,
        }

    def _enrich_stage_and_alert(self, record_dict: Dict[str, Any], network_probe: bool = True) -> Dict[str, Any]:
        """Executes OSINT enrichment, stages retainer deliverables, and dispatches Discord/Slack webhooks."""
        domain = record_dict.get("domain", "")
        enrichment: Optional[Dict[str, Any]] = None
        proposal: Optional[Dict[str, Any]] = None

        try:
            enrichment = self.enricher.enrich_domain(domain, network_probe=network_probe)
            if record_dict.get("score") is None and enrichment.get("computed_score") is not None:
                record_dict["score"] = enrichment["computed_score"]
            if not record_dict.get("grade") and enrichment.get("computed_grade"):
                record_dict["grade"] = enrichment["computed_grade"]
            if not record_dict.get("dmarc_status") and enrichment.get("dmarc_status"):
                record_dict["dmarc_status"] = enrichment["dmarc_status"]
            if not record_dict.get("spf_status") and enrichment.get("spf_status"):
                record_dict["spf_status"] = enrichment["spf_status"]
        except Exception as ex:
            logger.warning(f"Radar OSINT enrichment failed for {domain}: {ex}")

        try:
            proposal = self.proposal_stager.stage_campaign(
                domain=domain,
                query_record=record_dict,
                enrichment=enrichment,
            )
        except Exception as ex:
            logger.warning(f"Radar retainer proposal staging failed for {domain}: {ex}")

        self._dispatch_webhooks(record_dict, enrichment=enrichment, proposal=proposal, sync=True)
        return {
            "enrichment": enrichment,
            "proposal": proposal,
        }

    def _publish_to_blackboard(self, record_dict: Dict[str, Any]) -> None:
        """Publishes RADAR_DOMAIN_ENTERED event to Blackboard event bus for Cockpit SSE HUD."""
        try:
            sec_src = str(REPO_ROOT / "src")
            if sec_src not in sys.path:
                sys.path.insert(0, sec_src)
            from orbit_security.blackboard import (
                EVENT_RADAR_DOMAIN_ENTERED,
                TOPIC_TELEMETRY,
                publish_event,
            )
            publish_event(
                event_type=EVENT_RADAR_DOMAIN_ENTERED,
                payload=record_dict,
                source="radar_terminal",
                topic=TOPIC_TELEMETRY,
            )
        except Exception as ex:
            logger.debug(f"Blackboard event publication notice: {ex}")

    def _dispatch_webhooks(
        self,
        record: Dict[str, Any],
        enrichment: Optional[Dict[str, Any]] = None,
        proposal: Optional[Dict[str, Any]] = None,
        sync: bool = False,
    ) -> None:
        """Dispatches a rich embed alert to configured Discord / Slack webhooks."""
        discord_url = (
            self.radar_webhook_url
            or os.environ.get("ORBIT_RADAR_WEBHOOK_URL")
            or os.environ.get("ORBIT_DISCORD_WEBHOOK_URL")
            or os.environ.get("DISCORD_WEBHOOK_URL")
        )
        slack_url = self.slack_webhook_url or os.environ.get("SLACK_WEBHOOK_URL")

        if not discord_url and not slack_url:
            return

        def _worker():
            try:
                domain = record.get("domain", "")
                score = record.get("score")
                grade = record.get("grade") or "N/A"
                source = record.get("trigger_source") or "terminal"
                ts = record.get("timestamp", "")[:19]
                ua_info = parse_user_agent_summary(
                    record.get("user_agent"),
                    record.get("screen_resolution"),
                )

                if discord_url:
                    payload = format_discord_radar_embed(
                        record,
                        enrichment=enrichment,
                        proposal=proposal,
                    )
                    req = urllib.request.Request(
                        discord_url,
                        data=json.dumps(payload).encode("utf-8"),
                        headers={"Content-Type": "application/json", "User-Agent": "OrbitRadarTelemetry/2.0"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=5.0) as _:
                        pass

                if slack_url:
                    score_text = f"{score}/100" if score is not None else "Pending"
                    title = f"🎯 Orbit Radar Probe Detected: {domain} (Grade {grade})"
                    summary = (
                        f"*Target Domain:* `{domain}`\n"
                        f"*Perimeter Hygiene:* {score_text} (Grade: `{grade}`)\n"
                        f"*Visitor Device:* {ua_info['summary']}\n"
                        f"*Trigger Source:* `{source}`\n"
                        f"*Timestamp:* {ts} UTC"
                    )
                    payload = {"text": f"{title}\n{summary}"}
                    req = urllib.request.Request(
                        slack_url,
                        data=json.dumps(payload).encode("utf-8"),
                        headers={"Content-Type": "application/json", "User-Agent": "OrbitRadarTelemetry/2.0"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=5.0) as _:
                        pass
            except Exception as ex:
                logger.warning(f"Webhook dispatch failed: {ex}")

        if sync:
            _worker()
        else:
            threading.Thread(target=_worker, daemon=True).start()

    def _merge_enriched_lead_into_query(
        self,
        record: Dict[str, Any],
        all_leads: Dict[str, Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Back-propagates computed hygiene score, grade, and DNS/DKIM/CAA telemetry from enriched leads."""
        dom = record.get("domain") or ""
        lead = all_leads.get(dom)
        if not lead:
            return record
        merged = dict(record)
        if merged.get("score") is None and lead.get("computed_score") is not None:
            merged["score"] = lead["computed_score"]
        if not merged.get("grade") and lead.get("computed_grade"):
            merged["grade"] = lead["computed_grade"]
        if not merged.get("dmarc_status") and lead.get("dmarc_status"):
            merged["dmarc_status"] = lead["dmarc_status"]
        if not merged.get("spf_status") and lead.get("spf_status"):
            merged["spf_status"] = lead["spf_status"]
        if lead.get("dkim_status"):
            merged["dkim_status"] = lead["dkim_status"]
        if lead.get("dkim_selectors_found") is not None:
            merged["dkim_selectors_found"] = lead["dkim_selectors_found"]
        if lead.get("caa_status"):
            merged["caa_status"] = lead["caa_status"]
        if lead.get("ct_subdomains") is not None:
            merged["ct_subdomains"] = lead["ct_subdomains"]
        return merged

    def get_recent_queries(
        self, limit: int = 50, domain: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Reads recent queries from JSONL in reverse chronological order with enriched score back-propagation."""
        if not self.queries_file.exists():
            return []
        all_leads = self.enricher.get_all_enriched_leads()
        queries: List[Dict[str, Any]] = []
        target = self.normalize_domain(domain) if domain else None
        try:
            with open(self.queries_file, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        record = json.loads(line)
                        if target and target not in record.get("domain", ""):
                            continue
                        queries.append(self._merge_enriched_lead_into_query(record, all_leads))
                    except json.JSONDecodeError:
                        continue
        except Exception as ex:
            logger.warning(f"Failed to read queries from {self.queries_file}: {ex}")
            return []

        queries.reverse()
        return queries[:limit]

    def get_captured_email_leads(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Returns recent radar probes that captured a validated work contact_email."""
        recent = self.get_recent_queries(limit=500)
        leads: List[Dict[str, Any]] = []
        seen = set()
        for q in recent:
            email = self.sanitize_email(q.get("contact_email"))
            dom = q.get("domain")
            if not email or not dom:
                continue
            key = f"{dom}:{email}"
            if key in seen:
                continue
            seen.add(key)
            leads.append({
                "domain": dom,
                "contact_email": email,
                "score": q.get("score"),
                "grade": q.get("grade"),
                "risk_label": q.get("risk_label"),
                "timestamp": q.get("timestamp"),
                "trigger_source": q.get("trigger_source"),
            })
            if len(leads) >= limit:
                break
        return leads

    def get_query_stats(self) -> Dict[str, Any]:
        """Calculates aggregate metrics across recorded perimeter radar probes with enriched grade back-propagation."""
        if not self.queries_file.exists():
            return {
                "total_probes": 0,
                "unique_domains": 0,
                "captured_emails_count": 0,
                "top_domains": [],
                "grade_breakdown": {},
                "latest_probe": None,
            }

        all_leads = self.enricher.get_all_enriched_leads()
        domain_counts: Dict[str, int] = {}
        grade_counts: Dict[str, int] = {}
        captured_emails = set()
        total = 0
        latest: Optional[Dict[str, Any]] = None

        try:
            with open(self.queries_file, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        raw_record = json.loads(line)
                        record = self._merge_enriched_lead_into_query(raw_record, all_leads)
                        total += 1
                        d = record.get("domain", "unknown")
                        domain_counts[d] = domain_counts.get(d, 0) + 1
                        g = record.get("grade") or "PENDING"
                        grade_counts[g] = grade_counts.get(g, 0) + 1
                        if record.get("contact_email"):
                            captured_emails.add(str(record["contact_email"]).lower())
                        latest = record
                    except json.JSONDecodeError:
                        continue
        except Exception:
            pass

        sorted_domains = sorted(domain_counts.items(), key=lambda kv: kv[1], reverse=True)[:5]
        top_domains = [{"domain": d, "probes": count} for d, count in sorted_domains]

        return {
            "total_probes": total,
            "unique_domains": len(domain_counts),
            "captured_emails_count": len(captured_emails),
            "top_domains": top_domains,
            "grade_breakdown": grade_counts,
            "latest_probe": latest,
        }

    def clear_queries(self) -> None:
        """Truncates the query log file (primarily for testing suites)."""
        with self._lock:
            self._recent_probes_cache.clear()
            if self.queries_file.exists():
                try:
                    self.queries_file.write_text("", encoding="utf-8")
                except Exception:
                    pass

    def backfill_existing_queries(self, network_probe: bool = True) -> List[Dict[str, Any]]:
        """Enriches and stages retainer proposals for all unique domains in radar_queries.jsonl."""
        queries = self.get_recent_queries(limit=500)
        seen_domains = set()
        results: List[Dict[str, Any]] = []
        for q in queries:
            dom = q.get("domain")
            if not dom or dom in seen_domains:
                continue
            seen_domains.add(dom)
            res = self._enrich_stage_and_alert(dict(q), network_probe=network_probe)
            results.append(
                {
                    "domain": dom,
                    "score": res["proposal"]["score"] if res.get("proposal") else q.get("score"),
                    "grade": res["proposal"]["grade"] if res.get("proposal") else q.get("grade"),
                    "company_name": res["enrichment"]["company_profile"]["company_name"] if res.get("enrichment") else dom,
                    "tech_stack": res["enrichment"]["tech_stack"] if res.get("enrichment") else [],
                    "registrar": res["enrichment"]["registrar"] if res.get("enrichment") else "Unknown",
                    "campaign_dir": res["proposal"]["campaign_dir"] if res.get("proposal") else "",
                    "pdf_path": res["proposal"]["pdf_path"] if res.get("proposal") else "",
                }
            )
        return results

    def get_enriched_leads_summary(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Returns enriched lead profiles merged with latest telemetry query metadata and deliverable status."""
        all_leads = self.enricher.get_all_enriched_leads()
        recent_queries = self.get_recent_queries(limit=500)

        latest_query_by_domain: Dict[str, Dict[str, Any]] = {}
        latest_email_by_domain: Dict[str, str] = {}
        probe_counts: Dict[str, int] = {}
        for q in recent_queries:
            dom = q.get("domain")
            if not dom:
                continue
            probe_counts[dom] = probe_counts.get(dom, 0) + 1
            if q.get("contact_email") and dom not in latest_email_by_domain:
                latest_email_by_domain[dom] = str(q["contact_email"])
            if dom not in latest_query_by_domain or (
                q.get("score") is not None and latest_query_by_domain[dom].get("score") is None
            ):
                latest_query_by_domain[dom] = q

        all_domains = list(dict.fromkeys(list(latest_query_by_domain.keys()) + list(all_leads.keys())))
        items: List[Dict[str, Any]] = []

        for dom in all_domains[:limit]:
            lead = all_leads.get(dom) or {}
            q = latest_query_by_domain.get(dom) or {}
            slug = self.proposal_stager.domain_to_slug(dom)
            camp_dir = self.proposal_stager.campaigns_dir / slug

            score = q.get("score") if q.get("score") is not None else lead.get("computed_score")
            grade = q.get("grade") or lead.get("computed_grade") or "--"
            ua_info = parse_user_agent_summary(q.get("user_agent"), q.get("screen_resolution"))

            pdf_file = camp_dir / f"{slug}_security_audit.pdf"
            md_audit_file = camp_dir / f"{slug}_security_audit.md"
            dns_file = camp_dir / "dns_remediation_plan.md"
            proposal_file = camp_dir / "retainer_proposal.md"
            pitch_file = camp_dir / "pitch_email.txt"

            items.append({
                "domain": dom,
                "domain_slug": slug,
                "company_name": (lead.get("company_profile") or {}).get("company_name") or dom,
                "title": (lead.get("company_profile") or {}).get("title") or dom,
                "description": (lead.get("company_profile") or {}).get("description") or "",
                "contact_email": q.get("contact_email") or latest_email_by_domain.get(dom) or lead.get("contact_email"),
                "score": score,
                "grade": grade,
                "dmarc_status": q.get("dmarc_status") or lead.get("dmarc_status") or "unknown",
                "spf_status": q.get("spf_status") or lead.get("spf_status") or "unknown",
                "dkim_status": lead.get("dkim_status") or "unknown",
                "dkim_selectors_found": lead.get("dkim_selectors_found") or [],
                "caa_status": lead.get("caa_status") or "unknown",
                "caa_records": lead.get("caa_records") or [],
                "ct_subdomains": lead.get("ct_subdomains") or [],
                "ct_subdomain_count": lead.get("ct_subdomain_count", len(lead.get("ct_subdomains") or [])),
                "registrar": lead.get("registrar") or "Unknown",
                "dns_provider": lead.get("dns_provider") or "Standard DNS",
                "mx_provider": lead.get("mx_provider") or "Corporate Mail",
                "tech_stack": lead.get("tech_stack") or [],
                "leadership": lead.get("leadership") or {},
                "probe_count": probe_counts.get(dom, 1),
                "last_probed_at": q.get("timestamp") or lead.get("enriched_at") or "",
                "trigger_source": q.get("trigger_source") or "radar_submit",
                "device_summary": ua_info.get("summary", "Unknown Device"),
                "device_type": ua_info.get("device_type", "Unknown"),
                "deliverables": {
                    "staged": camp_dir.exists(),
                    "campaign_dir": f"outbound_campaigns/{slug}",
                    "has_pdf": pdf_file.exists(),
                    "has_audit_md": md_audit_file.exists(),
                    "has_dns_plan": dns_file.exists(),
                    "has_retainer_proposal": proposal_file.exists(),
                    "has_pitch_email": pitch_file.exists(),
                },
            })

        return items

    def get_deliverable_content(self, domain: str, file_type: str = "retainer_proposal") -> Dict[str, Any]:
        """Safely reads a staged deliverable file for a given domain."""
        clean_dom = self.normalize_domain(domain)
        if not clean_dom or not self.is_valid_domain(clean_dom):
            return {"ok": False, "error": f"Invalid domain: {domain}"}

        slug = self.proposal_stager.domain_to_slug(clean_dom)
        camp_dir = (self.proposal_stager.campaigns_dir / slug).resolve()
        base_dir = self.proposal_stager.campaigns_dir.resolve()
        if not camp_dir.is_relative_to(base_dir):
            return {"ok": False, "error": "Access denied"}

        file_map = {
            "retainer_proposal": "retainer_proposal.md",
            "retainer_proposal.md": "retainer_proposal.md",
            "dns_remediation": "dns_remediation_plan.md",
            "dns_remediation_plan.md": "dns_remediation_plan.md",
            "pitch_email": "pitch_email.txt",
            "pitch_email.txt": "pitch_email.txt",
            "security_audit": f"{slug}_security_audit.md",
            "audit_md": f"{slug}_security_audit.md",
            f"{slug}_security_audit.md": f"{slug}_security_audit.md",
            "pdf": f"{slug}_security_audit.pdf",
            f"{slug}_security_audit.pdf": f"{slug}_security_audit.pdf",
        }
        target_name = file_map.get(file_type.strip().lower())
        if not target_name:
            return {"ok": False, "error": f"Unsupported deliverable type: {file_type}"}

        target_path = (camp_dir / target_name).resolve()
        if not target_path.is_relative_to(camp_dir) or not target_path.exists():
            return {"ok": False, "error": f"Deliverable not found: {target_name}"}

        if target_name.endswith(".pdf"):
            return {
                "ok": True,
                "domain": clean_dom,
                "filename": target_name,
                "is_binary": True,
                "path": str(target_path),
                "size_bytes": target_path.stat().st_size,
            }

        content = target_path.read_text(encoding="utf-8", errors="replace")
        return {
            "ok": True,
            "domain": clean_dom,
            "filename": target_name,
            "is_binary": False,
            "content": content,
            "size_bytes": len(content.encode("utf-8")),
        }

    def generate_dns_fixpack(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Generates a ready-to-apply DNS/SPF remediation fixpack for a validated public domain."""
        from orbit_security.remediation import DnsFixpackOptimizer

        payload = data if isinstance(data, dict) else {}
        clean_domain = self.normalize_domain(str(payload.get("domain") or ""))
        if not clean_domain or not self.is_valid_domain(clean_domain):
            return {"ok": False, "error": "Invalid or missing domain"}

        original_spf = str(payload.get("original_spf") or payload.get("spf_record") or "v=spf1 ~all")
        raw_ips = (
            payload.get("flattened_ips")
            if isinstance(payload.get("flattened_ips"), list)
            else payload.get("client_ips")
        )
        if isinstance(raw_ips, list):
            flattened_ips = [str(ip).strip() for ip in raw_ips if str(ip).strip()]
        else:
            flattened_ips = re.findall(r"\bip4:([^\s]+)", original_spf)

        try:
            original_lookups = int(payload.get("original_lookups") or 12)
        except (TypeError, ValueError):
            original_lookups = 12
        zone_id = str(payload.get("zone_id") or "example_zone_id")
        provider = str(payload.get("provider") or "cloudflare").strip() or "cloudflare"
        dmarc_record = str(payload.get("dmarc_record") or "").strip()

        fixpack = DnsFixpackOptimizer().generate_fixpack(
            domain=clean_domain,
            original_spf=original_spf,
            flattened_ips=flattened_ips,
            original_lookups=original_lookups,
            zone_id=zone_id,
        )
        res: Dict[str, Any] = {"ok": True, **fixpack.to_dict(), "provider": provider}
        if dmarc_record:
            res["dmarc_record"] = dmarc_record
        return res

    def handle_stripe_webhook(
        self, raw_body: bytes, sig_header: Optional[str] = None
    ) -> Tuple[int, Dict[str, Any]]:
        """Processes an incoming Stripe webhook payload using stored onboarding records."""
        from orbit_security.stripe_webhook import StripeWebhookHandler

        handler = StripeWebhookHandler(onboarding_service=self)
        res = handler.handle_webhook(raw_body, sig_header=sig_header)
        status_code = 400 if res.get("status") == "ERROR" else 200
        return status_code, res
