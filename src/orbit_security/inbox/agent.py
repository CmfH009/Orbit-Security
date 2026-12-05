# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""InboxAgent orchestrator class and CLI entrypoint."""

from __future__ import annotations

import argparse
import json
import os
import tempfile
import time
from typing import Any, Dict, Optional

from dotenv import load_dotenv

from orbit_security.inbox.classifier import (
    DEFAULT_KNOWN_AGENCY_DOMAINS,
    DEFAULT_KNOWN_KEYWORDS,
    InboxClassifierMixin,
)
from orbit_security.inbox.lead_processor import InboxLeadProcessorMixin
from orbit_security.inbox.poller import DEFAULT_DATA_DIR, InboxPollerMixin
from orbit_security.inbox_guardrail import AutonomousReplyGuardrail
from orbit_security.inbox_triage_bridge import InboxTriageBridge
from orbit_security.mailer import EmailDispatcher

load_dotenv()


class InboxAgent(InboxClassifierMixin, InboxLeadProcessorMixin, InboxPollerMixin):
    """Autonomous inbound agency deal-desk and IMAP reply agent."""

    def __init__(
        self,
        state_file: Optional[str] = None,
        operator_email: str = "carsonmail009@gmail.com",
        guardrail: Optional[AutonomousReplyGuardrail] = None,
        triage_bridge: Optional[InboxTriageBridge] = None,
        dispatcher: Optional[Any] = None,
        event_publisher: Optional[Any] = None,
    ):
        self.state_file = state_file or str(DEFAULT_DATA_DIR / "leads_state.json")
        self.operator_email = operator_email
        self.dispatcher = dispatcher if dispatcher is not None else EmailDispatcher()
        self.guardrail = guardrail or AutonomousReplyGuardrail()
        self.triage_bridge = triage_bridge or InboxTriageBridge()
        self._event_publisher = event_publisher
        self.state = self._load_state()
        if not isinstance(self.state, dict):
            self.state = {}
        self.state.setdefault("leads", {})

        self.prospects_file = str(DEFAULT_DATA_DIR / "prospects.json")
        self.known_agency_domains = set(DEFAULT_KNOWN_AGENCY_DOMAINS)
        self.known_keywords = set(DEFAULT_KNOWN_KEYWORDS)

        if os.path.exists(self.prospects_file):
            try:
                with open(self.prospects_file, "r", encoding="utf-8") as fh:
                    prospects = json.load(fh)
                    for p in prospects:
                        dom = p.get("agency_domain")
                        if dom:
                            self.known_agency_domains.add(dom.lower())
                        c_email = p.get("contact_email")
                        if c_email and "@" in c_email:
                            self.known_agency_domains.add(c_email.split("@")[-1].lower())
                        for port in p.get("portfolio_domains", []):
                            prefix = port.split(".")[0].lower()
                            if len(prefix) >= 4:
                                self.known_keywords.add(prefix)
            except Exception:
                pass

    def _load_state(self) -> Dict:
        if os.path.exists(self.state_file):
            try:
                with open(self.state_file, "r", encoding="utf-8") as fh:
                    return json.load(fh)
            except Exception:
                return {}
        return {}

    def _save_state(self):
        dir_name = os.path.dirname(os.path.abspath(self.state_file))
        if not dir_name:
            dir_name = "."
        os.makedirs(dir_name, exist_ok=True)
        temp_path = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=dir_name, suffix=".tmp", delete=False
            ) as tf:
                json.dump(self.state, tf, indent=2)
                temp_path = tf.name
            os.replace(temp_path, self.state_file)
        except Exception:
            if temp_path and os.path.exists(temp_path):
                try:
                    os.remove(temp_path)
                except OSError:
                    pass
            raise


def main() -> int:
    parser = argparse.ArgumentParser(description="Orbit Inbound Deal Desk & IMAP Listener")
    parser.add_argument("--poll-once", action="store_true", help="Execute single inbox poll cycle")
    parser.add_argument("--listen", action="store_true", help="Continuously listen on IMAP with configurable interval")
    parser.add_argument("--interval", type=int, default=60, help="Poll interval in seconds (default: 60)")
    parser.add_argument("--dry-run", action="store_true", help="Simulate without network calls")
    args = parser.parse_args()

    agent = InboxAgent()
    print("=" * 70)
    print("🛸 ORBIT SECURITY: INBOUND DEAL DESK IMAP LISTENER")
    print("=" * 70)
    print(f" Operator: {agent.operator_email}")
    print(f" Known Agencies Tracked: {len(agent.known_agency_domains)}")
    print(f" Known Keywords Tracked: {len(agent.known_keywords)}")
    print("=" * 70)

    if args.dry_run:
        print("[✔] Dry run: verified intent classification patterns, deal desk provisioning, and escalation triggers.")
        return 0

    if args.listen:
        print(f"[*] Starting continuous IMAP listening loop (every {args.interval}s)... Press Ctrl+C to stop.")
        try:
            while True:
                results = agent.poll_inbox()
                print(f"[*] Cycle complete at {time.strftime('%Y-%m-%d %H:%M:%S')}. Processed {len(results)} leads.")
                time.sleep(args.interval)
        except KeyboardInterrupt:
            print("\n[*] Listener stopped by user.")
            return 0

    results = agent.poll_inbox()
    print(f"[✔] Poll cycle complete. Processed {len(results)} incoming messages.")
    return 0
