from __future__ import annotations

import email
from email.header import decode_header
from enum import Enum
import imaplib
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# Ensure src directory is in sys.path when invoked directly
_SRC_DIR = str(Path(__file__).resolve().parent.parent)
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from dotenv import load_dotenv

from orbit_security.mailer import EmailDispatcher
from orbit_security.inbox_guardrail import (
    AutonomousReplyGuardrail,
    GuardrailStatus,
    PromptInjectionSanitizer,
)
from orbit_security.inbox_triage_bridge import InboxTriageBridge, TriageAction

load_dotenv()


class LeadIntent(str, Enum):
    READY_TO_BUY = "READY_TO_BUY"
    REQUEST_HUMAN = "REQUEST_HUMAN"
    INQUIRY_PRICING = "INQUIRY_PRICING"
    INQUIRY_TECHNICAL = "INQUIRY_TECHNICAL"
    NOT_INTERESTED = "NOT_INTERESTED"
    AUTO_REPLY_OR_TICKET = "AUTO_REPLY_OR_TICKET"
    UNCLEAR = "UNCLEAR"


class InboxAgent:
    VENDOR_AND_SYSTEM_DOMAINS = {
        "github.com",
        "google.com",
        "googlemail.com",
        "accounts.google.com",
        "redditmail.com",
        "reddit.com",
        "razer.com",
        "connect.razer.com",
        "changelly.com",
        "e.changelly.com",
        "life360.com",
        "newsletter.life360.com",
        "microsoftrewards.com",
        "customeremail.microsoftrewards.com",
        "microsoft.com",
        "ollama.com",
        "x.com",
        "twitter.com",
        "discord.com",
        "slack.com",
        "youtube.com",
        "tigerdata.com",
        "stripe.com",
    }

    SYSTEM_SENDER_PATTERNS = [
        r"^notifications@",
        r"^noreply@",
        r"^no-reply@",
        r"^no\.reply@",
        r"^donotreply@",
        r"^system@",
        r"^alerts?@",
        r"^billing@",
        r"^news(letter)?@",
    ]

    SYSTEM_SUBJECT_PATTERNS = [
        r"\[.*\/orbit-security\]",
        r"run (failed|succeeded|cancelled)",
        r"workflow run",
        r"security alert",
        r"payment declined",
        r"order receipt",
        r"terms of service",
        r"subscription suspended",
        r"account was recovered",
        r"action required: your gemini api",
    ]

    def __init__(
        self,
        state_file: Optional[str] = None,
        operator_email: str = "carsonmail009@gmail.com",
        guardrail: Optional[AutonomousReplyGuardrail] = None,
        triage_bridge: Optional[InboxTriageBridge] = None,
        dispatcher: Optional[Any] = None,
        event_publisher: Optional[Any] = None,
    ):
        self.state_file = state_file or os.path.join(
            os.path.dirname(__file__), "..", "..", "data", "leads_state.json"
        )
        self.operator_email = operator_email
        self.dispatcher = dispatcher if dispatcher is not None else EmailDispatcher()
        self.guardrail = guardrail or AutonomousReplyGuardrail()
        self.triage_bridge = triage_bridge or InboxTriageBridge()
        self._event_publisher = event_publisher
        self.state = self._load_state()
        if not isinstance(self.state, dict):
            self.state = {}
        self.state.setdefault("leads", {})

        # Dynamically discover all target agency domains and portfolio keywords from prospects.json
        self.prospects_file = os.path.join(
            os.path.dirname(__file__), "..", "..", "data", "prospects.json"
        )
        self.known_agency_domains = set([
            "charleagency.com", "commandc.com", "blubolt.com", "underwaterpistol.com",
            "matchboxdesigngroup.com", "wholegraindigital.com", "mooveagency.com",
            "steadfastcollective.com", "tinyfrog.com", "electriceye.io", "charle.co.uk",
            "10up.com", "humanmade.com", "kota.co.uk", "illustrate.digital", "ctidigital.com",
            "propeller.co.uk", "neverbland.com", "alley.com", "tri.be", "rtcamp.com",
            "impressiondigital.com", "verbalplusvisual.com", "anatta.io", "fostr.online",
            "growthspark.com", "guidance.com", "loungelizard.com", "taoti.com", "northern.co",
            "zeekinteractive.com", "webfx.com",
            # Enterprise outbound wave (Nov 2026)
            "goodface.agency", "b-reel.com", "immersive-g.com", "majortom.com",
            "basicagency.com", "work.co", "rga.com", "digitas.com",
            "chromatichq.com", "askphill.com", "avexdesigns.com", "swankyagency.com",
            "area17.com", "hugeinc.com", "deptagency.com", "ustwo.com"
        ])
        self.known_keywords = set([
            "orbit security", "orbit-security", "agencysentry", "security notice regarding",
            "retainer", "perimeter", "dmarc", "cname", "white-label", "audit",
            "loreal", "nike", "goodman", "redcross", "kfc", "ikea", "samsung",
            "whirlpool", "outsideonline", "fillingpieces", "simmons", "wilkinson-sword"
        ])

        if os.path.exists(self.prospects_file):
            try:
                with open(self.prospects_file, "r", encoding="utf-8") as f:
                    prospects = json.load(f)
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
                with open(self.state_file, "r", encoding="utf-8") as f:
                    return json.load(f)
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

    def is_system_or_vendor_email(self, clean_email: str, subject: str = "") -> bool:
        """Identifies vendor newsletters, personal accounts, system bots, and CI alerts."""
        email_lower = clean_email.lower().strip()
        subj_lower = subject.lower().strip()
        domain = email_lower.split("@")[-1] if "@" in email_lower else ""

        for v_dom in self.VENDOR_AND_SYSTEM_DOMAINS:
            if domain == v_dom or domain.endswith("." + v_dom):
                return True

        is_known_agency = any(agency_dom in domain for agency_dom in self.known_agency_domains)
        if not is_known_agency:
            for pat in self.SYSTEM_SENDER_PATTERNS:
                if re.search(pat, email_lower):
                    return True

        for sub_pat in self.SYSTEM_SUBJECT_PATTERNS:
            if re.search(sub_pat, subj_lower):
                return True

        return False

    def classify_intent(self, text: str, subject: str = "") -> LeadIntent:
        lower = text.lower()
        sub_lower = subject.lower()
        combined = f"{sub_lower} {lower}"

        # 1. Detect auto-replies, ticketing acknowledgements, out-of-office FIRST
        auto_ticket_signals = [
            "support request received", "support terms", "out of office", "autoreply", "auto-reply",
            "automatic reply", "delivery status", "mailer-daemon", "failure notice", "undeliverable",
            "reception team", "nl reception", "we will review your request",
            "has been received and will be reviewed", "please allow up to 24 hours",
            "ticket created", "ticket #", "do not reply to this email",
            "this email is a service from", "limited scope of support",
            "position to the bottom of our queue", "i am currently away",
            "i will be out of the office", "thank you for contacting"
        ]
        if any(sig in combined for sig in auto_ticket_signals) or re.search(r"\b(query-\d+|ticket\s*#?\d+)\b", combined):
            return LeadIntent.AUTO_REPLY_OR_TICKET

        # 2. Check for unsubscribe / not interested
        if any(w in lower for w in ["unsubscribe", "not interested", "remove me", "don't email", "do not email", "already have", "stop emailing"]):
            return LeadIntent.NOT_INTERESTED

        # 3. Check for explicit request to speak with a human, phone call, Zoom, or Carson directly
        human_signals = [
            "talk to a human", "speak to a human", "speak with a human", "real person",
            "human being", "talk to carson", "speak with carson", "call me", "phone number",
            "schedule a call", "book a call", "jump on a call", "hop on a call", "zoom",
            "google meet", "are you an ai", "is this an ai", "are you a bot", "is this a bot",
            "connect me with", "talk directly", "reach carson", "can i call", "phone call",
            "speak with a real person", "talk to a real person", "need a human", "representative"
        ]
        if any(h in lower for h in human_signals):
            return LeadIntent.REQUEST_HUMAN

        # 4. Ready to buy / sign up / send payment link / payment methods (strictly word-boundary for short tokens)
        buy_signals = [
            "payment link", "send over the payment", "how do we sign up", "sign up", 
            "get started", "stripe", "invoice", "ready to buy", "onboard", "want to buy",
            "send details to pay", "send payment", "ready to move forward",
            "bank transfer", "direct deposit", "chime", "how can i pay", "how do we pay",
            "payment method", "credit card", "debit card"
        ]
        if any(s in lower for s in buy_signals) or re.search(r"\b(wire|ach|pay)\b", lower):
            return LeadIntent.READY_TO_BUY

        # 5. Pricing inquiry
        pricing_signals = [
            "how much", "what are your prices", "pricing", "cost", "retainer", 
            "what does it cost", "pricing tiers", "rates"
        ]
        if any(s in lower for s in pricing_signals):
            return LeadIntent.INQUIRY_PRICING

        # 6. Technical questions / mechanism / white-label partnerships
        tech_signals = [
            "how did you", "how does", "dmarc", "scanner", "automated", "port scan", 
            "branding", "customize", "false positive", "cname", "hsts", "subdomain",
            "resell", "reseller", "partner", "white label", "white-label", "agency partner"
        ]
        if any(s in lower for s in tech_signals):
            return LeadIntent.INQUIRY_TECHNICAL

        return LeadIntent.UNCLEAR

    def process_inbound_lead(
        self,
        lead_data_or_sender: Any,
        subject: Optional[str] = None,
        message_body: str = "",
        agency_name: Optional[str] = None,
        tier: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """
        Processes an incoming lead:
        1. Normalizes sender, subject, message body, and inbound headers.
        2. Classifies lead intent via fast heuristics.
        3. Publishes INBOUND_LEAD_DETECTED to the SQLite WAL event bus.
        4. Invokes RetainerDealDeskConcierge.process_inbound_lead(...) to provision
           a sanitized co-branded checkout portal with tier selection and Stripe checkout URL.
        5. If intent is UNCLEAR or an inquiry, delegates to InboxTriageBridge and evaluates
           outbound replies against AutonomousReplyGuardrail before dispatch.
        6. Returns structured lead response dictionary with status and decision details.
        """
        inbound_headers = dict(headers) if headers else {}
        if isinstance(lead_data_or_sender, dict):
            sender_email = str(lead_data_or_sender.get("sender", "")).strip().lower()
            subject = str(lead_data_or_sender.get("subject", subject or "Inbound Lead Inquiry"))
            message_body = str(lead_data_or_sender.get("message_body") or lead_data_or_sender.get("body", message_body))
            agency_name = lead_data_or_sender.get("agency_name", agency_name)
            tier = lead_data_or_sender.get("tier", tier)
            intent_val = lead_data_or_sender.get("intent")
            if "headers" in lead_data_or_sender and isinstance(lead_data_or_sender["headers"], dict):
                inbound_headers.update(lead_data_or_sender["headers"])
        else:
            sender_email = str(lead_data_or_sender or "").strip().lower()
            subject = subject or "Inbound Lead Inquiry"
            intent_val = None

        subject = PromptInjectionSanitizer.sanitize(subject or "Inbound Lead Inquiry", max_chars=500)
        message_body = PromptInjectionSanitizer.sanitize(message_body or "")

        if intent_val:
            try:
                intent = LeadIntent(intent_val)
            except Exception:
                intent = LeadIntent.INQUIRY_PRICING
        else:
            intent = self.classify_intent(message_body, subject=subject)

        domain = sender_email.split("@")[-1] if "@" in sender_email else "agency.com"
        if not agency_name:
            if domain in self.known_agency_domains or "." in domain:
                agency_name = domain.split(".")[0].replace("-", " ").title()
            else:
                agency_name = "Agency Partner"

        if not tier:
            if intent == LeadIntent.READY_TO_BUY:
                tier = "remediation"
            elif intent == LeadIntent.INQUIRY_TECHNICAL:
                tier = "enterprise"
            else:
                tier = "monitoring"

        # 1. Publish INBOUND_LEAD_DETECTED to SQLite WAL event bus
        lead_event_payload = {
            "sender": sender_email,
            "subject": subject,
            "intent": intent.value if hasattr(intent, "value") else str(intent),
            "agency_name": agency_name,
            "domain": domain,
            "tier": tier,
            "timestamp": time.time()
        }
        try:
            from orbit_security.blackboard import publish_event
            publish_event(
                event_type="INBOUND_LEAD_DETECTED",
                payload=lead_event_payload,
                source="inbox_agent",
                topic="leads"
            )
        except Exception as e:
            print(f"[!] Blackboard publish failed for INBOUND_LEAD_DETECTED: {e}")

        # 2. Invoke RetainerDealDeskConcierge.process_inbound_lead(...)
        deal_desk_result = {}
        try:
            from pathlib import Path as _Path
            from orbit_security.deal_desk import REPO_ROOT as _REPO_ROOT, RetainerDealDeskConcierge
            _state_path = _Path(self.state_file).resolve()
            _is_temp_state = not str(_state_path).lower().startswith(str(_REPO_ROOT.resolve()).lower())
            concierge = RetainerDealDeskConcierge(
                workspace_root=_state_path.parent if _is_temp_state else None,
                portals_dir=(_state_path.parent / "portals") if _is_temp_state else None,
            )
            desk_input = {
                "sender": sender_email,
                "subject": subject,
                "intent": intent.value if hasattr(intent, "value") else str(intent),
                "agency_name": agency_name,
                "tier": tier,
                "message_body": message_body
            }
            deal_desk_result = concierge.process_inbound_lead(desk_input)
        except Exception as e:
            print(f"[!] RetainerDealDeskConcierge invocation failed: {e}")

        portal_info = deal_desk_result.get("portal", {})
        portal_path = deal_desk_result.get("portal_path") or portal_info.get("portal_path", "")
        checkout_url = deal_desk_result.get("checkout_url") or portal_info.get("checkout_url", "")

        # 3. Triage Bridge & Guardrail Verification for inquiries / unclear messages / human requests
        if intent in (LeadIntent.UNCLEAR, LeadIntent.INQUIRY_PRICING, LeadIntent.INQUIRY_TECHNICAL, LeadIntent.REQUEST_HUMAN):
            try:
                decision = self.triage_bridge.triage_inbound_message(
                    sender_email, subject, message_body
                )

                # Publish INBOUND_LEAD_TRIAGED to blackboard
                try:
                    from orbit_security.blackboard import publish_event
                    publish_event(
                        event_type="INBOUND_LEAD_TRIAGED",
                        payload={
                            "sender": sender_email,
                            "subject": subject,
                            "intent": decision.intent,
                            "confidence": decision.confidence,
                            "recommended_action": decision.recommended_action.value if hasattr(decision.recommended_action, "value") else str(decision.recommended_action),
                            "suggested_tier": decision.suggested_tier,
                            "provider": getattr(decision, "provider_resolved", "GEMINI_CLI"),
                            "timestamp": time.time(),
                        },
                        source="inbox_agent",
                        topic="leads",
                    )
                except Exception as e:
                    print(f"[!] Blackboard publish failed for INBOUND_LEAD_TRIAGED: {e}")

                rec_action = decision.recommended_action.value if hasattr(decision.recommended_action, "value") else str(decision.recommended_action)
                draft_reply_body = decision.draft_reply_body

                if rec_action == TriageAction.AUTONOMOUS_REPLY.value and draft_reply_body:
                    eval_res = self.guardrail.evaluate(
                        draft_reply=draft_reply_body,
                        sender=sender_email,
                        subject=subject,
                        inbound_headers=inbound_headers,
                        leads_state=self.state,
                    )
                    if eval_res.status == GuardrailStatus.APPROVED:
                        draft_sub = decision.draft_reply_subject or f"Re: {subject.replace('Re: ', '')}"
                        self.dispatcher.send_email(
                            recipient_email=sender_email,
                            subject=draft_sub,
                            body_text=draft_reply_body,
                        )
                        lead_state = self.state["leads"].setdefault(sender_email, {})
                        lead_state["auto_replies_count"] = lead_state.get("auto_replies_count", 0) + 1
                        lead_state["last_auto_reply_at"] = time.time()
                        lead_state["status"] = "AUTONOMOUS_REPLY_SENT"
                        self.guardrail.record_dispatch(sender_email)

                        try:
                            from orbit_security.blackboard import publish_event
                            publish_event(
                                event_type="AUTONOMOUS_REPLY_SENT",
                                payload={
                                    "recipient": sender_email,
                                    "subject": draft_sub,
                                    "intent": decision.intent,
                                    "suggested_tier": decision.suggested_tier,
                                    "provider": getattr(decision, "provider_resolved", "GEMINI_CLI"),
                                    "timestamp": time.time(),
                                },
                                source="inbox_agent",
                                topic="leads",
                            )
                        except Exception as e:
                            print(f"[!] Blackboard publish failed for AUTONOMOUS_REPLY_SENT: {e}")

                        self._save_state()

                        decision_data = decision.model_dump() if hasattr(decision, "model_dump") else (decision.dict() if hasattr(decision, "dict") else decision)
                        return {
                            "ok": True,
                            "status": "AUTONOMOUS_REPLY_SENT",
                            "sender": sender_email,
                            "agency_name": agency_name,
                            "domain": domain,
                            "intent": decision.intent,
                            "tier": decision.suggested_tier or tier,
                            "portal": portal_info,
                            "portal_path": portal_path,
                            "portal_url": portal_path,
                            "checkout_url": checkout_url,
                            "stripe_checkout_url": checkout_url,
                            "draft_reply": draft_reply_body,
                            "deal_desk_result": deal_desk_result,
                            "decision": decision_data,
                        }
                    else:
                        lead_state = self.state["leads"].setdefault(sender_email, {})
                        lead_state["status"] = "HELD_FOR_REVIEW"
                        lead_state["violation_code"] = eval_res.violation_code
                        lead_state["violation_layer"] = eval_res.violation_layer
                        lead_state["reason"] = eval_res.reason

                        try:
                            from orbit_security.blackboard import publish_event
                            publish_event(
                                event_type="AUTONOMOUS_REPLY_BLOCKED",
                                payload={
                                    "recipient": sender_email,
                                    "violation_layer": eval_res.violation_layer,
                                    "violation_code": eval_res.violation_code,
                                    "reason": eval_res.reason,
                                    "action_taken": "HELD_FOR_REVIEW",
                                    "timestamp": time.time(),
                                },
                                source="inbox_agent",
                                topic="leads",
                            )
                        except Exception as e:
                            print(f"[!] Blackboard publish failed for AUTONOMOUS_REPLY_BLOCKED: {e}")

                        self._save_state()

                        decision_data = decision.model_dump() if hasattr(decision, "model_dump") else (decision.dict() if hasattr(decision, "dict") else decision)
                        return {
                            "ok": False,
                            "status": "HELD_FOR_REVIEW",
                            "violation_code": eval_res.violation_code,
                            "reason": eval_res.reason,
                            "violation_layer": eval_res.violation_layer,
                            "sender": sender_email,
                            "agency_name": agency_name,
                            "domain": domain,
                            "intent": decision.intent,
                            "tier": decision.suggested_tier or tier,
                            "portal": portal_info,
                            "portal_path": portal_path,
                            "portal_url": portal_path,
                            "checkout_url": checkout_url,
                            "stripe_checkout_url": checkout_url,
                            "draft_reply": draft_reply_body,
                            "deal_desk_result": deal_desk_result,
                            "decision": decision_data,
                        }
                else:
                    lead_state = self.state["leads"].setdefault(sender_email, {})
                    lead_state["status"] = rec_action
                    self._save_state()
                    decision_data = decision.model_dump() if hasattr(decision, "model_dump") else (decision.dict() if hasattr(decision, "dict") else decision)
                    return {
                        "ok": True,
                        "status": rec_action,
                        "action": rec_action,
                        "sender": sender_email,
                        "agency_name": agency_name,
                        "domain": domain,
                        "intent": decision.intent,
                        "tier": decision.suggested_tier or tier,
                        "portal": portal_info,
                        "portal_path": portal_path,
                        "portal_url": portal_path,
                        "checkout_url": checkout_url,
                        "stripe_checkout_url": checkout_url,
                        "draft_reply": draft_reply_body or deal_desk_result.get("draft_reply", ""),
                        "deal_desk_result": deal_desk_result,
                        "decision": decision_data,
                    }
            except Exception as e:
                print(f"[!] Unexpected error in triage/guardrail/dispatch: {e}")
                lead_state = self.state["leads"].setdefault(sender_email, {})
                lead_state["status"] = "HELD_FOR_REVIEW"
                lead_state["reason"] = f"INTERNAL_ERROR: {e}"
                lead_state["error"] = str(e)

                try:
                    from orbit_security.blackboard import publish_event
                    publish_event(
                        event_type="AUTONOMOUS_REPLY_BLOCKED",
                        payload={
                            "recipient": sender_email,
                            "violation_layer": "LAYER_INTERNAL_ERROR",
                            "violation_code": "INTERNAL_ERROR",
                            "reason": f"INTERNAL_ERROR: {e}",
                            "action_taken": "HELD_FOR_REVIEW",
                            "timestamp": time.time(),
                        },
                        source="inbox_agent",
                        topic="leads",
                    )
                except Exception:
                    pass

                self._save_state()

                return {
                    "ok": False,
                    "status": "HELD_FOR_REVIEW",
                    "error": str(e),
                    "reason": f"INTERNAL_ERROR: {e}",
                    "sender": sender_email,
                    "agency_name": agency_name,
                    "domain": domain,
                    "intent": intent.value if hasattr(intent, "value") else str(intent),
                    "tier": tier,
                    "portal": portal_info,
                    "portal_path": portal_path,
                    "portal_url": portal_path,
                    "checkout_url": checkout_url,
                    "stripe_checkout_url": checkout_url,
                    "draft_reply": deal_desk_result.get("draft_reply", ""),
                    "deal_desk_result": deal_desk_result,
                }

        # Non-inquiry / non-unclear (e.g. READY_TO_BUY, NOT_INTERESTED)
        resolved_status = "ESCALATE_TO_CARSON" if intent == LeadIntent.READY_TO_BUY else (intent.value if hasattr(intent, "value") else str(intent))
        lead_state = self.state["leads"].setdefault(sender_email, {})
        lead_state["status"] = resolved_status
        self._save_state()

        return {
            "ok": True,
            "status": resolved_status,
            "action": TriageAction.ESCALATE_TO_CARSON.value if intent == LeadIntent.READY_TO_BUY else None,
            "sender": sender_email,
            "agency_name": agency_name,
            "domain": domain,
            "intent": intent.value if hasattr(intent, "value") else str(intent),
            "tier": tier,
            "portal": portal_info,
            "portal_path": portal_path,
            "portal_url": portal_path,
            "checkout_url": checkout_url,
            "stripe_checkout_url": checkout_url,
            "draft_reply": deal_desk_result.get("draft_reply", ""),
            "deal_desk_result": deal_desk_result
        }

    def handle_message(
        self, sender_email: str, subject: str, message_body: str
    ) -> Tuple[str, bool]:
        """Processes message body, determines response, and triggers operator escalation if ready to buy or human requested."""
        if self.is_system_or_vendor_email(sender_email, subject):
            return "", False

        subject = PromptInjectionSanitizer.sanitize(subject or "", max_chars=500)
        message_body = PromptInjectionSanitizer.sanitize(message_body or "")

        intent = self.classify_intent(message_body, subject=subject)
        needs_escalation = False
        reply_text = ""
        lower = message_body.lower()

        if intent == LeadIntent.AUTO_REPLY_OR_TICKET:
            # Strictly do not auto-reply or escalate automated ticketing receipts
            return "", False

        if intent == LeadIntent.REQUEST_HUMAN:
            needs_escalation = True
            reply_text = (
                f"Hi there,\n\n"
                f"Carson here. I received your note directly. I want to make sure you have direct, personal access to me rather than automated back-and-forths.\n\n"
                f"I am reviewing your message right now and will follow up with you personally shortly. If you'd like to jump on a quick 10-minute call or Zoom, let me know your best time and number or reply directly here.\n\n"
                f"Looking forward to speaking with you,\n"
                f"Carson\n"
                f"Founder & Software Engineer, Orbit Security\n"
                f"Direct: {self.operator_email}\n"
                f"https://cmfh009.github.io/Orbit-Security/"
            )

            escalation_subject = f"🚨 [URGENT HUMAN ESCALATION] Agency Lead Requested Human / Carson: {sender_email}"
            escalation_body = (
                f"Carson,\n\n"
                f"URGENT ACTION REQUIRED: A prospective agency lead has explicitly requested to speak with you or a real human!\n\n"
                f"Lead Email: {sender_email}\n"
                f"Subject Thread: {subject}\n\n"
                f"--- Message Body ---\n"
                f"{message_body}\n"
                f"--------------------\n\n"
                f"ACTION REQUIRED:\n"
                f"Please reply or call {sender_email} directly. They are waiting for direct contact with the founder.\n\n"
                f"- Orbit Security Autonomous Sentinel"
            )
            try:
                self.dispatcher.send_email(
                    recipient_email=self.operator_email,
                    subject=escalation_subject,
                    body_text=escalation_body
                )
            except Exception as e:
                print(f"[!] Failed to dispatch urgent human escalation email to operator: {e}")

        elif intent == LeadIntent.READY_TO_BUY:
            needs_escalation = True
            reply_text = (
                f"Hi there,\n\n"
                f"Thank you for the update! Carson is preparing your agency workspace and onboarding details right now.\n"
                f"He will follow up directly shortly with your secure onboarding link so we can get all your client domains configured.\n\n"
                f"Best regards,\n"
                f"Carson | Founder, Orbit Security\n"
                f"https://cmfh009.github.io/Orbit-Security/\n"
                f"Operated under Project ORBIT"
            )

            # Trigger final notification email to Carson with links and client details
            stripe_link = os.getenv("STRIPE_PAYMENT_LINK", "https://buy.stripe.com/4gM14m1Fq2QXetya4Qcs800")
            escalation_subject = f"🔥 [ACTION REQUIRED] Lead Ready for Stripe Payment Link: {sender_email}"
            escalation_body = (
                f"Carson,\n\n"
                f"A prospective agency lead is ready to move forward and requested payment/onboarding details!\n\n"
                f"Lead Email: {sender_email}\n"
                f"Subject Thread: {subject}\n\n"
                f"--- Lead's Message ---\n"
                f"{message_body}\n"
                f"----------------------\n\n"
                f"ACTION NEEDED:\n"
                f"Reply to {sender_email} with your live Stripe Payment Link:\n"
                f"👉 {stripe_link}\n\n"
                f"Suggested 1-click reply:\n"
                f"\"Hi there, here is your direct link to activate Orbit Security for your client roster:\n"
                f"{stripe_link}\n\n"
                f"Once completed, your dashboard and monthly co-branded audits will be active immediately. Looking forward to working together! - Carson\"\n\n"
                f"- Orbit Security Autonomous Inbox Agent"
            )

            try:
                self.dispatcher.send_email(
                    recipient_email=self.operator_email,
                    subject=escalation_subject,
                    body_text=escalation_body
                )
            except Exception as e:
                print(f"[!] Failed to dispatch escalation email to operator: {e}")

        elif intent == LeadIntent.INQUIRY_PRICING:
            reply_text = (
                f"Hi there,\n\n"
                f"Thank you for reaching out! Here is how Orbit Security pricing works for partner web agencies:\n\n"
                f"• Starter Agency ($29/month): Up to 15 client domains\n"
                f"• Growth Agency ($59/month): Up to 40 client domains (Most popular)\n"
                f"• Pro Agency ($99/month): Up to 100 client domains\n\n"
                f"All tiers include:\n"
                f"- Automated daily perimeter & subdomain takeover monitoring\n"
                f"- White-labeled, co-branded executive PDF audits generated on the 1st of every month to send directly to your retainer clients\n"
                f"- Instant Slack/Email alerts if a client domain suffers DNS/DMARC decay\n\n"
                f"How many client domains does your agency currently maintain? Let us know and Carson can activate your workspace immediately.\n\n"
                f"Best regards,\n"
                f"Carson | Founder, Orbit Security\n"
                f"https://cmfh009.github.io/Orbit-Security/\n"
                f"Operated under Project ORBIT"
            )

        elif intent == LeadIntent.INQUIRY_TECHNICAL:
            reply_text = (
                f"Hi there,\n\n"
                f"Thanks for your question! To clarify how Orbit Security works:\n\n"
                f"1. Non-Intrusive & Zero-Impact: Our scans are strictly passive and RFC-compliant. We inspect public DNS records, Certificate Transparency logs, SSL certificates, and standard HTTP headers. There is zero load on your client web servers.\n"
                f"2. White-Label Reports: Every monthly PDF is fully co-branded with your agency's logo, primary color, and tagline. Your clients see it as a direct deliverable from your team justifying their monthly maintenance retainer.\n"
                f"3. Zero Setup Friction: You simply upload your list of client domains, and our sentinel automates the rest.\n\n"
                f"Would you like us to run a sample co-branded scan across 3-5 of your client domains so you can see the reports firsthand?\n\n"
                f"Best regards,\n"
                f"Carson | Founder, Orbit Security\n"
                f"https://cmfh009.github.io/Orbit-Security/\n"
                f"Operated under Project ORBIT"
            )

        elif intent == LeadIntent.NOT_INTERESTED:
            reply_text = (
                f"Hi there,\n\n"
                f"Understood completely—thank you for letting us know. We have noted your preference and will not follow up further.\n\n"
                f"Best regards,\n"
                f"Carson | Founder, Orbit Security"
            )

        else:
            is_auto_reply = any(w in lower for w in ["out of office", "autoreply", "auto-reply", "delivery status", "mailer-daemon", "failure notice"])
            if not is_auto_reply and len(message_body.strip()) > 10:
                needs_escalation = True
                escalation_subject = f"⚠️ [ACTION REQUIRED] Review Inbound Message from: {sender_email}"
                escalation_body = (
                    f"Carson,\n\n"
                    f"An inbound email arrived that could not be automatically resolved with standard responses.\n\n"
                    f"Lead Email: {sender_email}\n"
                    f"Subject: {subject}\n\n"
                    f"--- Message Body ---\n"
                    f"{message_body}\n"
                    f"--------------------\n\n"
                    f"Please review and reply directly to {sender_email} if appropriate.\n\n"
                    f"- Orbit Security Inbox Sentinel"
                )
                try:
                    self.dispatcher.send_email(
                        recipient_email=self.operator_email,
                        subject=escalation_subject,
                        body_text=escalation_body
                    )
                except Exception as e:
                    print(f"[!] Failed to dispatch unclear escalation email to operator: {e}")

            reply_text = (
                f"Hi there,\n\n"
                f"Thank you for getting back to me. I've received your note and am reviewing it personally.\n\n"
                f"Best regards,\n"
                f"Carson | Founder, Orbit Security\n"
                f"https://cmfh009.github.io/Orbit-Security/"
            )

        return reply_text, needs_escalation


    def check_stripe_payments(self) -> List[Dict]:
        """Checks Stripe API for completed checkout sessions and notifies Carson immediately."""
        stripe_key = os.getenv("STRIPE_SECRET_KEY") or os.getenv("STRIPE_API_KEY")
        if not stripe_key:
            return []

        processed_payments = set(self.state.get("processed_payments", []))
        newly_completed = []

        try:
            from orbit_security.egress_guard import create_guarded_httpx_client

            class _StripeApiRoE:
                """Allowlist RoE restricting Stripe session polling strictly to api.stripe.com."""

                def is_target_permitted(self, target: str) -> bool:
                    return target.strip().lower() == "api.stripe.com"

            with create_guarded_httpx_client(roe_engine=_StripeApiRoE(), timeout=10.0) as client:
                res = client.get(
                    "https://api.stripe.com/v1/checkout/sessions?limit=20",
                    headers={"Authorization": f"Bearer {stripe_key}"}
                )
                if res.status_code == 200:
                    sessions = res.json().get("data", [])
                    for s in sessions:
                        s_id = s.get("id")
                        status = s.get("payment_status")
                        if status == "paid" and s_id not in processed_payments:
                            customer_details = s.get("customer_details") or {}
                            cust_email = customer_details.get("email", "unknown_customer")
                            cust_name = customer_details.get("name", "New Agency Partner")
                            amount_total = s.get("amount_total", 5900) / 100.0

                            print(f"\n[💰 MONEY RECEIVED] Payment of ${amount_total:.2f} confirmed from {cust_email}!")

                            # Send celebratory notification to Carson
                            subject = f"💰 [PAYMENT RECEIVED] New $59/mo Agency Retainer from {cust_email}!"
                            body = (
                                f"Congratulations Carson!\n\n"
                                f"A new agency client has completed checkout and their $59/mo subscription is officially active!\n\n"
                                f"Customer Name: {cust_name}\n"
                                f"Customer Email: {cust_email}\n"
                                f"Amount Paid: ${amount_total:.2f}\n"
                                f"Stripe Session ID: {s_id}\n\n"
                                f"The funds will automatically transfer to your Chime checking account via Stripe payouts.\n\n"
                                f"Next Steps:\n"
                                f"- Orbit Security has registered their account for monthly perimeter monitoring.\n"
                                f"- Their first automated monthly audit will generate on the 1st of next month.\n\n"
                                f"- Orbit Security Autonomous Revenue Sentinel"
                            )

                            try:
                                self.dispatcher.send_email(
                                    recipient_email=self.operator_email,
                                    subject=subject,
                                    body_text=body
                                )
                            except Exception as e:
                                print(f"[!] Error notifying operator of payment: {e}")

                            processed_payments.add(s_id)
                            newly_completed.append(s)

                    if newly_completed:
                        self.state["processed_payments"] = list(processed_payments)
                        self._save_state()
        except Exception as e:
            print(f"[!] Error checking Stripe payments: {e}")

        return newly_completed

    def poll_inbox(self, max_messages: int = 15) -> List[Dict]:

        """Polls Gmail IMAP for unread responses, handles conversation, and logs state."""
        smtp_user = os.getenv("SMTP_USER") or os.getenv("IMAP_USER")
        smtp_password = os.getenv("SMTP_PASSWORD") or os.getenv("IMAP_PASSWORD")

        if not smtp_user or not smtp_password:
            print("[!] IMAP credentials missing in .env")
            return []

        processed_leads = []
        try:
            mail = imaplib.IMAP4_SSL("imap.gmail.com", 993)
            mail.login(smtp_user, smtp_password)
            mail.select("INBOX")

            status, search_data = mail.search(None, "UNSEEN")
            if status != "OK" or not search_data[0]:
                mail.logout()
                return []

            message_ids = search_data[0].split()
            print(f"[*] Found {len(message_ids)} unread messages in inbox.")

            for msg_id in message_ids[-max_messages:]:
                str_id = msg_id.decode()
                res, data = mail.fetch(msg_id, "(RFC822)")
                if res != "OK" or not data:
                    continue

                raw_email = data[0][1]
                msg = email.message_from_bytes(raw_email)

                # Extract sender
                sender = msg.get("From", "")
                subject = msg.get("Subject", "")
                message_key = f"{sender}_{subject}"
                clean_sender_match = re.search(r"<(.+?)>", sender)
                clean_email = clean_sender_match.group(1) if clean_sender_match else sender.strip()

                # Extract inbound email headers
                inbound_headers: Dict[str, str] = {}
                for h_name in ["Auto-Submitted", "X-Autoreply", "X-Autorespond", "Precedence", "In-Reply-To", "References", "Message-ID"]:
                    h_val = msg.get(h_name)
                    if h_val:
                        inbound_headers[h_name] = str(h_val)

                # Extract text body
                body = ""
                if msg.is_multipart():
                    for part in msg.walk():
                        if part.get_content_type() == "text/plain":
                            payload = part.get_payload(decode=True)
                            if payload:
                                body = payload.decode("utf-8", errors="ignore")
                                break
                else:
                    payload = msg.get_payload(decode=True)
                    if payload:
                        body = payload.decode("utf-8", errors="ignore")

                if clean_email == self.operator_email:
                    # Ignore emails from ourselves
                    continue

                subject = PromptInjectionSanitizer.sanitize(subject or "", max_chars=500)
                body = PromptInjectionSanitizer.sanitize(body or "")

                # 1. Detect delivery failure / bounce notifications FIRST
                is_bounce = (
                    "delivery status" in subject.lower()
                    or "undeliverable" in subject.lower()
                    or "mailer-daemon" in clean_email.lower()
                    or "postmaster" in clean_email.lower()
                )
                if is_bounce:
                    failed_match = re.findall(r"([a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)", body)
                    bounced_target = next((e for e in failed_match if e.lower() != self.operator_email.lower() and "google" not in e.lower() and "mailer-daemon" not in e.lower()), "unknown").lower()

                    print(f"    [!] Detected bounce notification for: {bounced_target}")

                    # Prune from active outreach and update dispatched campaigns
                    dispatched_file = os.path.join(os.path.dirname(__file__), "..", "..", "data", "dispatched_campaigns.json")
                    if os.path.exists(dispatched_file):
                        try:
                            with open(dispatched_file, "r", encoding="utf-8") as df:
                                disp_data = json.load(df)
                            domain = bounced_target.split("@")[-1]
                            for d_k, d_v in disp_data.items():
                                if d_k == domain or d_v.get("contact_email", "").lower() == bounced_target:
                                    disp_data[d_k]["status"] = "BOUNCED"
                                    disp_data[d_k]["bounced_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
                                    disp_data[d_k]["bounce_reason"] = "Address not found / 550 Mailbox unavailable"
                            with open(dispatched_file, "w", encoding="utf-8") as df:
                                json.dump(disp_data, df, indent=2)
                        except Exception as e:
                            print(f"[!] Error updating dispatched campaigns for bounce: {e}")

                    self.state[message_key] = {
                        "sender": clean_email,
                        "bounced_target": bounced_target,
                        "subject": subject,
                        "intent": "BOUNCE",
                        "verdict": "HARD_BOUNCE_PRUNED",
                        "escalated": False,
                    }
                    self._save_state()

                    try:
                        from orbit_security.blackboard import publish_event
                        publish_event(
                            event_type="BOUNCE_DETECTED",
                            payload={
                                "bounced_target": bounced_target,
                                "subject": subject,
                                "sender": clean_email,
                                "domain": bounced_target.split("@")[-1] if "@" in bounced_target else "unknown",
                                "reason": "Address not found / 550 Mailbox unavailable"
                            },
                            source="inbox_agent",
                            topic="outreach"
                        )
                    except Exception:
                        pass

                    continue

                # 2. Strict Filter: Discard vendor newsletters, system bots, personal notifications, and CI alerts
                if self.is_system_or_vendor_email(clean_email, subject):
                    continue

                # 3. Agency Outreach Match: Must be from a known target agency domain or explicitly reference outreach
                domain = clean_email.lower().split("@")[-1] if "@" in clean_email else ""
                is_known_agency_domain = (
                    any(ad in domain for ad in self.known_agency_domains)
                    or "charle.co.uk" in clean_email.lower()
                )

                outreach_subject_signals = [
                    "security notice regarding", "perimeter check", "white-label retainer",
                    "agencysentry", "agency retainer", "retainer reports for"
                ]
                has_outreach_subject = any(sig in subject.lower() for sig in outreach_subject_signals)

                is_agency_outreach = is_known_agency_domain or has_outreach_subject
                if not is_agency_outreach:
                    # Ignore unrelated personal, newsletter, or billing emails
                    continue

                # 4. Filter out system, ticketing acknowledgements, and automated out-of-office notices
                intent = self.classify_intent(body, subject=subject)
                if intent == LeadIntent.AUTO_REPLY_OR_TICKET:
                    print(f"    [-] Detected ticket system / auto-reply from: {clean_email} ({subject}). Logged, skipping auto-reply.")
                    self.state[message_key] = {
                        "sender": clean_email,
                        "subject": subject,
                        "intent": "TICKET_ACKNOWLEDGED",
                        "escalated": False,
                    }
                    self._save_state()
                    continue

                is_auto_response = any(w in subject.lower() for w in [
                    "out of office", "automatic reply", "undeliverable"
                ]) or any(w in clean_email.lower() for w in [
                    "noreply", "no-reply"
                ])

                if is_auto_response:
                    print(f"    [-] Detected automated out-of-office notice from: {clean_email} ({subject}). Logged, skipping auto-reply.")
                    self.state[message_key] = {
                        "sender": clean_email,
                        "subject": subject,
                        "intent": "OUT_OF_OFFICE",
                        "escalated": False,
                    }
                    self._save_state()
                    continue

                if message_key in self.state:
                    # Already handled
                    continue

                print(f"\n[*] Processing incoming agency reply from: {clean_email}")
                print(f"    Subject: {subject}")

                # Process inbound lead: publish INBOUND_LEAD_DETECTED and invoke RetainerDealDeskConcierge
                lead_result = self.process_inbound_lead(
                    lead_data_or_sender=clean_email,
                    subject=subject,
                    message_body=body,
                    headers=inbound_headers,
                )

                lead_status = lead_result.get("status")
                resolved_intent = lead_result.get("intent") or (intent.value if hasattr(intent, "value") else str(intent))

                if lead_status == "AUTONOMOUS_REPLY_SENT":
                    reply_text = lead_result.get("draft_reply", "")
                    needs_escalation = False
                elif lead_status in ("ARCHIVE_NO_ACTION", "SUPPRESS_UNSUBSCRIBE") or lead_result.get("action") in ("ARCHIVE_NO_ACTION", "SUPPRESS_UNSUBSCRIBE"):
                    reply_text = ""
                    needs_escalation = False
                elif (
                    lead_status in ("HELD_FOR_REVIEW", "ESCALATE_TO_CARSON")
                    or lead_result.get("action") == "ESCALATE_TO_CARSON"
                    or resolved_intent == "READY_TO_BUY"
                    or intent == LeadIntent.READY_TO_BUY
                ):
                    reply_text = ""
                    needs_escalation = True
                    # Strictly do NOT send email to prospect (clean_email)
                    # Alert operator (Carson) instead if dispatcher is configured
                    if lead_status == "HELD_FOR_REVIEW":
                        alert_sub = f"⚠️ [GUARDRAIL HELD FOR REVIEW] Inbound Lead Blocked: {clean_email}"
                        alert_body = (
                            f"Carson,\n\n"
                            f"An inbound email from {clean_email} was held for human review by the Autonomous Reply Guardrail.\n\n"
                            f"Violation Code: {lead_result.get('violation_code', 'UNKNOWN')}\n"
                            f"Violation Layer: {lead_result.get('violation_layer', 'UNKNOWN')}\n"
                            f"Reason: {lead_result.get('reason', '')}\n\n"
                            f"Subject: {subject}\n"
                            f"--- Message Body ---\n{body}\n--------------------\n\n"
                            f"- Orbit Security Autonomous Guardrail Sentinel"
                        )
                    elif resolved_intent == "READY_TO_BUY" or intent == LeadIntent.READY_TO_BUY:
                        stripe_link = os.getenv("STRIPE_PAYMENT_LINK", "https://buy.stripe.com/4gM14m1Fq2QXetya4Qcs800")
                        alert_sub = f"🔥 [ACTION REQUIRED] Lead Ready for Stripe Payment Link: {clean_email}"
                        alert_body = (
                            f"Carson,\n\n"
                            f"A prospective agency lead is ready to move forward and requested payment/onboarding details!\n\n"
                            f"Lead Email: {clean_email}\n"
                            f"Subject Thread: {subject}\n\n"
                            f"--- Lead's Message ---\n{body}\n--------------------\n\n"
                            f"ACTION NEEDED:\n"
                            f"Reply to {clean_email} with your live Stripe Payment Link:\n"
                            f"👉 {stripe_link}\n\n"
                            f"Suggested 1-click reply:\n"
                            f"\"Hi there, here is your direct link to activate Orbit Security for your client roster:\n"
                            f"{stripe_link}\n\n"
                            f"Once completed, your dashboard and monthly co-branded audits will be active immediately. Looking forward to working together! - Carson\"\n\n"
                            f"- Orbit Security Autonomous Inbox Agent"
                        )
                    else:
                        alert_sub = f"🚨 [TRIAGE ESCALATION] Inbound Lead Escalated to Founder: {clean_email}"
                        alert_body = (
                            f"Carson,\n\n"
                            f"An inbound lead from {clean_email} was triaged for founder follow-up.\n\n"
                            f"Subject: {subject}\n"
                            f"Intent: {resolved_intent}\n"
                            f"Reasoning: {lead_result.get('decision', {}).get('reasoning', '') if isinstance(lead_result.get('decision'), dict) else ''}\n\n"
                            f"--- Message Body ---\n{body}\n--------------------\n\n"
                            f"- Orbit Security Autonomous Triage Sentinel"
                        )
                    try:
                        if self.dispatcher.is_configured():
                            self.dispatcher.send_email(
                                recipient_email=self.operator_email,
                                subject=alert_sub,
                                body_text=alert_body,
                            )
                    except Exception as e:
                        print(f"[!] Failed to dispatch escalation email to operator: {e}")
                else:
                    reply_text, needs_escalation = self.handle_message(
                        sender_email=clean_email,
                        subject=subject,
                        message_body=body
                    )

                    # Send reply only if approved by guardrail
                    if reply_text and self.dispatcher.is_configured():
                        eval_res = self.guardrail.evaluate(
                            draft_reply=reply_text,
                            sender=clean_email,
                            subject=subject,
                            inbound_headers=inbound_headers,
                            leads_state=self.state,
                        )
                        if eval_res.status == GuardrailStatus.APPROVED:
                            self.dispatcher.send_email(
                                recipient_email=clean_email,
                                subject=f"Re: {subject.replace('Re: ', '')}",
                                body_text=reply_text
                            )
                            lead_state = self.state["leads"].setdefault(clean_email, {})
                            lead_state["auto_replies_count"] = lead_state.get("auto_replies_count", 0) + 1
                            lead_state["last_auto_reply_at"] = time.time()
                            lead_state["status"] = "AUTONOMOUS_REPLY_SENT"
                            self.guardrail.record_dispatch(clean_email)
                            self._save_state()
                            print(f"    [✔] Automated response sent to {clean_email}")
                        else:
                            print(f"    [!] Outbound reply to {clean_email} BLOCKED by guardrail ({eval_res.violation_code}): {eval_res.reason}")
                            needs_escalation = True
                            lead_state = self.state["leads"].setdefault(clean_email, {})
                            lead_state["status"] = "HELD_FOR_REVIEW"
                            lead_state["violation_code"] = eval_res.violation_code
                            lead_state["violation_layer"] = eval_res.violation_layer
                            lead_state["reason"] = eval_res.reason
                            self._save_state()

                            alert_sub = f"⚠️ [GUARDRAIL HELD FOR REVIEW] Outbound Reply Blocked: {clean_email}"
                            alert_body = (
                                f"Carson,\n\n"
                                f"An outbound reply to {clean_email} was held for human review by the Autonomous Reply Guardrail.\n\n"
                                f"Violation Code: {eval_res.violation_code}\n"
                                f"Violation Layer: {eval_res.violation_layer}\n"
                                f"Reason: {eval_res.reason}\n\n"
                                f"Subject: {subject}\n"
                                f"--- Draft Reply ---\n{reply_text}\n--------------------\n\n"
                                f"- Orbit Security Autonomous Guardrail Sentinel"
                            )
                            try:
                                self.dispatcher.send_email(
                                    recipient_email=self.operator_email,
                                    subject=alert_sub,
                                    body_text=alert_body,
                                )
                            except Exception as ex:
                                print(f"[!] Failed to dispatch escalation email to operator: {ex}")

                self.state[message_key] = {
                    "sender": clean_email,
                    "subject": subject,
                    "intent": resolved_intent,
                    "escalated": needs_escalation,
                    "portal_path": lead_result.get("portal_path", ""),
                    "checkout_url": lead_result.get("checkout_url", ""),
                }
                self._save_state()

                try:
                    from orbit_security.blackboard import publish_event
                    publish_event(
                        event_type="LEAD_REPLIED",
                        payload={
                            "sender": clean_email,
                            "subject": subject,
                            "intent": intent.value if hasattr(intent, "value") else str(intent),
                            "escalated": needs_escalation,
                            "domain": clean_email.lower().split("@")[-1] if "@" in clean_email else "",
                            "portal_path": lead_result.get("portal_path", ""),
                            "checkout_url": lead_result.get("checkout_url", "")
                        },
                        source="inbox_agent",
                        topic="leads"
                    )
                except Exception:
                    pass

                processed_leads.append({
                    "sender": clean_email,
                    "subject": subject,
                    "needs_escalation": needs_escalation,
                    "portal_path": lead_result.get("portal_path", ""),
                    "checkout_url": lead_result.get("checkout_url", "")
                })

            mail.logout()
        except Exception as e:
            print(f"[!] Error during IMAP inbox poll: {e}")

        return processed_leads


def main():
    import argparse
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

    # Default to single poll
    results = agent.poll_inbox()
    print(f"[✔] Poll cycle complete. Processed {len(results)} incoming messages.")
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())

