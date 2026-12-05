# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Inbound lead triage, guardrail evaluation, deal-desk staging, and response drafting."""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from orbit_security.inbox.classifier import LeadIntent
from orbit_security.inbox_guardrail import GuardrailStatus, PromptInjectionSanitizer
from orbit_security.inbox_triage_bridge import TriageAction


def _publish_inbox_event(event_type: str, payload: Dict[str, Any], *, topic: str = "leads", log_errors: bool = True) -> None:
    try:
        from orbit_security.blackboard import publish_event

        publish_event(
            event_type=event_type,
            payload=payload,
            source="inbox_agent",
            topic=topic,
        )
    except Exception as exc:
        if log_errors:
            print(f"[!] Blackboard publish failed for {event_type}: {exc}")


class InboxLeadProcessorMixin:
    """Provides inbound lead orchestration, guardrail enforcement, and reply drafting."""

    def process_inbound_lead(
        self,
        lead_data_or_sender: Any,
        subject: Optional[str] = None,
        message_body: str = "",
        agency_name: Optional[str] = None,
        tier: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Processes an incoming lead through sanitization, deal-desk staging, triage, and guardrails."""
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

        _publish_inbox_event(
            "INBOUND_LEAD_DETECTED",
            {
                "sender": sender_email,
                "subject": subject,
                "intent": intent.value if hasattr(intent, "value") else str(intent),
                "agency_name": agency_name,
                "domain": domain,
                "tier": tier,
                "timestamp": time.time(),
            },
        )

        deal_desk_result: Dict[str, Any] = {}
        try:
            from orbit_security.deal_desk import REPO_ROOT as _REPO_ROOT, RetainerDealDeskConcierge

            state_path = Path(self.state_file).resolve()
            is_temp_state = not str(state_path).lower().startswith(str(_REPO_ROOT.resolve()).lower())
            concierge = RetainerDealDeskConcierge(
                workspace_root=state_path.parent if is_temp_state else None,
                portals_dir=(state_path.parent / "portals") if is_temp_state else None,
            )
            desk_input = {
                "sender": sender_email,
                "subject": subject,
                "intent": intent.value if hasattr(intent, "value") else str(intent),
                "agency_name": agency_name,
                "tier": tier,
                "message_body": message_body,
            }
            deal_desk_result = concierge.process_inbound_lead(desk_input)
        except Exception as exc:
            print(f"[!] RetainerDealDeskConcierge invocation failed: {exc}")

        portal_info = deal_desk_result.get("portal", {})
        portal_path = deal_desk_result.get("portal_path") or portal_info.get("portal_path", "")
        checkout_url = deal_desk_result.get("checkout_url") or portal_info.get("checkout_url", "")

        if intent in (LeadIntent.UNCLEAR, LeadIntent.INQUIRY_PRICING, LeadIntent.INQUIRY_TECHNICAL, LeadIntent.REQUEST_HUMAN):
            try:
                decision = self.triage_bridge.triage_inbound_message(
                    sender_email, subject, message_body
                )
                rec_action = (
                    decision.recommended_action.value
                    if hasattr(decision.recommended_action, "value")
                    else str(decision.recommended_action)
                )
                _publish_inbox_event(
                    "INBOUND_LEAD_TRIAGED",
                    {
                        "sender": sender_email,
                        "subject": subject,
                        "intent": decision.intent,
                        "confidence": decision.confidence,
                        "recommended_action": rec_action,
                        "suggested_tier": decision.suggested_tier,
                        "provider": getattr(decision, "provider_resolved", "GEMINI_CLI"),
                        "timestamp": time.time(),
                    },
                )

                draft_reply_body = decision.draft_reply_body
                decision_data = (
                    decision.model_dump()
                    if hasattr(decision, "model_dump")
                    else (decision.dict() if hasattr(decision, "dict") else decision)
                )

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

                        _publish_inbox_event(
                            "AUTONOMOUS_REPLY_SENT",
                            {
                                "recipient": sender_email,
                                "subject": draft_sub,
                                "intent": decision.intent,
                                "suggested_tier": decision.suggested_tier,
                                "provider": getattr(decision, "provider_resolved", "GEMINI_CLI"),
                                "timestamp": time.time(),
                            },
                        )
                        self._save_state()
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

                    lead_state = self.state["leads"].setdefault(sender_email, {})
                    lead_state["status"] = "HELD_FOR_REVIEW"
                    lead_state["violation_code"] = eval_res.violation_code
                    lead_state["violation_layer"] = eval_res.violation_layer
                    lead_state["reason"] = eval_res.reason
                    _publish_inbox_event(
                        "AUTONOMOUS_REPLY_BLOCKED",
                        {
                            "recipient": sender_email,
                            "violation_layer": eval_res.violation_layer,
                            "violation_code": eval_res.violation_code,
                            "reason": eval_res.reason,
                            "action_taken": "HELD_FOR_REVIEW",
                            "timestamp": time.time(),
                        },
                    )
                    self._save_state()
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

                lead_state = self.state["leads"].setdefault(sender_email, {})
                lead_state["status"] = rec_action
                self._save_state()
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
            except Exception as exc:
                print(f"[!] Unexpected error in triage/guardrail/dispatch: {exc}")
                lead_state = self.state["leads"].setdefault(sender_email, {})
                lead_state["status"] = "HELD_FOR_REVIEW"
                lead_state["reason"] = f"INTERNAL_ERROR: {exc}"
                lead_state["error"] = str(exc)
                _publish_inbox_event(
                    "AUTONOMOUS_REPLY_BLOCKED",
                    {
                        "recipient": sender_email,
                        "violation_layer": "LAYER_INTERNAL_ERROR",
                        "violation_code": "INTERNAL_ERROR",
                        "reason": f"INTERNAL_ERROR: {exc}",
                        "action_taken": "HELD_FOR_REVIEW",
                        "timestamp": time.time(),
                    },
                    log_errors=False,
                )
                self._save_state()
                return {
                    "ok": False,
                    "status": "HELD_FOR_REVIEW",
                    "error": str(exc),
                    "reason": f"INTERNAL_ERROR: {exc}",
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

        resolved_status = (
            "ESCALATE_TO_CARSON"
            if intent == LeadIntent.READY_TO_BUY
            else (intent.value if hasattr(intent, "value") else str(intent))
        )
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
            "deal_desk_result": deal_desk_result,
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
            return "", False

        if intent == LeadIntent.REQUEST_HUMAN:
            needs_escalation = True
            reply_text = (
                "Hi there,\n\n"
                "Carson here. I received your note directly. I want to make sure you have direct, personal access to me rather than automated back-and-forths.\n\n"
                "I am reviewing your message right now and will follow up with you personally shortly. If you'd like to jump on a quick 10-minute call or Zoom, let me know your best time and number or reply directly here.\n\n"
                "Looking forward to speaking with you,\n"
                "Carson\n"
                "Founder & Software Engineer, Orbit Security\n"
                f"Direct: {self.operator_email}\n"
                "https://cmfh009.github.io/Orbit-Security/"
            )
            escalation_subject = f"🚨 [URGENT HUMAN ESCALATION] Agency Lead Requested Human / Carson: {sender_email}"
            escalation_body = (
                "Carson,\n\n"
                "URGENT ACTION REQUIRED: A prospective agency lead has explicitly requested to speak with you or a real human!\n\n"
                f"Lead Email: {sender_email}\n"
                f"Subject Thread: {subject}\n\n"
                "--- Message Body ---\n"
                f"{message_body}\n"
                "--------------------\n\n"
                "ACTION REQUIRED:\n"
                f"Please reply or call {sender_email} directly. They are waiting for direct contact with the founder.\n\n"
                "- Orbit Security Autonomous Sentinel"
            )
            try:
                self.dispatcher.send_email(
                    recipient_email=self.operator_email,
                    subject=escalation_subject,
                    body_text=escalation_body,
                )
            except Exception as exc:
                print(f"[!] Failed to dispatch urgent human escalation email to operator: {exc}")

        elif intent == LeadIntent.READY_TO_BUY:
            needs_escalation = True
            reply_text = (
                "Hi there,\n\n"
                "Thank you for the update! Carson is preparing your agency workspace and onboarding details right now.\n"
                "He will follow up directly shortly with your secure onboarding link so we can get all your client domains configured.\n\n"
                "Best regards,\n"
                "Carson | Founder, Orbit Security\n"
                "https://cmfh009.github.io/Orbit-Security/\n"
                "Operated under Project ORBIT"
            )
            stripe_link = os.getenv("STRIPE_PAYMENT_LINK", "https://buy.stripe.com/4gM14m1Fq2QXetya4Qcs800")
            escalation_subject = f"🔥 [ACTION REQUIRED] Lead Ready for Stripe Payment Link: {sender_email}"
            escalation_body = (
                "Carson,\n\n"
                "A prospective agency lead is ready to move forward and requested payment/onboarding details!\n\n"
                f"Lead Email: {sender_email}\n"
                f"Subject Thread: {subject}\n\n"
                "--- Lead's Message ---\n"
                f"{message_body}\n"
                "----------------------\n\n"
                "ACTION NEEDED:\n"
                f"Reply to {sender_email} with your live Stripe Payment Link:\n"
                f"👉 {stripe_link}\n\n"
                "Suggested 1-click reply:\n"
                "\"Hi there, here is your direct link to activate Orbit Security for your client roster:\n"
                f"{stripe_link}\n\n"
                "Once completed, your dashboard and monthly co-branded audits will be active immediately. Looking forward to working together! - Carson\"\n\n"
                "- Orbit Security Autonomous Inbox Agent"
            )
            try:
                self.dispatcher.send_email(
                    recipient_email=self.operator_email,
                    subject=escalation_subject,
                    body_text=escalation_body,
                )
            except Exception as exc:
                print(f"[!] Failed to dispatch escalation email to operator: {exc}")

        elif intent == LeadIntent.INQUIRY_PRICING:
            reply_text = (
                "Hi there,\n\n"
                "Thank you for reaching out! Here is how Orbit Security pricing works for partner web agencies:\n\n"
                "• Starter Agency ($29/month): Up to 15 client domains\n"
                "• Growth Agency ($59/month): Up to 40 client domains (Most popular)\n"
                "• Pro Agency ($99/month): Up to 100 client domains\n\n"
                "All tiers include:\n"
                "- Automated daily perimeter & subdomain takeover monitoring\n"
                "- White-labeled, co-branded executive PDF audits generated on the 1st of every month to send directly to your retainer clients\n"
                "- Instant Slack/Email alerts if a client domain suffers DNS/DMARC decay\n\n"
                "How many client domains does your agency currently maintain? Let us know and Carson can activate your workspace immediately.\n\n"
                "Best regards,\n"
                "Carson | Founder, Orbit Security\n"
                "https://cmfh009.github.io/Orbit-Security/\n"
                "Operated under Project ORBIT"
            )

        elif intent == LeadIntent.INQUIRY_TECHNICAL:
            reply_text = (
                "Hi there,\n\n"
                "Thanks for your question! To clarify how Orbit Security works:\n\n"
                "1. Non-Intrusive & Zero-Impact: Our scans are strictly passive and RFC-compliant. We inspect public DNS records, Certificate Transparency logs, SSL certificates, and standard HTTP headers. There is zero load on your client web servers.\n"
                "2. White-Label Reports: Every monthly PDF is fully co-branded with your agency's logo, primary color, and tagline. Your clients see it as a direct deliverable from your team justifying their monthly maintenance retainer.\n"
                "3. Zero Setup Friction: You simply upload your list of client domains, and our sentinel automates the rest.\n\n"
                "Would you like us to run a sample co-branded scan across 3-5 of your client domains so you can see the reports firsthand?\n\n"
                "Best regards,\n"
                "Carson | Founder, Orbit Security\n"
                "https://cmfh009.github.io/Orbit-Security/\n"
                "Operated under Project ORBIT"
            )

        elif intent == LeadIntent.NOT_INTERESTED:
            reply_text = (
                "Hi there,\n\n"
                "Understood completely—thank you for letting us know. We have noted your preference and will not follow up further.\n\n"
                "Best regards,\n"
                "Carson | Founder, Orbit Security"
            )

        else:
            is_auto_reply = any(
                w in lower
                for w in ["out of office", "autoreply", "auto-reply", "delivery status", "mailer-daemon", "failure notice"]
            )
            if not is_auto_reply and len(message_body.strip()) > 10:
                needs_escalation = True
                escalation_subject = f"⚠️ [ACTION REQUIRED] Review Inbound Message from: {sender_email}"
                escalation_body = (
                    "Carson,\n\n"
                    "An inbound email arrived that could not be automatically resolved with standard responses.\n\n"
                    f"Lead Email: {sender_email}\n"
                    f"Subject: {subject}\n\n"
                    "--- Message Body ---\n"
                    f"{message_body}\n"
                    "--------------------\n\n"
                    f"Please review and reply directly to {sender_email} if appropriate.\n\n"
                    "- Orbit Security Inbox Sentinel"
                )
                try:
                    self.dispatcher.send_email(
                        recipient_email=self.operator_email,
                        subject=escalation_subject,
                        body_text=escalation_body,
                    )
                except Exception as exc:
                    print(f"[!] Failed to dispatch unclear escalation email to operator: {exc}")

            reply_text = (
                "Hi there,\n\n"
                "Thank you for getting back to me. I've received your note and am reviewing it personally.\n\n"
                "Best regards,\n"
                "Carson | Founder, Orbit Security\n"
                "https://cmfh009.github.io/Orbit-Security/"
            )

        return reply_text, needs_escalation
