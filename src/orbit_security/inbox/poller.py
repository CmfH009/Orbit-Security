# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Stripe checkout session polling and Gmail IMAP inbox listener."""

from __future__ import annotations

import email
import imaplib
import json
import os
import re
import time
from pathlib import Path
from typing import Dict, List

from orbit_security.inbox.classifier import LeadIntent
from orbit_security.inbox.lead_processor import _publish_inbox_event
from orbit_security.inbox_guardrail import GuardrailStatus, PromptInjectionSanitizer

DEFAULT_DATA_DIR = Path(__file__).resolve().parents[3] / "data"


class InboxPollerMixin:
    """Provides Stripe checkout session polling and IMAP inbox message handling."""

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
                    headers={"Authorization": f"Bearer {stripe_key}"},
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

                            subject = f"💰 [PAYMENT RECEIVED] New $59/mo Agency Retainer from {cust_email}!"
                            body = (
                                "Congratulations Carson!\n\n"
                                "A new agency client has completed checkout and their $59/mo subscription is officially active!\n\n"
                                f"Customer Name: {cust_name}\n"
                                f"Customer Email: {cust_email}\n"
                                f"Amount Paid: ${amount_total:.2f}\n"
                                f"Stripe Session ID: {s_id}\n\n"
                                "The funds will automatically transfer to your Chime checking account via Stripe payouts.\n\n"
                                "Next Steps:\n"
                                "- Orbit Security has registered their account for monthly perimeter monitoring.\n"
                                "- Their first automated monthly audit will generate on the 1st of next month.\n\n"
                                "- Orbit Security Autonomous Revenue Sentinel"
                            )

                            try:
                                self.dispatcher.send_email(
                                    recipient_email=self.operator_email,
                                    subject=subject,
                                    body_text=body,
                                )
                            except Exception as exc:
                                print(f"[!] Error notifying operator of payment: {exc}")

                            processed_payments.add(s_id)
                            newly_completed.append(s)

                    if newly_completed:
                        self.state["processed_payments"] = list(processed_payments)
                        self._save_state()
        except Exception as exc:
            print(f"[!] Error checking Stripe payments: {exc}")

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
            # Use readonly EXAMINE + BODY.PEEK[] so background polling never marks unread personal mail as \Seen
            mail.select("INBOX", readonly=True)

            status, search_data = mail.search(None, "UNSEEN")
            if status != "OK" or not search_data[0]:
                mail.logout()
                return []

            message_ids = search_data[0].split()
            print(f"[*] Found {len(message_ids)} unread messages in inbox.")

            for msg_id in message_ids[-max_messages:]:
                res, data = mail.fetch(msg_id, "(BODY.PEEK[])")
                if res != "OK" or not data:
                    continue

                raw_email = data[0][1]
                msg = email.message_from_bytes(raw_email)

                sender = msg.get("From", "")
                subject = msg.get("Subject", "")
                message_key = f"{sender}_{subject}"
                clean_sender_match = re.search(r"<(.+?)>", sender)
                clean_email = clean_sender_match.group(1) if clean_sender_match else sender.strip()

                inbound_headers: Dict[str, str] = {}
                for h_name in ["Auto-Submitted", "X-Autoreply", "X-Autorespond", "Precedence", "In-Reply-To", "References", "Message-ID"]:
                    h_val = msg.get(h_name)
                    if h_val:
                        inbound_headers[h_name] = str(h_val)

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
                    continue

                subject = PromptInjectionSanitizer.sanitize(subject or "", max_chars=500)
                body = PromptInjectionSanitizer.sanitize(body or "")

                is_bounce = (
                    "delivery status" in subject.lower()
                    or "undeliverable" in subject.lower()
                    or "mailer-daemon" in clean_email.lower()
                    or "postmaster" in clean_email.lower()
                )
                if is_bounce:
                    failed_match = re.findall(r"([a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)", body)
                    bounced_target = next(
                        (
                            e
                            for e in failed_match
                            if e.lower() != self.operator_email.lower()
                            and "google" not in e.lower()
                            and "mailer-daemon" not in e.lower()
                        ),
                        "unknown",
                    ).lower()

                    print(f"    [!] Detected bounce notification for: {bounced_target}")

                    dispatched_file = DEFAULT_DATA_DIR / "dispatched_campaigns.json"
                    if dispatched_file.exists():
                        try:
                            disp_data = json.loads(dispatched_file.read_text(encoding="utf-8"))
                            domain = bounced_target.split("@")[-1]
                            for d_k, d_v in disp_data.items():
                                if d_k == domain or d_v.get("contact_email", "").lower() == bounced_target:
                                    disp_data[d_k]["status"] = "BOUNCED"
                                    disp_data[d_k]["bounced_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
                                    disp_data[d_k]["bounce_reason"] = "Address not found / 550 Mailbox unavailable"
                            dispatched_file.write_text(json.dumps(disp_data, indent=2), encoding="utf-8")
                        except Exception as exc:
                            print(f"[!] Error updating dispatched campaigns for bounce: {exc}")

                    self.state[message_key] = {
                        "sender": clean_email,
                        "bounced_target": bounced_target,
                        "subject": subject,
                        "intent": "BOUNCE",
                        "verdict": "HARD_BOUNCE_PRUNED",
                        "escalated": False,
                    }
                    self._save_state()
                    _publish_inbox_event(
                        "BOUNCE_DETECTED",
                        {
                            "bounced_target": bounced_target,
                            "subject": subject,
                            "sender": clean_email,
                            "domain": bounced_target.split("@")[-1] if "@" in bounced_target else "unknown",
                            "reason": "Address not found / 550 Mailbox unavailable",
                        },
                        topic="outreach",
                        log_errors=False,
                    )
                    continue

                if self.is_system_or_vendor_email(clean_email, subject):
                    continue

                domain = clean_email.lower().split("@")[-1] if "@" in clean_email else ""
                is_known_agency_domain = (
                    any(ad in domain for ad in self.known_agency_domains)
                    or "charle.co.uk" in clean_email.lower()
                )
                outreach_subject_signals = [
                    "security notice regarding", "perimeter check", "white-label retainer",
                    "agencysentry", "agency retainer", "retainer reports for",
                ]
                has_outreach_subject = any(sig in subject.lower() for sig in outreach_subject_signals)
                if not (is_known_agency_domain or has_outreach_subject):
                    continue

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

                is_auto_response = any(
                    w in subject.lower() for w in ["out of office", "automatic reply", "undeliverable"]
                ) or any(w in clean_email.lower() for w in ["noreply", "no-reply"])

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
                    continue

                print(f"\n[*] Processing incoming agency reply from: {clean_email}")
                print(f"    Subject: {subject}")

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
                    if lead_status == "HELD_FOR_REVIEW":
                        alert_sub = f"⚠️ [GUARDRAIL HELD FOR REVIEW] Inbound Lead Blocked: {clean_email}"
                        alert_body = (
                            "Carson,\n\n"
                            f"An inbound email from {clean_email} was held for human review by the Autonomous Reply Guardrail.\n\n"
                            f"Violation Code: {lead_result.get('violation_code', 'UNKNOWN')}\n"
                            f"Violation Layer: {lead_result.get('violation_layer', 'UNKNOWN')}\n"
                            f"Reason: {lead_result.get('reason', '')}\n\n"
                            f"Subject: {subject}\n"
                            f"--- Message Body ---\n{body}\n--------------------\n\n"
                            "- Orbit Security Autonomous Guardrail Sentinel"
                        )
                    elif resolved_intent == "READY_TO_BUY" or intent == LeadIntent.READY_TO_BUY:
                        stripe_link = os.getenv("STRIPE_PAYMENT_LINK", "https://buy.stripe.com/4gM14m1Fq2QXetya4Qcs800")
                        alert_sub = f"🔥 [ACTION REQUIRED] Lead Ready for Stripe Payment Link: {clean_email}"
                        alert_body = (
                            "Carson,\n\n"
                            "A prospective agency lead is ready to move forward and requested payment/onboarding details!\n\n"
                            f"Lead Email: {clean_email}\n"
                            f"Subject Thread: {subject}\n\n"
                            f"--- Lead's Message ---\n{body}\n--------------------\n\n"
                            "ACTION NEEDED:\n"
                            f"Reply to {clean_email} with your live Stripe Payment Link:\n"
                            f"👉 {stripe_link}\n\n"
                            "Suggested 1-click reply:\n"
                            "\"Hi there, here is your direct link to activate Orbit Security for your client roster:\n"
                            f"{stripe_link}\n\n"
                            "Once completed, your dashboard and monthly co-branded audits will be active immediately. Looking forward to working together! - Carson\"\n\n"
                            "- Orbit Security Autonomous Inbox Agent"
                        )
                    else:
                        alert_sub = f"🚨 [TRIAGE ESCALATION] Inbound Lead Escalated to Founder: {clean_email}"
                        alert_body = (
                            "Carson,\n\n"
                            f"An inbound lead from {clean_email} was triaged for founder follow-up.\n\n"
                            f"Subject: {subject}\n"
                            f"Intent: {resolved_intent}\n"
                            f"Reasoning: {lead_result.get('decision', {}).get('reasoning', '') if isinstance(lead_result.get('decision'), dict) else ''}\n\n"
                            f"--- Message Body ---\n{body}\n--------------------\n\n"
                            "- Orbit Security Autonomous Triage Sentinel"
                        )
                    try:
                        if self.dispatcher.is_configured():
                            self.dispatcher.send_email(
                                recipient_email=self.operator_email,
                                subject=alert_sub,
                                body_text=alert_body,
                            )
                    except Exception as exc:
                        print(f"[!] Failed to dispatch escalation email to operator: {exc}")
                else:
                    reply_text, needs_escalation = self.handle_message(
                        sender_email=clean_email,
                        subject=subject,
                        message_body=body,
                    )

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
                                body_text=reply_text,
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
                                "Carson,\n\n"
                                f"An outbound reply to {clean_email} was held for human review by the Autonomous Reply Guardrail.\n\n"
                                f"Violation Code: {eval_res.violation_code}\n"
                                f"Violation Layer: {eval_res.violation_layer}\n"
                                f"Reason: {eval_res.reason}\n\n"
                                f"Subject: {subject}\n"
                                f"--- Draft Reply ---\n{reply_text}\n--------------------\n\n"
                                "- Orbit Security Autonomous Guardrail Sentinel"
                            )
                            try:
                                self.dispatcher.send_email(
                                    recipient_email=self.operator_email,
                                    subject=alert_sub,
                                    body_text=alert_body,
                                )
                            except Exception as exc:
                                print(f"[!] Failed to dispatch escalation email to operator: {exc}")

                self.state[message_key] = {
                    "sender": clean_email,
                    "subject": subject,
                    "intent": resolved_intent,
                    "escalated": needs_escalation,
                    "portal_path": lead_result.get("portal_path", ""),
                    "checkout_url": lead_result.get("checkout_url", ""),
                }
                self._save_state()

                _publish_inbox_event(
                    "LEAD_REPLIED",
                    {
                        "sender": clean_email,
                        "subject": subject,
                        "intent": intent.value if hasattr(intent, "value") else str(intent),
                        "escalated": needs_escalation,
                        "domain": clean_email.lower().split("@")[-1] if "@" in clean_email else "",
                        "portal_path": lead_result.get("portal_path", ""),
                        "checkout_url": lead_result.get("checkout_url", ""),
                    },
                    log_errors=False,
                )

                processed_leads.append({
                    "sender": clean_email,
                    "subject": subject,
                    "needs_escalation": needs_escalation,
                    "portal_path": lead_result.get("portal_path", ""),
                    "checkout_url": lead_result.get("checkout_url", ""),
                })

            mail.logout()
        except Exception as exc:
            print(f"[!] Error during IMAP inbox poll: {exc}")

        return processed_leads
