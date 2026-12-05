# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Inbound lead intent classification and system/vendor noise filtering."""

from __future__ import annotations

import re
from enum import Enum


class LeadIntent(str, Enum):
    READY_TO_BUY = "READY_TO_BUY"
    REQUEST_HUMAN = "REQUEST_HUMAN"
    INQUIRY_PRICING = "INQUIRY_PRICING"
    INQUIRY_TECHNICAL = "INQUIRY_TECHNICAL"
    NOT_INTERESTED = "NOT_INTERESTED"
    AUTO_REPLY_OR_TICKET = "AUTO_REPLY_OR_TICKET"
    UNCLEAR = "UNCLEAR"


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

DEFAULT_KNOWN_AGENCY_DOMAINS = {
    "charleagency.com", "commandc.com", "blubolt.com", "underwaterpistol.com",
    "matchboxdesigngroup.com", "wholegraindigital.com", "mooveagency.com",
    "steadfastcollective.com", "tinyfrog.com", "electriceye.io", "charle.co.uk",
    "10up.com", "humanmade.com", "kota.co.uk", "illustrate.digital", "ctidigital.com",
    "propeller.co.uk", "neverbland.com", "alley.com", "tri.be", "rtcamp.com",
    "impressiondigital.com", "verbalplusvisual.com", "anatta.io", "fostr.online",
    "growthspark.com", "guidance.com", "loungelizard.com", "taoti.com", "northern.co",
    "zeekinteractive.com", "webfx.com",
    "goodface.agency", "b-reel.com", "immersive-g.com", "majortom.com",
    "basicagency.com", "work.co", "rga.com", "digitas.com",
    "chromatichq.com", "askphill.com", "avexdesigns.com", "swankyagency.com",
    "area17.com", "hugeinc.com", "deptagency.com", "ustwo.com",
}

DEFAULT_KNOWN_KEYWORDS = {
    "orbit security", "orbit-security", "agencysentry", "security notice regarding",
    "retainer", "perimeter", "dmarc", "cname", "white-label", "audit",
    "loreal", "nike", "goodman", "redcross", "kfc", "ikea", "samsung",
    "whirlpool", "outsideonline", "fillingpieces", "simmons", "wilkinson-sword",
}


class InboxClassifierMixin:
    """Provides sender noise filtering and fast heuristic intent classification."""

    VENDOR_AND_SYSTEM_DOMAINS = VENDOR_AND_SYSTEM_DOMAINS
    SYSTEM_SENDER_PATTERNS = SYSTEM_SENDER_PATTERNS
    SYSTEM_SUBJECT_PATTERNS = SYSTEM_SUBJECT_PATTERNS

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

        auto_ticket_signals = [
            "support request received", "support terms", "out of office", "autoreply", "auto-reply",
            "automatic reply", "delivery status", "mailer-daemon", "failure notice", "undeliverable",
            "reception team", "nl reception", "we will review your request",
            "has been received and will be reviewed", "please allow up to 24 hours",
            "ticket created", "ticket #", "do not reply to this email",
            "this email is a service from", "limited scope of support",
            "position to the bottom of our queue", "i am currently away",
            "i will be out of the office", "thank you for contacting",
        ]
        if any(sig in combined for sig in auto_ticket_signals) or re.search(r"\b(query-\d+|ticket\s*#?\d+)\b", combined):
            return LeadIntent.AUTO_REPLY_OR_TICKET

        if any(w in lower for w in ["unsubscribe", "not interested", "remove me", "don't email", "do not email", "already have", "stop emailing"]):
            return LeadIntent.NOT_INTERESTED

        human_signals = [
            "talk to a human", "speak to a human", "speak with a human", "real person",
            "human being", "talk to carson", "speak with carson", "call me", "phone number",
            "schedule a call", "book a call", "jump on a call", "hop on a call", "zoom",
            "google meet", "are you an ai", "is this an ai", "are you a bot", "is this a bot",
            "connect me with", "talk directly", "reach carson", "can i call", "phone call",
            "speak with a real person", "talk to a real person", "need a human", "representative",
        ]
        if any(h in lower for h in human_signals):
            return LeadIntent.REQUEST_HUMAN

        buy_signals = [
            "payment link", "send over the payment", "how do we sign up", "sign up",
            "get started", "stripe", "invoice", "ready to buy", "onboard", "want to buy",
            "send details to pay", "send payment", "ready to move forward",
            "bank transfer", "direct deposit", "chime", "how can i pay", "how do we pay",
            "payment method", "credit card", "debit card",
        ]
        if any(s in lower for s in buy_signals) or re.search(r"\b(wire|ach|pay)\b", lower):
            return LeadIntent.READY_TO_BUY

        pricing_signals = [
            "how much", "what are your prices", "pricing", "cost", "retainer",
            "what does it cost", "pricing tiers", "rates",
        ]
        if any(s in lower for s in pricing_signals):
            return LeadIntent.INQUIRY_PRICING

        tech_signals = [
            "how did you", "how does", "dmarc", "scanner", "automated", "port scan",
            "branding", "customize", "false positive", "cname", "hsts", "subdomain",
            "resell", "reseller", "partner", "white label", "white-label", "agency partner",
        ]
        if any(s in lower for s in tech_signals):
            return LeadIntent.INQUIRY_TECHNICAL

        return LeadIntent.UNCLEAR
