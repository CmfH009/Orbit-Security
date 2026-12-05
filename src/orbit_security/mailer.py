# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
import email
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formataddr
import json
import os
from pathlib import Path
import smtplib
from typing import Optional, Tuple
from dotenv import load_dotenv

load_dotenv()

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_DISPATCHED_PATH = REPO_ROOT / "data" / "dispatched_campaigns.json"
DEFAULT_BOUNCED_PATH = REPO_ROOT / "data" / "bounced_agencies.json"
DEFAULT_MAX_BOUNCE_RATE = 0.05
MIN_SAMPLE_SIZE = 20


class DeliverabilityBlocked(RuntimeError):
    """Raised when the observed bounce rate makes further sending unsafe."""


def _load_count(path: Path) -> int:
    if not path.exists():
        return 0
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return 0
    if isinstance(data, (dict, list)):
        return len(data)
    return 0


def bounce_stats(
    dispatched_path: Optional[Path] = None,
    bounced_path: Optional[Path] = None,
) -> Tuple[int, int, float]:
    """Returns (dispatched, bounced, rate) from the outreach ledgers."""
    sent = _load_count(Path(dispatched_path or DEFAULT_DISPATCHED_PATH))
    bounced = _load_count(Path(bounced_path or DEFAULT_BOUNCED_PATH))
    rate = (bounced / sent) if sent else 0.0
    return sent, bounced, rate


def assert_deliverable(
    force: bool = False,
    max_bounce_rate: float = DEFAULT_MAX_BOUNCE_RATE,
    dispatched_path: Optional[Path] = None,
    bounced_path: Optional[Path] = None,
) -> Tuple[int, int, float]:
    """Blocks dispatch when the bounce rate exceeds ``max_bounce_rate``."""
    sent, bounced, rate = bounce_stats(dispatched_path, bounced_path)
    env_override = str(os.getenv("ORBIT_ALLOW_HIGH_BOUNCE", "")).strip().lower() in {
        "1", "true", "yes", "on",
    }
    if sent < MIN_SAMPLE_SIZE or rate <= max_bounce_rate or force or env_override:
        return sent, bounced, rate

    raise DeliverabilityBlocked(
        f"Bounce rate {rate:.1%} ({bounced}/{sent}) exceeds the {max_bounce_rate:.0%} "
        "safe ceiling. Sending another cohort now risks throttling or blocklisting "
        "the sending domain. Clean the list (remove hard-bounced domains), let the "
        "rate recover, then re-run. Override with --allow-high-bounce or "
        "ORBIT_ALLOW_HIGH_BOUNCE=1."
    )



class EmailDispatcher:
    def __init__(
        self,
        smtp_host: Optional[str] = None,
        smtp_port: Optional[int] = None,
        smtp_user: Optional[str] = None,
        smtp_password: Optional[str] = None,
        sender_name: Optional[str] = None,
    ):
        self.smtp_host = smtp_host or os.getenv("SMTP_HOST")
        self.smtp_port = smtp_port or int(os.getenv("SMTP_PORT", "587"))
        self.smtp_user = smtp_user or os.getenv("SMTP_USER")
        self.smtp_password = smtp_password or os.getenv("SMTP_PASSWORD")
        self.sender_name = sender_name or os.getenv("SENDER_NAME", "Carson @ Orbit Security")

    def is_configured(self) -> bool:
        return bool(self.smtp_host and self.smtp_user and self.smtp_password)

    def build_message(
        self,
        recipient_email: str,
        subject: str,
        body_text: str,
        pdf_attachment_path: Optional[str] = None,
        in_reply_to: Optional[str] = None,
        references: Optional[str] = None,
        message_id: Optional[str] = None,
    ) -> MIMEMultipart:
        msg = MIMEMultipart()
        sender_header = formataddr((self.sender_name or "", self.smtp_user)) if self.smtp_user else self.sender_name
        msg["From"] = sender_header
        msg["To"] = recipient_email
        msg["Subject"] = subject
        msg["Reply-To"] = self.smtp_user or recipient_email
        if message_id:
            msg["Message-ID"] = message_id
        if in_reply_to:
            msg["In-Reply-To"] = in_reply_to
            msg["References"] = references or in_reply_to
        elif references:
            msg["References"] = references

        # Attach text body
        msg.attach(MIMEText(body_text, "plain", "utf-8"))

        # Attach PDF if present
        if pdf_attachment_path and os.path.exists(pdf_attachment_path):
            with open(pdf_attachment_path, "rb") as f:
                part = MIMEApplication(f.read(), Name=os.path.basename(pdf_attachment_path))
            part["Content-Disposition"] = f'attachment; filename="{os.path.basename(pdf_attachment_path)}"'
            msg.attach(part)

        return msg

    def export_eml(
        self,
        recipient_email: str,
        subject: str,
        body_text: str,
        pdf_attachment_path: Optional[str],
        output_eml_path: str,
        in_reply_to: Optional[str] = None,
        references: Optional[str] = None,
        message_id: Optional[str] = None,
    ) -> str:
        """Exports a standard .eml draft file that opens natively in any desktop mail client (Outlook, Mail, etc.)."""
        msg = self.build_message(
            recipient_email,
            subject,
            body_text,
            pdf_attachment_path,
            in_reply_to=in_reply_to,
            references=references,
            message_id=message_id,
        )
        os.makedirs(os.path.dirname(os.path.abspath(output_eml_path)), exist_ok=True)
        with open(output_eml_path, "wb") as f:
            f.write(msg.as_bytes())
        return output_eml_path

    def send_email(
        self,
        recipient_email: str,
        subject: str,
        body_text: str,
        pdf_attachment_path: Optional[str] = None,
        in_reply_to: Optional[str] = None,
        enforce_deliverability: bool = False,
    ) -> bool:
        if enforce_deliverability:
            assert_deliverable()
        if not self.is_configured():
            raise ValueError(
                "SMTP is not configured. Please set SMTP_HOST, SMTP_USER, and SMTP_PASSWORD in your environment or .env file."
            )

        msg = self.build_message(recipient_email, subject, body_text, pdf_attachment_path, in_reply_to=in_reply_to)

        with smtplib.SMTP(self.smtp_host, self.smtp_port) as server:
            server.starttls()
            server.login(self.smtp_user, self.smtp_password)
            server.send_message(msg)

        return True

    def send_raw_eml(self, eml_path: str) -> bool:
        """Sends an already-formed RFC 5322 .eml file directly via SMTP."""
        if not self.is_configured():
            raise ValueError(
                "SMTP is not configured. Please set SMTP_HOST, SMTP_USER, and SMTP_PASSWORD in your environment or .env file."
            )

        with open(eml_path, "rb") as f:
            msg = email.message_from_binary_file(f)

        with smtplib.SMTP(self.smtp_host, self.smtp_port) as server:
            server.starttls()
            server.login(self.smtp_user, self.smtp_password)
            server.send_message(msg)

        return True

