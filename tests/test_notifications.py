from unittest.mock import MagicMock, patch
import pytest

from orbit_security.models import Finding, Severity
from orbit_security.notifications import AlertPayload, WebhookDispatcher


def test_alert_deduplication():
    dispatcher = WebhookDispatcher(deduplication_ttl_seconds=3600)
    finding = Finding(
        title="Dangling CNAME to Unbounce",
        severity=Severity.CRITICAL,
        category="takeover",
        description="Abandoned SaaS subdomain",
        remediation="Remove CNAME",
        target="promo.example.com",
    )
    payload = AlertPayload(
        client_name="Test Agency Client",
        apex_domain="example.com",
        current_score=65,
        current_grade="C",
        previous_score=95,
        previous_grade="A+",
        findings=[finding],
    )

    assert dispatcher.is_duplicate(payload) is False
    dispatcher.mark_sent(payload)
    assert dispatcher.is_duplicate(payload) is True


def test_slack_block_kit_formatting():
    dispatcher = WebhookDispatcher()
    finding = Finding(
        title="Missing DMARC Enforcement",
        severity=Severity.HIGH,
        category="email",
        description="p=none allows spoofing",
        remediation="Set p=quarantine",
        target="_dmarc.example.com",
    )
    payload = AlertPayload(
        client_name="Apex Client",
        apex_domain="example.com",
        current_score=75,
        current_grade="B",
        previous_score=90,
        previous_grade="A",
        findings=[finding],
    )

    slack_data = dispatcher.format_slack_blocks(payload)
    assert "blocks" in slack_data
    blocks = slack_data["blocks"]
    assert any("Apex Client" in str(b) for b in blocks)
    assert any("Missing DMARC Enforcement" in str(b) for b in blocks)


def test_discord_embed_formatting():
    dispatcher = WebhookDispatcher()
    finding = Finding(
        title="Subdomain Takeover Risk",
        severity=Severity.CRITICAL,
        category="takeover",
        description="Unbounce 404",
        remediation="Delete record",
        target="promo.client.com",
    )
    payload = AlertPayload(
        client_name="VIP Client",
        apex_domain="client.com",
        current_score=50,
        current_grade="C",
        previous_score=100,
        previous_grade="A+",
        findings=[finding],
    )

    discord_data = dispatcher.format_discord_embed(payload)
    assert "embeds" in discord_data
    embed = discord_data["embeds"][0]
    assert "VIP Client" in embed["title"]
    assert embed["color"] == 0xEF4444  # Red for CRITICAL


@patch("urllib.request.urlopen")
def test_dispatch_webhook_success(mock_urlopen):
    mock_resp = MagicMock()
    mock_resp.status = 200
    mock_resp.__enter__.return_value = mock_resp
    mock_urlopen.return_value = mock_resp

    dispatcher = WebhookDispatcher()
    success = dispatcher.dispatch_webhook("https://hooks.slack.com/services/mock", {"text": "hello"})
    assert success is True


def test_bounty_alert_formatting_and_deduplication():
    from orbit_security.notifications import BountyAlertPayload

    dispatcher = WebhookDispatcher(deduplication_ttl_seconds=3600)
    bounty = BountyAlertPayload(
        program_id="shopify",
        program_name="Shopify",
        target_domain="promo.shopify.com",
        max_bounty=50000,
        provider="AWS S3",
        flaw_type="subdomain_takeover",
        evidence="NoSuchBucket error observed on target",
        cname_target="target.s3.amazonaws.com",
        bounty_viability="HIGH_CONFIDENCE",
    )

    # Discord formatting
    discord_data = dispatcher.format_bounty_discord_embed(bounty)
    assert "embeds" in discord_data
    embed = discord_data["embeds"][0]
    assert "🚨 CASH BOUNTY ALERT" in embed["title"]
    assert "promo.shopify.com" in embed["title"]
    assert any(f["name"] == "Max Payout" and "$50,000" in f["value"] for f in embed["fields"])
    assert any("python scripts/triage_bounties.py --copy" in f["value"] for f in embed["fields"])

    # Slack formatting
    slack_data = dispatcher.format_bounty_slack_blocks(bounty)
    assert "blocks" in slack_data
    assert any("CASH BOUNTY ALERT" in str(b) for b in slack_data["blocks"])
    assert any("$50,000" in str(b) for b in slack_data["blocks"])

    # Deduplication
    assert dispatcher.is_bounty_duplicate(bounty) is False
    dispatcher.mark_bounty_sent(bounty)
    assert dispatcher.is_bounty_duplicate(bounty) is True


@patch("urllib.request.urlopen")
def test_bounty_alert_dispatch(mock_urlopen):
    from orbit_security.notifications import BountyAlertPayload

    mock_resp = MagicMock()
    mock_resp.status = 200
    mock_resp.__enter__.return_value = mock_resp
    mock_urlopen.return_value = mock_resp

    dispatcher = WebhookDispatcher()
    bounty = BountyAlertPayload(
        program_id="gitlab",
        program_name="GitLab",
        target_domain="dev.gitlab.com",
        max_bounty=30000,
        provider="AWS Beanstalk",
        flaw_type="subdomain_takeover",
    )

    results = dispatcher.send_bounty_alert(
        payload=bounty,
        slack_webhook_url="https://hooks.slack.com/services/mock",
        discord_webhook_url="https://discord.com/api/webhooks/mock",
        force=True,
    )

    assert results["slack"] is True
    assert results["discord"] is True


@patch("subprocess.run")
def test_bounty_windows_toast_mocked(mock_subproc):
    mock_subproc.return_value = MagicMock(returncode=0)
    with patch("sys.platform", "win32"):
        success = WebhookDispatcher.send_windows_toast("Test Title", "Test Message")
        assert success is True
        mock_subproc.assert_called_once()


def test_webhook_hmac_signing_and_verification():
    from orbit_security.notifications import sign_webhook_payload, verify_webhook_signature

    body = b'{"event":"fleet.drift.detected","total_new":2}'
    secret = "orbit_whsec_test_12345"
    headers = sign_webhook_payload(body, secret, timestamp=1700000000, event_type="fleet.drift.detected")

    assert headers["X-Orbit-Timestamp"] == "1700000000"
    assert headers["X-Orbit-Signature-256"].startswith("sha256=")
    assert headers["X-Orbit-Event"] == "fleet.drift.detected"

    assert (
        verify_webhook_signature(
            body,
            secret,
            headers["X-Orbit-Signature-256"],
            headers["X-Orbit-Timestamp"],
            now=1700000050,
        )
        is True
    )
    # Tampered payload rejected
    assert (
        verify_webhook_signature(
            b'{"event":"fleet.drift.detected","total_new":999}',
            secret,
            headers["X-Orbit-Signature-256"],
            headers["X-Orbit-Timestamp"],
            now=1700000050,
        )
        is False
    )
    # Wrong secret rejected
    assert (
        verify_webhook_signature(
            body,
            "wrong_secret",
            headers["X-Orbit-Signature-256"],
            headers["X-Orbit-Timestamp"],
            now=1700000050,
        )
        is False
    )
    # Stale timestamp outside replay window rejected
    assert (
        verify_webhook_signature(
            body,
            secret,
            headers["X-Orbit-Signature-256"],
            headers["X-Orbit-Timestamp"],
            tolerance_seconds=300,
            now=1700000999,
        )
        is False
    )


@patch("urllib.request.urlopen")
def test_dispatch_signed_webhook_blocks_ssrf_and_attaches_signature(mock_urlopen):
    from orbit_security.notifications import verify_webhook_signature

    dispatcher = WebhookDispatcher()

    # SSRF internal/metadata/non-http targets must be blocked before urlopen
    for unsafe_url in (
        "http://127.0.0.1:8080/hook",
        "http://169.254.169.254/latest/meta-data/",
        "http://localhost/admin",
        "file:///etc/passwd",
    ):
        assert dispatcher.dispatch_signed_webhook(unsafe_url, {"ok": True}, secret="s3cr3t") is False
    mock_urlopen.assert_not_called()

    mock_resp = MagicMock()
    mock_resp.status = 200
    mock_resp.__enter__.return_value = mock_resp
    mock_urlopen.return_value = mock_resp

    ok = dispatcher.dispatch_signed_webhook(
        "https://hooks.agency.example/orbit",
        {"event": "fleet.drift.detected", "total_new": 1},
        secret="s3cr3t",
        event_type="fleet.drift.detected",
    )
    assert ok is True
    mock_urlopen.assert_called_once()
    sent_req = mock_urlopen.call_args[0][0]
    sig = sent_req.get_header("X-orbit-signature-256")
    ts = sent_req.get_header("X-orbit-timestamp")
    assert sig and ts
    assert verify_webhook_signature(sent_req.data, "s3cr3t", sig, ts, now=int(ts) + 1) is True


@patch("urllib.request.urlopen")
def test_drift_alert_formatting_dispatch_and_deduplication(mock_urlopen):
    from orbit_security.baseline_diff import diff_snapshots, snapshot_from_audit_results
    from orbit_security.models import DomainAuditResult

    mock_resp = MagicMock()
    mock_resp.status = 200
    mock_resp.__enter__.return_value = mock_resp
    mock_urlopen.return_value = mock_resp

    f_base = Finding(
        title="Missing SPF",
        severity=Severity.MEDIUM,
        category="Email Auth",
        description="No SPF",
        remediation="Add SPF",
        target="brand.io",
    )
    f_new = Finding(
        title="SSL/TLS Certificate Expired",
        severity=Severity.CRITICAL,
        category="Transport Security",
        description="Cert expired",
        remediation="Renew cert",
        target="brand.io",
    )
    baseline = snapshot_from_audit_results([DomainAuditResult(domain="brand.io", score=88, grade="A", findings=[f_base])])
    current = snapshot_from_audit_results(
        [DomainAuditResult(domain="brand.io", score=40, grade="F", findings=[f_base, f_new])]
    )
    report = diff_snapshots(baseline, current)

    dispatcher = WebhookDispatcher(deduplication_ttl_seconds=3600)
    slack_payload = dispatcher.format_drift_slack_blocks(report)
    assert "blocks" in slack_payload
    assert any("SSL/TLS Certificate Expired" in str(b) for b in slack_payload["blocks"])

    discord_payload = dispatcher.format_drift_discord_embed(report)
    assert "embeds" in discord_payload
    assert discord_payload["embeds"][0]["color"] == 0xEF4444

    generic_payload = dispatcher.format_drift_generic_webhook(report)
    assert generic_payload["event"] == "fleet.drift.detected"
    assert generic_payload["summary"]["total_new"] == 1
    assert "brand.io" in generic_payload["domains"]

    first = dispatcher.send_drift_alert(
        report,
        slack_webhook_url="https://hooks.slack.com/services/T00/B00/XXX",
        discord_webhook_url="https://discord.com/api/webhooks/123/abc",
        generic_webhook_url="https://alerts.brand.io/orbit-hook",
        webhook_secret="whsec_unit_test",
    )
    assert first == {"slack": True, "discord": True, "webhook": True}

    # Immediate duplicate call is suppressed by deduplication TTL
    second = dispatcher.send_drift_alert(
        report,
        slack_webhook_url="https://hooks.slack.com/services/T00/B00/XXX",
        discord_webhook_url="https://discord.com/api/webhooks/123/abc",
        generic_webhook_url="https://alerts.brand.io/orbit-hook",
        webhook_secret="whsec_unit_test",
    )
    assert second == {"slack": False, "discord": False, "webhook": False}


