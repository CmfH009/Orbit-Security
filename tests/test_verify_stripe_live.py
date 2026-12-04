from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = ROOT / "scripts" / "verify_stripe_live.py"


def _load_mod():
    spec = importlib.util.spec_from_file_location("verify_stripe_live", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_verify_stripe_live_all_checks_with_fake_transport(tmp_path):
    mod = _load_mod()
    (tmp_path / "data").mkdir(parents=True, exist_ok=True)
    (tmp_path / "data" / "subscribers.json").write_text('{"subscribers": []}', encoding="utf-8")
    (tmp_path / "data" / "clients.json").write_text('{"clients": []}', encoding="utf-8")

    calls = []

    def fake_request(method: str, endpoint: str, form_data):
        calls.append((method, endpoint))
        if endpoint == "account":
            return {
                "charges_enabled": True,
                "payouts_enabled": True,
                "details_submitted": True,
                "requirements": {"currently_due": None},
            }
        if endpoint == "prices/price_starter":
            return {"active": True, "unit_amount": 2900}
        if endpoint == "prices/price_scale":
            return {"active": True, "unit_amount": 5900}
        if endpoint == "prices/price_enterprise":
            return {"active": True, "unit_amount": 9900}
        if endpoint == "checkout/sessions":
            return {
                "id": "cs_live_fake_123",
                "url": "https://checkout.stripe.com/c/pay/cs_live_fake_123",
            }
        if endpoint == "checkout/sessions/cs_live_fake_123/expire":
            return {"id": "cs_live_fake_123", "status": "expired"}
        if endpoint == "webhook_endpoints":
            return {
                "data": [
                    {
                        "id": "we_123",
                        "url": "https://orbitsecurity.net/api/stripe/webhook",
                        "status": "enabled",
                        "enabled_events": ["checkout.session.completed"],
                    }
                ]
            }
        raise AssertionError(f"Unexpected endpoint: {method} {endpoint}")

    def fake_probe(url: str):
        return {"url": url, "dns_ok": False, "reachable": False, "error": "dns_failed: NXDOMAIN"}

    report = mod.run_all_verifications(
        request_fn=fake_request,
        probe_fn=fake_probe,
        env_map={
            "STRIPE_API_KEY": "rk_live_fake",
            "STRIPE_WEBHOOK_SECRET": "whsec_fake_unit_test_secret",
            "STRIPE_PRICE_STARTER": "price_starter",
            "STRIPE_PRICE_SCALE": "price_scale",
            "STRIPE_PRICE_ENTERPRISE": "price_enterprise",
        },
        repo_root=tmp_path,
    )

    assert report["core_checkout_and_fulfillment_ok"] is True
    assert report["account"]["ok"] is True
    assert report["prices"]["ok"] is True
    assert report["checkout"]["ok"] is True
    assert report["checkout"]["expired_status"] == "expired"
    assert report["webhook_fulfillment"]["ok"] is True
    assert report["webhook_fulfillment"]["sla_pdf_valid"] is True
    assert report["webhook_fulfillment"]["bundle_zip_sha256_valid"] is True
    assert report["webhook_fulfillment"]["portal_html_generated"] is True
    assert report["webhook_fulfillment"]["live_data_untouched"] is True
    assert report["webhook_endpoints"]["ok"] is False
    assert report["webhook_endpoints"]["unreachable_enabled"] == ["https://orbitsecurity.net/api/stripe/webhook"]


def test_verify_live_checkout_roundtrip_accepts_g_pay_prefix():
    mod = _load_mod()

    def fake_request(method: str, endpoint: str, form_data):
        if endpoint == "checkout/sessions":
            return {
                "id": "cs_live_gpay_456",
                "url": "https://checkout.stripe.com/g/pay/cs_live_gpay_456#fidkdWxOYHwn",
            }
        if endpoint == "checkout/sessions/cs_live_gpay_456/expire":
            return {"id": "cs_live_gpay_456", "status": "expired"}
        raise AssertionError(f"Unexpected endpoint: {method} {endpoint}")

    res = mod.verify_live_checkout_roundtrip(fake_request, "price_starter")
    assert res["ok"] is True
    assert res["session_id"] == "cs_live_gpay_456"
    assert res["expired_status"] == "expired"
