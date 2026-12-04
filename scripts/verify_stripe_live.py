#!/usr/bin/env python3
"""Non-destructive live Stripe checkout, webhook fulfillment, and endpoint audit.

Verifies without ever printing API keys or secrets:
  1. Live Stripe account KYC/payouts (`charges_enabled`, `payouts_enabled`, `details_submitted`)
  2. Live Stripe Price objects (`STRIPE_PRICE_STARTER`, `SCALE`, `ENTERPRISE`) vs catalog ($29/$59/$99)
  3. Live Checkout Session round-trip (creates cs_live_* session and immediately expires it: $0.00 charged)
  4. Live-signed HTTP webhook fulfillment via `stripe_webhook.py` into an isolated temp workspace
  5. Live Stripe webhook endpoint DNS + HTTPS reachability audit
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import json
import os
import socket
import sys
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from http.server import HTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from orbit_security.billing_onboarding import (  # noqa: E402
    COMMERCIAL_PRICING_CATALOG,
    BillingOnboarding,
    generate_stripe_signature,
)
from orbit_security.stripe_webhook import make_webhook_request_handler  # noqa: E402

EXPECTED_PRICE_ENV_MAP = (
    ("STRIPE_PRICE_STARTER", COMMERCIAL_PRICING_CATALOG["cloud_saas"]["starter"]["monthly"] * 100),
    ("STRIPE_PRICE_SCALE", COMMERCIAL_PRICING_CATALOG["cloud_saas"]["growth"]["monthly"] * 100),
    ("STRIPE_PRICE_ENTERPRISE", COMMERCIAL_PRICING_CATALOG["cloud_saas"]["pro"]["monthly"] * 100),
)

StripeRequestFn = Callable[[str, str, Optional[Dict[str, str]]], Dict[str, Any]]
ProbeEndpointFn = Callable[[str], Dict[str, Any]]


def _default_stripe_request(
    api_key: str,
    method: str,
    endpoint: str,
    form_data: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    auth = base64.b64encode(f"{api_key}:".encode("utf-8")).decode("ascii")
    url = f"https://api.stripe.com/v1/{endpoint.lstrip('/')}"
    data_bytes = urllib.parse.urlencode(form_data).encode("utf-8") if form_data is not None else None
    req = urllib.request.Request(url, data=data_bytes, method=method.upper())
    req.add_header("Authorization", f"Basic {auth}")
    if data_bytes is not None:
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _default_probe_endpoint(url: str) -> Dict[str, Any]:
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if not host:
        return {"url": url, "dns_ok": False, "reachable": False, "error": "missing_host"}
    try:
        socket.getaddrinfo(host, port)
    except OSError as exc:
        return {"url": url, "dns_ok": False, "reachable": False, "error": f"dns_failed: {exc}"}

    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "orbit-stripe-audit/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return {"url": url, "dns_ok": True, "reachable": True, "status": resp.status}
    except urllib.error.HTTPError as exc:
        return {"url": url, "dns_ok": True, "reachable": exc.code < 500, "status": exc.code}
    except Exception as exc:
        return {"url": url, "dns_ok": True, "reachable": False, "error": str(exc)}


def check_account_status(request_fn: StripeRequestFn) -> Dict[str, Any]:
    acc = request_fn("GET", "account", None)
    reqs = acc.get("requirements") or {}
    currently_due = reqs.get("currently_due") or []
    ok = bool(
        acc.get("charges_enabled")
        and acc.get("payouts_enabled")
        and acc.get("details_submitted")
        and len(currently_due) == 0
    )
    return {
        "ok": ok,
        "charges_enabled": bool(acc.get("charges_enabled")),
        "payouts_enabled": bool(acc.get("payouts_enabled")),
        "details_submitted": bool(acc.get("details_submitted")),
        "currently_due": currently_due,
    }


def check_price_catalog(request_fn: StripeRequestFn, env_map: Dict[str, str]) -> Dict[str, Any]:
    results: List[Dict[str, Any]] = []
    all_ok = True
    for env_key, expected_cents in EXPECTED_PRICE_ENV_MAP:
        price_id = (env_map.get(env_key) or "").strip()
        if not price_id:
            all_ok = False
            results.append({"env_key": env_key, "ok": False, "error": "missing_price_id"})
            continue
        price_obj = request_fn("GET", f"prices/{price_id}", None)
        actual_cents = price_obj.get("unit_amount")
        active = bool(price_obj.get("active"))
        match = active and (actual_cents == expected_cents)
        if not match:
            all_ok = False
        results.append(
            {
                "env_key": env_key,
                "price_id": price_id,
                "active": active,
                "expected_cents": expected_cents,
                "actual_cents": actual_cents,
                "ok": match,
            }
        )
    return {"ok": all_ok, "prices": results}


def verify_live_checkout_roundtrip(request_fn: StripeRequestFn, starter_price_id: str) -> Dict[str, Any]:
    created = request_fn(
        "POST",
        "checkout/sessions",
        {
            "mode": "subscription",
            "line_items[0][price]": starter_price_id,
            "line_items[0][quantity]": "1",
            "success_url": "https://cmfh009.github.io/Orbit-Security/portals/orbit-core.html",
            "cancel_url": "https://cmfh009.github.io/Orbit-Security/signup.html",
            "client_reference_id": "orbit-live-verify-zero-charge",
            "metadata[agency_id]": "orbit-live-verify",
            "metadata[tier]": "Starter",
            "metadata[domain]": "example.com",
        },
    )
    session_id = str(created.get("id") or "")
    checkout_url = str(created.get("url") or "")
    expired = request_fn("POST", f"checkout/sessions/{session_id}/expire", {})
    expired_status = str(expired.get("status") or "")
    ok = (
        session_id.startswith("cs_live_")
        and checkout_url.startswith(
            (
                "https://checkout.stripe.com/c/pay/cs_live_",
                "https://checkout.stripe.com/g/pay/cs_live_",
            )
        )
        and expired_status == "expired"
    )
    return {
        "ok": ok,
        "session_id": session_id,
        "checkout_url_prefix": checkout_url[:48],
        "expired_status": expired_status,
    }


def verify_signed_webhook_http_fulfillment(
    webhook_secret: str,
    repo_root: Path = REPO_ROOT,
    session_id: str = "cs_live_verify_isolated",
) -> Dict[str, Any]:
    subscribers_before = (repo_root / "data" / "subscribers.json").read_text(encoding="utf-8") if (repo_root / "data" / "subscribers.json").is_file() else ""
    clients_before = (repo_root / "data" / "clients.json").read_text(encoding="utf-8") if (repo_root / "data" / "clients.json").is_file() else ""

    with tempfile.TemporaryDirectory(prefix="orbit_stripe_live_verify_") as tmp:
        tmp_root = Path(tmp)
        billing = BillingOnboarding(
            workspace_root=tmp_root,
            webhook_secret=webhook_secret,
        )
        handler_cls = make_webhook_request_handler(billing)
        server = HTTPServer(("127.0.0.1", 0), handler_cls)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            payload = {
                "id": "evt_live_verify_isolated_001",
                "type": "checkout.session.completed",
                "data": {
                    "object": {
                        "id": session_id,
                        "customer": "cus_live_verify_001",
                        "subscription": "sub_live_verify_001",
                        "client_reference_id": "orbit-live-verify-001",
                        "customer_details": {
                            "email": "verify@orbit-isolated.example",
                            "name": "Orbit Live Verify Agency",
                        },
                        "metadata": {
                            "agency_id": "orbit-live-verify",
                            "agency_name": "Orbit Live Verify Agency",
                            "tier": "Starter",
                            "domain": "orbit-live-verify.example",
                            "client_reference_id": "orbit-live-verify-001",
                        },
                        "amount_total": 2900,
                        "currency": "usd",
                        "payment_status": "paid",
                    }
                },
            }
            payload_bytes = json.dumps(payload).encode("utf-8")
            sig_header = generate_stripe_signature(payload_bytes, webhook_secret)
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            conn.request(
                "POST",
                "/webhook",
                body=payload_bytes,
                headers={"Content-Type": "application/json", "Stripe-Signature": sig_header},
            )
            resp = conn.getresponse()
            body = json.loads(resp.read().decode("utf-8"))
            conn.close()
        finally:
            server.shutdown()
            server.server_close()

        sla_path = Path(body.get("sla_certificate_path") or "")
        bundle_path = Path(body.get("bundle_path") or "")
        portal_path = Path(body.get("portal_path") or "")
        sla_ok = sla_path.is_file() and sla_path.read_bytes().startswith(b"%PDF")
        bundle_sha = str(body.get("bundle_sha256") or "")
        zip_ok = (
            bundle_path.is_file()
            and len(bundle_sha) == 64
            and hashlib.sha256(bundle_path.read_bytes()).hexdigest() == bundle_sha
            and zipfile.is_zipfile(bundle_path)
        )
        portal_ok = portal_path.is_file() and "Orbit Live Verify Agency" in portal_path.read_text(encoding="utf-8", errors="ignore")

    subscribers_after = (repo_root / "data" / "subscribers.json").read_text(encoding="utf-8") if (repo_root / "data" / "subscribers.json").is_file() else ""
    clients_after = (repo_root / "data" / "clients.json").read_text(encoding="utf-8") if (repo_root / "data" / "clients.json").is_file() else ""
    live_untouched = (subscribers_before == subscribers_after) and (clients_before == clients_after)

    return {
        "ok": resp.status == 200 and body.get("status") == "PROVISIONED" and sla_ok and zip_ok and portal_ok and live_untouched,
        "http_status": resp.status,
        "webhook_status": body.get("status"),
        "sla_pdf_valid": sla_ok,
        "bundle_zip_sha256_valid": zip_ok,
        "portal_html_generated": portal_ok,
        "live_data_untouched": live_untouched,
    }


def audit_webhook_endpoints(
    request_fn: StripeRequestFn,
    probe_fn: ProbeEndpointFn = _default_probe_endpoint,
) -> Dict[str, Any]:
    resp = request_fn("GET", "webhook_endpoints", None)
    endpoints = resp.get("data") or []
    audited: List[Dict[str, Any]] = []
    unreachable: List[str] = []
    for ep in endpoints:
        url = str(ep.get("url") or "")
        status = str(ep.get("status") or "")
        probe = probe_fn(url)
        entry = {
            "id": ep.get("id"),
            "url": url,
            "status": status,
            "enabled_events": ep.get("enabled_events") or [],
            **probe,
        }
        audited.append(entry)
        if status == "enabled" and not probe.get("reachable"):
            unreachable.append(url)
    return {
        "ok": len(audited) > 0 and len(unreachable) == 0,
        "endpoints": audited,
        "unreachable_enabled": unreachable,
    }


def run_all_verifications(
    *,
    request_fn: Optional[StripeRequestFn] = None,
    probe_fn: ProbeEndpointFn = _default_probe_endpoint,
    env_map: Optional[Dict[str, str]] = None,
    repo_root: Path = REPO_ROOT,
) -> Dict[str, Any]:
    if env_map is None:
        load_dotenv(repo_root / ".env")
        env_map = dict(os.environ)

    api_key = (env_map.get("STRIPE_API_KEY") or env_map.get("STRIPE_SECRET_KEY") or "").strip()
    webhook_secret = (env_map.get("STRIPE_WEBHOOK_SECRET") or "").strip()
    if not api_key or not webhook_secret:
        raise RuntimeError("Missing STRIPE_API_KEY or STRIPE_WEBHOOK_SECRET")

    req_fn: StripeRequestFn = request_fn or (lambda m, ep, fd: _default_stripe_request(api_key, m, ep, fd))

    account = check_account_status(req_fn)
    prices = check_price_catalog(req_fn, env_map)
    checkout = verify_live_checkout_roundtrip(req_fn, env_map["STRIPE_PRICE_STARTER"])
    webhook_fulfillment = verify_signed_webhook_http_fulfillment(
        webhook_secret=webhook_secret,
        repo_root=repo_root,
        session_id=checkout["session_id"] or "cs_live_verify_isolated",
    )
    webhook_endpoints = audit_webhook_endpoints(req_fn, probe_fn=probe_fn)

    return {
        "account": account,
        "prices": prices,
        "checkout": checkout,
        "webhook_fulfillment": webhook_fulfillment,
        "webhook_endpoints": webhook_endpoints,
        "core_checkout_and_fulfillment_ok": all(
            [account["ok"], prices["ok"], checkout["ok"], webhook_fulfillment["ok"]]
        ),
        "all_ok": all(
            [account["ok"], prices["ok"], checkout["ok"], webhook_fulfillment["ok"], webhook_endpoints["ok"]]
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify live Stripe checkout, fulfillment, and webhook endpoints")
    parser.add_argument("--verify-all", action="store_true", help="Run all live Stripe and isolated webhook checks")
    parser.add_argument("--strict-endpoints", action="store_true", help="Exit non-zero if enabled webhook URL is unreachable")
    args = parser.parse_args()

    if not args.verify_all:
        parser.print_help()
        return 0

    report = run_all_verifications()
    print(json.dumps(report, indent=2))
    if not report["core_checkout_and_fulfillment_ok"]:
        return 1
    if args.strict_endpoints and not report["webhook_endpoints"]["ok"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
