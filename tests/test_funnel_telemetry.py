from __future__ import annotations

import http.client
import json
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

from orbit_security.recon import SECURITY_HEADERS
from orbit_security.radar_telemetry import RadarTelemetryHTTPHandler, RadarTelemetryService

ROOT = Path(__file__).resolve().parent.parent


def test_cloudflare_edge_artifacts_cover_all_7_enforcing_security_headers():
    rules_path = ROOT / "infra" / "cloudflare_transform_rules.json"
    worker_path = ROOT / "infra" / "cloudflare_worker_edge_headers.js"
    wrangler_path = ROOT / "infra" / "wrangler.edge-headers.toml"
    landing_headers_path = ROOT / "landing" / "_headers"
    docs_headers_path = ROOT / "docs" / "_headers"

    assert rules_path.is_file()
    assert worker_path.is_file()
    assert wrangler_path.is_file()
    assert landing_headers_path.is_file()
    assert docs_headers_path.is_file()
    assert landing_headers_path.read_bytes() == docs_headers_path.read_bytes()

    for fn_rel in (
        "functions/api/health.js",
        "functions/api/orbit/funnel.js",
        "functions/api/orbit/onboarding.js",
        "functions/api/stripe/webhook.js",
    ):
        assert (ROOT / fn_rel).is_file(), f"Missing Cloudflare Pages Function {fn_rel}"

    rules_data = json.loads(rules_path.read_text(encoding="utf-8"))
    headers_cfg = rules_data["rules"][0]["action_parameters"]["headers"]
    worker_src = worker_path.read_text(encoding="utf-8")
    pages_headers_src = landing_headers_path.read_text(encoding="utf-8")

    all_required = [h for h, _ in SECURITY_HEADERS]
    assert len(all_required) == 7
    for header_name in all_required:
        assert header_name in headers_cfg, f"Missing {header_name} in cloudflare_transform_rules.json"
        assert header_name in worker_src, f"Missing {header_name} in cloudflare_worker_edge_headers.js"
        assert f"{header_name}:" in pages_headers_src, f"Missing {header_name} in landing/_headers"

    assert "Content-Security-Policy-Report-Only" not in worker_src
    assert "Content-Security-Policy-Report-Only" not in pages_headers_src
    assert "dns.google" in pages_headers_src and "cloudflare-dns.com" in pages_headers_src
    assert "https://js.puter.com" in pages_headers_src
    assert "! Content-Security-Policy" in pages_headers_src
    assert headers_cfg["Cross-Origin-Opener-Policy"]["value"] == "same-origin-allow-popups"
    assert "same-origin-allow-popups" in worker_src
    assert "/api/orbit/funnel" in worker_src
    assert "/api/orbit/onboarding" in worker_src
    assert "/api/stripe/webhook" in worker_src
    assert "/api/health" in worker_src


def test_cloudflare_edge_worker_node_suite():
    import shutil
    import subprocess

    node_exe = shutil.which("node")
    assert node_exe is not None, "Node.js is required to test Cloudflare edge worker & Pages Functions"
    proc = subprocess.run(
        [node_exe, "--test", str(ROOT / "tests" / "test_cloudflare_edge_worker.mjs")],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )
    assert proc.returncode == 0, f"Cloudflare edge worker tests failed:\n{proc.stdout}\n{proc.stderr}"


def test_landing_and_docs_funnel_telemetry_js_identical():
    landing_js = ROOT / "landing" / "assets" / "funnel_telemetry.js"
    docs_js = ROOT / "docs" / "assets" / "funnel_telemetry.js"
    assert landing_js.is_file()
    assert docs_js.is_file()
    assert landing_js.read_bytes() == docs_js.read_bytes()


def test_github_pages_funnel_and_onboarding_csp_allow_cloudflare_pages():
    for rel in ("landing/index.html", "landing/signup.html", "landing/audit.html"):
        html = (ROOT / rel).read_text(encoding="utf-8")
        assert "https://orbit-security.pages.dev" in html, (
            f"{rel} meta CSP connect-src must allow https://orbit-security.pages.dev for GitHub Pages funnel telemetry"
        )
    signup_js = (ROOT / "landing" / "assets" / "signup_page.js").read_text(encoding="utf-8")
    assert "https://orbit-security.pages.dev/api/orbit/onboarding" in signup_js


def test_funnel_telemetry_js_node_suite():
    import shutil
    import subprocess

    node_exe = shutil.which("node")
    assert node_exe is not None, "Node.js is required to test landing/assets/funnel_telemetry.js"
    proc = subprocess.run(
        [node_exe, str(ROOT / "tests" / "test_funnel_telemetry.js")],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )
    assert proc.returncode == 0, f"Funnel telemetry JS tests failed:\n{proc.stdout}\n{proc.stderr}"


def test_funnel_telemetry_service_sanitizes_pii_and_computes_summary(tmp_path):
    svc = RadarTelemetryService(
        queries_file=tmp_path / "radar_queries.jsonl",
        leads_file=tmp_path / "leads.json",
        campaigns_dir=tmp_path / "campaigns",
        onboarding_file=tmp_path / "onboardings.json",
    )
    res = svc.record_funnel_events(
        {
            "events": [
                {
                    "step": "audit_run",
                    "page": "/index.html?token=secret",
                    "grade": "A+",
                    "email": "leak@example.com",
                    "domain": "client.com",
                },
                {"step": "pdf_export", "source": "radar_pdf"},
                {"step": "signup_view", "tier": "Growth"},
                {"step": "stripe_click", "tier": "Growth"},
                {"step": "invalid_step", "tier": "Starter"},
            ]
        }
    )
    assert res == {"ok": True, "accepted": 4}
    raw_log = (tmp_path / "funnel_events.jsonl").read_text(encoding="utf-8")
    assert "leak@example.com" not in raw_log
    assert "client.com" not in raw_log
    assert "token=secret" not in raw_log

    summary = svc.get_funnel_summary()
    assert summary["counts"] == {
        "audit_run": 1,
        "pdf_export": 1,
        "signup_view": 1,
        "stripe_click": 1,
    }
    assert summary["total_events"] == 4
    assert summary["audit_to_pdf_rate"] == 1.0
    assert summary["audit_to_stripe_rate"] == 1.0


def test_funnel_telemetry_http_endpoints(tmp_path):
    svc = RadarTelemetryService(
        queries_file=tmp_path / "radar_queries.jsonl",
        leads_file=tmp_path / "leads.json",
        campaigns_dir=tmp_path / "campaigns",
        onboarding_file=tmp_path / "onboardings.json",
    )

    class _BoundHandler(RadarTelemetryHTTPHandler):
        service = svc

    server = ThreadingHTTPServer(("127.0.0.1", 0), _BoundHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST",
            "/api/orbit/funnel",
            body=json.dumps({"events": [{"step": "audit_run", "grade": "B"}, {"step": "stripe_click", "tier": "Pro"}]}),
            headers={"Content-Type": "application/json"},
        )
        post_resp = conn.getresponse()
        post_data = json.loads(post_resp.read().decode("utf-8"))
        assert post_resp.status == 200
        assert post_data == {"ok": True, "accepted": 2}

        conn.request("GET", "/api/orbit/funnel")
        get_resp = conn.getresponse()
        get_data = json.loads(get_resp.read().decode("utf-8"))
        assert get_resp.status == 200
        assert get_data["ok"] is True
        assert get_data["counts"]["audit_run"] == 1
        assert get_data["counts"]["stripe_click"] == 1
        conn.close()
    finally:
        server.shutdown()
        server.server_close()
