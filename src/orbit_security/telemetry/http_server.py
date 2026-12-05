# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Zero-dependency HTTP ingestion server and CLI observer for radar telemetry."""

from __future__ import annotations

import argparse
import hmac
import http.server
import json
import os
import re
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional

from orbit_security.radar_lead_enricher import RadarLeadEnricher
from orbit_security.radar_proposal_stager import RadarRetainerProposalStager
from orbit_security.telemetry.formatting import (
    anonymize_client_ip,
    get_effective_data_dir,
    parse_user_agent_summary,
    verify_action_token,
)
from orbit_security.telemetry.service import RadarTelemetryService
from orbit_security.telemetry.watchdog import RadarTunnelWatchdog


class RadarTelemetryHTTPHandler(http.server.BaseHTTPRequestHandler):
    """Zero-dependency HTTP handler for incoming telemetry beacons from the browser."""

    service = RadarTelemetryService()
    tunnel_watchdog = RadarTunnelWatchdog()
    MAX_POST_BODY_BYTES = 16384
    MAX_STRIPE_WEBHOOK_BYTES = 262144
    MAX_REQUESTS_PER_MINUTE = 30
    _rate_lock = threading.Lock()
    _rate_buckets: Dict[str, List[float]] = {}

    @classmethod
    def _build_server_config(cls) -> Dict[str, Any]:
        return {
            "status": "ok",
            "service": "orbit-radar-telemetry",
            "version": "2.4.0",
            "env": "cloudrun" if os.environ.get("K_SERVICE") else "standalone",
            "zero_tunnel": True,
            "data_dir": str(get_effective_data_dir()),
        }

    def _extract_client_ip(self) -> str:
        xff = self.headers.get("X-Forwarded-For", "").strip()
        if xff:
            return xff.split(",")[0].strip()
        xrip = self.headers.get("X-Real-IP", "").strip()
        if xrip:
            return xrip
        return self.client_address[0] if hasattr(self, "client_address") and self.client_address else "127.0.0.1"

    _ALLOWED_CORS_ORIGINS = frozenset({
        "https://cmfh009.github.io",
        "https://orbit-security.pages.dev",
    })

    def _is_loopback_origin(self, origin: str) -> bool:
        if not origin:
            return False
        try:
            parsed = urllib.parse.urlparse(origin)
            return parsed.scheme in ("http", "https") and (parsed.hostname or "").lower() in (
                "127.0.0.1",
                "localhost",
                "::1",
            )
        except Exception:
            return False

    def _is_allowed_public_origin(self, origin: str) -> bool:
        if not origin:
            return False
        if origin in self._ALLOWED_CORS_ORIGINS or self._is_loopback_origin(origin):
            return True
        extra = os.environ.get("ORBIT_ALLOWED_ORIGINS", "")
        return origin in {o.strip() for o in extra.split(",") if o.strip()}

    def _is_authorized_reader(self) -> bool:
        """Restricts sensitive GET inspection endpoints (/leads, /deliverable, /telemetry) to loopback or Bearer auth."""
        auth_header = self.headers.get("Authorization", "").strip()
        expected_token = os.environ.get("ORBIT_TELEMETRY_TOKEN", "").strip()
        if expected_token and auth_header.startswith("Bearer "):
            provided = auth_header[7:].strip()
            if hmac.compare_digest(provided, expected_token):
                return True

        if self.headers.get("X-Forwarded-For") or self.headers.get("X-Real-IP"):
            return False
        host_hdr = (self.headers.get("Host") or "").lower().split(":")[0]
        if host_hdr.endswith((".lhr.life", ".localhost.run", ".ngrok.io", ".ngrok-free.app", ".trycloudflare.com")):
            return False

        # Reject cross-origin browser requests to loopback-only operator endpoints
        origin_hdr = (self.headers.get("Origin") or "").strip()
        if origin_hdr and not self._is_loopback_origin(origin_hdr):
            return False

        raw_ip = self.client_address[0] if hasattr(self, "client_address") and self.client_address else "127.0.0.1"
        return raw_ip in ("127.0.0.1", "::1", "localhost")

    @classmethod
    def _check_rate_limit(cls, client_ip: str) -> bool:
        now = time.time()
        key = anonymize_client_ip(client_ip) or client_ip
        with cls._rate_lock:
            timestamps = [t for t in cls._rate_buckets.get(key, []) if (now - t) < 60.0]
            if len(timestamps) >= cls.MAX_REQUESTS_PER_MINUTE:
                cls._rate_buckets[key] = timestamps
                return False
            timestamps.append(now)
            cls._rate_buckets[key] = timestamps
            if len(cls._rate_buckets) > 500:
                cls._rate_buckets = {
                    k: [t for t in v if (now - t) < 60.0]
                    for k, v in cls._rate_buckets.items()
                    if any((now - t) < 60.0 for t in v)
                }
            return True

    def send_cors_headers(
        self,
        status: int = 200,
        content_type: str = "application/json",
        *,
        sensitive: bool = False,
    ):
        origin = (self.headers.get("Origin") or "").strip()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        if not sensitive:
            if not origin:
                self.send_header("Access-Control-Allow-Origin", "*")
            elif self._is_allowed_public_origin(origin):
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Vary", "Origin")
                self.send_header("Access-Control-Allow-Private-Network", "true")
        elif origin and self._is_loopback_origin(origin):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header(
            "Access-Control-Allow-Headers",
            "Content-Type, Authorization, X-Orbit-Session, X-Requested-With",
        )
        self.send_header("Access-Control-Max-Age", "86400")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")

    def _send_json_error(self, status: int, message: str, *, sensitive: bool = False):
        body = json.dumps({"ok": False, "error": message}).encode("utf-8")
        self.send_cors_headers(status, "application/json", sensitive=sensitive)
        if status == 429:
            self.send_header("Retry-After", "60")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_OPTIONS(self):
        self.send_cors_headers(200, "text/plain")
        self.end_headers()

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path in ("/api/health", "/health"):
            body = b'{"status": "ok", "service": "orbit-radar-telemetry"}'
            self.send_cors_headers(200, "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if parsed.path in ("/api/orbit/radar/config", "/api/radar/config"):
            config = self._build_server_config()
            body = json.dumps(config).encode("utf-8")
            self.send_cors_headers(200, "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if parsed.path in ("/api/orbit/radar/action", "/api/radar/action"):
            params = urllib.parse.parse_qs(parsed.query)
            action = params.get("action", [""])[0]
            domain = params.get("domain", [""])[0]
            token = params.get("token", [""])[0]

            if not verify_action_token(domain, action, token):
                self._send_json_error(403, "Invalid or expired action token")
                return

            if action == "stage_retainer":
                enricher = getattr(self.service, "enricher", None) or RadarLeadEnricher()
                enrichment = enricher.enrich_domain(domain=domain)
                stager = getattr(self.service, "proposal_stager", None) or RadarRetainerProposalStager()
                result = stager.stage_campaign(domain=domain, enrichment=enrichment)
                response = {
                    "status": "ok",
                    "action": "stage_retainer",
                    "domain": domain,
                    "deliverables": result,
                    "message": f"Retainer campaign successfully staged for {domain}",
                }
                body = json.dumps(response, indent=2).encode("utf-8")
                self.send_cors_headers(200, "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            self._send_json_error(400, f"Unsupported action: {action}")
            return

        if parsed.path in (
            "/api/orbit/radar/telemetry",
            "/api/radar/telemetry",
            "/api/orbit/radar/leads",
            "/api/radar/leads",
            "/api/orbit/radar/deliverable",
            "/api/radar/deliverable",
            "/api/orbit/radar/tunnel",
            "/api/radar/tunnel",
            "/api/orbit/onboarding",
            "/api/onboarding",
        ):
            if not self._is_authorized_reader():
                self._send_json_error(
                    403,
                    "Forbidden: loopback or Bearer token required for telemetry inspection",
                    sensitive=True,
                )
                return

        if parsed.path in ("/api/orbit/radar/tunnel", "/api/radar/tunnel"):
            state = self.tunnel_watchdog.get_state()
            self._send_json_response(200, {"ok": True, "tunnel": state})
        elif parsed.path in ("/api/orbit/onboarding", "/api/onboarding"):
            q_params = urllib.parse.parse_qs(parsed.query)
            rec = self.service.get_onboarding_record(
                client_reference_id=q_params.get("client_reference_id", [None])[0],
                email=q_params.get("email", [None])[0],
                agency_id=q_params.get("agency_id", [None])[0],
            )
            self._send_json_response(200 if rec else 404, {"ok": bool(rec), "record": rec})
        elif parsed.path in ("/api/orbit/funnel", "/api/funnel"):
            summary = self.service.get_funnel_summary()
            self._send_json_response(200, {"ok": True, **summary})
        elif parsed.path in ("/api/orbit/radar/telemetry", "/api/radar/telemetry"):
            q_params = urllib.parse.parse_qs(parsed.query)
            try:
                limit = max(1, min(200, int(q_params.get("limit", [50])[0])))
            except (TypeError, ValueError):
                self._send_json_error(400, "Invalid limit parameter")
                return
            domain = q_params.get("domain", [None])[0]
            queries = self.service.get_recent_queries(limit=limit, domain=domain)
            stats = self.service.get_query_stats()
            self._send_json_response(200, {"ok": True, "count": len(queries), "stats": stats, "queries": queries})
        elif parsed.path in ("/api/orbit/radar/leads", "/api/radar/leads"):
            q_params = urllib.parse.parse_qs(parsed.query)
            try:
                limit = max(1, min(200, int(q_params.get("limit", [50])[0])))
            except (TypeError, ValueError):
                self._send_json_error(400, "Invalid limit parameter")
                return
            leads = self.service.get_enriched_leads_summary(limit=limit)
            stats = self.service.get_query_stats()
            self._send_json_response(200, {"ok": True, "count": len(leads), "stats": stats, "leads": leads})
        elif parsed.path in ("/api/orbit/radar/deliverable", "/api/radar/deliverable"):
            q_params = urllib.parse.parse_qs(parsed.query)
            domain = q_params.get("domain", [""])[0]
            file_type = q_params.get("file", ["retainer_proposal"])[0]
            res = self.service.get_deliverable_content(domain=domain, file_type=file_type)
            if res.get("ok") and res.get("is_binary") and q_params.get("raw", ["0"])[0] == "1":
                pdf_bytes = Path(res["path"]).read_bytes()
                safe_filename = re.sub(r"[^A-Za-z0-9._-]", "_", str(res.get("filename") or "audit.pdf"))
                self.send_cors_headers(200, "application/pdf")
                self.send_header("Content-Disposition", f'inline; filename="{safe_filename}"')
                self.send_header("Content-Length", str(len(pdf_bytes)))
                self.end_headers()
                self.wfile.write(pdf_bytes)
            else:
                self._send_json_response(200 if res.get("ok") else 404, res)
        else:
            self.send_cors_headers(404, "text/plain")
            self.end_headers()
            self.wfile.write(b"Not Found")

    def _read_post_bytes(self, max_bytes: int) -> Optional[bytes]:
        try:
            content_length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            self._send_json_error(400, "Invalid Content-Length header")
            return None

        if content_length < 0:
            self._send_json_error(400, "Invalid negative Content-Length header")
            return None

        if content_length > max_bytes:
            try:
                self.rfile.read(min(content_length, 65536))
            except Exception:
                pass
            self._send_json_error(413, f"Payload exceeds {max_bytes} byte limit")
            return None

        return self.rfile.read(content_length) if content_length > 0 else b""

    def _send_json_response(self, status_code: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_cors_headers(status_code, "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path in ("/api/stripe/webhook", "/stripe/webhook"):
            raw_bytes = self._read_post_bytes(self.MAX_STRIPE_WEBHOOK_BYTES)
            if raw_bytes is None:
                return
            status_code, res = self.service.handle_stripe_webhook(
                raw_bytes,
                self.headers.get("Stripe-Signature"),
            )
            self._send_json_response(status_code, res)
            return

        if parsed.path in (
            "/api/orbit/radar/telemetry",
            "/api/radar/telemetry",
            "/api/orbit/funnel",
            "/api/funnel",
            "/api/orbit/onboarding",
            "/api/onboarding",
            "/api/orbit/dns-fixpack",
            "/api/dns-fixpack",
        ):
            client_ip = self._extract_client_ip()
            if not self._check_rate_limit(client_ip):
                self._send_json_error(429, "Rate limit exceeded (max 30 telemetry events per minute)")
                return

            raw_bytes = self._read_post_bytes(self.MAX_POST_BODY_BYTES)
            if raw_bytes is None:
                return

            try:
                raw_body = raw_bytes.decode("utf-8") if raw_bytes else "{}"
                data = json.loads(raw_body)
                if not isinstance(data, dict):
                    raise ValueError("Payload must be a JSON object")
            except Exception as ex:
                self._send_json_error(400, f"Invalid JSON payload: {ex}")
                return

            if parsed.path in ("/api/orbit/dns-fixpack", "/api/dns-fixpack"):
                res = self.service.generate_dns_fixpack(data)
            elif parsed.path in ("/api/orbit/funnel", "/api/funnel"):
                res = self.service.record_funnel_events(data)
            elif parsed.path in ("/api/orbit/onboarding", "/api/onboarding") or data.get("event") == "AGENCY_ONBOARDING":
                res = self.service.record_onboarding(data, client_ip=client_ip)
            else:
                res = self.service.record_query(data, client_ip=client_ip)
            self._send_json_response(200 if res.get("ok") else 400, res)
        else:
            self.send_cors_headers(404, "text/plain")
            self.end_headers()
            self.wfile.write(b"Not Found")

    def log_message(self, format_str, *args):
        pass


RadarTelemetryHandler = RadarTelemetryHTTPHandler


def run_server(port: Optional[int] = None, host: str = "127.0.0.1") -> None:
    if port is None:
        port = int(os.environ.get("PORT", 9095))
    server_address = (host, port)
    httpd = http.server.ThreadingHTTPServer(server_address, RadarTelemetryHTTPHandler)
    print(f"[ORBIT-TELEMETRY] Listening on http://{host}:{port}/api/orbit/radar/telemetry")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        httpd.server_close()
        print("\n[ORBIT-TELEMETRY] Server terminated.")


def run_tail(poll_interval: float = 1.0, limit: int = 10) -> None:
    """Streams live incoming perimeter queries to stdout in retro cyber format."""
    service = RadarTelemetryService()
    print("=" * 78)
    print("ORBIT // PERIMETER RADAR TERMINAL - LIVE INBOUND PROBE STREAM")
    print(f"Log source: {service.queries_file}")
    print("Press Ctrl+C to stop.")
    print("=" * 78)

    seen_ids = set()
    initial_queries = service.get_recent_queries(limit=limit)
    for q in reversed(initial_queries):
        seen_ids.add(q.get("id"))
        _print_query_line(q)

    while True:
        try:
            time.sleep(poll_interval)
            latest = service.get_recent_queries(limit=20)
            for q in reversed(latest):
                qid = q.get("id")
                if qid and qid not in seen_ids:
                    seen_ids.add(qid)
                    _print_query_line(q)
        except KeyboardInterrupt:
            print("\n[Tail terminated]")
            break


def _print_query_line(q: Dict[str, Any]) -> None:
    domain = q.get("domain", "unknown")
    score = q.get("score")
    grade = q.get("grade") or "--"
    src = q.get("trigger_source", "submit")
    ts = q.get("timestamp", "")[:19].replace("T", " ")
    score_str = f"{score:>3}/100" if score is not None else "  ---  "
    ua_info = parse_user_agent_summary(q.get("user_agent"), q.get("screen_resolution"))
    print(f"[{ts}] [{grade:^3}] ({score_str}) PROBE: {domain:<26} | {ua_info['summary']} [via: {src}]")


def run_stats() -> None:
    """Prints a structured summary of domain inquiries to stdout."""
    service = RadarTelemetryService()
    stats = service.get_query_stats()
    print("=" * 60)
    print("ORBIT // PERIMETER RADAR TERMINAL INQUIRY METRICS")
    print("=" * 60)
    print(f"Total Radar Probes Logged : {stats['total_probes']}")
    print(f"Unique Domains Audited     : {stats['unique_domains']}")
    print("-" * 60)
    print("Top Probed Domains:")
    for item in stats.get("top_domains", []):
        print(f"  • {item['domain']:<35} : {item['probes']} probe(s)")
    print("-" * 60)
    print("Security Hygiene Breakdown:")
    for grade, count in sorted(stats.get("grade_breakdown", {}).items()):
        print(f"  • Grade {grade:<8} : {count}")
    print("=" * 60)


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="radar_telemetry",
        description="ORBIT Radar Terminal Inbound Query Telemetry Service & Observer",
    )
    parser.add_argument("--tail", action="store_true", help="Live tail inbound queries")
    parser.add_argument("--stats", action="store_true", help="Display inquiry statistics")
    parser.add_argument("--serve", action="store_true", help="Run standalone ingestion HTTP server")
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("PORT", 9095)),
        help="Port for server (default: 9095 or $PORT)",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Host interface (default: 127.0.0.1)")
    parser.add_argument("--probe", help="Emit manual test probe for specified domain")
    parser.add_argument("--enrich", help="Run OSINT enrichment and retainer staging for a domain")
    parser.add_argument("--backfill", action="store_true", help="Enrich and stage proposals for all logged queries")
    parser.add_argument("--tunnel-status", action="store_true", help="Show active public HTTPS tunnel telemetry state")
    parser.add_argument("--verify-tunnel", action="store_true", help="Probe configured tunnel health and update offline/stale state")
    parser.add_argument("--sync-tunnel", help="Record and sync a public HTTPS tunnel base URL or log file")

    args = parser.parse_args()

    if args.verify_tunnel:
        watchdog = RadarTunnelWatchdog()
        state = watchdog.verify_tunnel_health(persist=True)
        print(json.dumps({"ok": state.get("status") == "active", "tunnel": state}, indent=2))
        return 0

    if args.tunnel_status:
        watchdog = RadarTunnelWatchdog()
        print(json.dumps(watchdog.get_state(), indent=2))
        return 0

    if args.sync_tunnel:
        watchdog = RadarTunnelWatchdog()
        raw_arg = args.sync_tunnel.strip()
        if raw_arg.startswith("https://"):
            url = watchdog.extract_tunnel_url(raw_arg) or raw_arg
        else:
            log_path = Path(raw_arg)
            url = watchdog.extract_tunnel_url(log_path.read_text(encoding="utf-8", errors="ignore")) if log_path.exists() else None
        if not url:
            print(json.dumps({"ok": False, "error": f"No tunnel URL found in {raw_arg}"}))
            return 1
        state = watchdog.record_tunnel_rotation(url, sync_assets=True)
        print(json.dumps({"ok": True, "tunnel": state}, indent=2))
        return 0

    if args.probe:
        service = RadarTelemetryService()
        res = service.record_query({"domain": args.probe, "trigger_source": "cli_test"}, enrich_async=False)
        print(json.dumps(res, indent=2))
        return 0

    if args.enrich:
        service = RadarTelemetryService()
        out = service._enrich_stage_and_alert(
            {"domain": service.normalize_domain(args.enrich), "trigger_source": "cli_enrich"},
            network_probe=True,
        )
        print(json.dumps(out.get("proposal") or {}, indent=2))
        return 0

    if args.backfill:
        service = RadarTelemetryService()
        results = service.backfill_existing_queries(network_probe=True)
        print(json.dumps({"backfilled_count": len(results), "results": results}, indent=2))
        return 0

    if args.serve:
        run_server(port=args.port, host=args.host)
        return 0

    if args.tail:
        run_tail()
        return 0

    if args.stats:
        run_stats()
        return 0

    run_stats()
    return 0
