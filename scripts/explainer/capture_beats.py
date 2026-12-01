import argparse
import functools
import http.server
import json
import shutil
import socketserver
import threading
import time
from pathlib import Path
from playwright.sync_api import sync_playwright

REPO_ROOT = Path(__file__).resolve().parents[2]
LANDING_DIR = REPO_ROOT / "landing"

VIEWPORT = {"width": 1312, "height": 820}
DEVICE_SCALE = 1.5
FPS = 30

HYGIENE_CSS = """
#retro-scanlines,
#astro-speech-bubble,
#simple-cat-dock,
#space-station-pod,
#station-touch-drawer,
#astro-tour-spotlight,
#arcade-toast {
    display: none !important;
    visibility: hidden !important;
    opacity: 0 !important;
    pointer-events: none !important;
}
section, div {
    content-visibility: visible !important;
}
"""

INIT_SCRIPT = f"""
try {{ localStorage.setItem('orbit_crt_lines_enabled', 'false'); }} catch(e) {{}}
document.addEventListener('DOMContentLoaded', () => {{
    document.body.classList.add('crt-lines-disabled');
    const st = document.createElement('style');
    st.id = 'v5-hygiene-css';
    st.textContent = {json.dumps(HYGIENE_CSS)};
    document.head.appendChild(st);
}});
"""


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def start_server():
    handler = functools.partial(QuietHandler, directory=str(LANDING_DIR))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{port}"


def load_audio_durations(audio_manifest_path: Path):
    data = json.loads(audio_manifest_path.read_text(encoding="utf-8"))
    durations = {}
    beats = data.get("beats", data)
    if isinstance(beats, dict):
        for k, v in beats.items():
            if isinstance(v, dict) and "duration_sec" in v:
                durations[k] = float(v["duration_sec"])
    elif isinstance(beats, list):
        for item in beats:
            if isinstance(item, dict) and "duration_sec" in item:
                slug = item.get("slug") or item.get("beat") or item.get("id")
                if slug:
                    durations[slug] = float(item["duration_sec"])
    return durations


def apply_hygiene(page):
    page.evaluate(
        """(cssText) => {
            try { localStorage.setItem('orbit_crt_lines_enabled', 'false'); } catch(e) {}
            document.body.classList.add('crt-lines-disabled');
            if (!document.getElementById('v5-hygiene-css')) {
                const st = document.createElement('style');
                st.id = 'v5-hygiene-css';
                st.textContent = cssText;
                document.head.appendChild(st);
            }
            if (window.SimpleCat) {
                if (typeof SimpleCat.hideBubble === 'function') SimpleCat.hideBubble();
                if (typeof SimpleCat.hide === 'function') SimpleCat.hide();
            }
        }""",
        HYGIENE_CSS,
    )


def norm_center(page, selector):
    loc = page.locator(selector).first
    box = loc.bounding_box()
    if not box:
        return 0.5, 0.5
    cx = max(0.02, min(0.98, (box["x"] + box["width"] / 2.0) / VIEWPORT["width"]))
    cy = max(0.02, min(0.98, (box["y"] + box["height"] / 2.0) / VIEWPORT["height"]))
    return round(cx, 4), round(cy, 4)


def scroll_to_selector_centered(page, selector, offset_y=0):
    y = 0
    for _ in range(3):
        y = page.evaluate(
            """([sel, off]) => {
                const el = document.querySelector(sel);
                if (!el) return window.scrollY;
                const rect = el.getBoundingClientRect();
                const absTop = rect.top + window.scrollY;
                const target = Math.max(0, absTop - (window.innerHeight - Math.min(rect.height, window.innerHeight * 0.85)) / 2 + off);
                window.scrollTo({ top: target, behavior: 'instant' });
                return target;
            }""",
            [selector, offset_y],
        )
        time.sleep(0.12)
    return y


def get_selector_target_y(page, selector, offset_y=0):
    return page.evaluate(
        """([sel, off]) => {
            const el = document.querySelector(sel);
            if (!el) return window.scrollY;
            const rect = el.getBoundingClientRect();
            const absTop = rect.top + window.scrollY;
            return Math.max(0, absTop - (window.innerHeight - Math.min(rect.height, window.innerHeight * 0.85)) / 2 + off);
        }""",
        [selector, offset_y],
    )


class BeatRecorder:
    def __init__(self, page, frames_dir: Path, total_frames: int):
        self.page = page
        self.frames_dir = frames_dir
        self.total_frames = total_frames
        if frames_dir.exists():
            shutil.rmtree(frames_dir)
        frames_dir.mkdir(parents=True, exist_ok=True)
        self.counter = 0
        self.frame_files = []
        self.waypoints = []
        self.typing_windows = []
        self.clicks = []
        self.zoom_targets = []
        self.split_t = None

    def now_t(self):
        return round(len(self.frame_files) / FPS, 3)

    def snap(self):
        self.counter += 1
        fname = f"u_{self.counter:04d}.png"
        self.page.screenshot(path=str(self.frames_dir / fname), type="png")
        return fname

    def hold(self, fname: str, count: int):
        for _ in range(max(0, count)):
            self.frame_files.append(fname)

    def snap_and_hold(self, count: int):
        fname = self.snap()
        self.hold(fname, count)
        return fname

    def scroll_transition(self, y0: float, y1: float, steps: int):
        for i in range(1, steps + 1):
            p = i / steps
            ease = 2 * p * p if p < 0.5 else -1 + (4 - 2 * p) * p
            y = y0 + (y1 - y0) * ease
            self.page.evaluate(f"window.scrollTo({{ top: {y:.2f}, behavior: 'instant' }})")
            fname = self.snap()
            self.frame_files.append(fname)

    def type_text(self, selector: str, text: str, frames_per_char: int = 3):
        t0 = self.now_t()
        loc = self.page.locator(selector).first
        loc.click()
        loc.fill("")
        for ch in text:
            loc.type(ch, delay=0)
            fname = self.snap()
            self.hold(fname, frames_per_char)
        t1 = self.now_t()
        self.typing_windows.append({"start_t": t0, "end_t": t1, "text": text, "target": selector})

    def add_wp(self, x, y, label):
        self.waypoints.append({"t": self.now_t(), "x": x, "y": y, "label": label})

    def add_click(self, x, y, label):
        self.clicks.append({"t": self.now_t(), "x": x, "y": y, "label": label})

    def finalize(self):
        if not self.frame_files:
            self.snap_and_hold(self.total_frames)
        while len(self.frame_files) < self.total_frames:
            self.frame_files.append(self.frame_files[-1])
        if len(self.frame_files) > self.total_frames:
            self.frame_files = self.frame_files[: self.total_frames]
        return self.frame_files


def capture_beat(browser, base_url: str, frames_root: Path, slug: str, audio_dur: float):
    pad = 2.2 if slug == "07_proof_cta" else 0.35
    dur_sec = round(audio_dur + pad, 3)
    total_frames = int(round(dur_sec * FPS))

    ctx = browser.new_context(viewport=VIEWPORT, device_scale_factor=DEVICE_SCALE)
    ctx.add_init_script(INIT_SCRIPT)
    page = ctx.new_page()
    rec = BeatRecorder(page, frames_root / slug, total_frames)

    if slug == "01_local_stakes":
        page.goto(f"{base_url}/index.html", wait_until="networkidle")
        apply_hygiene(page)
        page.evaluate("window.scrollTo(0, 0)")
        time.sleep(0.2)

        rec.add_wp(0.5, 0.28, "hero_title")
        rec.snap_and_hold(75)

        y_term = get_selector_target_y(page, "#audit-terminal")
        rec.scroll_transition(0, y_term, 32)
        apply_hygiene(page)

        px, py = norm_center(page, "a:has-text('Preview White-Label PDF')")
        rec.add_wp(px, py, "hover_whitelabel_btn")
        rec.snap_and_hold(45)

        tx, ty = norm_center(page, "#targetDomain")
        rec.add_wp(tx, ty, "rest_target_domain")
        z0 = rec.now_t()
        rec.zoom_targets.append({"start_t": z0, "end_t": round(dur_sec - 0.5, 3), "cx": 0.5, "cy": ty, "scale": 1.10, "label": "audit_terminal_input"})
        rec.snap_and_hold(total_frames - len(rec.frame_files))

    elif slug == "02_montana_doh":
        page.goto(f"{base_url}/index.html", wait_until="networkidle")
        apply_hygiene(page)
        scroll_to_selector_centered(page, "#audit-terminal")
        apply_hygiene(page)

        tx, ty = norm_center(page, "#targetDomain")
        rec.add_wp(tx, ty, "focus_target_domain")
        rec.snap_and_hold(18)

        rec.add_click(tx, ty, "click_target_domain")
        z_type0 = rec.now_t()
        rec.type_text("#targetDomain", "uchicago.edu", frames_per_char=3)
        z_type1 = rec.now_t()
        rec.zoom_targets.append({"start_t": z_type0, "end_t": round(z_type1 + 0.5, 3), "cx": 0.5, "cy": ty, "scale": 1.10, "label": "domain_typing"})

        bx, by = norm_center(page, "#scanBtn")
        rec.add_wp(bx, by, "move_scan_btn")
        rec.snap_and_hold(12)
        rec.add_click(bx, by, "click_scan_btn")
        page.locator("#scanBtn").click()
        rec.snap_and_hold(18)

        page.wait_for_function("() => window._lastAuditResult && window._lastAuditResult.domain === 'uchicago.edu'", timeout=15000)
        apply_hygiene(page)
        time.sleep(0.2)

        y0 = page.evaluate("window.scrollY")
        y_hud = get_selector_target_y(page, "#auditHUD", offset_y=-10)
        rec.scroll_transition(y0, y_hud, 24)
        apply_hygiene(page)

        hx, hy = norm_center(page, "#auditHUD")
        rec.add_wp(hx, min(0.55, hy), "inspect_audit_hud")
        z_hud0 = rec.now_t()
        rec.zoom_targets.append({"start_t": z_hud0, "end_t": round(dur_sec - 0.4, 3), "cx": 0.5, "cy": 0.48, "scale": 1.05, "label": "hud_grade_perimeter_dmarc"})
        rec.snap_and_hold(total_frames - len(rec.frame_files))

    elif slug == "03_pdf_ram":
        page.goto(f"{base_url}/index.html", wait_until="networkidle")
        apply_hygiene(page)
        scroll_to_selector_centered(page, "#audit-terminal")
        apply_hygiene(page)

        px, py = norm_center(page, "a:has-text('Preview White-Label PDF')")
        rec.add_wp(px, py, "hover_preview_pdf")
        rec.snap_and_hold(24)

        rec.add_click(px, py, "click_preview_pdf")
        page.locator("a:has-text('Preview White-Label PDF')").first.click()
        page.wait_for_selector("#pdfFlipbookModal:not(.hidden)", timeout=5000)
        apply_hygiene(page)
        time.sleep(0.3)

        ax, ay = norm_center(page, ".flipbook-agency-name")
        rec.add_wp(ax, ay, "agency_name_header")
        z0 = rec.now_t()
        rec.zoom_targets.append({"start_t": z0, "end_t": round(z0 + 2.4, 3), "cx": 0.5, "cy": 0.38, "scale": 1.08, "label": "whitelabel_agency_header"})
        rec.snap_and_hold(72)

        for step_y in range(12, 241, 12):
            page.evaluate(f"const b=document.querySelector('#pdfFlipbookModal .overflow-y-auto'); if(b) b.scrollTop={step_y};")
            rec.snap_and_hold(1)
        rec.snap_and_hold(total_frames - len(rec.frame_files))

    elif slug == "04_kev_epss":
        page.goto(f"{base_url}/labs.html#kev-epss-radar", wait_until="networkidle")
        apply_hygiene(page)
        scroll_to_selector_centered(page, "#kev-epss-radar", offset_y=20)
        apply_hygiene(page)

        kx, ky = norm_center(page, "#kevRadarKevCount")
        rec.add_wp(kx, ky, "kev_count_badge")
        rec.snap_and_hold(54)

        sx, sy = norm_center(page, "#kevRadarSearchInput")
        rec.add_wp(sx, sy, "move_kev_search")
        rec.snap_and_hold(12)
        rec.add_click(sx, sy, "click_kev_search")
        rec.type_text("#kevRadarSearchInput", "Fortinet", frames_per_char=3)
        time.sleep(0.2)
        rec.snap_and_hold(12)

        first_row = page.locator("#kevRadarResultsGrid > div, #kevRadarResultsGrid > button").first
        rbox = first_row.bounding_box()
        rx = round((rbox["x"] + rbox["width"] / 2.0) / VIEWPORT["width"], 4) if rbox else 0.35
        ry = round((rbox["y"] + rbox["height"] / 2.0) / VIEWPORT["height"], 4) if rbox else 0.62
        rec.add_wp(rx, ry, "select_fortinet_row")
        rec.snap_and_hold(12)
        rec.add_click(rx, ry, "click_fortinet_row")
        first_row.click()
        time.sleep(0.2)

        y0 = page.evaluate("window.scrollY")
        rec.scroll_transition(y0, y0 + 110, 18)
        apply_hygiene(page)

        dx, dy = norm_center(page, "#kevRadarDetailPanel")
        rec.add_wp(dx, min(0.75, dy), "inspect_kev_detail")
        z_det = rec.now_t()
        rec.zoom_targets.append({"start_t": z_det, "end_t": round(dur_sec - 0.3, 3), "cx": 0.5, "cy": 0.56, "scale": 1.04, "label": "kev_detail_panel"})
        rec.snap_and_hold(total_frames - len(rec.frame_files))

    elif slug == "05_takeover_tree":
        page.goto(f"{base_url}/labs.html#takeover-poc-playground", wait_until="networkidle")
        apply_hygiene(page)
        scroll_to_selector_centered(page, "#visualAttackTreeContainer")
        apply_hygiene(page)
        rec.snap_and_hold(18)

        for step_num in (2, 3, 4, 5):
            btn = page.locator(f"#visualAttackTreeContainer button[data-radar-action='attack-tree-step'][data-step='{step_num}']").first
            if btn.count() > 0:
                box = btn.bounding_box()
                if box:
                    bx = round((box["x"] + box["width"] / 2.0) / VIEWPORT["width"], 4)
                    by = round((box["y"] + box["height"] / 2.0) / VIEWPORT["height"], 4)
                    rec.add_wp(bx, by, f"tree_step_{step_num}")
                    rec.add_click(bx, by, f"click_tree_step_{step_num}")
                    btn.click()
                    time.sleep(0.1)
                    rec.snap_and_hold(18)

        y0 = page.evaluate("window.scrollY")
        y_poc = get_selector_target_y(page, "#takeover-poc-playground .card-glass-amber")
        rec.scroll_transition(y0, y_poc, 24)
        apply_hygiene(page)

        pill = page.locator("button[data-labs-action='load-takeover-preset'][data-preset='shopify']").first
        pbox = pill.bounding_box()
        px = round((pbox["x"] + pbox["width"] / 2.0) / VIEWPORT["width"], 4) if pbox else 0.4
        py = round((pbox["y"] + pbox["height"] / 2.0) / VIEWPORT["height"], 4) if pbox else 0.45
        rec.add_wp(px, py, "hover_shopify_pill")
        rec.snap_and_hold(12)
        rec.add_click(px, py, "click_shopify_pill")
        pill.click()
        time.sleep(0.15)

        vx, vy = norm_center(page, "#pocVerdictBadge")
        rec.add_wp(vx, vy, "inspect_poc_verdict")
        z_ver = rec.now_t()
        rec.zoom_targets.append({"start_t": z_ver, "end_t": round(dur_sec - 0.3, 3), "cx": 0.48, "cy": 0.55, "scale": 1.06, "label": "poc_verdict_remediation"})
        rec.snap_and_hold(total_frames - len(rec.frame_files))

    elif slug == "06_cicd_sarif":
        page.goto(f"{base_url}/index.html", wait_until="networkidle")
        apply_hygiene(page)
        scroll_to_selector_centered(page, "#open-source-proof")
        apply_hygiene(page)

        osp_box = page.locator("#open-source-proof").first.bounding_box()
        assert osp_box is not None, "#open-source-proof missing!"
        osp_cy = osp_box["y"] + min(osp_box["height"], VIEWPORT["height"]) / 2.0
        assert 80 <= osp_cy <= VIEWPORT["height"] - 80, f"#open-source-proof not centered: y={osp_box['y']}, h={osp_box['height']}"

        ox, oy = norm_center(page, "#open-source-proof")
        rec.add_wp(ox, min(0.55, oy), "open_source_sarif")
        first_half = int(total_frames * 0.55)
        rec.snap_and_hold(first_half)
        rec.split_t = round(first_half / FPS, 3)

        page.goto(f"{base_url}/labs.html#zk-agency-scorecard", wait_until="networkidle")
        apply_hygiene(page)
        scroll_to_selector_centered(page, "#zk-agency-scorecard")
        apply_hygiene(page)

        bx, by = norm_center(page, "#btnRunZkScorecard")
        rec.add_wp(bx, by, "move_zk_btn")
        rec.snap_and_hold(12)
        rec.add_click(bx, by, "click_run_zk_scorecard")
        page.locator("#btnRunZkScorecard").click()
        rec.snap_and_hold(12)

        page.wait_for_function(
            "() => { const el = document.getElementById('zkFleetSha256Badge'); return el && !el.textContent.includes('In-Memory Ephemeral Mode') && el.textContent.trim().length > 8; }",
            timeout=22000,
        )
        apply_hygiene(page)
        time.sleep(0.15)

        gx, gy = norm_center(page, "#zkFleetGradeBadge")
        rec.add_wp(gx, gy, "inspect_zk_grade")
        z_zk = rec.now_t()
        rec.zoom_targets.append({"start_t": z_zk, "end_t": round(dur_sec - 0.3, 3), "cx": 0.45, "cy": 0.54, "scale": 1.06, "label": "zk_fleet_sha256"})
        rec.snap_and_hold(total_frames - len(rec.frame_files))

    elif slug == "07_proof_cta":
        page.goto(f"{base_url}/benchmark/index.html", wait_until="networkidle")
        apply_hygiene(page)
        page.evaluate("window.scrollTo(0, 0)")
        time.sleep(0.2)

        rec.add_wp(0.5, 0.40, "benchmark_top_cards")
        rec.snap_and_hold(75)

        total_h = page.evaluate("document.documentElement.scrollHeight - window.innerHeight")
        rec.scroll_transition(0, min(total_h, 240), 36)
        rec.add_wp(0.5, 0.52, "benchmark_cli_and_cards")
        rec.snap_and_hold(total_frames - len(rec.frame_files))

    frame_files = rec.finalize()
    ctx.close()

    entry = {
        "slug": slug,
        "duration_sec": dur_sec,
        "audio_duration_sec": round(audio_dur, 4),
        "fps": FPS,
        "frame_count": len(frame_files),
        "unique_png_count": rec.counter,
        "frames_dir": str(frames_root / slug),
        "frame_files": frame_files,
        "cursor_waypoints": rec.waypoints,
        "typing_windows": rec.typing_windows,
        "clicks": rec.clicks,
        "zoom_targets": rec.zoom_targets,
    }
    if rec.split_t is not None:
        entry["split_t"] = rec.split_t
    return entry


def main():
    parser = argparse.ArgumentParser(description="Capture Orbit Security explainer beat frames.")
    parser.add_argument("--audio-manifest", type=Path, required=True, help="Path to audio_manifest.json")
    parser.add_argument("--out-dir", type=Path, required=True, help="Output directory for frames and capture_manifest_v5.json")
    parser.add_argument("beats", nargs="*", help="Optional subset of beat slugs to capture")
    args = parser.parse_args()

    audio_durs = load_audio_durations(args.audio_manifest)
    all_beats = [
        "01_local_stakes",
        "02_montana_doh",
        "03_pdf_ram",
        "04_kev_epss",
        "05_takeover_tree",
        "06_cicd_sarif",
        "07_proof_cta",
    ]
    captures_dir = args.out_dir
    frames_root = captures_dir / "frames_v5"
    manifest_path = captures_dir / "capture_manifest_v5.json"

    manifest = {
        "fps": FPS,
        "viewport": VIEWPORT,
        "device_scale_factor": DEVICE_SCALE,
        "render_width": int(VIEWPORT["width"] * DEVICE_SCALE),
        "render_height": int(VIEWPORT["height"] * DEVICE_SCALE),
        "beats": {},
    }
    if manifest_path.exists():
        try:
            existing = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["beats"] = existing.get("beats", {})
        except Exception:
            pass

    target_beats = args.beats if args.beats else all_beats
    captures_dir.mkdir(parents=True, exist_ok=True)

    server, base_url = start_server()
    print(f"[server] serving {LANDING_DIR} at {base_url}", flush=True)
    try:
        with sync_playwright() as p:
            for slug in target_beats:
                adur = audio_durs[slug]
                print(f"[capture] {slug} (audio={adur:.3f}s)...", flush=True)
                browser = p.chromium.launch(headless=True)
                try:
                    entry = capture_beat(browser, base_url, frames_root, slug, adur)
                finally:
                    browser.close()
                manifest["beats"][slug] = entry
                manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
                print(f"[done] {slug}: {entry['frame_count']} frames ({entry['unique_png_count']} unique PNGs)", flush=True)
    finally:
        server.shutdown()

    print(f"[saved] {manifest_path}", flush=True)


if __name__ == "__main__":
    main()
