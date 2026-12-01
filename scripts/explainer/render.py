import argparse
import http.server
import json
import math
import re
import socketserver
import subprocess
import threading
from pathlib import Path
from playwright.sync_api import sync_playwright

STAGE_PATH = Path(__file__).resolve().parent / "stage.html"

FPS = 30
XFADE_SEC = 0.30
BEAT_PAD_SEC = 0.35

BEAT_META = [
    {
        "slug": "01_local_stakes",
        "code": "01",
        "title": "LOCAL STAKES · Zero Cloud Lock-In",
        "url": "cmfh009.github.io/Orbit-Security",
        "stat": "$0 Cloud Lock-In · 100% Client-Side",
        "stem": "beat_01_local_stakes.wav",
    },
    {
        "slug": "02_montana_doh",
        "code": "02",
        "title": "MADE IN MONTANA · Zero-Knowledge Browser Audits",
        "url": "cmfh009.github.io/Orbit-Security",
        "stat": "RFC-8484 DoH · Zero Server Storage",
        "stem": "beat_02_montana_doh.wav",
    },
    {
        "slug": "03_pdf_ram",
        "code": "03",
        "title": "WHITE-LABEL REPORTS · Built in Browser RAM",
        "url": "cmfh009.github.io/Orbit-Security",
        "stat": "Generated in RAM · 0 Bytes Uploaded",
        "stem": "beat_03_pdf_ram.wav",
    },
    {
        "slug": "04_kev_epss",
        "code": "04",
        "title": "SECURITY LABS · KEV + EPSS Risk Radar",
        "url": "cmfh009.github.io/Orbit-Security/labs.html",
        "stat": "1,810 KEVs · <5ms Offline Query",
        "stem": "beat_04_kev_epss.wav",
    },
    {
        "slug": "05_takeover_tree",
        "code": "05",
        "title": "TAKEOVER LAB · Live Attack Tree",
        "url": "cmfh009.github.io/Orbit-Security/labs.html",
        "stat": "52 Providers · 76 CNAME Fingerprints",
        "stem": "beat_05_takeover_tree.wav",
    },
    {
        "slug": "06_cicd_sarif",
        "code": "06",
        "title": "DEVSECOPS · GitHub Action & SARIF Fleet",
        "url": "cmfh009.github.io/Orbit-Security",
        "url_after": "cmfh009.github.io/Orbit-Security/labs.html",
        "stat": "SARIF 2.1.0 · SHA-256 Signed Fleet",
        "stem": "beat_06_cicd_sarif.wav",
    },
    {
        "slug": "07_proof_cta",
        "code": "07",
        "title": "VERIFIED BENCHMARKS · Free 5-Second Audit",
        "url": "cmfh009.github.io/Orbit-Security/benchmark/",
        "stat": "4.06s Median Scan · Reproducible CLI",
        "stem": "beat_07_proof_cta.wav",
    },
]


def make_handler(captures_dir: Path):
    class CompositorHTTPHandler(http.server.SimpleHTTPRequestHandler):
        def translate_path(self, path):
            clean = path.split("?", 1)[0].split("#", 1)[0]
            if clean in ("/stage.html", "/stage_v5.html", "/"):
                return str(STAGE_PATH)
            if clean.startswith("/frames_v5/"):
                rel = clean[len("/frames_v5/"):].lstrip("/")
                return str(captures_dir / "frames_v5" / rel)
            return str(STAGE_PATH.parent / clean.lstrip("/"))

        def log_message(self, format, *args):
            pass

    return CompositorHTTPHandler


def start_server(captures_dir: Path):
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), make_handler(captures_dir))
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server, port


def load_json(path: Path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def get_beat_entry(manifest, slug):
    beats = manifest.get("beats", manifest)
    if isinstance(beats, dict) and slug in beats:
        return beats[slug]
    if isinstance(beats, list):
        for b in beats:
            if b.get("slug") == slug or b.get("id") == slug:
                return b
    raise KeyError(f"Beat {slug} not found in manifest")


def build_sfx_events_for_beat(capture_entry: dict, beat_offset: float, beat_duration: float, show_end_card: bool):
    events = []
    for clk in capture_entry.get("clicks", capture_entry.get("click_events", [])):
        t = clk.get("t", 0.0)
        if 0.05 <= t < beat_duration - 0.1:
            events.append(("sfx_click.wav", beat_offset + t, 0.55))
    for typ in capture_entry.get("typing_windows", []):
        t0 = typ.get("start_t", typ.get("start", 0.0))
        t1 = typ.get("end_t", typ.get("end", t0))
        step = max(0.14, (t1 - t0) / max(1, int((t1 - t0) / 0.18)))
        cur = t0
        count = 0
        while cur < t1 and count < 8:
            events.append(("sfx_key.wav", beat_offset + cur, 0.28))
            cur += step
            count += 1
    for zm in capture_entry.get("zoom_targets", capture_entry.get("zoom_events", [])):
        t = zm.get("start_t", zm.get("start", 0.0))
        if 0.1 <= t < beat_duration - 0.2:
            events.append(("sfx_whoosh.wav", beat_offset + t, 0.35))
    if show_end_card:
        ec_t = max(0.5, beat_duration - 4.0)
        events.append(("sfx_chime.wav", beat_offset + ec_t, 0.50))
    return events


def mix_audio_bus(audio_dir: Path, narration_items: list, sfx_events: list, total_duration: float, out_wav: Path):
    lyria_path = audio_dir / "lyria_bed.wav"
    inputs = ["-i", str(lyria_path)]
    filter_parts = []
    mix_labels = []

    fade_out_start = max(0.1, total_duration - 1.5)
    filter_parts.append(
        f"[0:a]atrim=0:{total_duration:.3f},asetpts=PTS-STARTPTS,"
        f"volume=0.55,afade=t=in:st=0:d=0.6,afade=t=out:st={fade_out_start:.3f}:d=1.5[bed]"
    )
    mix_labels.append("[bed]")

    idx = 1
    for stem_path, delay_sec in narration_items:
        inputs.extend(["-i", str(stem_path)])
        ms = int(round(delay_sec * 1000))
        lbl = f"[nar{idx}]"
        filter_parts.append(f"[{idx}:a]adelay={ms}|{ms},volume=1.0{lbl}")
        mix_labels.append(lbl)
        idx += 1

    for sfx_name, g_time, gain in sfx_events:
        sfx_path = audio_dir / sfx_name
        if not sfx_path.exists():
            continue
        inputs.extend(["-i", str(sfx_path)])
        ms = max(0, int(round(g_time * 1000)))
        lbl = f"[sfx{idx}]"
        filter_parts.append(f"[{idx}:a]adelay={ms}|{ms},volume={gain:.2f}{lbl}")
        mix_labels.append(lbl)
        idx += 1

    n_mix = len(mix_labels)
    filter_parts.append(
        f"{''.join(mix_labels)}amix=inputs={n_mix}:duration=longest:normalize=0,"
        f"atrim=0:{total_duration:.3f},asetpts=PTS-STARTPTS[rawmix]"
    )

    raw_mix_wav = out_wav.with_name(out_wav.stem + "_raw.wav")
    subprocess.run([
        "ffmpeg", "-y", *inputs,
        "-filter_complex", ";".join(filter_parts),
        "-map", "[rawmix]",
        "-ar", "48000", "-ac", "2",
        str(raw_mix_wav),
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    p1 = subprocess.run([
        "ffmpeg", "-y", "-i", str(raw_mix_wav),
        "-af", "loudnorm=I=-17.0:TP=-1.5:LRA=8:print_format=json",
        "-f", "null", "-",
    ], capture_output=True, text=True, check=True)
    m = re.search(r"\{[\s\S]*?\}", p1.stderr)
    if m:
        stats = json.loads(m.group(0))
        ln_filter = (
            f"loudnorm=I=-17.0:TP=-1.5:LRA=8:linear=true:"
            f"measured_I={stats['input_i']}:"
            f"measured_LRA={stats['input_lra']}:"
            f"measured_TP={stats['input_tp']}:"
            f"measured_thresh={stats['input_thresh']}:"
            f"offset={stats['target_offset']}"
        )
    else:
        ln_filter = "loudnorm=I=-17.0:TP=-1.5:LRA=8"

    subprocess.run([
        "ffmpeg", "-y", "-i", str(raw_mix_wav),
        "-af", ln_filter,
        "-ar", "48000", "-ac", "2",
        str(out_wav),
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def fmt_srt_time(sec: float) -> str:
    sec = max(0.0, sec)
    h = int(sec // 3600)
    m = int((sec % 3600) // 60)
    s = int(sec % 60)
    ms = int(round((sec - math.floor(sec)) * 1000))
    if ms == 1000:
        s += 1
        ms = 0
    return f"{h:02d}:{m:02d}:{s:02d},{ms:03d}"


def write_srt(chunks_with_offsets: list, out_srt: Path):
    lines = []
    idx = 1
    for offset, chunks in chunks_with_offsets:
        for ch in chunks:
            start = offset + ch["start"]
            end = offset + ch["end"]
            text = " ".join(w["text"] for w in ch.get("words", []))
            if not text.strip():
                continue
            lines.append(f"{idx}")
            lines.append(f"{fmt_srt_time(start)} --> {fmt_srt_time(end)}")
            lines.append(text)
            lines.append("")
            idx += 1
    out_srt.write_text("\n".join(lines), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description="Render Orbit Security explainer master MP4.")
    parser.add_argument("--audio-dir", type=Path, required=True, help="Directory with audio_manifest.json, stems, bed, SFX")
    parser.add_argument("--captures-dir", type=Path, required=True, help="Directory with capture_manifest_v5.json and frames_v5/")
    parser.add_argument("--out-mp4", type=Path, required=True, help="Destination MP4 file path")
    args = parser.parse_args()

    audio_manifest = load_json(args.audio_dir / "audio_manifest.json")
    capture_manifest = load_json(args.captures_dir / "capture_manifest_v5.json")
    work_dir = args.out_mp4.parent
    work_dir.mkdir(parents=True, exist_ok=True)

    server, port = start_server(args.captures_dir)
    timeline_beats = []
    narration_items = []
    sfx_events = []
    srt_data = []

    cum = 0.0
    for i, meta in enumerate(BEAT_META):
        slug = meta["slug"]
        a_entry = get_beat_entry(audio_manifest, slug)
        c_entry = get_beat_entry(capture_manifest, slug)
        is_last = (i == len(BEAT_META) - 1)
        beat_dur = float(a_entry["duration_sec"]) + (BEAT_PAD_SEC if not is_last else 2.2)
        offset = cum

        raw_zooms = c_entry.get("zoom_targets", c_entry.get("zoom_events", []))
        zoom_events = [
            {
                "start": z.get("start_t", z.get("start", 0.0)),
                "end": z.get("end_t", z.get("end", 0.0)),
                "cx": z.get("cx", 0.5),
                "cy": z.get("cy", 0.5),
                "zoom": z.get("scale", z.get("zoom", 1.10)),
            }
            for z in raw_zooms
        ]

        stat_start = 1.2
        stat_end = min(beat_dur - 0.8, 5.0)
        if is_last:
            end_card_start = max(1.0, beat_dur - 4.0)
            stat_end = min(stat_end, end_card_start - 0.4)
        else:
            end_card_start = 9999.0

        timeline_beats.append({
            "slug": slug,
            "offset": offset,
            "duration": beat_dur,
            "chapter_code": meta["code"],
            "chapter_title": meta["title"],
            "chrome_url": meta["url"],
            "chrome_url_after": meta.get("url_after"),
            "url_switch_t": c_entry.get("split_t"),
            "stat_text": meta["stat"],
            "stat_start": stat_start,
            "stat_end": stat_end,
            "frame_base_url": f"http://127.0.0.1:{port}/frames_v5/{slug}",
            "frame_files": c_entry["frame_files"],
            "caption_chunks": a_entry.get("caption_chunks", []),
            "zoom_events": zoom_events,
            "cursor_waypoints": c_entry.get("cursor_waypoints", []),
            "click_events": c_entry.get("clicks", c_entry.get("click_events", [])),
            "show_end_card": is_last,
            "end_card_start": end_card_start,
        })

        narration_items.append((args.audio_dir / meta["stem"], offset))
        sfx_events.extend(build_sfx_events_for_beat(c_entry, offset, beat_dur, is_last))
        srt_data.append((offset, a_entry.get("caption_chunks", [])))
        cum += beat_dur - (XFADE_SEC if not is_last else 0.0)

    total_duration = cum
    total_frames = int(round(total_duration * FPS))

    mix_wav = work_dir / f"{args.out_mp4.stem}_audio.wav"
    print(f"[audio] Mixing {total_duration:.2f}s audio bus + 2-pass loudnorm...", flush=True)
    mix_audio_bus(args.audio_dir, narration_items, sfx_events, total_duration, mix_wav)

    out_srt = args.out_mp4.with_suffix(".srt")
    write_srt(srt_data, out_srt)

    timeline_cfg = {
        "fps": FPS,
        "xfade_sec": XFADE_SEC,
        "total_frames": total_frames,
        "total_duration": total_duration,
        "beats": timeline_beats,
    }

    ff_log = work_dir / f"{args.out_mp4.stem}.ffmpeg.log"
    cmd = [
        "ffmpeg", "-y", "-loglevel", "error",
        "-f", "image2pipe", "-vcodec", "png", "-framerate", str(FPS), "-i", "-",
        "-i", str(mix_wav),
        "-vf", "scale=in_range=full:out_range=tv:out_color_matrix=bt709,format=yuv420p",
        "-c:v", "libx264", "-preset", "slow", "-crf", "15",
        "-profile:v", "high", "-level", "4.2",
        "-x264-params", "aq-mode=3:aq-strength=0.8:deblock=-1,-1",
        "-colorspace", "bt709", "-color_primaries", "bt709", "-color_trc", "bt709", "-color_range", "tv",
        "-c:a", "aac", "-b:a", "192k", "-ar", "48000", "-ac", "2",
        "-shortest", "-movflags", "+faststart",
        str(args.out_mp4),
    ]

    try:
        with sync_playwright() as p, open(ff_log, "wb") as log_f:
            proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=log_f)
            browser = None
            page = None
            try:
                for f_idx in range(total_frames):
                    if browser is None or f_idx % 600 == 0:
                        if page is not None:
                            page.close()
                            page = None
                        if browser is not None:
                            browser.close()
                        browser = p.chromium.launch(args=["--disable-dev-shm-usage"])

                    if page is None or f_idx % 200 == 0:
                        if page is not None:
                            page.close()
                        page = browser.new_page(viewport={"width": 1920, "height": 1080}, device_scale_factor=1)
                        page.goto(f"http://127.0.0.1:{port}/stage.html", wait_until="load")
                        page.evaluate("(cfg) => window.initTimeline(cfg)", timeline_cfg)

                    for attempt in range(2):
                        try:
                            page.evaluate("(idx) => window.renderFrame(idx)", f_idx)
                            png_bytes = page.screenshot(type="png")
                            break
                        except Exception:
                            if attempt == 1:
                                raise
                            for obj in (page, browser):
                                if obj is not None:
                                    try:
                                        obj.close()
                                    except Exception:
                                        pass
                            browser = p.chromium.launch(args=["--disable-dev-shm-usage"])
                            page = browser.new_page(viewport={"width": 1920, "height": 1080}, device_scale_factor=1)
                            page.goto(f"http://127.0.0.1:{port}/stage.html", wait_until="load")
                            page.evaluate("(cfg) => window.initTimeline(cfg)", timeline_cfg)

                    proc.stdin.write(png_bytes)
                    if f_idx % 60 == 0 or f_idx == total_frames - 1:
                        print(f"[render] frame {f_idx + 1}/{total_frames}", flush=True)

                proc.stdin.close()
                ret = proc.wait()
                if ret != 0:
                    err = ff_log.read_text(encoding="utf-8", errors="replace")
                    raise RuntimeError(f"ffmpeg failed: {err[-1000:]}")
            except Exception:
                proc.kill()
                raise
            finally:
                for obj in (page, browser):
                    if obj is not None:
                        try:
                            obj.close()
                        except Exception:
                            pass
    finally:
        server.server_close()

    print(f"Master complete: {args.out_mp4} ({total_duration:.2f}s, {total_frames} frames)", flush=True)


if __name__ == "__main__":
    main()
