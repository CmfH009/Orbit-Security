"""Briefing delivery helpers (TUI launch, spoken debrief, and delivery marker tracking)."""

from __future__ import annotations

import datetime
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Optional

from orbit_security._runtime_paths import resolve_nova_voice_hook_path

from .pipeline import DEFAULT_BRIEFINGS_DIR


def delivery_marker_path(date_key: str, briefings_dir: Optional[Path] = None) -> Path:
    """Returns the per-day delivery marker path inside the briefings directory."""
    target_dir = Path(briefings_dir) if briefings_dir else DEFAULT_BRIEFINGS_DIR
    return target_dir / f".briefing_delivered_{date_key}"


def write_delivery_marker(date_key: str, briefings_dir: Optional[Path] = None) -> None:
    """Records that today's briefing has been delivered via TUI/voice."""
    try:
        marker = delivery_marker_path(date_key, briefings_dir)
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text(datetime.datetime.now().isoformat(), encoding="utf-8")
    except Exception:
        pass


def speak_via_nova_hook(spoken_summary: str) -> None:
    """Speaks the briefing summary aloud using Nova's local Kokoro voice hook."""
    hook_script = str(resolve_nova_voice_hook_path())
    if os.path.exists(hook_script):
        py314 = r"C:\Python314\python.exe"
        voice_exe = py314 if os.path.exists(py314) else sys.executable
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        subprocess.run([voice_exe, hook_script, "--speak", spoken_summary], creationflags=flags)


def deliver_existing_briefing(
    speak: bool = True,
    tui: bool = True,
    pause: bool = False,
    dry_run: bool = False,
    date_key: Optional[str] = None,
    briefings_dir: Optional[Path] = None,
) -> bool:
    """Delivers an already-generated daily briefing via Windows Terminal TUI and/or voice."""
    target_dir = Path(briefings_dir) if briefings_dir else DEFAULT_BRIEFINGS_DIR
    dk = date_key or datetime.datetime.now().strftime("%Y-%m-%d")
    report_path = target_dir / f"briefing_{dk}.md"
    if not report_path.is_file():
        print(f"[!] Existing briefing not found for {dk}: {report_path}")
        return False

    report = report_path.read_text(encoding="utf-8")
    spoken_summary = "Orbit Security daily briefing is ready in your terminal tab."
    state_path = target_dir / "briefing_state_latest.json"
    if state_path.is_file():
        try:
            state_obj = json.loads(state_path.read_text(encoding="utf-8"))
            if isinstance(state_obj, dict) and state_obj.get("spoken_summary"):
                spoken_summary = str(state_obj["spoken_summary"])
        except Exception:
            pass

    if tui:
        try:
            from .tui import show_briefing_tui

            wt_pid = show_briefing_tui(
                content=report,
                spoken_summary=spoken_summary,
                auto_speak=bool(speak and not dry_run),
                title_suffix=f"briefing_{dk}",
                briefing_file=report_path,
            )
            if wt_pid:
                if not dry_run:
                    write_delivery_marker(dk, target_dir)
                return True
        except Exception as tui_err:
            print(f"[!] Windows Terminal TUI launch error: {tui_err}")

    if speak and not dry_run:
        speak_via_nova_hook(spoken_summary)

    if pause:
        try:
            from .tui import run_briefing_viewer

            run_briefing_viewer(
                briefing_file=report_path,
                spoken_summary=spoken_summary,
                auto_speak=False,
            )
        except Exception:
            pass

    if not dry_run and (speak or tui):
        write_delivery_marker(dk, target_dir)
    return True


def format_scheduled_ad_reminder(
    date_key: str,
    repo_root: Optional[Path] = None,
) -> tuple[str, str]:
    """Return (markdown_section, spoken_line) for any Orbit ad rollout scheduled on date_key."""
    root = Path(repo_root) if repo_root else Path(__file__).resolve().parent.parent.parent.parent
    sched_path = root / "marketing" / "campaigns" / "dec2026_ad_schedule.json"
    if not sched_path.is_file():
        return "", ""
    try:
        data = json.loads(sched_path.read_text(encoding="utf-8"))
        entry = (data.get("days") or {}).get(date_key)
        if not isinstance(entry, dict):
            return "", ""
        lines = [
            "",
            "---",
            "",
            f"## Scheduled Ad Queue ({date_key}: {entry.get('theme', 'Orbit Security Ads')})",
            "",
        ]
        for post in entry.get("posts", []):
            lines.append(f"- [ ] {post}")
        cmds = entry.get("copy_cmds", [])
        if cmds:
            lines.append("")
            lines.append("Quick clipboard copy:")
            lines.append("```powershell")
            lines.extend(cmds)
            lines.append("```")
        spoken = str(entry.get("spoken", "")).strip()
        return "\n".join(lines) + "\n", spoken
    except Exception:
        return "", ""


def acquire_briefing_run_mutex() -> Optional[int]:
    """Acquires a Windows named mutex so scheduled triggers never double-dispatch daily_briefing.py."""
    if os.name != "nt":
        return 1
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.CreateMutexW(None, False, "Local\\OrbitDailyBriefingRunMutex")
        if not handle:
            return None
        if kernel32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
            kernel32.CloseHandle(handle)
            return None
        return int(handle)
    except Exception:
        return 1


def release_briefing_run_mutex(mutex_handle: Optional[int]) -> None:
    """Releases a Windows named mutex handle acquired by acquire_briefing_run_mutex."""
    if os.name == "nt" and isinstance(mutex_handle, int) and mutex_handle > 1:
        try:
            import ctypes

            ctypes.windll.kernel32.CloseHandle(mutex_handle)
        except Exception:
            pass


def forward_to_standalone_briefing(
    *,
    deliver_existing: bool,
    tui: bool,
    gui: bool,
    speak: bool,
    dry_run: bool,
    standalone_src: Optional[Path] = None,
) -> Optional[int]:
    """Forwards legacy daily_briefing.py CLI flags to standalone daily-briefing if installed."""
    target = standalone_src or Path(r"C:\AgyHut\projects\daily-briefing\src")
    if not target.is_dir():
        return None
    env = dict(os.environ)
    env["PYTHONPATH"] = str(target)
    if deliver_existing:
        cmd = [sys.executable, "-m", "daily_briefing.cli", "show"]
        if tui or gui:
            cmd.append("--tui")
        if speak:
            cmd.append("--speak")
        if not (tui or gui or speak):
            cmd.append("--markdown")
        return subprocess.call(cmd, cwd=str(target.parent), env=env)
    think_cmd = [sys.executable, "-m", "daily_briefing.cli", "think"]
    if dry_run:
        think_cmd.extend(["--offline", "--no-voice"])
    rc = subprocess.call(think_cmd, cwd=str(target.parent), env=env)
    if rc == 0 and (tui or gui or speak):
        show_cmd = [sys.executable, "-m", "daily_briefing.cli", "show"]
        if tui or gui:
            show_cmd.append("--tui")
        if speak:
            show_cmd.append("--speak")
        rc = subprocess.call(show_cmd, cwd=str(target.parent), env=env)
    return rc
