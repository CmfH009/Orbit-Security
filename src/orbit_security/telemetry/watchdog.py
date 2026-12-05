# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Self-healing public HTTPS telemetry tunnel watchdog."""

from __future__ import annotations

import datetime
import json
import logging
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional

from orbit_security.telemetry.formatting import REPO_ROOT, get_effective_data_dir

logger = logging.getLogger("orbit_security.radar_telemetry")
DEFAULT_TUNNEL_STATE_FILE = get_effective_data_dir() / "radar_tunnel_state.json"


class RadarTunnelWatchdog:
    """Supervises and tracks public HTTPS tunnel URL rotations (e.g., localhost.run / lhr.life)."""

    TUNNEL_URL_REGEX = re.compile(
        r"https://[a-zA-Z0-9.-]+\.(?:lhr\.life|localhost\.run|trycloudflare\.com|ngrok-free\.app|ngrok\.io)",
        re.IGNORECASE,
    )

    def __init__(self, state_file: Optional[Path] = None, repo_root: Optional[Path] = None):
        self.state_file = Path(state_file) if state_file else (get_effective_data_dir() / "radar_tunnel_state.json")
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        self.repo_root = Path(repo_root) if repo_root else REPO_ROOT

    @classmethod
    def extract_tunnel_url(cls, text: str) -> Optional[str]:
        """Extracts the latest public HTTPS tunnel base URL from SSH/tunnel stdout logs."""
        if not text:
            return None
        matches = cls.TUNNEL_URL_REGEX.findall(text)
        if not matches:
            return None
        return matches[-1].rstrip("/")

    def get_state(self) -> Dict[str, Any]:
        """Reads the current persisted tunnel state."""
        if self.state_file.exists():
            try:
                data = json.loads(self.state_file.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
            except Exception:
                pass
        return {
            "tunnel_base_url": None,
            "telemetry_endpoint": None,
            "rotation_count": 0,
            "updated_at": None,
            "status": "uninitialized",
        }

    def _write_state(self, state: Dict[str, Any]) -> None:
        """Atomically persists tunnel state JSON to disk."""
        tmp = self.state_file.with_suffix(".tmp")
        try:
            tmp.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
            tmp.replace(self.state_file)
        except Exception:
            if tmp.exists():
                tmp.unlink()
            raise

    def record_tunnel_rotation(
        self,
        tunnel_base_url: str,
        sync_assets: bool = True,
    ) -> Dict[str, Any]:
        """Persists a newly detected public HTTPS tunnel URL and optionally syncs landing/docs assets."""
        clean_base = (tunnel_base_url or "").strip().rstrip("/")
        if not clean_base.startswith("https://"):
            raise ValueError(f"Invalid HTTPS tunnel URL: {tunnel_base_url}")

        current = self.get_state()
        rotations = int(current.get("rotation_count") or 0)
        if current.get("tunnel_base_url") != clean_base:
            rotations += 1

        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        endpoint = f"{clean_base}/api/orbit/radar/telemetry"
        state = {
            "tunnel_base_url": clean_base,
            "telemetry_endpoint": endpoint,
            "rotation_count": rotations,
            "updated_at": now_iso,
            "last_active_at": now_iso,
            "status": "active",
            "stale": False,
        }
        try:
            self._write_state(state)
        except Exception:
            pass

        if sync_assets:
            self.sync_tunnel_endpoint_in_assets(endpoint, state=state)
        return state

    def verify_tunnel_health(
        self,
        timeout: float = 4.0,
        persist: bool = True,
    ) -> Dict[str, Any]:
        """Probes the configured tunnel endpoint and updates state to offline/stale when unreachable."""
        current = dict(self.get_state())
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        base_url = str(current.get("tunnel_base_url") or "").strip().rstrip("/")
        telemetry_ep = str(current.get("telemetry_endpoint") or "").strip()

        probe_url: Optional[str] = None
        if base_url.startswith(("https://", "http://")):
            probe_url = f"{base_url}/api/health"
        elif telemetry_ep.startswith(("https://", "http://")):
            probe_url = telemetry_ep

        prior_last_active = current.get("last_active_at")
        if not prior_last_active and current.get("status") == "active":
            prior_last_active = current.get("updated_at")

        if not probe_url:
            updated = {
                **current,
                "status": "uninitialized" if current.get("status") == "uninitialized" else "offline",
                "stale": True,
                "updated_at": now_iso,
                "last_checked_at": now_iso,
                "last_active_at": prior_last_active,
                "http_status": None,
                "last_error": "No valid HTTP(S) tunnel URL configured",
            }
            if persist and self.state_file.exists():
                self._write_state(updated)
            return updated

        http_status: Optional[int] = None
        last_error: Optional[str] = None
        reachable = False
        try:
            req = urllib.request.Request(
                probe_url,
                headers={"User-Agent": "OrbitTunnelWatchdog/1.0"},
                method="GET",
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                http_status = int(getattr(resp, "status", 200) or 200)
                reachable = 200 <= http_status < 400
                if not reachable:
                    last_error = f"HTTP {http_status}"
        except urllib.error.HTTPError as exc:
            http_status = int(exc.code)
            err_body = ""
            try:
                err_body = exc.read(160).decode("utf-8", errors="replace").strip()
            except Exception:
                pass
            last_error = f"HTTP {exc.code}: {err_body or exc.reason}"
        except Exception as exc:
            last_error = f"{type(exc).__name__}: {exc}"

        updated = dict(current)
        updated["updated_at"] = now_iso
        updated["last_checked_at"] = now_iso
        updated["http_status"] = http_status
        if reachable:
            updated["status"] = "active"
            updated["stale"] = False
            updated["last_active_at"] = now_iso
            updated["last_error"] = None
        else:
            updated["status"] = "offline"
            updated["stale"] = True
            updated["last_active_at"] = prior_last_active
            updated["last_error"] = last_error

        if persist:
            self._write_state(updated)
        return updated

    def sync_tunnel_endpoint_in_assets(
        self, new_endpoint: str, state: Optional[Dict[str, Any]] = None
    ) -> bool:
        """Updates the public HTTPS tunnel fallback endpoint in landing/assets/orbit_radar.js, docs/, and radar_tunnel_state.json."""
        updated = False
        pattern = re.compile(
            r"addEp\('https://[a-zA-Z0-9.-]+\.(?:lhr\.life|localhost\.run|trycloudflare\.com)/api/orbit/radar/telemetry'\);"
        )
        replacement = f"addEp('{new_endpoint}');"
        for rel_path in ("landing/assets/orbit_radar.js", "docs/assets/orbit_radar.js"):
            target = self.repo_root / rel_path
            if target.exists():
                try:
                    raw = target.read_text(encoding="utf-8")
                    new_raw, count = pattern.subn(replacement, raw)
                    if count > 0 and new_raw != raw:
                        target.write_text(new_raw, encoding="utf-8")
                        updated = True
                except Exception as ex:
                    logger.warning("Failed to sync tunnel endpoint in %s: %s", target, ex)

        public_state = {
            "telemetry_endpoint": new_endpoint,
            "updated_at": (state or {}).get("updated_at")
            or datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "status": "active",
        }
        public_json = json.dumps(public_state, indent=2)
        for state_rel in (
            "landing/assets/radar_tunnel_state.json",
            "docs/assets/radar_tunnel_state.json",
        ):
            state_target = self.repo_root / state_rel
            try:
                state_target.parent.mkdir(parents=True, exist_ok=True)
                state_target.write_text(public_json, encoding="utf-8")
                updated = True
            except Exception as ex:
                logger.warning("Failed to write public tunnel state %s: %s", state_target, ex)
        return updated
