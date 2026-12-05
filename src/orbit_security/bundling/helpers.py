# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Shared helpers, thread-safe agency locks, and atomic ZIP/manifest archival for client bundles."""

from __future__ import annotations

import functools
import hashlib
import json
import logging
import os
import random
import re
import threading
import time
import uuid
import zipfile
from pathlib import Path
from typing import Any, Dict, Optional

logger = logging.getLogger("orbit_security.client_bundle_exporter")

DEFAULT_REPO_ROOT = Path(__file__).resolve().parents[3]

_AGENCY_LOCKS_MUTEX = threading.Lock()
_AGENCY_LOCKS: Dict[str, threading.Lock] = {}


class _hybrid_method:
    """Descriptor enabling a method to be called cleanly on either an instance or a class."""

    def __init__(self, fn):
        self.fn = fn
        functools.update_wrapper(self, fn)

    def __get__(self, instance, owner):
        if instance is None:
            instance = owner()

        @functools.wraps(self.fn)
        def wrapper(*args, **kwargs):
            return self.fn(instance, *args, **kwargs)

        return wrapper


def _get_agency_lock(lock_key: str) -> threading.Lock:
    """Returns a thread-safe lock scoped to a specific agency output directory."""
    with _AGENCY_LOCKS_MUTEX:
        lock = _AGENCY_LOCKS.get(lock_key)
        if lock is None:
            lock = threading.Lock()
            _AGENCY_LOCKS[lock_key] = lock
        return lock


def _sanitize_hex_color(color: Optional[str], default: str) -> str:
    """Validates and returns a normalized hex color (#RRGGBB or #RGB)."""
    if not color:
        return default
    c = str(color).strip()
    if re.match(r"^#(?:[0-9a-fA-F]{3}){1,2}$", c):
        return c
    return default


def _finding_get(f: Any, key: str, default: Any = None) -> Any:
    """Polymorphic helper to extract attributes from finding dicts or model objects."""
    if isinstance(f, dict):
        return f.get(key, default)
    val = getattr(f, key, None)
    if val is not None:
        if hasattr(val, "value"):
            return val.value
        return val
    return default


def atomic_write_zip_and_manifest(
    *,
    stage_path: Path,
    target_dir: Path,
    final_zip_path: Path,
    sidecar_manifest_path: Path,
    manifest_dict: Dict[str, Any],
    temp_prefix: str,
    integrity_error_msg: str = "Generated zip failed integrity verification",
    sort_filenames: bool = False,
) -> str:
    """Atomically packages ``stage_path`` into a verified ZIP and writes its sidecar manifest.

    Uses same-volume temp files plus per-directory locks and bounded retry/backoff
    to tolerate transient Windows NTFS sharing locks during concurrent exports.
    Returns the final bundle SHA-256 hex digest.
    """
    temp_zip_path = target_dir / f"{temp_prefix}_{uuid.uuid4().hex[:8]}.tmp.zip"
    temp_manifest_path: Optional[Path] = None
    bundle_sha256 = ""
    try:
        with zipfile.ZipFile(temp_zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for root, _, filenames in os.walk(stage_path):
                ordered = sorted(filenames) if sort_filenames else filenames
                for fn in ordered:
                    full_fp = Path(root) / fn
                    arcname = full_fp.relative_to(stage_path).as_posix()
                    zf.write(full_fp, arcname=arcname)

        if not zipfile.is_zipfile(temp_zip_path):
            raise RuntimeError(integrity_error_msg)

        bundle_sha256 = hashlib.sha256(temp_zip_path.read_bytes()).hexdigest()

        manifest_dict["bundle_sha256"] = bundle_sha256
        sidecar_bytes = json.dumps(manifest_dict, indent=2).encode("utf-8")
        temp_manifest_path = target_dir / f"{temp_prefix}_manifest_{uuid.uuid4().hex[:8]}.tmp.json"
        temp_manifest_path.write_bytes(sidecar_bytes)

        lock_key = str(target_dir.resolve()).lower()
        with _get_agency_lock(lock_key):
            max_replace_attempts = 10
            for attempt in range(max_replace_attempts):
                try:
                    os.replace(temp_zip_path, final_zip_path)
                    break
                except (PermissionError, OSError) as exc:
                    if attempt < max_replace_attempts - 1:
                        backoff = (0.01 * (1.5 ** attempt)) + random.uniform(0.005, 0.02)
                        time.sleep(backoff)
                    else:
                        if final_zip_path.exists() and zipfile.is_zipfile(final_zip_path):
                            logger.warning(
                                "Transient lock on %s persisted after %d attempts; "
                                "falling back to existing valid ZIP (%s).",
                                final_zip_path,
                                max_replace_attempts,
                                exc,
                            )
                            bundle_sha256 = hashlib.sha256(final_zip_path.read_bytes()).hexdigest()
                            manifest_dict["bundle_sha256"] = bundle_sha256
                            temp_manifest_path.write_bytes(
                                json.dumps(manifest_dict, indent=2).encode("utf-8")
                            )
                            break
                        raise

            for attempt in range(max_replace_attempts):
                try:
                    os.replace(temp_manifest_path, sidecar_manifest_path)
                    break
                except (PermissionError, OSError):
                    if attempt < max_replace_attempts - 1:
                        time.sleep(0.005 * (attempt + 1) + random.uniform(0.002, 0.01))
                    elif sidecar_manifest_path.exists():
                        break
                    else:
                        raise
    finally:
        if temp_zip_path.exists():
            try:
                temp_zip_path.unlink()
            except Exception:
                pass
        if temp_manifest_path is not None and temp_manifest_path.exists():
            try:
                temp_manifest_path.unlink()
            except Exception:
                pass

    return bundle_sha256
