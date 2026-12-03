"""Regression tests for scripts/bootstrap_ci_fixtures.py."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from scripts.bootstrap_ci_fixtures import bootstrap_all


def test_bootstrap_all_seeds_clean_checkout_for_vault_sync(tmp_path: Path):
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)

    summary = bootstrap_all(tmp_path)
    assert summary["false_positive_archive_items_created"] >= 15
    assert summary["portal_audit_pdfs_created"] >= 3
    assert summary["seeded_vault_queue"] is False
    assert summary["newsjack_ad_jpgs_created"] == 5

    ads_dir = tmp_path / "marketing" / "assets" / "ads_dec2026"
    jpgs = list(ads_dir.glob("*.jpg"))
    assert len(jpgs) == 5
    for jpg in jpgs:
        assert jpg.stat().st_size > 100_000

    if shutil.which("ffmpeg"):
        assert summary["newsjack_ad_videos_created"] == 1
        video = ads_dir / "orbit_30s_newsjack_ad.mp4"
        assert video.exists()
        assert video.stat().st_size > 500_000
        if shutil.which("ffprobe"):
            probe = json.loads(
                subprocess.check_output(
                    [
                        "ffprobe",
                        "-v",
                        "error",
                        "-show_entries",
                        "format=duration:stream=codec_type,width,height",
                        "-of",
                        "json",
                        str(video),
                    ],
                    text=True,
                )
            )
            assert 28.0 <= float(probe["format"]["duration"]) <= 32.0
            stream_types = {s["codec_type"] for s in probe["streams"]}
            assert {"video", "audio"}.issubset(stream_types)
            vstream = next(s for s in probe["streams"] if s["codec_type"] == "video")
            assert vstream["width"] == 1920 and vstream["height"] == 1080

    # Idempotency: re-running must not overwrite or recreate existing assets
    second = bootstrap_all(tmp_path)
    assert second["newsjack_ad_jpgs_created"] == 0
    assert second["newsjack_ad_videos_created"] == 0
