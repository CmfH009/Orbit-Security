import json
import os
import sys
from pathlib import Path

from PIL import Image

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from scripts.stage_newsjack_ad_campaign import (
    CAMPAIGN_META,
    CREATIVES_DIR,
    LINKEDIN_NOTES,
    META_ADS,
    NEWS_HOOKS,
    STAGED_JSON_PATH,
    X_ADS,
    build_export_payload,
    check_stop_slop,
    format_ad_for_copy,
    validate_url_rfc3986,
    verify_campaign,
)


def test_all_five_creatives_exist_and_meet_ad_specs():
    expected = {
        "ad_01_easydns_dns_drift.jpg",
        "ad_02_bazaarvoice_dmarc_phish.jpg",
        "ad_03_shopify_dec1_cutoff.jpg",
        "ad_04_cisa_kev_72hr_clock.jpg",
        "ad_05_enterprise_meltdown_retainer.jpg",
    }
    found = {p.name for p in CREATIVES_DIR.glob("*.jpg")}
    assert expected.issubset(found)

    for name in expected:
        p = CREATIVES_DIR / name
        assert p.stat().st_size > 100_000, f"{name} too small"
        with Image.open(p) as img:
            assert img.size == (1024, 1024)
            assert img.format in ("JPEG", "JPG")


def test_x_ads_char_limits_utms_rfc3986_and_stop_slop():
    assert len(X_ADS) == 5
    for ad_id, ad in X_ADS.items():
        assert len(ad["tweet_text"]) <= 280, f"{ad_id} exceeds 280 chars ({len(ad['tweet_text'])})"
        assert "utm_source=x" in ad["url"]
        assert "utm_medium=organic" in ad["url"]
        ok, msg = validate_url_rfc3986(ad["url"])
        assert ok, f"{ad_id} invalid URL: {msg}"
        assert ad["hook"] in NEWS_HOOKS
        assert check_stop_slop(ad["tweet_text"]) == [], f"{ad_id} failed stop-slop"


def test_meta_ads_limits_utms_rfc3986_and_stop_slop():
    assert len(META_ADS) == 5
    for ad_id, ad in META_ADS.items():
        assert len(ad["headline"]) <= 40, f"{ad_id} headline too long ({len(ad['headline'])})"
        assert len(ad["description"]) <= 45, f"{ad_id} description too long ({len(ad['description'])})"
        assert "utm_source=meta" in ad["url"]
        assert "utm_medium=organic_feed" in ad["url"]
        ok, msg = validate_url_rfc3986(ad["url"])
        assert ok, f"{ad_id} invalid URL: {msg}"
        assert ad["hook"] in NEWS_HOOKS
        combined = f"{ad['primary_text']}\n{ad['headline']}\n{ad['description']}"
        assert check_stop_slop(combined) == [], f"{ad_id} failed stop-slop"


def test_linkedin_notes_strict_200_char_cap():
    assert len(LINKEDIN_NOTES) == 3
    for note_id, text in LINKEDIN_NOTES.items():
        assert len(text) <= 200, f"{note_id} exceeds 200 chars ({len(text)})"
        assert check_stop_slop(text) == [], f"{note_id} failed stop-slop"


def test_zero_dollar_organic_budget_and_verify_campaign():
    assert CAMPAIGN_META["distribution_mode"] == "organic_zero_dollar"
    assert CAMPAIGN_META["total_budget_usd"] == 0.00
    assert CAMPAIGN_META["x_budget_usd"] + CAMPAIGN_META["meta_budget_usd"] == 0.00
    assert CAMPAIGN_META["product_version"] == "1.3.1"
    assert verify_campaign(verbose=False) is True


def test_export_payload_staged_json_parity_and_format_copy():
    payload = build_export_payload()
    assert len(payload["x_ads"]) == 5
    assert len(payload["meta_ads"]) == 5
    assert len(payload["linkedin_notes"]) == 3
    assert "easyDNS" in format_ad_for_copy("x_01_easydns")
    assert "Headline:" in format_ad_for_copy("meta_03_shopify")

    staged = json.loads(STAGED_JSON_PATH.read_text(encoding="utf-8"))
    assert staged == payload, "dec2026_newsjack_staged.json drifted from stage_newsjack_ad_campaign.py"
    raw_staged = STAGED_JSON_PATH.read_text(encoding="utf-8")
    assert "v1.2.4" not in raw_staged
    assert "#pricing?" not in raw_staged
    assert "C:\\\\AgyHut" not in raw_staged


def test_thirty_second_video_ad_exists_and_has_valid_streams():
    import subprocess

    video_path = CREATIVES_DIR / "orbit_30s_newsjack_ad.mp4"
    assert video_path.exists(), f"Missing 30s ad video at {video_path}"
    assert video_path.stat().st_size > 500_000, "30s ad video abnormally small"

    probe = subprocess.check_output(
        [
            "ffprobe",
            "-v",
            "error",
            "-show_entries",
            "format=duration:stream=codec_type,width,height",
            "-of",
            "json",
            str(video_path),
        ],
        text=True,
    )
    info = json.loads(probe)
    duration = float(info["format"]["duration"])
    assert 28.0 <= duration <= 32.0, f"Expected ~30s spot, got {duration:.2f}s"
    stream_types = {s["codec_type"] for s in info["streams"]}
    assert {"video", "audio"}.issubset(stream_types)
    video_stream = next(s for s in info["streams"] if s["codec_type"] == "video")
    assert video_stream["width"] == 1920 and video_stream["height"] == 1080


def test_daily_briefing_ad_schedule_hook():
    from scripts.daily_briefing import _format_scheduled_ad_reminder

    for d in ("2026-12-03", "2026-12-04", "2026-12-05", "2026-12-06", "2026-12-07"):
        md, spoken = _format_scheduled_ad_reminder(d)
        assert f"Scheduled Ad Queue ({d}" in md
        assert "stage_newsjack_ad_campaign.py --copy" in md
        assert len(spoken) > 20

    # Self-expires after Dec 7
    assert _format_scheduled_ad_reminder("2026-12-08") == ("", "")
