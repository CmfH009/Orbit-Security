import os
import sys

from PIL import Image

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from scripts.stage_x_ad_campaign import (
    X_AD_VARIANTS,
    X_CAMPAIGN_CONFIG,
    X_CREATIVE_ASSET_PATH,
    X_TARGETING_CONFIG,
    check_stop_slop,
    format_x_ad_copy,
    validate_url_rfc3986,
    verify_x_campaign,
)


def test_creative_asset_for_x():
    assert X_CREATIVE_ASSET_PATH.exists(), f"Asset missing at {X_CREATIVE_ASSET_PATH}"
    assert X_CREATIVE_ASSET_PATH.stat().st_size > 100_000, "Asset size too small"
    with Image.open(X_CREATIVE_ASSET_PATH) as img:
        w, h = img.size
        assert w == 1024 and h == 1024


def test_x_campaign_zero_dollar_organic_and_objective():
    total = X_CAMPAIGN_CONFIG["total_budget_usd"]
    daily = X_CAMPAIGN_CONFIG["daily_budget_usd"]
    days = X_CAMPAIGN_CONFIG["duration_days"]

    assert total == 0.00
    assert daily == 0.00
    assert days >= 1
    assert round(daily * days, 2) == total
    assert X_CAMPAIGN_CONFIG["distribution_mode"] == "organic_zero_dollar"
    assert X_CAMPAIGN_CONFIG["product_version"] == "1.3.1"
    assert X_CAMPAIGN_CONFIG["objective"] == "Organic Website Traffic"


def test_x_targeting_mesh():
    handles = X_TARGETING_CONFIG["follower_lookalikes"]
    assert "@ShopifyDevs" in handles
    assert "@troyhunt" in handles
    assert "@dhh" in handles

    keywords = X_TARGETING_CONFIG["keywords"]
    assert "Shopify Plus" in keywords
    assert "DMARC" in keywords
    assert "subdomain takeover" in keywords
    assert "MainWP" in keywords

    locations = X_TARGETING_CONFIG["locations"]
    assert "United States" in locations
    assert "United Kingdom" in locations
    assert "Canada" in locations


def test_x_ad_variants_length_utms_rfc3986_and_stop_slop():
    assert {"variant_1", "variant_2", "variant_3"}.issubset(X_AD_VARIANTS.keys())

    combined_copy = []
    for key, v in X_AD_VARIANTS.items():
        assert "utm_source=x" in v["url"]
        assert "utm_medium=organic" in v["url"]
        assert validate_url_rfc3986(v["url"]), f"{key} URL violates RFC 3986 query-before-fragment order"
        assert len(v["tweet_text"]) <= 280, f"{key} tweet text exceeds 280 chars ({len(v['tweet_text'])})"
        assert check_stop_slop(v["tweet_text"]) == [], f"{key} failed stop-slop"
        combined_copy.append(v["tweet_text"])

    joined = "\n".join(combined_copy)
    for token in (
        "--tls-ct",
        "orbit-security diff",
        "--cms-kev",
        "MainWP 1.3.1",
        "monthly-dispatch",
        ".orbit-baseline.json",
        "Colab",
    ):
        assert token in joined, f"Missing v1.3.1 feature token {token!r} across X campaign copy"


def test_verify_x_campaign():
    assert verify_x_campaign() is True


def test_format_x_ad_copy():
    copy_v1 = format_x_ad_copy("variant_1")
    assert "Shopify Plus" in copy_v1
    assert "monthly-dispatch" in copy_v1
    assert "cmfh009.github.io/Orbit-Security" in copy_v1


def test_marketing_docs_and_trilogy_hygiene():
    import json
    from pathlib import Path

    repo_root = Path(__file__).resolve().parent.parent
    trilogy_path = repo_root / "marketing" / "campaigns" / "x_video_trilogy_staged.json"
    trilogy = json.loads(trilogy_path.read_text(encoding="utf-8"))
    assert len(trilogy) == 3
    for item in trilogy:
        assert len(item["tweet_text"]) <= 280, f"{item['id']} exceeds 280 chars"
        assert check_stop_slop(item["tweet_text"]) == [], f"{item['id']} failed stop-slop"
        assert validate_url_rfc3986(item["url"]), f"{item['id']} failed RFC 3986 URL check"
        assert "C:\\Users" not in item["video_path"]
        assert item["fallback_live_video_url"].endswith("orbit_security_explainer_v4.mp4")

    for rel in (
        "marketing/agency_fleet_outreach.md",
        "marketing/facebook_ads.md",
        "marketing/linkedin_strategy.md",
        "marketing/social_growth_playbook.md",
        "marketing/campaigns/dec2026_newsjack_ad_pack.md",
        "marketing/campaigns/orbit_30s_ad_script.md",
    ):
        text = (repo_root / rel).read_text(encoding="utf-8")
        assert "\u2014" not in text, f"Em-dash found in {rel}"
        assert "#pricing?" not in text, f"Broken fragment-before-query URL in {rel}"
        assert "v1.2.4" not in text, f"Stale v1.2.4 found in {rel}"
        assert "14-day zero-risk trial" not in text, f"Unverified trial claim in {rel}"
        assert "20+ premier digital agencies" not in text, f"Unverified agency claim in {rel}"
        assert "git+https://" not in text, f"Stale git+https install in {rel}"

