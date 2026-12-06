import os
import sys

from PIL import Image

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from scripts.stage_meta_ad_campaign import (
    AD_VARIANTS,
    CAMPAIGN_CONFIG,
    CREATIVE_ASSET_PATH,
    TARGETING_CONFIG,
    check_stop_slop,
    format_ad_copy,
    validate_url_rfc3986,
    verify_campaign,
)


def test_creative_asset_properties():
    assert CREATIVE_ASSET_PATH.exists(), f"Creative asset missing at {CREATIVE_ASSET_PATH}"
    assert CREATIVE_ASSET_PATH.stat().st_size > 100_000, "Asset size abnormally small"
    with Image.open(CREATIVE_ASSET_PATH) as img:
        width, height = img.size
        assert width == 1024
        assert height == 1024
        assert img.format in ("JPEG", "JPG")


def test_campaign_zero_dollar_organic_budget_and_pacing():
    total_budget = CAMPAIGN_CONFIG["total_budget_usd"]
    daily_budget = CAMPAIGN_CONFIG["daily_budget_usd"]
    duration_days = CAMPAIGN_CONFIG["duration_days"]

    assert total_budget == 0.00
    assert daily_budget == 0.00
    assert duration_days >= 1
    assert round(daily_budget * duration_days, 2) == total_budget
    assert CAMPAIGN_CONFIG["distribution_mode"] == "organic_zero_dollar"
    assert CAMPAIGN_CONFIG["product_version"] == "1.4.0"
    assert CAMPAIGN_CONFIG["objective"] == "Organic Landing Page Views"


def test_targeting_mesh_parameters():
    locations = TARGETING_CONFIG["locations"]
    assert "United States" in locations
    assert "United Kingdom" in locations
    assert "Canada" in locations

    interests = TARGETING_CONFIG["interests"]
    assert "Shopify Plus" in interests
    assert "Cybersecurity" in interests

    job_titles = TARGETING_CONFIG["job_titles"]
    assert "Founder" in job_titles
    assert "Chief Technology Officer" in job_titles
    assert "Agency Owner" in job_titles

    placements = TARGETING_CONFIG["placements"]
    assert "Facebook Page Feed" in placements
    assert "Instagram Feed" in placements
    assert len(placements) == 2


def test_ad_variants_structure_utms_rfc3986_and_stop_slop():
    assert {"variant_1", "variant_2", "variant_3"}.issubset(AD_VARIANTS.keys())

    combined = []
    for key, variant in AD_VARIANTS.items():
        assert "utm_source=meta" in variant["url"]
        assert "utm_medium=organic_feed" in variant["url"]
        assert "utm_content=astro_pounce" in variant["url"]
        assert validate_url_rfc3986(variant["url"]), f"{key} URL violates RFC 3986 query-before-fragment order"
        assert len(variant["headline"]) <= 40, f"{key} headline too long ({len(variant['headline'])})"
        assert len(variant["description"]) <= 45, f"{key} description too long ({len(variant['description'])})"
        text = f"{variant['primary_text']}\n{variant['headline']}\n{variant['description']}"
        assert check_stop_slop(text) == [], f"{key} failed stop-slop"
        combined.append(text)

    joined = "\n".join(combined)
    for token in (
        "--tls-ct",
        "orbit-security diff",
        "--cms-kev",
        "MainWP 1.4.0",
        "sticky PR scorecards",
        ".orbit-baseline.json",
        "monthly-dispatch",
        "Google Colab",
    ):
        assert token in joined, f"Missing v1.4.0 feature token {token!r} across Meta organic copy"


def test_verify_campaign():
    assert verify_campaign() is True


def test_format_ad_copy():
    formatted_v1 = format_ad_copy("variant_1")
    assert "Shopify Plus" in formatted_v1
    assert "Headline: Automate Agency Security Retainers" in formatted_v1

    formatted_v2 = format_ad_copy("variant_2")
    assert "orbit-security diff" in formatted_v2
    assert "Headline: Zero-Key Drift & PR Security Gate" in formatted_v2
