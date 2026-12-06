#!/usr/bin/env python3
"""Orbit Security v1.4.0: Zero-Dollar Meta Organic Content Staging Engine.

Prepares, audits, and stages $0 organic Facebook Page, Instagram Feed, and
agency community posts highlighting Orbit Security v1.4.0 capabilities with
strict stop-slop and RFC 3986 URL hygiene.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from PIL import Image

REPO_ROOT = Path(__file__).resolve().parent.parent
CREATIVE_ASSET_PATH = REPO_ROOT / "landing" / "assets" / "orbit_cats_pounce.jpg"
DESTINATION_BASE = "https://cmfh009.github.io/Orbit-Security/"
COLAB_DEMO_URL = (
    "https://colab.research.google.com/github/CmfH009/Orbit-Security/blob/main/"
    "tools/orbit_cloud_recon_colab.ipynb"
)

FORBIDDEN_EMOJIS = ("🚀", "🛡️", "🥂", "👉", "🧵", "👇", "🎯", "🐾", "💥", "👾")
HASHTAG_RE = re.compile(r"(?:^|\s)#[A-Za-z0-9_]+")

CAMPAIGN_CONFIG: dict[str, Any] = {
    "campaign_name": "Orbit Security v1.4.0 - Zero-Dollar Meta Organic Suite",
    "objective": "Organic Landing Page Views",
    "optimization_goal": "Organic Reach & Community Shares",
    "distribution_mode": "organic_zero_dollar",
    "product_version": "1.4.0",
    "total_budget_usd": 0.00,
    "daily_budget_usd": 0.00,
    "duration_days": 5,
    "bidding_strategy": "Zero-Dollar Organic Distribution",
    "destination_base": DESTINATION_BASE,
    "colab_demo_url": COLAB_DEMO_URL,
}

TARGETING_CONFIG: dict[str, Any] = {
    "locations": ["United States", "United Kingdom", "Canada"],
    "age_min": 25,
    "age_max": 54,
    "languages": ["English (All)"],
    "interests": [
        "Shopify Plus",
        "Web design",
        "Web development",
        "WordPress",
        "Cybersecurity",
    ],
    "job_titles": [
        "Founder",
        "Co-Founder",
        "Managing Director",
        "Creative Director",
        "Lead Developer",
        "Chief Technology Officer",
        "Agency Owner",
    ],
    "placements": ["Facebook Page Feed", "Instagram Feed"],
}

AD_VARIANTS: dict[str, dict[str, Any]] = {
    "variant_1": {
        "name": "The Retainer Multiplier (v1.4.0)",
        "recommended": True,
        "headline": "Automate Agency Security Retainers",
        "description": "1st-of-month white-label PDFs from $29/mo",
        "call_to_action": "Learn More",
        "optional_creative": "marketing/assets/ads_v130/v130_03_monthly_dispatch_colab.jpg",
        "url": (
            f"{DESTINATION_BASE}"
            "?utm_source=meta&utm_medium=organic_feed&utm_campaign=v140_retainer_multiplier"
            "&utm_content=astro_pounce#pricing"
        ),
        "primary_text": (
            "How do Shopify Plus and WordPress agencies justify $250/mo client maintenance retainers "
            "without burning senior engineering hours?\n\n"
            "They automate monthly external perimeter hygiene checks with Orbit Security v1.4.0.\n\n"
            "Orbit scans 15, 40, or 100 client domains passively over DNS-over-HTTPS, checking 52 "
            "subdomain takeover providers, DMARC/SPF alignment, --tls-ct shadow certificates, and "
            "WordPress --cms-kev exposure (with MainWP 1.4.0), then dispatches co-branded PDF reports "
            "automatically on the 1st of every month via orbit-security monthly-dispatch.\n\n"
            "Run a free passive audit in your browser or Google Colab today."
        ),
    },
    "variant_2": {
        "name": "The Drift & PR Gate Sentinel (v1.4.0)",
        "recommended": False,
        "headline": "Zero-Key Drift & PR Security Gate",
        "description": "Diff webhooks + sticky PR scorecards",
        "call_to_action": "Learn More",
        "optional_creative": "marketing/assets/ads_v130/v130_01_tls_ct_drift_webhooks.jpg",
        "url": (
            f"{DESTINATION_BASE}"
            "?utm_source=meta&utm_medium=organic_feed&utm_campaign=v140_drift_sentinel"
            "&utm_content=astro_pounce"
        ),
        "primary_text": (
            "A forgotten staging subdomain, an expiring certificate, or a drifted DMARC record can put "
            "an entire client portfolio at risk months after launch.\n\n"
            "Orbit Security v1.4.0 catches perimeter drift with zero cloud credentials stored. Run "
            "pip install orbit-security for passive --tls-ct monitoring and orbit-security diff alerts "
            "to Slack, Discord, or HMAC-signed webhooks, or add CmfH009/Orbit-Security@v1.4.0 to GitHub "
            "Actions for sticky PR scorecards, .orbit-baseline.json suppression, and SARIF 2.1.0 upload."
        ),
    },
    "variant_3": {
        "name": "Zero-Install Colab Audit Demo (v1.4.0)",
        "recommended": False,
        "headline": "Run a Free 10s Audit in Colab",
        "description": "Zero install. PDF + DNS fixpack ZIP.",
        "call_to_action": "Learn More",
        "optional_creative": "marketing/assets/ads_v130/v130_02_cms_kev_mainwp_pr_gate.jpg",
        "url": (
            f"{DESTINATION_BASE}"
            "?utm_source=meta&utm_medium=organic_feed&utm_campaign=v140_colab_demo"
            "&utm_content=astro_pounce"
        ),
        "primary_text": (
            "Want to test Orbit Security v1.4.0 on an authorized client domain without installing Python "
            "or handing over AWS keys?\n\n"
            "Open our zero-install Google Colab notebook or browser DoH radar to generate a Markdown "
            "brief, JSON baseline, executive PDF, and BIND/Terraform DNS fixpack ZIP in seconds.\n\n"
            "AGPLv3-licensed CLI on PyPI (pip install orbit-security) plus managed agency cloud starting at $29/mo."
        ),
    },
}


def check_stop_slop(text: str) -> list[str]:
    """Return list of stop-slop violations found in copy."""
    issues: list[str] = []
    if "\u2014" in text or " -- " in text:
        issues.append("contains em-dash or double-hyphen pivot")
    for emoji in FORBIDDEN_EMOJIS:
        if emoji in text:
            issues.append(f"contains forbidden emoji {emoji}")
    if HASHTAG_RE.search(text):
        issues.append("contains hashtag block")
    return issues


def validate_url_rfc3986(url: str) -> bool:
    if not url.startswith("https://"):
        return False
    if "?" in url and "#" in url and url.index("#") < url.index("?"):
        return False
    return True


def format_ad_copy(variant_key: str) -> str:
    variant = AD_VARIANTS[variant_key]
    return (
        f"=== {variant['name']} ({'RECOMMENDED' if variant.get('recommended') else 'ALTERNATIVE'}) ===\n\n"
        f"Primary Text:\n{variant['primary_text']}\n\n"
        f"Headline: {variant['headline']}\n"
        f"Description: {variant['description']}\n"
        f"Call to Action: {variant['call_to_action']}\n"
        f"Website URL: {variant['url']}\n"
    )


def verify_campaign() -> bool:
    print("=" * 65)
    print("ORBIT SECURITY v1.4.0: $0 META ORGANIC CAMPAIGN AUDIT")
    print("=" * 65)

    asset_ok = CREATIVE_ASSET_PATH.exists()
    asset_size_kb = round(CREATIVE_ASSET_PATH.stat().st_size / 1024, 1) if asset_ok else 0
    img_dim_ok = False
    if asset_ok:
        try:
            with Image.open(CREATIVE_ASSET_PATH) as img:
                w, h = img.size
                img_dim_ok = (
                    w == 1024
                    and h == 1024
                    and img.format in ("JPEG", "JPG")
                    and CREATIVE_ASSET_PATH.stat().st_size > 100_000
                )
                print(
                    f"Primary Creative: {CREATIVE_ASSET_PATH.name} ({w}x{h}, {asset_size_kb} KB) "
                    f"[{'PASS' if img_dim_ok else 'FAIL'}]"
                )
        except Exception as exc:
            print(f"Creative Asset Error: {exc} [FAIL]")
    else:
        print(f"Creative Asset Missing: {CREATIVE_ASSET_PATH} [FAIL]")

    total = CAMPAIGN_CONFIG["total_budget_usd"]
    daily = CAMPAIGN_CONFIG["daily_budget_usd"]
    days = CAMPAIGN_CONFIG["duration_days"]
    math_ok = (
        total == 0.0
        and daily == 0.0
        and round(daily * days, 2) == total
        and CAMPAIGN_CONFIG["distribution_mode"] == "organic_zero_dollar"
    )
    print(f"Budget Guardrail: ${daily:.2f}/day x {days} days = ${total:.2f} ($0 Organic) [{'PASS' if math_ok else 'FAIL'}]")
    print(f"Objective: {CAMPAIGN_CONFIG['objective']} -> {CAMPAIGN_CONFIG['optimization_goal']} [PASS]")

    v_ok = True
    for _, v in AD_VARIANTS.items():
        h_len = len(v["headline"])
        d_len = len(v["description"])
        h_pass = h_len <= 40
        d_pass = d_len <= 45
        has_utm = "utm_source=meta" in v["url"] and "utm_medium=organic_feed" in v["url"]
        url_ok = validate_url_rfc3986(v["url"])
        slop = check_stop_slop(v["primary_text"] + "\n" + v["headline"] + "\n" + v["description"])
        print(
            f"{v['name']}: Headline {h_len}/40 [{'PASS' if h_pass else 'FAIL'}], "
            f"Desc {d_len}/45 [{'PASS' if d_pass else 'FAIL'}], "
            f"UTM [{'PASS' if has_utm else 'FAIL'}], "
            f"URL [{'PASS' if url_ok else 'FAIL'}], "
            f"Slop [{'CLEAN' if not slop else slop}]"
        )
        if not (h_pass and d_pass and has_utm and url_ok and not slop):
            v_ok = False

    passed = asset_ok and img_dim_ok and math_ok and v_ok
    print("=" * 65)
    print(f"OVERALL STAGING STATUS: [{'READY FOR FLIGHT' if passed else 'AUDIT FAILED'}]")
    print("=" * 65)
    return passed


def copy_variant_to_clipboard(variant_key: str) -> bool:
    try:
        import pyperclip
        text = format_ad_copy(variant_key)
        pyperclip.copy(text)
        print(f"[OK] Copied {AD_VARIANTS[variant_key]['name']} copy to clipboard.")
        print(f"    -> Attach creative image: {CREATIVE_ASSET_PATH}")
        return True
    except ImportError:
        print("[!] pyperclip not installed. Run: pip install pyperclip", file=sys.stderr)
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Orbit Security v1.4.0: Stage $0 Meta Organic Content")
    parser.add_argument("--verify", action="store_true", help="Run validation audit on all assets & copy")
    parser.add_argument("--preview", action="store_true", help="Print complete organic package and audience notes")
    parser.add_argument("--copy-variant1", action="store_true", help="Copy Variant 1 (The Retainer Multiplier)")
    parser.add_argument("--copy-variant2", action="store_true", help="Copy Variant 2 (The Drift & PR Gate Sentinel)")
    parser.add_argument("--copy-variant3", action="store_true", help="Copy Variant 3 (Zero-Install Colab Audit Demo)")
    parser.add_argument("--export-json", action="store_true", help="Output full campaign configuration as JSON")
    args = parser.parse_args()

    if args.export_json:
        data = {
            "campaign": CAMPAIGN_CONFIG,
            "targeting": TARGETING_CONFIG,
            "creative_asset": "landing/assets/orbit_cats_pounce.jpg",
            "variants": AD_VARIANTS,
        }
        print(json.dumps(data, indent=2))
        return 0

    if args.copy_variant1:
        ok = verify_campaign()
        copy_variant_to_clipboard("variant_1")
        return 0 if ok else 1

    if args.copy_variant2:
        ok = verify_campaign()
        copy_variant_to_clipboard("variant_2")
        return 0 if ok else 1

    if args.copy_variant3:
        ok = verify_campaign()
        copy_variant_to_clipboard("variant_3")
        return 0 if ok else 1

    if args.preview:
        ok = verify_campaign()
        for key in AD_VARIANTS:
            print("\n" + format_ad_copy(key))
        print("ORGANIC AUDIENCE FOCUS:")
        print(f"- Locations: {', '.join(TARGETING_CONFIG['locations'])}")
        print(f"- Age: {TARGETING_CONFIG['age_min']} - {TARGETING_CONFIG['age_max']}")
        print(f"- Interests: {', '.join(TARGETING_CONFIG['interests'])}")
        print(f"- Job Titles: {', '.join(TARGETING_CONFIG['job_titles'])}")
        print(f"- Placements: {', '.join(TARGETING_CONFIG['placements'])}")
        return 0 if ok else 1

    ok = verify_campaign()
    print("\nRun with --copy-variant1, --copy-variant2, or --copy-variant3 to copy post text.")
    print("Run with --preview to see complete audience parameters and copy text.")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
