#!/usr/bin/env python3
"""Orbit Security v1.3.0: Zero-Dollar X Organic Campaign Staging Engine.

Prepares, audits, and stages organic X posts highlighting Orbit Security v1.3.0
features (--tls-ct, orbit-security diff drift webhooks, --cms-kev + MainWP 1.3.0,
sticky GitHub Action PR scorecards + .orbit-baseline.json, monthly PDF dispatch,
and zero-install Google Colab demo) with strict $0 ad spend and stop-slop compliance.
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
X_CREATIVE_ASSET_PATH = REPO_ROOT / "landing" / "assets" / "orbit_cats_pounce.jpg"
V130_CREATIVES_DIR = REPO_ROOT / "marketing" / "assets" / "ads_v130"
DESTINATION_BASE = "https://cmfh009.github.io/Orbit-Security/"
COLAB_DEMO_URL = (
    "https://colab.research.google.com/github/CmfH009/Orbit-Security/blob/main/"
    "tools/orbit_cloud_recon_colab.ipynb"
)

FORBIDDEN_EMOJIS = ("🚀", "🛡️", "🥂", "👉", "🧵", "👇", "🎯", "🐾", "🐦", "💥", "👾")
HASHTAG_RE = re.compile(r"(?:^|\s)#[A-Za-z0-9_]+")

X_CAMPAIGN_CONFIG: dict[str, Any] = {
    "campaign_name": "Orbit Security v1.3.0 - Zero-Dollar X Organic Launch Suite",
    "objective": "Organic Website Traffic",
    "distribution_mode": "organic_zero_dollar",
    "product_version": "1.3.0",
    "total_budget_usd": 0.00,
    "daily_budget_usd": 0.00,
    "duration_days": 5,
    "pacing": "Organic Cadence",
    "destination_base": DESTINATION_BASE,
    "colab_demo_url": COLAB_DEMO_URL,
}

X_TARGETING_CONFIG: dict[str, Any] = {
    "follower_lookalikes": [
        "@ShopifyDevs",
        "@Shopify",
        "@troyhunt",
        "@dhh",
        "@levelsio",
        "@t3dotgg",
    ],
    "keywords": [
        "Shopify Plus",
        "client retainer",
        "DMARC",
        "subdomain takeover",
        "DNS drift",
        "MainWP",
        "CISA KEV",
        "web agency",
    ],
    "locations": ["United States", "United Kingdom", "Canada"],
    "languages": ["English"],
    "placements": ["Organic timeline", "Technical threads", "Community replies"],
}

AD_1_URL = f"{DESTINATION_BASE}?utm_source=x&utm_medium=organic&utm_campaign=v130_retainer#pricing"
AD_2_URL = f"{DESTINATION_BASE}?utm_source=x&utm_medium=organic&utm_campaign=v130_drift_pr"
AD_3_URL = f"{DESTINATION_BASE}?utm_source=x&utm_medium=organic&utm_campaign=v130_colab_demo"

X_AD_VARIANTS: dict[str, dict[str, Any]] = {
    "variant_1": {
        "name": "Agency Retainer & Monthly Dispatch (v1.3.0)",
        "recommended": True,
        "url": AD_1_URL,
        "optional_creative": "marketing/assets/ads_v130/v130_03_monthly_dispatch_colab.jpg",
        "tweet_text": (
            "Shopify Plus and WordPress agencies use Orbit v1.3.0 to automate 1st-of-month "
            "monthly-dispatch white-label PDFs across 15, 40, or 100 sites (with MainWP 1.3.0).\n\n"
            f"{AD_1_URL}"
        ),
    },
    "variant_2": {
        "name": "TLS/CT, Drift Webhooks & Sticky PR Gate (v1.3.0)",
        "recommended": False,
        "url": AD_2_URL,
        "optional_creative": "marketing/assets/ads_v130/v130_01_tls_ct_drift_webhooks.jpg",
        "tweet_text": (
            "Shipped Orbit v1.3.0 on PyPI (pip install orbit-security): --tls-ct shadow-cert checks, "
            "orbit-security diff webhooks, --cms-kev, and sticky PR scorecards + .orbit-baseline.json.\n\n"
            f"{AD_2_URL}"
        ),
    },
    "variant_3": {
        "name": "Zero-Install Google Colab Perimeter Demo (v1.3.0)",
        "recommended": False,
        "url": AD_3_URL,
        "optional_creative": "marketing/assets/ads_v130/v130_02_cms_kev_mainwp_pr_gate.jpg",
        "tweet_text": (
            "Run a passive audit across 52 takeover providers, DMARC/SPF, --tls-ct, and --cms-kev "
            "with zero local install in our Google Colab notebook or browser scanner:\n\n"
            f"{AD_3_URL}"
        ),
    },
}


def check_stop_slop(text: str) -> list[str]:
    """Return list of stop-slop violations found in post copy."""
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


def format_x_ad_copy(variant_key: str) -> str:
    variant = X_AD_VARIANTS[variant_key]
    status = "RECOMMENDED" if variant.get("recommended") else "ALTERNATIVE"
    return (
        f"=== {variant['name']} ({status}) ===\n\n"
        f"Organic X Post Text ({len(variant['tweet_text'])}/280 chars):\n"
        f"{variant['tweet_text']}\n\n"
        f"Destination URL: {variant['url']}\n"
    )


def verify_x_campaign() -> bool:
    print("=" * 65)
    print("ORBIT SECURITY v1.3.0: $0 X ORGANIC CAMPAIGN AUDIT")
    print("=" * 65)

    asset_ok = X_CREATIVE_ASSET_PATH.exists()
    asset_size_kb = round(X_CREATIVE_ASSET_PATH.stat().st_size / 1024, 1) if asset_ok else 0
    img_dim_ok = False
    if asset_ok:
        try:
            with Image.open(X_CREATIVE_ASSET_PATH) as img:
                w, h = img.size
                img_dim_ok = w == 1024 and h == 1024 and X_CREATIVE_ASSET_PATH.stat().st_size > 100_000
                print(
                    f"Primary Creative: {X_CREATIVE_ASSET_PATH.name} ({w}x{h}, {asset_size_kb} KB) "
                    f"[{'PASS' if img_dim_ok else 'FAIL'}]"
                )
        except Exception as exc:
            print(f"Creative Asset Error: {exc} [FAIL]")
    else:
        print(f"Creative Asset Missing: {X_CREATIVE_ASSET_PATH} [FAIL]")

    total = X_CAMPAIGN_CONFIG["total_budget_usd"]
    daily = X_CAMPAIGN_CONFIG["daily_budget_usd"]
    days = X_CAMPAIGN_CONFIG["duration_days"]
    math_ok = (
        total == 0.0
        and daily == 0.0
        and round(daily * days, 2) == total
        and X_CAMPAIGN_CONFIG["distribution_mode"] == "organic_zero_dollar"
    )
    print(f"Budget Guardrail: ${daily:.2f}/day x {days} days = ${total:.2f} ($0 Organic) [{'PASS' if math_ok else 'FAIL'}]")
    print(f"Objective: {X_CAMPAIGN_CONFIG['objective']} ({X_CAMPAIGN_CONFIG['pacing']}) [PASS]")

    v_ok = True
    for _, v in X_AD_VARIANTS.items():
        t_len = len(v["tweet_text"])
        t_pass = t_len <= 280
        has_utm = "utm_source=x" in v["url"] and "utm_medium=organic" in v["url"]
        url_ok = validate_url_rfc3986(v["url"])
        slop = check_stop_slop(v["tweet_text"])
        print(
            f"{v['name']}: Text {t_len}/280 [{'PASS' if t_pass else 'FAIL'}], "
            f"UTM [{'PASS' if has_utm else 'FAIL'}], "
            f"URL [{'PASS' if url_ok else 'FAIL'}], "
            f"Slop [{'CLEAN' if not slop else slop}]"
        )
        if not (t_pass and has_utm and url_ok and not slop):
            v_ok = False

    passed = asset_ok and img_dim_ok and math_ok and v_ok
    print("=" * 65)
    print(f"OVERALL X STAGING STATUS: [{'READY FOR FLIGHT' if passed else 'AUDIT FAILED'}]")
    print("=" * 65)
    return passed


def copy_x_variant_to_clipboard(variant_key: str) -> bool:
    try:
        import pyperclip
        variant = X_AD_VARIANTS[variant_key]
        pyperclip.copy(variant["tweet_text"])
        print(f"[OK] Copied {variant['name']} post to clipboard.")
        print("    -> Paste in X Composer and attach: " + str(X_CREATIVE_ASSET_PATH))
        return True
    except ImportError:
        print("[!] pyperclip not installed. Run: pip install pyperclip", file=sys.stderr)
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Orbit Security v1.3.0: Stage $0 X Organic Campaign")
    parser.add_argument("--verify", action="store_true", help="Run validation audit on all assets & copy")
    parser.add_argument("--preview", action="store_true", help="Print complete X organic package and audience notes")
    parser.add_argument("--copy-variant1", action="store_true", help="Copy Variant 1 (Agency Retainer & Monthly Dispatch)")
    parser.add_argument("--copy-variant2", action="store_true", help="Copy Variant 2 (TLS/CT, Drift Webhooks & Sticky PR Gate)")
    parser.add_argument("--copy-variant3", action="store_true", help="Copy Variant 3 (Zero-Install Google Colab Demo)")
    parser.add_argument("--export-json", action="store_true", help="Output full campaign configuration as JSON")
    args = parser.parse_args()

    if args.export_json:
        data = {
            "campaign": X_CAMPAIGN_CONFIG,
            "targeting": X_TARGETING_CONFIG,
            "creative_asset": "landing/assets/orbit_cats_pounce.jpg",
            "variants": X_AD_VARIANTS,
        }
        print(json.dumps(data, indent=2))
        return 0

    if args.copy_variant1:
        ok = verify_x_campaign()
        copy_x_variant_to_clipboard("variant_1")
        return 0 if ok else 1

    if args.copy_variant2:
        ok = verify_x_campaign()
        copy_x_variant_to_clipboard("variant_2")
        return 0 if ok else 1

    if args.copy_variant3:
        ok = verify_x_campaign()
        copy_x_variant_to_clipboard("variant_3")
        return 0 if ok else 1

    if args.preview:
        ok = verify_x_campaign()
        for key in X_AD_VARIANTS:
            print("\n" + format_x_ad_copy(key))
        print("X ORGANIC AUDIENCE MATRIX:")
        print(f"- Community Accounts: {', '.join(X_TARGETING_CONFIG['follower_lookalikes'])}")
        print(f"- Keywords: {', '.join(X_TARGETING_CONFIG['keywords'])}")
        print(f"- Locations: {', '.join(X_TARGETING_CONFIG['locations'])}")
        print(f"- Placements: {', '.join(X_TARGETING_CONFIG['placements'])}")
        return 0 if ok else 1

    ok = verify_x_campaign()
    print("\nRun with --copy-variant1, --copy-variant2, or --copy-variant3 to copy organic post text.")
    print("Run with --preview to view full organic copy and audience notes.")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
