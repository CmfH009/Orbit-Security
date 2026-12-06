#!/usr/bin/env python3
"""Orbit Security: December 2026 Breaking-News Organic Campaign Staging Engine (v1.4.0).

Validates, exports, and copies ready-to-post zero-dollar X, Meta organic, and LinkedIn
variants grounded in verified late-November / early-December 2026 security incidents
and Orbit Security v1.4.0 capabilities.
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
CREATIVES_DIR = REPO_ROOT / "marketing" / "assets" / "ads_dec2026"
V130_CREATIVES_DIR = REPO_ROOT / "marketing" / "assets" / "ads_v130"
STAGED_JSON_PATH = REPO_ROOT / "marketing" / "campaigns" / "dec2026_newsjack_staged.json"
DESTINATION_BASE = "https://cmfh009.github.io/Orbit-Security/"
COLAB_DEMO_URL = (
    "https://colab.research.google.com/github/CmfH009/Orbit-Security/blob/main/"
    "tools/orbit_cloud_recon_colab.ipynb"
)

FORBIDDEN_EMOJIS = ("🚀", "🛡️", "🥂", "👉", "🧵", "👇", "🎯", "🐾", "💥", "👾", "📊", "💡")
HASHTAG_RE = re.compile(r"(?:^|\s)#[A-Za-z0-9_]+")

CAMPAIGN_META: dict[str, Any] = {
    "campaign_id": "orbit_dec2026_newsjack_v140",
    "campaign_name": "Orbit Security v1.4.0 - Dec 2026 Organic Breaking-News Suite",
    "created_date": "2026-12-05",
    "product_version": "1.4.0",
    "distribution_mode": "organic_zero_dollar",
    "total_budget_usd": 0.00,
    "x_budget_usd": 0.00,
    "meta_budget_usd": 0.00,
    "daily_budget_per_channel_usd": 0.00,
    "duration_days": 5,
    "destination_base": DESTINATION_BASE,
    "colab_demo_url": COLAB_DEMO_URL,
}

NEWS_HOOKS: dict[str, dict[str, str]] = {
    "easydns": {
        "date": "2026-11-26",
        "headline": "easyDNS / easyRoute53 breach (~600 AWS BYOK keys, 28,941 unsalted SHA-256 mail hashes)",
    },
    "bazaarvoice": {
        "date": "2026-11-30",
        "headline": "Bazaarvoice supply-chain breach (5-week lag; dm & Noel Leeming order data exposed)",
    },
    "shopify_dec1": {
        "date": "2026-12-01",
        "headline": "Shopify storefront Network Access allowed_sources enforcement (Jan 1, 2027 delisting cutoff)",
    },
    "cisa_kev": {
        "date": "2026-11-30",
        "headline": "CISA KEV CVE-2026-61500 Rejetto HFS CVSS 9.3 RCE (Dec 3 BOD 26-04 deadline)",
    },
    "breach_wave": {
        "date": "2026-12-02",
        "headline": "BRED Banque Populaire offline, Pacific Blue Cross (1.7M), pCloud Pass vault exfiltration",
    },
}

X_ADS: dict[str, dict[str, Any]] = {
    "x_01_easydns": {
        "name": "easyDNS Zero-Key Perimeter & TLS/CT Pitch",
        "hook": "easydns",
        "creative": CREATIVES_DIR / "ad_01_easydns_dns_drift.jpg",
        "url": f"{DESTINATION_BASE}?utm_source=x&utm_medium=organic&utm_campaign=dec2026_easydns",
        "tweet_text": (
            "easyDNS lost ~600 customer AWS keys and 28,941 unsalted mail hashes.\n\n"
            "Orbit v1.4.0 runs passive DoH, --tls-ct shadow-cert checks, and diff drift alerts with zero API keys:\n\n"
            f"{DESTINATION_BASE}?utm_source=x&utm_medium=organic&utm_campaign=dec2026_easydns"
        ),
    },
    "x_02_bazaarvoice": {
        "name": "Bazaarvoice Post-Cyber-Five DMARC & CMS KEV",
        "hook": "bazaarvoice",
        "creative": CREATIVES_DIR / "ad_02_bazaarvoice_dmarc_phish.jpg",
        "url": f"{DESTINATION_BASE}?utm_source=x&utm_medium=organic&utm_campaign=dec2026_bazaarvoice",
        "tweet_text": (
            "Bazaarvoice leaked real names, emails, and order numbers right after Cyber Monday.\n\n"
            "Check client DMARC, 52 takeover signatures, and --cms-kev exposure free:\n\n"
            f"{DESTINATION_BASE}?utm_source=x&utm_medium=organic&utm_campaign=dec2026_bazaarvoice"
        ),
    },
    "x_03_shopify": {
        "name": "Shopify Dec 1 Storefront Rule -> Retainer",
        "hook": "shopify_dec1",
        "creative": CREATIVES_DIR / "ad_03_shopify_dec1_cutoff.jpg",
        "url": f"{DESTINATION_BASE}?utm_source=x&utm_medium=organic&utm_campaign=dec2026_shopify#pricing",
        "tweet_text": (
            "Shopify began rejecting non-compliant storefront apps before the Jan 1 delisting.\n\n"
            "Pair app audits with Orbit v1.4.0 monthly-dispatch PDFs across 40 sites ($1.48/site):\n\n"
            f"{DESTINATION_BASE}?utm_source=x&utm_medium=organic&utm_campaign=dec2026_shopify#pricing"
        ),
    },
    "x_04_kev": {
        "name": "CISA KEV 72-Hour Clock & Sticky PR Scorecard",
        "hook": "cisa_kev",
        "creative": CREATIVES_DIR / "ad_04_cisa_kev_72hr_clock.jpg",
        "url": f"{DESTINATION_BASE}?utm_source=x&utm_medium=organic&utm_campaign=dec2026_kev",
        "tweet_text": (
            "CISA gave 72h to patch CVE-2026-61500 as AI tools weaponize KEVs fast.\n\n"
            "Orbit v1.4.0 GitHub Action adds sticky PR scorecards, .orbit-baseline.json & SARIF:\n\n"
            f"{DESTINATION_BASE}?utm_source=x&utm_medium=organic&utm_campaign=dec2026_kev"
        ),
    },
    "x_05_wave": {
        "name": "Enterprise Breach Wave -> Monthly Proof & Colab",
        "hook": "breach_wave",
        "creative": CREATIVES_DIR / "ad_05_enterprise_meltdown_retainer.jpg",
        "url": f"{DESTINATION_BASE}?utm_source=x&utm_medium=organic&utm_campaign=dec2026_wave#pricing",
        "tweet_text": (
            "This week: BRED bank offline, Pacific Blue Cross hit (1.7M), pCloud Pass vaults stolen.\n\n"
            "Send clients a white-label Orbit v1.4.0 PDF on the 1st or test free in Colab:\n\n"
            f"{DESTINATION_BASE}?utm_source=x&utm_medium=organic&utm_campaign=dec2026_wave#pricing"
        ),
    },
}

META_ADS: dict[str, dict[str, Any]] = {
    "meta_01_easydns": {
        "name": "easyDNS Zero-Key Perimeter & TLS/CT Angle",
        "hook": "easydns",
        "creative": CREATIVES_DIR / "ad_01_easydns_dns_drift.jpg",
        "headline": "Audit Client DNS With Zero API Keys",
        "description": "Passive --tls-ct, diff alerts & client PDFs",
        "call_to_action": "Learn More",
        "url": f"{DESTINATION_BASE}?utm_source=meta&utm_medium=organic_feed&utm_campaign=dec2026_easydns&utm_content=card_01",
        "primary_text": (
            "Last week's easyDNS breach exposed ~600 customer AWS keys, 100,000 accounts, and 28,941 unsalted "
            "mail password hashes after an internal monitoring server was compromised.\n\n"
            "Every third-party dashboard holding your agency's cloud keys is another blast radius.\n\n"
            "Orbit Security v1.4.0 audits client domains externally over passive DNS-over-HTTPS with zero "
            "cloud credentials or server agents. Run pip install orbit-security or launch the zero-install "
            "Google Colab notebook to check 52 takeover signatures, DMARC posture, --tls-ct shadow certificates, "
            "and orbit-security diff webhook drift alerts."
        ),
    },
    "meta_02_bazaarvoice": {
        "name": "Bazaarvoice Post-BFCM DMARC & CMS KEV Angle",
        "hook": "bazaarvoice",
        "creative": CREATIVES_DIR / "ad_02_bazaarvoice_dmarc_phish.jpg",
        "headline": "Stop Spoofed Mail On Client Domains",
        "description": "Check DMARC, 52 takeovers & --cms-kev free",
        "call_to_action": "Learn More",
        "url": f"{DESTINATION_BASE}?utm_source=meta&utm_medium=organic_feed&utm_campaign=dec2026_bazaarvoice&utm_content=card_02",
        "primary_text": (
            "Retailers just warned shoppers after the Bazaarvoice supply-chain breach exposed real customer "
            "names, emails, and exact order numbers right after Cyber Monday.\n\n"
            "When real order data leaks, scammers launch fake refund and delivery phishing campaigns wearing "
            "the retailer's domain. If your client's DMARC record sits at p=none, spoofed mail slips through.\n\n"
            "Orbit Security v1.4.0 monitors 15, 40, or 100 client domains for DMARC gaps, SPF errors, "
            "52-provider subdomain takeover risks, and passive WordPress --cms-kev exposure (with MainWP 1.4.0), "
            "sending white-label PDF reports on the 1st."
        ),
    },
    "meta_03_shopify": {
        "name": "Shopify Dec 1 Rule -> Retainer Upsell",
        "hook": "shopify_dec1",
        "creative": CREATIVES_DIR / "ad_03_shopify_dec1_cutoff.jpg",
        "headline": "Turn Shopify Dec 1 Rule Into Retainers",
        "description": "40 client sites monitored for $59/mo total",
        "call_to_action": "Learn More",
        "url": f"{DESTINATION_BASE}?utm_source=meta&utm_medium=organic_feed&utm_campaign=dec2026_shopify&utm_content=card_03#pricing",
        "primary_text": (
            "On December 1, Shopify began rejecting new storefront app deploys missing allowed_sources ahead "
            "of the January 1 delisting cutoff.\n\n"
            "Merchants are paying attention to storefront perimeter security. That gives Shopify Plus "
            "agencies a clear reason to offer a $250/mo continuous security care plan.\n\n"
            "Orbit Security v1.4.0 handles the external audit layer for $59/mo across 40 client sites "
            "($1.48 per site). Passive DNS, DMARC, CSP headers, --tls-ct expiry checks, orbit-security diff "
            "Slack/Discord drift webhooks, and 1st-of-month monthly-dispatch white-label PDFs run automatically."
        ),
    },
    "meta_04_kev": {
        "name": "CISA KEV 72-Hour Clock & Sticky PR Scorecard",
        "hook": "cisa_kev",
        "creative": CREATIVES_DIR / "ad_04_cisa_kev_72hr_clock.jpg",
        "headline": "Free CISA KEV & Sticky PR Scorecard",
        "description": "SARIF 2.1.0 + .orbit-baseline.json in CI",
        "call_to_action": "Learn More",
        "url": f"{DESTINATION_BASE}?utm_source=meta&utm_medium=organic_feed&utm_campaign=dec2026_kev&utm_content=card_04",
        "primary_text": (
            "CISA added CVE-2026-61500 (Rejetto HFS CVSS 9.3 RCE) to the KEV catalog on November 30 with a "
            "December 3 federal patch deadline. Automated AI-driven tooling now weaponizes newly listed KEV "
            "flaws within minutes.\n\n"
            "Orbit Security v1.4.0 ships a free, AGPLv3-licensed composite GitHub Action (CmfH009/Orbit-Security@v1.4.0) "
            "with AST code hygiene, secret scanning, CISA KEV gating, opt-in sticky PR scorecards, "
            ".orbit-baseline.json legacy suppression, and native SARIF 2.1.0 upload."
        ),
    },
    "meta_05_wave": {
        "name": "Enterprise Breach Wave -> Agency Proof",
        "hook": "breach_wave",
        "creative": CREATIVES_DIR / "ad_05_enterprise_meltdown_retainer.jpg",
        "headline": "Clients See Breaches. Send Proof Monthly",
        "description": "Auto monthly-dispatch PDFs from $29/mo",
        "call_to_action": "Learn More",
        "url": f"{DESTINATION_BASE}?utm_source=meta&utm_medium=organic_feed&utm_campaign=dec2026_wave&utm_content=card_05#pricing",
        "primary_text": (
            "Over the past seven days, BRED Banque Populaire took online banking offline after a cyberattack, "
            "Pacific Blue Cross disrupted claims for 1.7 million members, and pCloud confirmed backend vault "
            "exfiltration.\n\n"
            "Your agency clients are reading these headlines. Deliver a co-branded Orbit Security v1.4.0 "
            "Perimeter Audit PDF on the 1st of every month via orbit-security monthly-dispatch covering DNS "
            "drift, DMARC spoofing risk, --tls-ct certificate deltas, and --cms-kev checks starting at $29/mo "
            "(15 sites), or test free in Google Colab."
        ),
    },
}

LINKEDIN_NOTES: dict[str, str] = {
    "li_note_shopify": (
        "Saw your team builds Shopify Plus stores. Built Orbit Security v1.4.0 (free PyPI CLI + Colab "
        "demo) for passive DNS, --tls-ct, and monthly agency PDFs. Happy to connect."
    ),
    "li_note_agency": (
        "After the easyDNS and Bazaarvoice leaks, agencies are auditing client DMARC, CNAMEs, and "
        "WordPress --cms-kev exposure. I maintain Orbit Security v1.4.0 (AGPLv3). Worth connecting."
    ),
    "li_note_devops": (
        "Shipped Orbit Security v1.4.0 on PyPI and GitHub Actions with sticky PR scorecards, "
        ".orbit-baseline.json suppression, diff drift webhooks, and SARIF 2.1.0. Glad to connect."
    ),
}


def check_stop_slop(text: str) -> list[str]:
    """Return list of stop-slop violations found in ad copy."""
    issues: list[str] = []
    if "\u2014" in text or " -- " in text:
        issues.append("contains em-dash or double-hyphen pivot")
    for emoji in FORBIDDEN_EMOJIS:
        if emoji in text:
            issues.append(f"contains forbidden emoji {emoji}")
    if HASHTAG_RE.search(text):
        issues.append("contains hashtag block")
    return issues


def validate_url_rfc3986(url: str) -> tuple[bool, str]:
    """Verify query string appears strictly before any fragment (#anchor) per RFC 3986."""
    if not url.startswith("https://"):
        return False, f"URL must use https://: {url}"
    if "?" in url and "#" in url and url.index("#") < url.index("?"):
        return False, f"fragment appears before query string: {url}"
    return True, "OK"


def validate_creative(path: Path) -> tuple[bool, str]:
    if not path.exists():
        return False, f"missing file: {path}"
    size = path.stat().st_size
    if size <= 100_000:
        return False, f"file too small ({size} bytes): {path.name}"
    try:
        with Image.open(path) as img:
            w, h = img.size
            if (w, h) != (1024, 1024):
                return False, f"expected 1024x1024, got {w}x{h}: {path.name}"
            if img.format not in ("JPEG", "JPG"):
                return False, f"expected JPEG, got {img.format}: {path.name}"
    except Exception as exc:
        return False, f"unreadable image {path.name}: {exc}"
    return True, f"{path.name} (1024x1024, {round(size / 1024, 1)} KB)"


def _relative_creative_posix(path: Path) -> str:
    try:
        return path.resolve().relative_to(REPO_ROOT.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def verify_campaign(verbose: bool = True) -> bool:
    ok = True
    if verbose:
        print("=" * 70)
        print("ORBIT SECURITY v1.4.0: DEC 2026 ORGANIC BREAKING-NEWS CAMPAIGN AUDIT")
        print("=" * 70)

    # Zero-dollar budget guardrail
    x_b = CAMPAIGN_META["x_budget_usd"]
    m_b = CAMPAIGN_META["meta_budget_usd"]
    total = CAMPAIGN_META["total_budget_usd"]
    daily = CAMPAIGN_META["daily_budget_per_channel_usd"]
    days = CAMPAIGN_META["duration_days"]
    budget_ok = (
        total == 0.0
        and x_b == 0.0
        and m_b == 0.0
        and daily == 0.0
        and round(daily * days, 2) == x_b == m_b
        and round(x_b + m_b, 2) == total
        and CAMPAIGN_META.get("distribution_mode") == "organic_zero_dollar"
    )
    if not budget_ok:
        ok = False
    if verbose:
        print(
            f"Budget Guardrail: $0 Organic (X ${x_b:.2f} + Meta ${m_b:.2f} = ${total:.2f}) "
            f"[{'PASS' if budget_ok else 'FAIL'}]"
        )

    # X organic posts
    for ad_id, ad in X_ADS.items():
        c_ok, c_msg = validate_creative(ad["creative"])
        t_len = len(ad["tweet_text"])
        len_ok = t_len <= 280
        utm_ok = "utm_source=x" in ad["url"] and "utm_medium=organic" in ad["url"]
        url_ok, url_msg = validate_url_rfc3986(ad["url"])
        slop = check_stop_slop(ad["tweet_text"])
        ad_ok = c_ok and len_ok and utm_ok and url_ok and not slop
        if not ad_ok:
            ok = False
        if verbose:
            print(
                f"[X] {ad_id}: {t_len}/280 chars | UTM:{'OK' if utm_ok else 'FAIL'} | "
                f"URL:{url_msg} | Slop:{'CLEAN' if not slop else slop} | {c_msg} [{'PASS' if ad_ok else 'FAIL'}]"
            )

    # Meta organic cards
    for ad_id, ad in META_ADS.items():
        c_ok, c_msg = validate_creative(ad["creative"])
        h_len = len(ad["headline"])
        d_len = len(ad["description"])
        h_ok = h_len <= 40
        d_ok = d_len <= 45
        utm_ok = "utm_source=meta" in ad["url"] and "utm_medium=organic_feed" in ad["url"]
        url_ok, url_msg = validate_url_rfc3986(ad["url"])
        slop = check_stop_slop(ad["primary_text"] + "\n" + ad["headline"] + "\n" + ad["description"])
        ad_ok = c_ok and h_ok and d_ok and utm_ok and url_ok and not slop
        if not ad_ok:
            ok = False
        if verbose:
            print(
                f"[META] {ad_id}: H:{h_len}/40 D:{d_len}/45 | UTM:{'OK' if utm_ok else 'FAIL'} | "
                f"URL:{url_msg} | Slop:{'CLEAN' if not slop else slop} | {c_msg} [{'PASS' if ad_ok else 'FAIL'}]"
            )

    # LinkedIn notes
    for note_id, text in LINKEDIN_NOTES.items():
        n_len = len(text)
        len_ok = n_len <= 200
        slop = check_stop_slop(text)
        n_ok = len_ok and not slop
        if not n_ok:
            ok = False
        if verbose:
            print(
                f"[LI] {note_id}: {n_len}/200 chars | Slop:{'CLEAN' if not slop else slop} "
                f"[{'PASS' if n_ok else 'FAIL'}]"
            )

    if verbose:
        print("=" * 70)
        print(f"OVERALL STAGING STATUS: [{'READY FOR FLIGHT' if ok else 'AUDIT FAILED'}]")
        print("=" * 70)
    return ok


def build_export_payload() -> dict[str, Any]:
    return {
        "campaign": CAMPAIGN_META,
        "news_hooks": NEWS_HOOKS,
        "x_ads": {
            k: {
                **v,
                "creative": _relative_creative_posix(v["creative"]),
                "char_count": len(v["tweet_text"]),
            }
            for k, v in X_ADS.items()
        },
        "meta_ads": {
            k: {
                **v,
                "creative": _relative_creative_posix(v["creative"]),
                "headline_chars": len(v["headline"]),
                "description_chars": len(v["description"]),
            }
            for k, v in META_ADS.items()
        },
        "linkedin_notes": {
            k: {"text": v, "char_count": len(v)} for k, v in LINKEDIN_NOTES.items()
        },
    }


def write_staged_json(out_path: Path = STAGED_JSON_PATH) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(build_export_payload(), indent=2) + "\n", encoding="utf-8")
    return out_path


def format_ad_for_copy(ad_id: str) -> str:
    if ad_id in X_ADS:
        return X_ADS[ad_id]["tweet_text"]
    if ad_id in META_ADS:
        ad = META_ADS[ad_id]
        return (
            f"Primary Text:\n{ad['primary_text']}\n\n"
            f"Headline: {ad['headline']}\n"
            f"Description: {ad['description']}\n"
            f"CTA: {ad['call_to_action']}\n"
            f"URL: {ad['url']}\n"
            f"Creative: {_relative_creative_posix(ad['creative'])}"
        )
    if ad_id in LINKEDIN_NOTES:
        return LINKEDIN_NOTES[ad_id]
    raise KeyError(f"Unknown ad_id: {ad_id}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Orbit Security v1.4.0: Dec 2026 Organic Breaking-News Staging Engine"
    )
    parser.add_argument("--verify", action="store_true", help="Validate all creatives, limits, UTMs, and stop-slop gates")
    parser.add_argument("--write-json", action="store_true", help="Write staged campaign JSON manifest to marketing/campaigns/")
    parser.add_argument("--export-json", action="store_true", help="Print staged campaign JSON to stdout")
    parser.add_argument("--preview", action="store_true", help="Print all staged organic copy")
    parser.add_argument("--copy", metavar="AD_ID", help="Copy a specific post ID (e.g. x_01_easydns, meta_03_shopify) to clipboard")
    args = parser.parse_args()

    if args.export_json:
        print(json.dumps(build_export_payload(), indent=2))
        return 0

    if args.write_json:
        ok = verify_campaign(verbose=True)
        if not ok:
            return 1
        out = write_staged_json()
        print(f"Wrote staged campaign manifest: {out}")
        return 0

    if args.copy:
        text = format_ad_for_copy(args.copy)
        try:
            import pyperclip
            pyperclip.copy(text)
            print(f"Copied {args.copy} to clipboard.")
        except ImportError:
            print(text)
        return 0

    if args.preview:
        ok = verify_campaign(verbose=True)
        for ad_id in list(X_ADS) + list(META_ADS) + list(LINKEDIN_NOTES):
            print(f"\n--- {ad_id} ---")
            print(format_ad_for_copy(ad_id))
        return 0 if ok else 1

    return 0 if verify_campaign(verbose=True) else 1


if __name__ == "__main__":
    sys.exit(main())
