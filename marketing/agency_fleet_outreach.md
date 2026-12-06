# Orbit Security v1.4.0: Inbound Agency Reply Kit (Outreach Frozen)

**Policy Gate (`ROADMAP.md` Section 3):** `COMMERCIAL_OUTREACH_FROZEN = True`. Unsolicited cold email blasts and cold InMail sequences are permanently frozen. Use the templates below ONLY when an agency founder, CTO, or developer opts in, requests a sample audit, or replies to an organic post.

**Target Audience:** Web, eCommerce (Shopify Plus), and WordPress / MainWP Agencies
**Canonical Managed Cloud Tiers (`COMMERCIAL_PRICING_CATALOG`):**
- **Starter (`$29/mo`):** Up to `15` client domains, continuous DNS/CNAME/SPF/DMARC monitoring, automated 1st-of-month white-label audit PDFs (with offline Ed25519 commercial license key).
- **Growth (`$59/mo`):** Up to `40` client domains (`$1.48/site`), 52-provider takeover monitoring, co-branded client portals, automated 1st-of-month white-label audit PDFs.
- **Pro (`$99/mo`):** Up to `100` client domains, dedicated Slack/Discord/HMAC drift webhooks (`orbit-security diff`), auto-dispatched executive PDFs, priority support.
- **Free Open-Core CLI (`$0`, AGPL-3.0-or-later; v1.3.1 and earlier remain MIT):** `pip install orbit-security` (`v1.4.0`), composite GitHub Action (`CmfH009/Orbit-Security@v1.4.0`), MainWP `1.4.0` connector, deterministic SHA-256 `audit_receipt` provenance, and zero-install Google Colab notebook.

## 1. Lessons Recorded From Retired Cold Outreach

Historical cold outreach (178 unsolicited emails, 24.2% hard bounces) produced 0 closed conversations and triggered defensive reactions from engineering leads. Orbit Security now relies strictly on zero-dollar organic proof: open-source PyPI distribution, GitHub Marketplace Action, MainWP 1.4.0 connector, interactive browser DoH radar (`https://orbit-security.pages.dev/`), zero-install Google Colab notebook, and inbound sample-report requests.

## 2. Opted-In Inbound Reply Templates

### Reply A: When an Agency Requests a Sample Perimeter Audit

**Subject:** Your Orbit Security v1.4.0 sample audit for {{client_domain}}

```text
Hi {{first_name}},

Here is the passive external perimeter audit you asked for on {{client_domain}}.

Everything in this PDF ran over read-only DNS-over-HTTPS and public TLS/HTTP metadata with zero API keys, zero WordPress plugins, and zero active probing against the server:
1. Subdomain takeover check across 52 SaaS providers (75 fingerprints including Unbounce, Shopify, S3, GitHub Pages, Netlify, and more).
2. Email authentication posture (DMARC enforcement, SPF lookup depth, DKIM/CAA checks).
3. Passive TLS expiry and Certificate Transparency shadow-cert checks (--tls-ct) plus WordPress/CMS KEV risk mapping (--cms-kev).
4. Deterministic SHA-256 audit_receipt provenance plus copy-ready BIND and Terraform DNS fixpacks.

You can reproduce this anytime with pip install orbit-security (free under AGPLv3; scanning client domains never triggers AGPL on your code or sites), run the zero-install Google Colab notebook (https://colab.research.google.com/github/CmfH009/Orbit-Security/blob/main/tools/orbit_cloud_recon_colab.ipynb), or preview the Fleet Studio at https://orbit-security.pages.dev/fleet.html.

If you want automated 1st-of-month white-label PDF dispatch without attribution across your roster, commercial plans cover up to 15 domains ($29/mo), 40 domains ($59/mo), or 100 domains ($99/mo) with offline Ed25519 license keys: https://orbit-security.pages.dev/#pricing

Carson Haynes
Founder & Systems Architect, Orbit Security
```

### Reply B: When an Operations Lead Asks About Monthly Care-Plan Proof

**Subject:** Re: Monthly white-label security PDFs for {{company_name}}

```text
Hi {{first_name}},

Good question on packaging this into existing maintenance retainers.

Most agencies already handle CMS updates and hosting on $150 to $350/mo care plans, but clients rarely see proof of ongoing security hygiene until something breaks. Orbit Security v1.4.0 handles the external perimeter layer automatically:
- Passive DMARC/SPF, 52-provider dangling CNAME, --tls-ct expiry, and WordPress --cms-kev checks (with an optional MainWP 1.4.0 dashboard widget).
- Versioned fleet baseline diffs (orbit-security diff) with Slack, Discord, or HMAC webhook drift alerts.
- Automated 1st-of-month white-label PDF reports via monthly-dispatch under {{company_name}}'s logo and colors with SHA-256 audit receipts.

Pricing scales cleanly by client count (offline Ed25519 keys, zero phone-home):
- Starter: $29/mo for up to 15 client domains
- Growth: $59/mo for up to 40 client domains ($1.48/site)
- Pro: $99/mo for up to 100 client domains

Full breakdown and live browser demo: https://orbit-security.pages.dev/fleet.html

Happy to generate a co-branded sample PDF for one of your domains if you want to show your team.

Carson Haynes
Orbit Security
```

## 3. Warm LinkedIn Connection & Opted-In Follow-Up (<= 200 Chars Note)

**Connection Note (178 chars, stop-slop compliant):**
> Saw your team builds client web stacks. I maintain Orbit Security v1.4.0 (open-source PyPI CLI + MainWP connector + monthly agency PDFs) out of Missoula, MT. Always glad to connect.

**Follow-Up (only if they ask about the project):**
> Thanks for connecting, {{first_name}}. Here is the live browser DoH scanner (https://orbit-security.pages.dev/) and the zero-install Colab demo (https://colab.research.google.com/github/CmfH009/Orbit-Security/blob/main/tools/orbit_cloud_recon_colab.ipynb). Starter covers 15 client domains ($29/mo), Growth covers 40 ($59/mo), and Pro covers 100 ($99/mo). Happy to answer technical questions anytime.

## 4. Technical Objections & Grounded Responses

| Objection | Agency Reality | Direct Response |
| :--- | :--- | :--- |
| "We already use Cloudflare / WAF." | A WAF filters live traffic on proxied records, but does not audit forgotten third-party SaaS CNAMEs, DMARC drift, or shadow certificates in CT logs. | "Cloudflare handles active edge traffic well. Orbit focuses on external perimeter drift: forgotten SaaS CNAMEs across 52 providers, DMARC/SPF alignment, --tls-ct certificate deltas, and monthly client-ready proof." |
| "Will this trigger IDS or client server alarms?" | Browser radar uses RFC 8484 DNS-over-HTTPS; CLI uses passive read-only checks with strict SSRF and Rules of Engagement guards. | "Zero port scanning, zero brute-forcing, and zero cloud write keys required. Orbit audits public DNS, TLS metadata, and read-only perimeter headers passively." |
| "Can we put our agency logo on the reports?" | Yes, supported in both the browser Fleet Studio and `orbit-security monthly-dispatch --white-label` with a commercial license key. | "Yes. Commercial tiers unlock clean --white-label PDFs and co-branded portals under your agency logo and colors, verified offline with Ed25519 keys." |
| "Does AGPLv3 affect our client sites or private repos?" | No. Normal program execution of the CLI or GitHub Action never triggers AGPLv3 on scanned repos or client websites (documented in `LICENSING.md`). | "No. Scanning private repos or client domains never triggers AGPLv3 on your code or sites. Commercial licensing is only needed for stripping attribution on white-label client reports or closed-source hosted SaaS." |
| "Can our devs inspect the source before trusting it?" | Full source is public on GitHub and PyPI (v1.4.0 dual-licensed AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial; v1.3.1 and earlier stay MIT forever). | "Yes. Run pip install orbit-security or inspect the full source repository at https://github.com/CmfH009/Orbit-Security." |
