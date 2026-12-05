# Orbit Security v1.3.0: Inbound Agency Reply Kit (Outreach Frozen)

**Policy Gate (`ROADMAP.md` Section 3):** `COMMERCIAL_OUTREACH_FROZEN = True`. Unsolicited cold email blasts and cold InMail sequences are permanently frozen. Use the templates below ONLY when an agency founder, CTO, or developer opts in, requests a sample audit, or replies to an organic post.

**Target Audience:** Web, eCommerce (Shopify Plus), and WordPress / MainWP Agencies
**Canonical Managed Cloud Tiers (`COMMERCIAL_PRICING_CATALOG`):**
- **Starter (`$29/mo`):** Up to `15` client domains, continuous DNS/CNAME/SPF/DMARC monitoring, automated 1st-of-month white-label audit PDFs.
- **Growth (`$59/mo`):** Up to `40` client domains (`$1.48/site`), 52-provider takeover monitoring, co-branded client portals, automated 1st-of-month white-label audit PDFs.
- **Pro (`$99/mo`):** Up to `100` client domains, dedicated Slack/Discord/HMAC drift webhooks (`orbit-security diff`), auto-dispatched executive PDFs, priority support.
- **Free Open-Core CLI (`$0`, MIT):** `pip install orbit-security` (`v1.3.0`), composite GitHub Action (`CmfH009/Orbit-Security@v1.3.0`), MainWP `1.3.0` connector, and zero-install Google Colab notebook.

## 1. Lessons Recorded From Retired Cold Outreach

Historical cold outreach (135 unsolicited F-grade emails) produced 0 closed conversations and triggered defensive reactions from engineering leads. Orbit Security now relies strictly on zero-dollar organic proof: open-source PyPI distribution, GitHub Marketplace Action, MainWP connector, interactive browser DoH radar, zero-install Google Colab notebook, and inbound sample-report requests.

## 2. Opted-In Inbound Reply Templates

### Reply A: When an Agency Requests a Sample Perimeter Audit

**Subject:** Your Orbit Security v1.3.0 sample audit for {{client_domain}}

```text
Hi {{first_name}},

Here is the passive external perimeter audit you asked for on {{client_domain}}.

Everything in this PDF ran over read-only DNS-over-HTTPS and public TLS/HTTP metadata with zero API keys, zero WordPress plugins, and zero active probing against the server:
1. Subdomain takeover check across 52 SaaS providers (Unbounce, Shopify, S3, GitHub Pages, Netlify, and more).
2. Email authentication posture (DMARC enforcement, SPF lookup depth, DKIM/CAA checks).
3. Passive TLS expiry and Certificate Transparency shadow-cert checks (--tls-ct) plus WordPress/CMS KEV risk mapping (--cms-kev).
4. Copy-ready BIND and Terraform DNS fixpacks.

You can reproduce this anytime with pip install orbit-security, run the zero-install Google Colab notebook (https://colab.research.google.com/github/CmfH009/Orbit-Security/blob/main/tools/orbit_cloud_recon_colab.ipynb), or preview the Fleet Studio at https://cmfh009.github.io/Orbit-Security/fleet.html.

If you want automated 1st-of-month white-label PDF dispatch across your roster, managed tiers cover up to 15 domains ($29/mo), 40 domains ($59/mo), or 100 domains ($99/mo): https://cmfh009.github.io/Orbit-Security/#pricing

Carson Haynes
Founder & Systems Architect, Orbit Security
```

### Reply B: When an Operations Lead Asks About Monthly Care-Plan Proof

**Subject:** Re: Monthly white-label security PDFs for {{company_name}}

```text
Hi {{first_name}},

Good question on packaging this into existing maintenance retainers.

Most agencies already handle CMS updates and hosting on $150 to $350/mo care plans, but clients rarely see proof of ongoing security hygiene until something breaks. Orbit Security v1.3.0 handles the external perimeter layer automatically:
- Passive DMARC/SPF, 52-provider dangling CNAME, --tls-ct expiry, and WordPress --cms-kev checks (with an optional MainWP 1.3.0 dashboard widget).
- Versioned fleet baseline diffs (orbit-security diff) with Slack, Discord, or HMAC webhook drift alerts.
- Automated 1st-of-month white-label PDF reports via monthly-dispatch under {{company_name}}'s logo and colors.

Pricing scales cleanly by client count:
- Starter: $29/mo for up to 15 client domains
- Growth: $59/mo for up to 40 client domains ($1.48/site)
- Pro: $99/mo for up to 100 client domains

Full breakdown and live browser demo: https://cmfh009.github.io/Orbit-Security/fleet.html

Happy to generate a co-branded sample PDF for one of your domains if you want to show your team.

Carson Haynes
Orbit Security
```

## 3. Warm LinkedIn Connection & Opted-In Follow-Up (<= 200 Chars Note)

**Connection Note (171 chars, stop-slop compliant):**
> Saw your team builds client web stacks. I maintain Orbit Security v1.3.0 (MIT PyPI CLI + Colab demo + monthly white-label PDFs for agencies). Always glad to connect.

**Follow-Up (only if they ask about the project):**
> Thanks for connecting, {{first_name}}. Here is the zero-install Colab demo (https://colab.research.google.com/github/CmfH009/Orbit-Security/blob/main/tools/orbit_cloud_recon_colab.ipynb) and the Fleet Studio (https://cmfh009.github.io/Orbit-Security/fleet.html). Starter covers 15 client domains ($29/mo), Growth covers 40 ($59/mo), and Pro covers 100 ($99/mo). Happy to answer technical questions anytime.

## 4. Technical Objections & Grounded Responses

| Objection | Agency Reality | Direct Response |
| :--- | :--- | :--- |
| "We already use Cloudflare / WAF." | A WAF filters live traffic on proxied records, but does not audit forgotten third-party SaaS CNAMEs, DMARC drift, or shadow certificates in CT logs. | "Cloudflare handles active edge traffic well. Orbit focuses on external perimeter drift: forgotten SaaS CNAMEs across 52 providers, DMARC/SPF alignment, --tls-ct certificate deltas, and monthly client-ready proof." |
| "Will this trigger IDS or client server alarms?" | Browser radar uses RFC 8484 DNS-over-HTTPS; CLI uses passive read-only checks with strict SSRF and Rules of Engagement guards. | "Zero port scanning, zero brute-forcing, and zero cloud write keys required. Orbit audits public DNS, TLS metadata, and read-only perimeter headers passively." |
| "Can we put our agency logo on the reports?" | Yes, supported in both the browser Fleet Studio and `orbit-security monthly-dispatch`. | "Yes. You can configure your agency name, logo, and palette in fleet.html or the CLI to ship co-branded PDFs on the 1st of every month." |
| "Can our devs inspect the source before trusting it?" | Core scanner, Action, and MainWP connector are MIT-licensed on GitHub and PyPI with Sigstore attestations. | "Yes. Run pip install orbit-security or inspect the full MIT repository at https://github.com/CmfH009/Orbit-Security." |
