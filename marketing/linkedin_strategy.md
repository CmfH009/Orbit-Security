# Orbit Security v1.3.0: LinkedIn Organic B2B Strategy

Budget Mode: Strictly `$0` organic distribution.
Policy Gate: `COMMERCIAL_OUTREACH_FROZEN = True` (zero unsolicited cold InMail pitches; inbound replies and warm <=200-char builder connections only).

## Part 0: Voice & Anti-Slop Guardrails (Mandatory)
- **Connection Note Character Cap:** Strictly `<= 200` characters (aim for `160-185` chars so it fits LinkedIn's default cap without truncation).
- **Zero LinkedIn Broetry:** Follow `<AGENT_SKILLS>/stop-slop/SKILL.md` on every post and reply. No em-dashes, no one-sentence-per-line dramatic staccato, no hashtag blocks, no rocket/shield/champagne/finger-point emojis, and no engagement bait ("Drop a comment below!", "Thoughts?"). Write in Carson's direct first-person engineering voice grounded in concrete v1.3.0 tools and numbers.

## Part 1: Orbit Security LinkedIn Company Page Setup

Create or update the LinkedIn Company Page at [linkedin.com/company/setup/new/](https://www.linkedin.com/company/setup/new/).

### Company Details
- **Company Name:** Orbit Security
- **LinkedIn Public URL:** `linkedin.com/company/orbit-security-operations`
- **Website:** `https://cmfh009.github.io/Orbit-Security/`
- **Industry:** Computer and Network Security / Software Development
- **Company Size:** 2-10 employees
- **Company Type:** Privately Held
- **Tagline (114/120 chars):**
  > Passive attack surface hygiene, drift webhooks, and white-label monthly security PDFs for web and Shopify agencies.

### Profile Imagery
- **Logo (1:1):** `landing/assets/orbit_ad_square.jpg` (or `landing/assets/orbit_cats_pounce.jpg`)
- **Banner (16:9):** `landing/assets/orbit_ad_banner.jpg`

### About Section (Overview)
```text
Orbit Security builds passive external perimeter auditing and automated white-label security reporting for Shopify Plus, WordPress, and web development agencies.

After a site launches, third-party SaaS CNAMEs expire into dangling takeover vectors, DMARC policies stay stuck on p=none, certificates expire or spawn shadow entries in CT logs, and exposed CMS endpoints go unnoticed. Orbit Security catches that drift externally over DNS-over-HTTPS and public TLS/HTTP metadata with zero cloud write keys and zero server agents.

What ships in Orbit Security v1.3.0 (MIT open-core + managed agency cloud):
- PyPI CLI (pip install orbit-security) and zero-install Google Colab audit notebook
- 52-provider dangling CNAME takeover detection and RFC 7489 DMARC/SPF validation
- Passive TLS expiry and Certificate Transparency shadow-cert checks (--tls-ct)
- Versioned fleet baseline diffs (orbit-security diff) with Slack, Discord, and HMAC webhook alerts
- Passive WordPress/CMS KEV risk mapping (--cms-kev) and MainWP 1.3.0 agency widget
- Composite GitHub Action (CmfH009/Orbit-Security@v1.3.0) with sticky PR scorecards, .orbit-baseline.json suppression, and SARIF 2.1.0 upload
- Automated 1st-of-month white-label PDF dispatch (Starter $29/mo for 15 sites, Growth $59/mo for 40 sites, Pro $99/mo for 100 sites)

Live browser scanner and documentation: https://cmfh009.github.io/Orbit-Security/
```

### Action Button
- **Button Type:** Visit website
- **URL:** `https://cmfh009.github.io/Orbit-Security/`

## Part 2: Carson's Personal Profile Optimization

### 1. Headline
> Founder & Systems Architect at Orbit Security | Passive Perimeter Auditing, CI/CD KEV Gating & White-Label Agency Reporting

### 2. About / Summary
```text
I build open-source perimeter hygiene tools for web, Shopify Plus, and WordPress agencies.

When agencies finish a custom build, post-launch DNS drift creates quiet risk: forgotten promo subdomains pointing to canceled SaaS tools, DMARC sitting at p=none, expiring TLS certificates, and exposed .env or CMS paths. I architected Orbit Security so agencies can catch those issues externally without storing client AWS keys or installing server agents.

Orbit Security v1.3.0 is published on PyPI (pip install orbit-security) and GitHub Marketplace (CmfH009/Orbit-Security@v1.3.0), with passive --tls-ct shadow-cert checks, orbit-security diff webhook alerts, WordPress --cms-kev mapping plus a MainWP 1.3.0 connector, sticky PR scorecards with .orbit-baseline.json suppression, a zero-install Google Colab demo, and automated 1st-of-month white-label PDF reports for client care plans.

Explore the live browser scanner and source code: https://cmfh009.github.io/Orbit-Security/
```

### 3. Experience Entry
- **Title:** Founder & Principal Systems Architect
- **Company:** Orbit Security
- **Employment Type:** Self-Employed / Full-time
- **Location:** Remote
- **Description:**
  - Built a passive Python 3.13 external attack surface scanner covering 52 subdomain takeover providers, DMARC/SPF alignment, TLS/CT certificate deltas, and WordPress/CMS KEV exposure.
  - Shipped PyPI distribution (`pip install orbit-security`), MainWP `1.3.0` connector, zero-install Google Colab notebook, and composite GitHub Action with sticky PR scorecards, `.orbit-baseline.json` suppression, and SARIF 2.1.0 export.
  - Engineered automated 1st-of-month white-label executive PDF dispatch and BIND/Terraform DNS fixpack generation for agency care plans.

## Part 3: Founder v1.3.0 Release Post (Personal Feed)

Attach `marketing/assets/ads_v130/v130_01_tls_ct_drift_webhooks.jpg` or `landing/assets/orbit_ad_banner.jpg`.

```text
We just shipped Orbit Security v1.3.0 on PyPI (pip install orbit-security), GitHub Releases, and GitHub Marketplace.

Most agency security issues show up months after launch, not on launch day. A marketing team cancels a landing page SaaS without removing the CNAME, DMARC stays parked on p=none, a shadow certificate appears on an old subdomain, or a WordPress plugin hits CISA KEV while nobody is watching.

Version 1.3.0 adds five workflows we kept hearing agencies and DevOps teams ask for:
1. Passive TLS expiry and Certificate Transparency shadow-cert checks (--tls-ct).
2. Versioned fleet baseline diffs (orbit-security diff) that fire Slack, Discord, or HMAC-signed webhook alerts only on net-new drift.
3. Read-only WordPress/CMS KEV risk mapping (--cms-kev) aligned with our updated MainWP 1.3.0 connector.
4. Upgraded composite GitHub Action (CmfH009/Orbit-Security@v1.3.0) with opt-in sticky PR scorecards, .orbit-baseline.json legacy suppression, and SARIF 2.1.0 upload.
5. Scheduled 1st-of-month white-label PDF dispatch (orbit-security monthly-dispatch) for client care plans, plus a zero-install Google Colab notebook so anyone can test an authorized domain in 10 seconds without local setup.

Everything in the core scanner is MIT-licensed and runs 100% passively with zero cloud API keys stored. Managed agency cloud plans cover 15 domains ($29/mo), 40 domains ($59/mo), or 100 domains ($99/mo).

Browser scanner and docs: https://cmfh009.github.io/Orbit-Security/?utm_source=linkedin&utm_medium=organic&utm_campaign=v130_launch
Zero-install Colab notebook: https://colab.research.google.com/github/CmfH009/Orbit-Security/blob/main/tools/orbit_cloud_recon_colab.ipynb
```

## Part 4: Warm Connection Notes & Opted-In Inbound Replies

Unsolicited cold InMail pitches are retired under `COMMERCIAL_OUTREACH_FROZEN = True`. Use only short, transparent builder connection notes (`<= 200` chars) and reply templates when someone asks for details.

### Warm Connection Notes (Strictly <= 200 chars)
- **Shopify Plus Agency Founder (168 chars):**
  `Saw your team builds Shopify Plus stores. Built Orbit Security v1.3.0 (free PyPI CLI + Colab demo) for passive DNS, --tls-ct, and monthly agency PDFs. Happy to connect.`
- **WordPress / MainWP Agency CTO (176 chars):**
  `After the easyDNS and Bazaarvoice leaks, agencies are auditing client DMARC, CNAMEs, and WordPress --cms-kev exposure. I maintain Orbit Security v1.3.0 (MIT). Worth connecting.`
- **DevOps / Security Lead (172 chars):**
  `Shipped Orbit Security v1.3.0 on PyPI and GitHub Actions with sticky PR scorecards, .orbit-baseline.json suppression, diff drift webhooks, and SARIF 2.1.0. Glad to connect.`

### Opted-In Reply (Only After Someone Asks About Orbit)
```text
Thanks for asking, [First Name]. The fastest zero-setup way to inspect what Orbit Security v1.3.0 outputs is either the browser DoH scanner (https://cmfh009.github.io/Orbit-Security/) or the Google Colab notebook (https://colab.research.google.com/github/CmfH009/Orbit-Security/blob/main/tools/orbit_cloud_recon_colab.ipynb).

If your team prefers CLI or CI, pip install orbit-security installs the full MIT scanner, and CmfH009/Orbit-Security@v1.3.0 runs AST, secrets, and CISA KEV checks with sticky PR scorecards and .orbit-baseline.json suppression. Happy to share a sample co-branded agency PDF if useful.
```

## Part 5: Manual Organic Publishing Workflow
1. All staged copy and assets live under `marketing/` and `landing/assets/`.
2. Validate copy before posting with `python scripts/stage_newsjack_ad_campaign.py --verify`.
3. Post manually from Carson's authenticated session (zero automated outbound social daemons).
