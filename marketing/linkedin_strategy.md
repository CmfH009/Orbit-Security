# Orbit Security v1.4.0: LinkedIn Organic B2B Strategy

Budget Mode: Strictly `$0` organic distribution.
Policy Gate: `COMMERCIAL_OUTREACH_FROZEN = True` (zero unsolicited cold InMail pitches; inbound replies and warm <=200-char builder connections only).

## Part 0: Voice & Anti-Slop Guardrails (Mandatory)
- **Connection Note Character Cap:** Strictly `<= 200` characters (aim for `160-185` chars so it fits LinkedIn's default cap without truncation).
- **Zero LinkedIn Broetry:** Follow `<AGENT_SKILLS>/stop-slop/SKILL.md` on every post and reply. No em-dashes, no one-sentence-per-line dramatic staccato, no hashtag blocks, no rocket/shield/champagne/finger-point emojis, and no engagement bait ("Drop a comment below!", "Thoughts?"). Write in Carson's direct first-person engineering voice grounded in concrete v1.4.0 tools and numbers.

## Part 1: Orbit Security LinkedIn Company Page Setup

Create or update the LinkedIn Company Page at [linkedin.com/company/setup/new/](https://www.linkedin.com/company/setup/new/).

### Company Details
- **Company Name:** Orbit Security
- **LinkedIn Public URL:** `linkedin.com/company/orbit-security-operations`
- **Website:** `https://orbit-security.pages.dev/`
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

What ships in Orbit Security v1.4.0 (AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial):
- PyPI CLI (pip install orbit-security) and zero-install Google Colab audit notebook
- 52-provider dangling CNAME takeover detection (75 fingerprints) and RFC 7489 DMARC/SPF validation
- Passive TLS expiry and Certificate Transparency shadow-cert checks (--tls-ct)
- Versioned fleet baseline diffs (orbit-security diff) with Slack, Discord, and HMAC webhook alerts
- Passive WordPress/CMS KEV risk mapping (--cms-kev) and MainWP 1.4.0 agency widget
- Composite GitHub Action (CmfH009/Orbit-Security@v1.4.0) with sticky PR scorecards, .orbit-baseline.json suppression, and SARIF 2.1.0 upload
- Deterministic SHA-256 audit_receipt provenance plus automated 1st-of-month white-label PDF dispatch with offline Ed25519 keys (Starter $29/mo for 15 sites, Growth $59/mo for 40 sites, Pro $99/mo for 100 sites)

Live browser scanner and documentation: https://orbit-security.pages.dev/
```

### Action Button
- **Button Type:** Visit website
- **URL:** `https://orbit-security.pages.dev/`

## Part 2: Carson's Personal Profile Optimization

### 1. Headline
> Founder & Systems Architect at Orbit Security | Passive Perimeter Auditing, CI/CD KEV Gating & White-Label Agency Reporting

### 2. About / Summary
```text
I build open-source perimeter hygiene tools for web, Shopify Plus, and WordPress agencies out of Missoula, Montana.

When agencies finish a custom build, post-launch DNS drift creates quiet risk: forgotten promo subdomains pointing to canceled SaaS tools, DMARC sitting at p=none, expiring TLS certificates, and exposed .env or CMS paths. I architected Orbit Security so agencies can catch those issues externally without storing client AWS keys or installing server agents.

Orbit Security v1.4.0 is published on PyPI (pip install orbit-security) and GitHub Marketplace (CmfH009/Orbit-Security@v1.4.0), with passive --tls-ct shadow-cert checks, orbit-security diff webhook alerts, WordPress --cms-kev mapping plus a MainWP 1.4.0 connector, sticky PR scorecards with .orbit-baseline.json suppression, deterministic SHA-256 audit receipts, offline Ed25519 commercial licensing, a zero-install Google Colab demo, and automated 1st-of-month white-label PDF reports for client care plans.

Explore the live browser scanner and source code: https://orbit-security.pages.dev/
```

### 3. Experience Entry
- **Title:** Founder & Principal Systems Architect
- **Company:** Orbit Security
- **Employment Type:** Self-Employed / Full-time
- **Location:** Missoula, Montana (Remote)
- **Description:**
  - Built a passive Python 3.12+ external attack surface scanner covering 52 subdomain takeover providers (75 fingerprints), DMARC/SPF alignment, TLS/CT certificate deltas, and WordPress/CMS KEV exposure.
  - Shipped PyPI distribution (`pip install orbit-security`), MainWP `1.4.0` connector, zero-install Google Colab notebook, and composite GitHub Action with sticky PR scorecards, `.orbit-baseline.json` suppression, and SARIF 2.1.0 export.
  - Engineered offline Ed25519 commercial license verification, deterministic SHA-256 `audit_receipt` provenance, automated 1st-of-month white-label executive PDF dispatch, and BIND/Terraform DNS fixpack generation for agency care plans.

## Part 3: Founder v1.4.0 Release Post (Personal Feed)

Attach `landing/assets/orbit_ad_banner.jpg` or the v1.4.0 creative.

```text
We just shipped Orbit Security v1.4.0 on PyPI (pip install orbit-security), GitHub Releases, GitHub Marketplace, and Cloudflare Pages (https://orbit-security.pages.dev/).

Most agency security issues show up months after launch, not on launch day. A marketing team cancels a landing page SaaS without removing the CNAME, DMARC stays parked on p=none, a shadow certificate appears on an old subdomain, or a WordPress plugin hits CISA KEV while nobody is watching.

Version 1.4.0 ships our dual-license model (AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial; v1.3.1 and earlier remain MIT forever), SSRF and CSP hardening across Python and Cloudflare edge runtimes, deterministic SHA-256 audit_receipt provenance across every report format, and offline Ed25519 commercial keys with zero phone-home telemetry.

Core capabilities remain $0 under AGPLv3:
1. Passive 52-provider takeover detection (75 fingerprints), DMARC/SPF validation, and --tls-ct shadow-cert checks.
2. Versioned fleet baseline diffs (orbit-security diff) with Slack, Discord, and HMAC-SHA256 webhook alerts.
3. Read-only WordPress/CMS KEV mapping (--cms-kev) aligned with the MainWP 1.4.0 connector.
4. Composite GitHub Action (CmfH009/Orbit-Security@v1.4.0) with sticky PR scorecards, .orbit-baseline.json suppression, and SARIF 2.1.0 upload.
5. Zero-install browser DoH scanner and Google Colab notebook for instant passive checks.

Commercial agency plans ($29/mo for 15 domains, $59/mo for 40 domains, $99/mo for 100 domains) unlock clean --white-label monthly PDF dispatch and co-branded client portals.

Live browser scanner and docs: https://orbit-security.pages.dev/?utm_source=linkedin&utm_medium=organic&utm_campaign=v140_launch
Zero-install Colab notebook: https://colab.research.google.com/github/CmfH009/Orbit-Security/blob/main/tools/orbit_cloud_recon_colab.ipynb
```

## Part 4: Warm Connection Notes & Opted-In Inbound Replies

Unsolicited cold InMail pitches are retired under `COMMERCIAL_OUTREACH_FROZEN = True`. Use only short, transparent builder connection notes (`<= 200` chars) and reply templates when someone asks for details.

### Warm Connection Notes (Strictly <= 200 chars)
- **Shopify Plus Agency Founder (173 chars):**
  `Saw your team builds Shopify stores. I build Orbit Security v1.4.0 in Missoula (free PyPI CLI + browser DoH scanner) for passive DNS and monthly agency PDFs. Glad to connect.`
- **WordPress / MainWP Agency CTO (178 chars):**
  `Saw your team manages WordPress client sites. I maintain Orbit Security v1.4.0 (open-source CLI + MainWP 1.4.0 connector for passive DMARC and CMS KEV checks). Always glad to connect.`
- **DevOps / Security Lead (174 chars):**
  `Shipped Orbit Security v1.4.0 on PyPI and GitHub Actions with sticky PR scorecards, .orbit-baseline.json suppression, diff drift webhooks, and SHA-256 receipts. Glad to connect.`

### Opted-In Reply (Only After Someone Asks About Orbit)
```text
Thanks for asking, [First Name]. The fastest zero-setup way to inspect what Orbit Security v1.4.0 outputs is either the live browser DoH scanner (https://orbit-security.pages.dev/) or the Google Colab notebook (https://colab.research.google.com/github/CmfH009/Orbit-Security/blob/main/tools/orbit_cloud_recon_colab.ipynb).

If your team prefers CLI or CI, pip install orbit-security installs the full AGPLv3 scanner (scanning client domains never triggers AGPL on your code or sites), and CmfH009/Orbit-Security@v1.4.0 runs AST, secrets, and CISA KEV checks with sticky PR scorecards and SARIF 2.1.0 upload. Happy to share a sample co-branded agency PDF if useful.
```

## Part 5: Manual Organic Publishing Workflow
1. All staged copy and assets live under `marketing/` and `landing/assets/`.
2. Validate copy before posting with `python scripts/stage_newsjack_ad_campaign.py --verify`.
3. Post manually from Carson's authenticated session (zero automated outbound social daemons).
