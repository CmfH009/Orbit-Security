# Orbit Security v1.4.0: Zero-Dollar Social Growth & Community Playbook

Author: Carson Haynes (`@_arsoncode`), Founder & Systems Architect
Budget Policy: Strictly `$0` organic distribution (`COMMERCIAL_OUTREACH_FROZEN = True`, zero paid ad spend, zero automated social posting daemons)
Licensing Model: `AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial` (`v1.3.1` and earlier remain permanently MIT; see `LICENSING.md`)
Target: Organic open-source adoption (`pip install orbit-security`, GitHub Marketplace `@v1.4.0`, MainWP 1.4.0, Colab demo) and inbound agency subscriptions (`$29 / $59 / $99` per mo for `15 / 40 / 100` domains)

## 0. Voice & Anti-Slop Guardrails (Mandatory)
- Follow `<AGENT_SKILLS>/stop-slop/SKILL.md` before posting anything on X, LinkedIn, Reddit, or Hacker News.
- Hard caps: LinkedIn connection notes `<= 200` chars; X posts `<= 280` chars (aim `<= 200` chars for rapid-fire builder takes); Show HN titles `<= 80` chars.
- Formatting bans: zero em-dashes, zero en-dashes, zero hashtag blocks, zero rocket/shield/thread/chart/bulb/pointing emojis, and zero engagement-bait sign-offs. Ground every post in concrete DNS, DMARC, TLS/CT, CISA KEV, Ed25519 licensing, or CLI facts.
- Telemetry routing: link live browser scanner demos to `https://orbit-security.pages.dev/` (enforcing CSP, 100/100 Grade A+, direct `ORBIT_FUNNEL_KV` recording; inspect live counts via `python -m orbit_security.cli edge-ops --telemetry` and stage paid fulfillment via `--sync`).

## Executive Summary

Orbit Security's zero-dollar growth relies on inspectable technical proof over marketing copy. Agencies care about three operational outcomes:
1. Backing up existing `$150-$350/mo` client care plans with tangible monthly proof (`orbit-security monthly-dispatch` with deterministic SHA-256 `audit_receipt` hashes).
2. Catching silent post-launch drift (52-provider / 75-fingerprint dangling CNAMEs, DMARC `p=none`, shadow certs via `--tls-ct`, WordPress `--cms-kev` exposure) before clients call.
3. Running passive checks without handing over cloud write keys or burning senior developer hours.

Four zero-dollar organic distribution vectors:
- **Vector 1:** High-signal technical replies on the curated X List (`Infosec & Zero-Day Watch`).
- **Vector 2:** Technical breakdown threads grounded in dangling CNAMEs, DMARC, TLS/CT, and v1.4.0 tooling.
- **Vector 3:** Opt-in public perimeter checks and zero-install Google Colab / Cloudflare Pages browser demos.
- **Vector 4:** Open-source release syndication across Show HN, Reddit (`r/netsec`, `r/sysadmin`, `r/webdev`), GitHub Marketplace (`@v1.4.0`), MainWP communities, and LinkedIn.

## 1. Curated X List Engagement Playbook

List URL: `https://x.com/i/lists/2103939027368051079` (`Infosec & Zero-Day Watch`, 19 accounts)

### Core Rules of Engagement
- Zero pitching: never reply with Stripe checkout links or solicit business in list replies.
- Add concrete signal: share RFC citations, DNS telemetry observations, or reproducible passive check mechanics.
- Quote-tweet breaking breach writeups with practical defensive takeaways for agencies managing client domains.

### Reply & Quote-Tweet Templates
- **Breach writeup reply (Broadcasters / Journalists):**
  > Good breakdown on [Attack Vector]. One gap we keep seeing downstream is seasonal marketing subdomains created during a campaign that stay pointed at canceled SaaS accounts long after the agency contract wraps up. Auditing CNAME drift passively catches those early.
- **Email spoofing quote-tweet (Researchers):**
  > Too many client domains still sit on DMARC p=none thinking reporting mode blocks spoofing. Once real customer order data leaks from a third-party vendor, fake refund emails land straight in the inbox unless DMARC moves to quarantine or reject.
- **Defensive engineering reply (Practitioners):**
  > Passive DoH plus Certificate Transparency deltas (`--tls-ct`) let teams verify dangling CNAMEs and unexpected subdomains across 52 SaaS providers without active probing or storing cloud API keys.

## 2. Technical Storytelling Thread on X (v1.4.0)

Cadence: Tuesday or Wednesday, 9:30 AM EST. Zero emojis, zero em-dashes, <= 280 chars per post.

### Post 1 (The Hook)
Attach `landing/assets/orbit_cats_pounce.jpg`
```text
How an abandoned $15/mo Unbounce landing page can hijack a $50M Shopify Plus brand:

The mechanics of dangling CNAME subdomain takeovers, and how passive open-source checks catch them across 52 providers in seconds.
```

### Post 2 (The Setup)
```text
Web and Shopify agencies launch dozens of campaign subdomains every year:
- promo.brand.com -> Unbounce
- store.brand.com -> Shopify
- docs.brand.com -> GitHub Pages or AWS S3

The campaign ends. The SaaS plan gets canceled. Nobody removes the CNAME.
```

### Post 3 (The Vulnerability)
```text
The DNS record still resolves:
promo.brand.com CNAME unbouncepages.com

When anyone visits promo.brand.com, the SaaS edge returns its standard unclaimed-domain 404. To an attacker scanning CT logs, that unclaimed CNAME is an open slot.
```

### Post 4 (The Exploit)
```text
An attacker opens a low-cost account on that SaaS provider and binds promo.brand.com as their custom domain.

They now control valid HTTPS delivery under brand.com, parent-scoped cookies, Let's Encrypt certificates, and authentic phishing pages.
```

### Post 5 (The Open-Source Fix in v1.4.0)
```text
You do not need an enterprise contract or cloud write keys to detect this.

Install Orbit Security v1.4.0 from PyPI (AGPLv3, free):
pip install orbit-security
orbit-security scan clientbrand.com --tls-ct --cms-kev

Checks 52 takeover providers, DMARC/SPF, CT certs, and KEV risk passively.
```

### Post 6 (Drift Alerts & Agency Retainers)
```text
Run orbit-security diff against a baseline JSON to alert Slack, Discord, or an HMAC webhook only when new drift appears.

For agencies, commercial tiers ($29-$99/mo, offline Ed25519 keys) unlock --white-label PDFs and 1st-of-month dispatch for 15-100 sites.
```

### Post 7 (Try Zero-Install)
```text
Test an authorized domain with zero local setup:

Browser DoH scanner: https://orbit-security.pages.dev/
Zero-install Colab notebook: https://colab.research.google.com/github/CmfH009/Orbit-Security/blob/main/tools/orbit_cloud_recon_colab.ipynb
Source (AGPLv3 / Commercial): https://github.com/CmfH009/Orbit-Security
```

## 3. Opt-In Public Perimeter Check Format (X)

### Announcement Post (Zero Emojis, Zero Engagement-Bait Clutter)
```text
Running free passive perimeter checks for web and Shopify agencies today using Orbit Security v1.4.0.

Reply with a domain you own or manage and I will run a read-only DoH audit covering DMARC/SPF enforcement, 52 takeover providers, --tls-ct expiry, and HTTP headers.
```

### Public Reply Template
```text
Passive audit for @[User] ([domain]):

Score: 68/100 (Grade C)
- DMARC: p=none (warning: domain can be spoofed in phishing mail)
- SPF: v=spf1 include:_spf.google.com ~all (pass)
- Perimeter routing: Cloudflare edge (pass)

Fix: move _dmarc.[domain] from p=none to p=quarantine after verifying authorized senders. Happy to send the 1-page PDF if useful.
```

### Opted-In DM Follow-Up (Only When Requested)
```text
Hey [Name], here is the 1-page PDF audit for [domain] from Orbit Security v1.4.0: [Attach PDF].

You can run these free anytime via pip install orbit-security or the Google Colab notebook. If you ever want automated 1st-of-month white-label PDFs across up to 40 client domains ($59/mo), details are at https://orbit-security.pages.dev/#pricing.

Carson (@_arsoncode)
```

## 4. Cross-Platform Organic Syndication Drafts (v1.4.0 Dual-Licensed)

### A. LinkedIn Founder Post (Agency Founders & CTOs)
```text
Every web agency owner has heard a client ask what their $250/mo maintenance plan actually covers when the site has not changed.

Invisible maintenance looks like zero work until a forgotten marketing subdomain gets hijacked or a client domain gets spoofed in a refund scam.

I shipped Orbit Security v1.4.0 (AGPLv3 open-source CLI via pip install orbit-security, plus commercial white-label agency plans at $29/$59/$99 per mo for 15/40/100 sites using offline Ed25519 keys). It passively audits 52 SaaS takeover providers (75 fingerprints), DMARC/SPF alignment, --tls-ct shadow certificates, and WordPress --cms-kev exposure (with a MainWP 1.4.0 connector), stamps deterministic SHA-256 audit receipts, fires orbit-security diff webhook alerts on drift, and automates 1st-of-month white-label PDF dispatch.

Try the browser DoH scanner or zero-install Colab demo here:
https://orbit-security.pages.dev/?utm_source=linkedin&utm_medium=organic&utm_campaign=v140_retainer_story
```

### B. Reddit Developer Communities (`r/netsec`, `r/sysadmin`, `r/webdev`)
- **Tone:** Technical, transparent, upfront on `AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial` (`v1.3.1` permanently MIT). Lead with GitHub, PyPI, and live Cloudflare Pages demo before mentioning commercial tiers. Omit pricing tables in `r/netsec`.
- **Title for `r/netsec`:**
  `orbit-security v1.4.0 (AGPLv3): passive perimeter auditor (52 takeover providers, RFC 7489 DMARC/SPF, CT log deltas, read-only CMS KEV, SARIF 2.1.0, SHA-256 provenance)`
- **Title for `r/sysadmin`:**
  `Orbit Security v1.4.0 (AGPLv3): passive DNS/DMARC/52-provider takeover auditor with --tls-ct shadow certs, baseline diff webhooks, and SHA-256 audit receipts`
- **Title for `r/webdev` (post on Showoff Saturday):**
  `I built Orbit Security v1.4.0, an open-source Python CLI and browser DoH scanner that catches dangling CNAMEs, DMARC p=none, expiring certs, and WordPress KEV risk across client domains`
- **Body (`r/netsec`, strictly technical, zero pricing copy):**
  ```text
  Released Orbit Security v1.4.0, a Python 3.12+ passive external perimeter auditor and CI/CD gate built for small security teams and web agencies that need read-only checks without storing cloud write credentials.

  Source: https://github.com/CmfH009/Orbit-Security
  Install: pip install orbit-security (PyPI OIDC Trusted Publisher)
  Browser DoH scanner: https://orbit-security.pages.dev/
  Zero-install Colab notebook: https://colab.research.google.com/github/CmfH009/Orbit-Security/blob/main/tools/orbit_cloud_recon_colab.ipynb

  Technical scope:
  - Subdomain takeover checks across 52 SaaS providers (75 fingerprints) with parked-page filtering and strict SSRF/private-IP blocking on all outbound HTTP probes
  - RFC 7489 DMARC enforcement (p=none vs quarantine/reject), SPF lookup-tree validation, CAA, and 7-header HTTP security surface grading
  - --tls-ct: socket TLS expiry/chain inspection plus crt.sh Certificate Transparency shadow-cert delta checks
  - --cms-kev: passive WordPress/CMS fingerprinting mapped against CISA KEV with backport confidence tagging
  - orbit-security diff: flat JSON fleet baseline snapshots with net-new drift alerts over Slack, Discord, or HMAC-SHA256 webhooks
  - Composite GitHub Action (CmfH009/Orbit-Security@v1.4.0): static AST, secret, and CISA KEV checks with .orbit-baseline.json suppression and SARIF 2.1.0 upload

  What changed in v1.4.0:
  - Hardened SSRF host/IP validation, CLI/CI argument boundaries, fail-closed HMAC webhook verification, and enforcing CSP on the edge scanner
  - Added deterministic SHA-256 audit_receipt provenance across Markdown, PDF, HTML, JSON, and SARIF outputs
  - Switched prospectively from MIT (v1.3.1 and earlier stay permanently MIT) to dual-licensing (AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial) with offline Ed25519 commercial key verification (zero phone-home) for white-label attribution removal; all scanning and CI/CD features remain free under AGPLv3 (details in LICENSING.md)

  Feedback welcome on takeover false-positive guards, CT delta noise reduction, or edge cases in the SSRF validator.
  ```
- **Body (`r/sysadmin`):**
  ```text
  Built Orbit Security v1.4.0 (Python 3.12+) to catch silent DNS and perimeter drift across client or company domains without handing over registrar/cloud API keys or paying for an enterprise ASM suite.

  Source: https://github.com/CmfH009/Orbit-Security
  Install: pip install orbit-security
  Zero-install browser DoH check: https://orbit-security.pages.dev/
  Google Colab notebook: https://colab.research.google.com/github/CmfH009/Orbit-Security/blob/main/tools/orbit_cloud_recon_colab.ipynb
  GitHub Marketplace Action: https://github.com/marketplace/actions/orbit-security-ci-cd-pr-perimeter-gate

  What it checks passively:
  - 52 SaaS takeover providers (75 fingerprints) to catch dangling CNAMEs left behind after canceled landing pages or SaaS trials
  - DMARC (p=none vs quarantine/reject), SPF lookup limits, CAA records, and HTTP security headers
  - --tls-ct: TLS certificate expiration checks and crt.sh Certificate Transparency shadow-cert deltas
  - --cms-kev: read-only WordPress/CMS exposure mapping against CISA KEV (plus a MainWP 1.4.0 connector ZIP on the GitHub release)
  - orbit-security diff: compares current scans against a versioned JSON baseline and fires Slack, Discord, or HMAC-SHA256 webhooks only on net-new drift
  - Generates BIND and Terraform DNS fixpacks plus Markdown, JSON, SARIF 2.1.0, and PDF reports stamped with deterministic SHA-256 audit_receipt hashes

  Licensing transparency (updated in v1.4.0):
  - v1.3.1 and earlier stay permanently MIT.
  - v1.4.0+ is dual-licensed (AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial). Every scanner check, CLI subcommand, GitHub Action, and MainWP connector is $0 under AGPLv3, and scanning your own repos or client domains never triggers AGPLv3 on your code or infrastructure (see LICENSING.md).
  - Paid commercial licensing ($29/$59/$99 per mo for 15/40/100 domains) only applies if you want to strip AGPLv3 attribution for --white-label client reports, run managed hosting, or embed modified code in a closed-source SaaS. Commercial keys verify offline via Ed25519 with zero phone-home telemetry.

  All outbound probes are read-only with private-IP / SSRF blocking. Curious what DNS or cert-expiry edge cases bite your fleet most often.
  ```
- **Body (`r/webdev`, Showoff Saturday):**
  ```text
  If you manage client sites for a web or Shopify agency, you have probably seen a forgotten marketing subdomain stay pointed at a canceled Unbounce, Netlify, S3, or GitHub Pages account, or a client ask what their monthly maintenance plan actually covers when nothing visually changed.

  I built Orbit Security v1.4.0 (Python 3.12+) so small dev teams and agencies can run passive perimeter checks across client domains without storing cloud write keys.

  Try or inspect it:
  - GitHub repo: https://github.com/CmfH009/Orbit-Security
  - CLI install: pip install orbit-security
  - Live browser DoH scanner (no install): https://orbit-security.pages.dev/
  - Google Colab demo: https://colab.research.google.com/github/CmfH009/Orbit-Security/blob/main/tools/orbit_cloud_recon_colab.ipynb

  What it does:
  - Checks 52 SaaS takeover providers (75 fingerprints) for dangling CNAMEs, plus DMARC/SPF, CAA, and HTTP security headers
  - --tls-ct checks socket TLS expiry and crt.sh Certificate Transparency deltas for unexpected shadow subdomains
  - --cms-kev maps passive WordPress/CMS exposure against CISA KEV and pairs with a MainWP 1.4.0 connector
  - orbit-security diff diffs against a saved JSON fleet baseline and alerts Slack, Discord, or HMAC webhooks only on new drift
  - Generates BIND and Terraform DNS fixpacks, SARIF 2.1.0 reports (via the CmfH009/Orbit-Security@v1.4.0 GitHub Action), and executive PDFs with deterministic SHA-256 provenance receipts

  Licensing note for v1.4.0:
  All checks, the CLI, the GitHub Action, and the MainWP plugin are 100% free under AGPL-3.0-or-later (and v1.3.1 and earlier remain MIT forever). Scanning client sites or running it in private CI/CD never makes your code AGPL. If an agency wants clean --white-label reports with Orbit attribution removed or automated 1st-of-month managed dispatch, commercial tiers are $29/$59/$99 per mo (15/40/100 domains) using offline Ed25519 license keys with zero phone-home. Full plain-English FAQ is in LICENSING.md.

  Let me know if you hit any false positives on agency stacks (Shopify, Webflow, Pantheon, Cloudflare) or want another SaaS takeover provider added.
  ```

### C. Hacker News (`Show HN`)
- **Submit URL:** `https://github.com/CmfH009/Orbit-Security`
- **Title (76 chars):** `Show HN: Orbit Security v1.4 - Passive DNS, takeover, TLS/CT and KEV auditor`
- **Maker First Comment (post immediately after submission):**
  ```text
  Hi HN, I'm Carson. I built Orbit Security after seeing the same post-launch failure mode across web and Shopify agencies: a team spins up a campaign subdomain pointed at a SaaS host (Unbounce, Shopify, S3, GitHub Pages, Netlify), cancels the SaaS plan months later, and leaves the CNAME dangling while DMARC sits on p=none and stray certificates accumulate in CT logs.

  Orbit Security v1.4.0 is a passive external perimeter auditor in Python 3.12+ (pip install orbit-security, published on PyPI via OIDC) that runs read-only checks without storing cloud API keys or running intrusive probes:

  - 52 SaaS takeover provider signatures (75 fingerprints) with false-positive guards and strict SSRF / private-IP blocking
  - RFC 7489 DMARC, SPF lookup-tree, CAA, and HTTP security header checks
  - --tls-ct for socket TLS expiry inspection and Certificate Transparency (crt.sh) shadow-cert deltas
  - --cms-kev for passive WordPress/CMS exposure mapping against CISA KEV (plus a MainWP 1.4.0 connector ZIP)
  - orbit-security diff for versioned JSON fleet baselines with Slack, Discord, and HMAC-SHA256 webhook alerts on net-new drift
  - Dual-mode GitHub Action (CmfH009/Orbit-Security@v1.4.0) with sticky PR scorecards, .orbit-baseline.json suppression, and SARIF 2.1.0 upload
  - Deterministic SHA-256 audit_receipt provenance across Markdown, PDF, HTML, JSON, and SARIF outputs, plus BIND and Terraform DNS fixpacks

  A note up front on licensing in v1.4.0:
  Releases v1.3.1 and earlier remain permanently MIT. Starting in v1.4.0, the repo is dual-licensed under AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial. Every scanner check, CLI flag, GitHub Action gate, and MainWP plugin stays $0 and open under AGPLv3. Running the CLI or GitHub Action on proprietary repos or client domains never triggers AGPLv3 on your code or sites (normal program execution, documented in LICENSING.md).

  The commercial tier ($29/$59/$99 per mo for 15/40/100 client domains) is for agencies that want clean --white-label PDF/portal output without AGPLv3 Section 7(b) attribution, managed 1st-of-month dispatch, or closed-source hosted SaaS modifications without Section 13 disclosure. Commercial license keys use offline Ed25519 signatures verified locally against a pinned public key (orbit-security license --verify), with zero phone-home calls and Web Crypto minting on Cloudflare Pages Functions.

  Links:
  - GitHub: https://github.com/CmfH009/Orbit-Security
  - Live browser DoH scanner (Cloudflare Pages): https://orbit-security.pages.dev/
  - Zero-install Google Colab notebook: https://colab.research.google.com/github/CmfH009/Orbit-Security/blob/main/tools/orbit_cloud_recon_colab.ipynb
  - Licensing FAQ: https://github.com/CmfH009/Orbit-Security/blob/main/LICENSING.md

  Happy to dig into the passive takeover false-positive suppression, offline Ed25519 key format, CT log noise filtering, or the AGPLv3 + commercial trade-offs.
  ```

## 5. 14-Day Zero-Dollar Organic Distribution Cadence (v1.4.0)

| Day | Platform | Organic Action |
| :--- | :--- | :--- |
| Day 1 | X (`@_arsoncode`), LinkedIn & Facebook | Ship v1.4.0 announcement with lap-cat creative (DONE 2026-12-05). |
| Day 2 | Reddit (`r/webdev`) | BLOCKED 2026-12-05: Reddit blocked `arsoncarson` / `u/MurkyMirror2506` after the Showoff Saturday attempt; do not queue Reddit distribution until resolved. |
| Day 3 | X List | Quote-tweet breaking infosec news with passive DNS / DMARC engineering context. |
| Day 4 | Hacker News | Submit `Show HN: Orbit Security v1.4` on a weekday morning US time with immediate maker comment. |
| Day 5 | Reddit (`r/sysadmin`) | PAUSED (Reddit channel blocked 2026-12-05): reroute v1.4.0 DNS/DMARC/takeover + `--tls-ct` drift webhook workflow to X, LinkedIn, or Dev.to/Lobsters. |
| Day 6 | X (`@_arsoncode`) | Post opt-in free passive perimeter check offer and deliver public scorecards. |
| Day 7 | Reddit (`r/netsec`) | PAUSED (Reddit channel blocked 2026-12-05): reroute technical deep-dive on passive takeover false-positive guards, SSRF blocking, SARIF 2.1.0, and SHA-256 receipts to Show HN / Dev.to / X. |
| Day 8 | X List | Contribute technical replies on DMARC enforcement and CT log shadow certs. |
| Day 9 | Meta Page | Share Astro-Cat Sentinel follow-up & Colab demo card on Orbit Security Facebook Page / Instagram. |
| Day 10 | X (`@_arsoncode`) | Share reproducible benchmark metrics (`benchmark/index.html`) and before/after DNS hygiene fixpack. |
| Day 11 | GitHub / MainWP | Share GitHub Marketplace `@v1.4.0` and MainWP `1.4.0` connector release notes in WordPress/MainWP community forums. |
| Day 12 | X (`@_arsoncode`) | Share sticky PR scorecard + `.orbit-baseline.json` GitHub Action walkthrough (`v130_02_cms_kev_mainwp_pr_gate.jpg`). |
| Day 13 | X List | Curate 5 top weekly infosec disclosures with concise agency takeaways. |
| Day 14 | All Channels | Share `orbit-security diff` Slack/Discord/HMAC webhook drift alert demo (`v130_01_tls_ct_drift_webhooks.jpg`). |
