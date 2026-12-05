# Orbit Security v1.3.0: Zero-Dollar Social Growth & Community Playbook

Author: Carson Haynes (`@_arsoncode`), Founder & Systems Architect
Budget Policy: Strictly `$0` organic distribution (`COMMERCIAL_OUTREACH_FROZEN = True`, zero paid ad spend, zero automated social posting daemons)
Target: Organic open-source adoption (`pip install orbit-security`, GitHub Action, MainWP 1.3.0, Colab demo) and inbound agency subscriptions (`$29 / $59 / $99` per mo for `15 / 40 / 100` domains)

## 0. Voice & Anti-Slop Guardrails (Mandatory)
- Follow `<AGENT_SKILLS>/stop-slop/SKILL.md` before posting anything on X, LinkedIn, Reddit, or Hacker News.
- Hard caps: LinkedIn connection notes `<= 200` chars; X posts `<= 280` chars (aim `<= 200` chars for rapid-fire builder takes).
- Formatting bans: zero em-dashes, zero hashtag blocks, zero rocket/shield/thread/chart/bulb/pointing emojis, and zero engagement-bait sign-offs. Ground every post in concrete DNS, DMARC, TLS/CT, CISA KEV, or CLI facts.

## Executive Summary

Orbit Security's zero-dollar growth relies on inspectable technical proof over marketing copy. Agencies care about three operational outcomes:
1. Backing up existing `$150-$350/mo` client care plans with tangible monthly proof (`orbit-security monthly-dispatch`).
2. Catching silent post-launch drift (52-provider dangling CNAMEs, DMARC `p=none`, shadow certs via `--tls-ct`, WordPress `--cms-kev` exposure) before clients call.
3. Running passive checks without handing over cloud write keys or burning senior developer hours.

Four zero-dollar organic distribution vectors:
- **Vector 1:** High-signal technical replies on the curated X List (`Infosec & Zero-Day Watch`).
- **Vector 2:** Technical breakdown threads grounded in dangling CNAMEs, DMARC, TLS/CT, and v1.3.0 tooling.
- **Vector 3:** Opt-in public perimeter checks and zero-install Google Colab demos.
- **Vector 4:** Open-source release syndication across Show HN, Reddit (`r/netsec`, `r/sysadmin`, `r/webdev`), GitHub Marketplace, MainWP communities, and LinkedIn.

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

## 2. Technical Storytelling Thread on X (v1.3.0)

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

### Post 5 (The Open-Source Fix in v1.3.0)
```text
You do not need an enterprise contract or cloud write keys to detect this.

Install Orbit Security v1.3.0 from PyPI:
pip install orbit-security
orbit-security scan clientbrand.com --tls-ct --cms-kev

It checks 52 takeover providers, DMARC/SPF, CT shadow certs, and WordPress KEV risk passively.
```

### Post 6 (Drift Alerts & Agency Retainers)
```text
Run orbit-security diff against a baseline JSON to alert Slack, Discord, or an HMAC webhook only when new drift appears.

For agencies, orbit-security monthly-dispatch automates 1st-of-month co-branded PDF reports across 15, 40, or 100 client domains ($29-$99/mo).
```

### Post 7 (Try Zero-Install)
```text
Test an authorized domain with zero local setup:

Browser DoH scanner: https://cmfh009.github.io/Orbit-Security/
Zero-install Google Colab notebook: https://colab.research.google.com/github/CmfH009/Orbit-Security/blob/main/tools/orbit_cloud_recon_colab.ipynb
MIT source: https://github.com/CmfH009/Orbit-Security
```

## 3. Opt-In Public Perimeter Check Format (X)

### Announcement Post (Zero Emojis, Zero Engagement-Bait Clutter)
```text
Running free passive perimeter checks for web and Shopify agencies today using Orbit Security v1.3.0.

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
Hey [Name], here is the 1-page PDF audit for [domain] from Orbit Security v1.3.0: [Attach PDF].

You can run these free anytime via pip install orbit-security or the Google Colab notebook. If you ever want automated 1st-of-month white-label PDFs across up to 40 client domains ($59/mo), details are at https://cmfh009.github.io/Orbit-Security/#pricing.

Carson (@_arsoncode)
```

## 4. Cross-Platform Organic Syndication Drafts (v1.3.0)

### A. LinkedIn Founder Post (Agency Founders & CTOs)
```text
Every web agency owner has heard a client ask what their $250/mo maintenance plan actually covers when the site has not changed.

The problem is not that maintenance lacks value. The problem is that invisible stewardship looks like zero work until a forgotten marketing subdomain gets hijacked or a client domain gets spoofed in a refund scam.

That is why I built Orbit Security v1.3.0 (MIT open-core on PyPI via pip install orbit-security, plus managed agency tiers at $29/$59/$99 per mo for 15/40/100 sites). It passively audits 52 SaaS takeover providers, DMARC/SPF alignment, --tls-ct shadow certificates, and WordPress --cms-kev exposure (with a MainWP 1.3.0 widget), fires orbit-security diff webhook alerts on drift, and automates 1st-of-month co-branded PDF reports via monthly-dispatch.

Try the zero-install Google Colab demo or browser scanner here:
https://cmfh009.github.io/Orbit-Security/?utm_source=linkedin&utm_medium=organic&utm_campaign=v130_retainer_story
```

### B. Reddit Developer Communities (`r/netsec`, `r/sysadmin`, `r/webdev`)
- **Tone:** Technical, transparent, MIT-first. Lead with the GitHub repository, PyPI install, and Colab notebook before mentioning managed hosting.
- **Title for `r/webdev`:**
  `I built an open-source Python CLI and Colab notebook (Orbit Security v1.3.0) that passively audits client DNS, 52 takeover providers, TLS/CT certs, and WordPress KEV risk`
- **Title for `r/sysadmin`:**
  `Orbit Security v1.3.0 (MIT): passive DoH/DMARC/52-provider takeover auditor with --tls-ct shadow-cert checks and baseline diff webhooks`
- **Title for `r/netsec`:**
  `orbit-security v1.3.0: passive perimeter auditor (52 takeover signatures, RFC 7489 DMARC/SPF, CT log deltas, read-only CMS KEV, SARIF 2.1.0 PR gate)`
- **Body Summary (adapt slightly per subreddit):**
  ```text
  Built Orbit Security v1.3.0 (MIT) for small teams and web agencies that need passive external perimeter hygiene without handing over cloud write keys or paying for enterprise ASM suites.

  Install: `pip install orbit-security` (Python 3.13+, published via OIDC with Sigstore attestations)
  Zero-install demo: https://colab.research.google.com/github/CmfH009/Orbit-Security/blob/main/tools/orbit_cloud_recon_colab.ipynb
  Source: https://github.com/CmfH009/Orbit-Security
  Browser DoH scanner: https://cmfh009.github.io/Orbit-Security/

  What is new in v1.3.0:
  - `--tls-ct`: passive TLS expiry/cipher inspection plus Certificate Transparency (crt.sh) shadow-cert delta detection
  - `orbit-security diff`: versioned flat JSON fleet baseline diffs with Slack, Discord, and HMAC-SHA256 webhook alerts on net-new drift
  - `--cms-kev` + MainWP 1.3.0 connector: passive read-only WordPress exposure and CISA KEV mapping with advisory backport confidence tags
  - Composite GitHub Action (`CmfH009/Orbit-Security@v1.3.0`): opt-in sticky PR scorecards, `.orbit-baseline.json` legacy suppression, and SARIF 2.1.0 upload
  - `orbit-security monthly-dispatch`: automated 1st-of-month white-label PDF dispatch plus BIND/Terraform DNS fixpacks

  All external probes enforce strict SSRF/private-IP blocking and read-only checks. Feedback on false-positive guards and additional takeover fingerprints is very welcome.
  ```

### C. Hacker News (`Show HN`)
- **Title:** `Show HN: Orbit Security v1.3 – Passive DNS, 52-provider takeover & TLS/CT auditor`
- **Text:**
  ```text
  Hi HN, I am Carson. While working with web and Shopify agencies, I kept seeing the same post-launch failure mode: teams spin up campaign subdomains pointing to SaaS providers (Unbounce, Shopify, S3, GitHub Pages, Netlify), cancel the SaaS subscription later, and leave the CNAME dangling while DMARC sits on p=none and shadow certificates accumulate in CT logs.

  I built Orbit Security (MIT, Python 3.13+, `pip install orbit-security`) to audit external perimeters 100% passively with zero cloud API keys stored:

  - 52 SaaS takeover provider signatures (76 fingerprints) with false-positive guards
  - RFC 7489 DMARC, SPF lookup-tree, CAA, and HTTP security header audits
  - `--tls-ct` TLS handshake expiry and Certificate Transparency (crt.sh) shadow-cert delta checks
  - `orbit-security diff` versioned JSON fleet baselines with Slack/Discord/HMAC webhook drift alerts
  - `--cms-kev` read-only WordPress/CMS KEV risk mapping + MainWP 1.3.0 connector
  - Composite GitHub Action (`CmfH009/Orbit-Security@v1.3.0`) with sticky PR scorecards, `.orbit-baseline.json` suppression, and SARIF 2.1.0 upload
  - White-label executive PDFs + BIND/Terraform DNS fixpacks

  Source: https://github.com/CmfH009/Orbit-Security
  Zero-install Google Colab notebook: https://colab.research.google.com/github/CmfH009/Orbit-Security/blob/main/tools/orbit_cloud_recon_colab.ipynb
  Browser DoH demo & open benchmark: https://cmfh009.github.io/Orbit-Security/

  Happy to answer questions on passive takeover false-positive suppression, CT delta noise, or the architecture.
  ```

## 5. 14-Day Zero-Dollar Organic Distribution Cadence

| Day | Platform | Organic Action |
| :--- | :--- | :--- |
| Day 1 | X (`@_arsoncode`) | Publish 7-part Technical Dangling CNAME & v1.3.0 Thread. |
| Day 2 | X List | Quote-tweet breaking infosec news with passive DNS / DMARC engineering context. |
| Day 3 | X (`@_arsoncode`) | Post opt-in free passive perimeter check offer. |
| Day 4 | LinkedIn | Publish v1.3.0 Founder Release Post (`marketing/linkedin_strategy.md` Part 3). |
| Day 5 | X | Deliver public audit scorecards for opted-in replies + DM sample PDFs when requested. |
| Day 6 | Reddit | Submit `orbit-security v1.3.0` to `r/webdev` and `r/sysadmin` (GitHub + PyPI + Colab first). |
| Day 7 | Hacker News | Submit `Show HN: Orbit Security v1.3`. |
| Day 8 | X List | Contribute technical replies on DMARC enforcement and CT log shadow certs. |
| Day 9 | Meta Page | Post Astro-Cat Sentinel & Colab demo card to Orbit Security Facebook Page / Instagram. |
| Day 10 | X (`@_arsoncode`) | Share reproducible benchmark metrics (`benchmark/index.html`) and before/after DNS hygiene fixpack. |
| Day 11 | GitHub / MainWP | Verify GitHub Marketplace listing on `v1.3.0` and share MainWP `1.3.0` connector release notes in WordPress/MainWP community forums. |
| Day 12 | X (`@_arsoncode`) | Share sticky PR scorecard + `.orbit-baseline.json` GitHub Action walkthrough (`v130_02_cms_kev_mainwp_pr_gate.jpg`). |
| Day 13 | X List | Curate 5 top weekly infosec disclosures with concise agency takeaways. |
| Day 14 | All Channels | Share `orbit-security diff` Slack/Discord/HMAC webhook drift alert demo (`v130_01_tls_ct_drift_webhooks.jpg`). |
