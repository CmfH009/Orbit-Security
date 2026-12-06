# Orbit Security v1.4.0: December 2026 Breaking-News Organic Content Pack

Updated: December 5, 2026
Product: Orbit Security `v1.4.0` (AGPLv3-licensed CLI on PyPI `pip install orbit-security`, composite GitHub Action `CmfH009/Orbit-Security@v1.4.0`, MainWP `1.4.0` connector, zero-install Google Colab demo, and Managed Agency Cloud at `$29 / $59 / $99` per month for `15 / 40 / 100` domains)
Budget Policy: Strictly `$0` organic distribution (zero paid ad spend; `COMMERCIAL_OUTREACH_FROZEN = True`)
Destination Base: `https://cmfh009.github.io/Orbit-Security/`
Zero-Install Colab Demo: `https://colab.research.google.com/github/CmfH009/Orbit-Security/blob/main/tools/orbit_cloud_recon_colab.ipynb`
Voice Standard: Carson founder voice (`stop-slop` compliant: zero em-dashes, zero hashtag blocks, zero rocket/shield/thread emojis, zero engagement-bait sign-offs).

## Verified Late-Nov / Early-Dec 2026 News Hooks (Source-Checked)

Every claim in this pack maps to real security incidents reported between November 25 and December 2, 2026:

1. **easyDNS / easyRoute53 Breach (Nov 25-26, 2026):** Attackers entered via an internal monitoring server, stole roughly 600 customer AWS BYOK keys and 150 sub-account keys across ~550 customers (actively abusing live AWS accounts), and exposed ~100,000 active users plus 28,941 unsalted SHA-256 easyMail password hashes across ~14,780 domains.
2. **Bazaarvoice Retail Supply-Chain Breach (Disclosed Nov 28-30, 2026):** Intrusion occurred October 15-22, 2026, with a five-week notification delay to retailers. European chain dm and New Zealand retailer Noel Leeming began warning customers Nov 29-30 that names, emails, exact order numbers, and order totals leaked right after Black Friday and Cyber Monday, creating a prime window for fake refund and delivery phishing.
3. **Shopify Storefront Network Access Enforcement (Dec 1, 2026):** Starting December 1, 2026, Shopify rejects new deploys and App Store submissions for storefront apps missing `[network_access] allowed_sources` in `shopify.app.toml` and shows admin warnings ahead of the January 1, 2027 delisting cutoff.
4. **CISA KEV Rejetto HFS `CVE-2026-61500` & Agentic Exploitation (Nov 30 to Dec 3, 2026):** Added to CISA KEV on Nov 30 with a 72-hour federal deadline (Dec 3) under BOD 26-04. Weak `Math.random()` session signing lets unauthenticated attackers forge admin cookies for RCE (CVSS 9.3). GreyNoise Threat 13 tracked compromised servers used as operational relays, while CISA warned that Agentic Offensive Frameworks are compressing KEV weaponization timelines.
5. **72-Hour Enterprise Meltdown (Nov 25 to Dec 2, 2026):** BRED Banque Populaire suspended online banking and mobile apps Dec 1-2 (third French bank hit in recent weeks after Credit Mutuel Arkea and Banque Delubac), Pacific Blue Cross took its portal and call center offline affecting ~1.7M members, pCloud confirmed backend theft of user emails and encrypted pCloud Pass vaults, and Osaic Wealth disclosed exposure affecting ~3.3M people.

## Creative Assets Ready to Attach (1024x1024 JPEG, >100 KB Each, v1.4.0)

| Creative File | Angle | Best Organic Channels |
|---|---|---|
| `marketing/assets/ads_dec2026/ad_01_easydns_dns_drift.jpg` | easyDNS 600 AWS keys + `--tls-ct` & `orbit-security diff` | X Organic, LinkedIn, Meta Page |
| `marketing/assets/ads_dec2026/ad_02_bazaarvoice_dmarc_phish.jpg` | Bazaarvoice order leak + DMARC & `--cms-kev` | X Organic, LinkedIn, Agency Groups |
| `marketing/assets/ads_dec2026/ad_03_shopify_dec1_cutoff.jpg` | Shopify Dec 1 `allowed_sources` rule + agency care plans | X Organic, LinkedIn, Meta Page |
| `marketing/assets/ads_dec2026/ad_04_cisa_kev_72hr_clock.jpg` | CISA KEV `CVE-2026-61500` + Sticky PR Scorecards + `.orbit-baseline.json` | X Organic, Dev/CTO Feeds, LinkedIn |
| `marketing/assets/ads_dec2026/ad_05_enterprise_meltdown_retainer.jpg` | Enterprise breach wave + `monthly-dispatch` PDFs + Colab demo | Meta Page, LinkedIn, X Organic |
| `marketing/assets/ads_v130/v130_01_tls_ct_drift_webhooks.jpg` | v1.4.0 `--tls-ct` shadow-cert & `orbit-security diff` webhooks | X Organic, Reddit `r/sysadmin`, LinkedIn |
| `marketing/assets/ads_v130/v130_02_cms_kev_mainwp_pr_gate.jpg` | v1.4.0 `--cms-kev` + MainWP 1.4.0 + Sticky PR Scorecard | X Organic, WordPress/MainWP Communities |
| `marketing/assets/ads_v130/v130_03_monthly_dispatch_colab.jpg` | v1.4.0 `monthly-dispatch` + Zero-Install Colab Demo | Show HN, `r/webdev`, LinkedIn, Meta Page |

## 1. X (Twitter) Organic Posts (<= 280 chars)

### X-01: easyDNS Zero-Key Perimeter & TLS/CT Pitch (275 chars)
Attach: `marketing/assets/ads_dec2026/ad_01_easydns_dns_drift.jpg`
```text
easyDNS lost ~600 customer AWS keys and 28,941 unsalted mail hashes.

Orbit v1.4.0 runs passive DoH, --tls-ct shadow-cert checks, and diff drift alerts with zero API keys:

https://cmfh009.github.io/Orbit-Security/?utm_source=x&utm_medium=organic&utm_campaign=dec2026_easydns
```

### X-02: Bazaarvoice Post-Cyber-Five DMARC & CMS KEV (264 chars)
Attach: `marketing/assets/ads_dec2026/ad_02_bazaarvoice_dmarc_phish.jpg`
```text
Bazaarvoice leaked real names, emails, and order numbers right after Cyber Monday.

Check client DMARC, 52 takeover signatures, and --cms-kev exposure free:

https://cmfh009.github.io/Orbit-Security/?utm_source=x&utm_medium=organic&utm_campaign=dec2026_bazaarvoice
```

### X-03: Shopify Dec 1 Enforcement -> Retainer (280 chars)
Attach: `marketing/assets/ads_dec2026/ad_03_shopify_dec1_cutoff.jpg`
```text
Shopify began rejecting non-compliant storefront apps before the Jan 1 delisting.

Pair app audits with Orbit v1.4.0 monthly-dispatch PDFs across 40 sites ($1.48/site):

https://cmfh009.github.io/Orbit-Security/?utm_source=x&utm_medium=organic&utm_campaign=dec2026_shopify#pricing
```

### X-04: CISA KEV 72-Hour Clock & Sticky PR Scorecard (255 chars)
Attach: `marketing/assets/ads_dec2026/ad_04_cisa_kev_72hr_clock.jpg`
```text
CISA gave 72h to patch CVE-2026-61500 as AI tools weaponize KEVs fast.

Orbit v1.4.0 GitHub Action adds sticky PR scorecards, .orbit-baseline.json & SARIF:

https://cmfh009.github.io/Orbit-Security/?utm_source=x&utm_medium=organic&utm_campaign=dec2026_kev
```

### X-05: Enterprise Breach Wave -> Monthly Proof & Colab (275 chars)
Attach: `marketing/assets/ads_dec2026/ad_05_enterprise_meltdown_retainer.jpg`
```text
This week: BRED bank offline, Pacific Blue Cross hit (1.7M), pCloud Pass vaults stolen.

Send clients a white-label Orbit v1.4.0 PDF on the 1st or test free in Colab:

https://cmfh009.github.io/Orbit-Security/?utm_source=x&utm_medium=organic&utm_campaign=dec2026_wave#pricing
```

### X-06: Rapid-Fire Organic Builder Take (187 chars, no link)
```text
easyDNS had 28,941 unsalted SHA-256 mail hashes leaked and 600 BYOK AWS keys abused in under 24 hours. Passive external monitoring should never require handing over cloud write keys.
```

### X-07: Rapid-Fire Organic DMARC Reality Check (191 chars, no link)
```text
Bazaarvoice took 5 weeks to tell retailers order numbers leaked. You cannot control a vendor's incident timeline, but you can move client DMARC off p=none before spoofed refund mail hits.
```

## 2. X Breaking-News Breakdown Threads (Organic Reach Drivers)

### Thread A: The easyDNS Breach & Why Agencies Leak at the DNS Layer (5 posts)

**1/5** (Attach `marketing/assets/ads_dec2026/ad_01_easydns_dns_drift.jpg`)
```text
Last week easyDNS was breached through an internal monitoring server. Attackers pulled ~600 customer AWS BYOK keys, abused live AWS accounts, and exfiltrated 28,941 unsalted SHA-256 mail hashes across 14,780 domains.

Here is the real lesson for web agencies managing client DNS.
```

**2/5**
```text
Every third-party tool you paste cloud keys into expands your blast radius. Most agencies hand over registrar logins, AWS keys, and DNS API tokens during a site launch and never audit what stays connected six months later.
```

**3/5**
```text
Even when core DNS stays online, post-launch drift creates silent openings. Old promo subdomains point to canceled Unbounce or S3 endpoints. Shadow certificates appear in CT logs. DMARC sits at p=none while credential dumps circulate.
```

**4/5**
```text
That is why Orbit Security v1.4.0 runs 100% passive external recon over DNS-over-HTTPS. Run pip install orbit-security with --tls-ct and orbit-security diff to catch shadow certs and DNS drift over Slack, Discord, or HMAC webhooks with zero API keys.
```

**5/5**
```text
Check client domains for 52 takeover providers, broken DMARC, and exposed .env or .git paths for free in your browser or Google Colab.

AGPLv3 CLI + managed agency cloud ($29/$59/$99 per mo for 15/40/100 sites):
https://cmfh009.github.io/Orbit-Security/?utm_source=x&utm_medium=organic_thread&utm_campaign=dec2026_easydns_thread
```

### Thread B: Bazaarvoice + Holiday Phishing (4 posts)

**1/4** (Attach `marketing/assets/ads_dec2026/ad_02_bazaarvoice_dmarc_phish.jpg`)
```text
Bazaarvoice was accessed Oct 15-22. Retailers like dm and Noel Leeming did not get notified until Nov 28, right as Black Friday and Cyber Monday wrapped up.

Names, emails, exact order numbers, and order totals are now out in the wild.
```

**2/4**
```text
Attackers do not need credit card numbers when they have a real order number and purchase amount. They send a fake "refund verification" or "delivery hold" email pretending to be the store.
```

**3/4**
```text
The single fastest defense a merchant or agency controls today is email authentication. If _dmarc.clientdomain.com is missing or sitting on p=none, mailbox providers will still deliver spoofed brand mail.
```

**4/4**
```text
Orbit Security v1.4.0 checks DMARC enforcement, SPF syntax, 52 takeover providers, and WordPress --cms-kev exposure (plus MainWP 1.4.0) across 15, 40, or 100 client domains and runs automated 1st-of-month PDF dispatch.

Run a free check:
https://cmfh009.github.io/Orbit-Security/?utm_source=x&utm_medium=organic_thread&utm_campaign=dec2026_bazaarvoice_thread
```

## 3. Meta (Facebook Page & Instagram Feed) Organic Card Variations

All headlines strictly `<= 40` chars, descriptions `<= 45` chars, and URLs follow RFC 3986 query-before-fragment order (`/?utm_...#pricing`).

### META-01: easyDNS Zero-Key Perimeter & TLS/CT Angle
- **Creative:** `marketing/assets/ads_dec2026/ad_01_easydns_dns_drift.jpg`
- **Headline (35/40):** `Audit Client DNS With Zero API Keys`
- **Description (43/45):** `Passive --tls-ct, diff alerts & client PDFs`
- **CTA:** `Learn More`
- **URL:** `https://cmfh009.github.io/Orbit-Security/?utm_source=meta&utm_medium=organic_feed&utm_campaign=dec2026_easydns&utm_content=card_01`
- **Primary Text:**
```text
Last week's easyDNS breach exposed ~600 customer AWS keys, 100,000 accounts, and 28,941 unsalted mail password hashes after an internal monitoring server was compromised.

Every third-party dashboard holding your agency's cloud keys is another blast radius.

Orbit Security v1.4.0 audits client domains externally over passive DNS-over-HTTPS with zero cloud credentials or server agents. Run pip install orbit-security or launch the zero-install Google Colab notebook to check 52 takeover signatures, DMARC posture, --tls-ct shadow certificates, and orbit-security diff webhook drift alerts.
```

### META-02: Bazaarvoice Post-BFCM DMARC & CMS KEV Angle
- **Creative:** `marketing/assets/ads_dec2026/ad_02_bazaarvoice_dmarc_phish.jpg`
- **Headline (35/40):** `Stop Spoofed Mail On Client Domains`
- **Description (42/45):** `Check DMARC, 52 takeovers & --cms-kev free`
- **CTA:** `Learn More`
- **URL:** `https://cmfh009.github.io/Orbit-Security/?utm_source=meta&utm_medium=organic_feed&utm_campaign=dec2026_bazaarvoice&utm_content=card_02`
- **Primary Text:**
```text
Retailers just warned shoppers after the Bazaarvoice supply-chain breach exposed real customer names, emails, and exact order numbers right after Cyber Monday.

When real order data leaks, scammers launch fake refund and delivery phishing campaigns wearing the retailer's domain. If your client's DMARC record sits at p=none, spoofed mail slips through.

Orbit Security v1.4.0 monitors 15, 40, or 100 client domains for DMARC gaps, SPF errors, 52-provider subdomain takeover risks, and passive WordPress --cms-kev exposure (with MainWP 1.4.0), sending white-label PDF reports on the 1st.
```

### META-03: Shopify Dec 1 Storefront Policy -> Retainer Upsell
- **Creative:** `marketing/assets/ads_dec2026/ad_03_shopify_dec1_cutoff.jpg`
- **Headline (38/40):** `Turn Shopify Dec 1 Rule Into Retainers`
- **Description (42/45):** `40 client sites monitored for $59/mo total`
- **CTA:** `Learn More`
- **URL:** `https://cmfh009.github.io/Orbit-Security/?utm_source=meta&utm_medium=organic_feed&utm_campaign=dec2026_shopify&utm_content=card_03#pricing`
- **Primary Text:**
```text
On December 1, Shopify began rejecting new storefront app deploys missing allowed_sources ahead of the January 1 delisting cutoff.

Merchants are paying attention to storefront perimeter security. That gives Shopify Plus agencies a clear reason to offer a $250/mo continuous security care plan.

Orbit Security v1.4.0 handles the external audit layer for $59/mo across 40 client sites ($1.48 per site). Passive DNS, DMARC, CSP headers, --tls-ct expiry checks, orbit-security diff Slack/Discord drift webhooks, and 1st-of-month monthly-dispatch white-label PDFs run automatically.
```

### META-04: CISA KEV 72-Hour Clock & Sticky PR Scorecard
- **Creative:** `marketing/assets/ads_dec2026/ad_04_cisa_kev_72hr_clock.jpg`
- **Headline (35/40):** `Free CISA KEV & Sticky PR Scorecard`
- **Description (40/45):** `SARIF 2.1.0 + .orbit-baseline.json in CI`
- **CTA:** `Learn More`
- **URL:** `https://cmfh009.github.io/Orbit-Security/?utm_source=meta&utm_medium=organic_feed&utm_campaign=dec2026_kev&utm_content=card_04`
- **Primary Text:**
```text
CISA added CVE-2026-61500 (Rejetto HFS CVSS 9.3 RCE) to the KEV catalog on November 30 with a December 3 federal patch deadline. Automated AI-driven tooling now weaponizes newly listed KEV flaws within minutes.

Orbit Security v1.4.0 ships a free, AGPLv3-licensed composite GitHub Action (CmfH009/Orbit-Security@v1.4.0) with AST code hygiene, secret scanning, CISA KEV gating, opt-in sticky PR scorecards, .orbit-baseline.json legacy suppression, and native SARIF 2.1.0 upload.
```

### META-05: Enterprise Breach Wave -> Agency Proof
- **Creative:** `marketing/assets/ads_dec2026/ad_05_enterprise_meltdown_retainer.jpg`
- **Headline (40/40):** `Clients See Breaches. Send Proof Monthly`
- **Description (38/45):** `Auto monthly-dispatch PDFs from $29/mo`
- **CTA:** `Learn More`
- **URL:** `https://cmfh009.github.io/Orbit-Security/?utm_source=meta&utm_medium=organic_feed&utm_campaign=dec2026_wave&utm_content=card_05#pricing`
- **Primary Text:**
```text
Over the past seven days, BRED Banque Populaire took online banking offline after a cyberattack, Pacific Blue Cross disrupted claims for 1.7 million members, and pCloud confirmed backend vault exfiltration.

Your agency clients are reading these headlines. Deliver a co-branded Orbit Security v1.4.0 Perimeter Audit PDF on the 1st of every month via orbit-security monthly-dispatch covering DNS drift, DMARC spoofing risk, --tls-ct certificate deltas, and --cms-kev checks starting at $29/mo (15 sites), or test free in Google Colab.
```

## 4. LinkedIn Organic Posts & Connection Notes (Founder Voice)

### LI-01: Founder Post (Shopify & WordPress Agency Owners)
Attach: `marketing/assets/ads_dec2026/ad_03_shopify_dec1_cutoff.jpg`
```text
Three things happened in the past 7 days that every web agency founder should pay attention to:

1. easyDNS disclosed a breach where attackers stole ~600 customer AWS BYOK keys and 28,941 unsalted mail hashes via an internal monitoring server.
2. Retailers began emailing shoppers after the Bazaarvoice supply-chain breach exposed real order numbers right after Cyber Monday, fueling brand-spoofing refund scams.
3. On Dec 1, Shopify began enforcing Network Access Declarations (allowed_sources) on storefront apps ahead of the Jan 1 delisting deadline.

Clients are asking direct questions about domain security, third-party scripts, and email spoofing.

We shipped Orbit Security v1.4.0 so Shopify and WordPress agencies can answer those questions with empirical proof on the 1st of every month. It runs 100% passive external checks (DNS-over-HTTPS, DMARC/SPF, 52-provider dangling CNAME signatures, --tls-ct shadow-cert deltas, and WordPress --cms-kev exposure with MainWP 1.4.0) with zero API keys stored, sends orbit-security diff webhook alerts on drift, and automates white-label PDFs via monthly-dispatch.

Install free via pip install orbit-security, try the zero-install Google Colab notebook, or use managed agency cloud starting at $29/mo (15 sites) or $59/mo (40 sites).

Live scanner: https://cmfh009.github.io/Orbit-Security/?utm_source=linkedin&utm_medium=organic&utm_campaign=dec2026_digest
```

### LI-02: Founder Post (Engineering Leads & CTOs)
Attach: `marketing/assets/ads_dec2026/ad_04_cisa_kev_72hr_clock.jpg`
```text
On Nov 30, CISA added CVE-2026-61500 (Rejetto HFS CVSS 9.3, caused by a weak Math.random() session cookie generator) to the KEV catalog with a 72-hour Dec 3 federal deadline. Alongside BOD 26-04, CISA warned that agentic offensive frameworks are compressing the gap between disclosure and active exploitation.

Quarterly manual reviews miss 72-hour patch windows.

Orbit Security v1.4.0 ships a drop-in composite GitHub Action (CmfH009/Orbit-Security@v1.4.0) with AST hygiene, secret scanning, CISA KEV gating, opt-in sticky PR scorecards, .orbit-baseline.json legacy finding suppression, and native SARIF 2.1.0 upload, plus orbit-security diff Slack/Discord/HMAC drift alerts and a zero-install Colab audit notebook.

AGPLv3 licensed on PyPI (pip install orbit-security): https://cmfh009.github.io/Orbit-Security/?utm_source=linkedin&utm_medium=organic&utm_campaign=dec2026_kev_cto
```

### LinkedIn Connection Notes (Strictly <= 200 chars each)

- **LI-Note-1 (Shopify Plus agency founder, 168 chars):**
  `Saw your team builds Shopify Plus stores. Built Orbit Security v1.4.0 (free PyPI CLI + Colab demo) for passive DNS, --tls-ct, and monthly agency PDFs. Happy to connect.`
- **LI-Note-2 (WordPress / digital agency CTO, 179 chars):**
  `After the easyDNS and Bazaarvoice leaks, agencies are auditing client DMARC, CNAMEs, and WordPress --cms-kev exposure. I maintain Orbit Security v1.4.0 (AGPLv3). Worth connecting.`
- **LI-Note-3 (Security / DevOps lead, 172 chars):**
  `Shipped Orbit Security v1.4.0 on PyPI and GitHub Actions with sticky PR scorecards, .orbit-baseline.json suppression, diff drift webhooks, and SARIF 2.1.0. Glad to connect.`

## 5. Short-Form Video / Reel / X Video Scripts (15-25 Seconds)

### Video 1: "600 AWS Keys in 24 Hours" (20s | X Video / IG Reel / YouTube Short)
- **0-3s (Visual: Red alert flash on `ad_01_easydns_dns_drift.jpg`, fast zoom):**
  *VO:* "Last week easyDNS lost 600 customer AWS keys and 28,941 unsalted email password hashes in one breach."
- **3-9s (Visual: Terminal recording of `orbit-security scan example.com --tls-ct` running in seconds):**
  *VO:* "If your agency pastes cloud keys into monitoring dashboards, you are expanding your clients' blast radius."
- **9-16s (Visual: Orbit Security v1.4.0 white-label audit PDF + `orbit-security diff` Slack alert):**
  *VO:* "Orbit Security v1.4.0 audits DNS, DMARC, certificate transparency, and 52 takeover signatures over passive DoH with zero API keys."
- **16-20s (Visual: Astro-Cat pounce logo + URL overlay `cmfh009.github.io/Orbit-Security`):**
  *VO:* "Install free via pip install orbit-security, run the Google Colab demo, or automate 40 client PDFs for 59 bucks a month."

### Video 2: "Real Order Numbers, Fake Refund Emails" (22s | Agency / Ecommerce Hook)
- **0-4s (Visual: Headline overlay "Bazaarvoice breached Oct 15-22. Retailers told Nov 28."):**
  *VO:* "Bazaarvoice took five weeks to warn retailers that real customer names, emails, and order numbers leaked right before Black Friday."
- **4-10s (Visual: Split screen showing a fake refund email vs `_dmarc.store.com -> p=none` in red):**
  *VO:* "Scammers do not need credit cards when they know your exact order total. If a store's DMARC is stuck on p=none, spoofed refund emails land right in the inbox."
- **10-18s (Visual: Orbit Fleet Dashboard + MainWP 1.4.0 widget showing 40 client domains + PDF export):**
  *VO:* "Orbit Security v1.4.0 checks every client's DMARC, SPF, stale subdomains, and WordPress KEV exposure automatically and runs monthly PDF dispatch under your logo."
- **18-22s (Visual: CTA card `ad_02_bazaarvoice_dmarc_phish.jpg`):**
  *VO:* "Test one client domain free in 10 seconds at the link below."

### Video 3: "Shopify's Dec 1 Deadline Just Handed Agencies a New Retainer" (20s)
- **0-4s (Visual: `shopify.app.toml` snippet highlighting `allowed_sources` + Dec 1 stamp):**
  *VO:* "Shopify started rejecting storefront apps that do not declare allowed_sources, with delistings hitting January 1."
- **4-11s (Visual: Orbit v1.4.0 PDF care plan report + `$1.48/site` callout):**
  *VO:* "Every Shopify merchant is thinking about storefront security. Agencies are pairing app reviews with Orbit's automated monthly DNS, CSP, and TLS PDFs."
- **11-17s (Visual: Pricing math: $59/mo cost -> 40 sites -> $250/mo client care plans):**
  *VO:* "59 dollars a month covers 40 client sites. One retained care plan pays for the whole year."
- **17-20s (Visual: `ad_03_shopify_dec1_cutoff.jpg`):**
  *VO:* "Run your first free scan at Orbit Security."

## 6. Outbound Policy Notice (`COMMERCIAL_OUTREACH_FROZEN = True`)

Unsolicited cold email outreach is permanently frozen (`COMMERCIAL_OUTREACH_FROZEN = True` per `ROADMAP.md` Section 3). Cold email openers have been removed from this campaign pack. Use `marketing/agency_fleet_outreach.md` solely for opted-in inbound replies when an agency requests a sample audit or responds to organic posts.

## Zero-Dollar Organic Distribution Cadence ($0 Spend, 5 Days)

| Day | Channel | Post IDs / Assets | Budget | Distribution Focus |
|---|---|---|---|---|
| Day 1 | X + LinkedIn + YouTube Shorts | `orbit_30s_newsjack_ad.mp4`, `x_04_kev`, `meta_04_kev` | `$0.00` | Sticky PR scorecards, `.orbit-baseline.json`, CISA KEV SARIF 2.1.0 |
| Day 2 | X + Thread A + Meta Page | `x_01_easydns`, `meta_01_easydns`, `v130_01_tls_ct_drift_webhooks.jpg` | `$0.00` | Zero-key passive DoH, `--tls-ct` shadow certs, `orbit-security diff` webhooks |
| Day 3 | X + Thread B + WordPress/MainWP Groups | `x_02_bazaarvoice`, `meta_02_bazaarvoice`, `v130_02_cms_kev_mainwp_pr_gate.jpg` | `$0.00` | DMARC enforcement, 52 takeover providers, `--cms-kev` + MainWP `1.4.0` |
| Day 4 | X + LinkedIn (`LI-01`) + Meta Page | `x_03_shopify`, `meta_03_shopify`, `li_note_shopify` | `$0.00` | Shopify Dec 1 rule, 40-site Growth plan (`$59/mo`), `monthly-dispatch` PDFs |
| Day 5 | Show HN + Reddit + LinkedIn (`LI-02`) | `x_05_wave`, `meta_05_wave`, `v130_03_monthly_dispatch_colab.jpg` | `$0.00` | `pip install orbit-security`, zero-install Google Colab demo, GitHub Marketplace |

Run `python scripts/stage_newsjack_ad_campaign.py --verify` before posting, or `python scripts/stage_newsjack_ad_campaign.py --copy <ad_id>` to copy ready-to-paste organic copy straight to your clipboard.
