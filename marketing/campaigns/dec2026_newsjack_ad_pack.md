# Orbit Security: December 2026 Breaking-News Ad Content Pack

Prepared: December 2, 2026  
Product: Orbit Security `v1.2.5` (Free Open-Source CLI & GitHub Action + Managed Agency Cloud at $29 / $59 / $99 per month)  
Destination Base: `https://cmfh009.github.io/Orbit-Security/`  
Voice Standard: Carson founder voice (`stop-slop` compliant: zero em-dashes, zero hashtag blocks, zero rocket/shield/thread emojis, zero engagement-bait sign-offs).

---

## Verified Late-Nov / Early-Dec 2026 News Hooks (Source-Checked)

Every claim in this pack maps to real security incidents reported between November 25 and December 2, 2026:

1. **easyDNS / easyRoute53 Breach (Nov 25-26, 2026):** Attackers entered via an internal monitoring server, stole roughly 600 customer AWS BYOK keys and 150 sub-account keys across ~550 customers (actively abusing live AWS accounts), and exposed ~100,000 active users plus 28,941 unsalted SHA-256 easyMail password hashes across ~14,780 domains.
2. **Bazaarvoice Retail Supply-Chain Breach (Disclosed Nov 28-30, 2026):** Intrusion occurred October 15-22, 2026, with a five-week notification delay to retailers. European chain dm and New Zealand retailer Noel Leeming began warning customers Nov 29-30 that names, emails, exact order numbers, and order totals leaked right after Black Friday and Cyber Monday, creating a prime window for fake refund and delivery phishing.
3. **Shopify Storefront Network Access Enforcement (Dec 1, 2026):** Starting December 1, 2026, Shopify rejects new deploys and App Store submissions for storefront apps missing `[network_access] allowed_sources` in `shopify.app.toml` and shows admin warnings ahead of the January 1, 2027 delisting cutoff.
4. **CISA KEV Rejetto HFS `CVE-2026-61500` & Agentic Exploitation (Nov 30 -> Dec 3, 2026):** Added to CISA KEV on Nov 30 with a 72-hour federal deadline (Dec 3) under BOD 26-04. Weak `Math.random()` session signing lets unauthenticated attackers forge admin cookies for RCE (CVSS 9.3). GreyNoise Threat 13 tracked compromised servers used as operational relays, while CISA warned that Agentic Offensive Frameworks are compressing KEV weaponization timelines.
5. **72-Hour Enterprise Meltdown (Nov 25 - Dec 2, 2026):** BRED Banque Populaire suspended online banking and mobile apps Dec 1-2 (third French bank hit in recent weeks after Credit Mutuel Arkea and Banque Delubac), Pacific Blue Cross took its portal and call center offline affecting ~1.7M members, pCloud confirmed backend theft of user emails and encrypted pCloud Pass vaults, and Osaic Wealth disclosed exposure affecting ~3.3M people.
6. **Microsoft Outlook Zero-Day (`CVE-2026-124194`):** Actively exploited flaw in classic Outlook and Microsoft 365 leaking NTLMv2 hashes when a user opens a crafted email file without standard external-content warnings.

---

## Creative Assets Ready to Attach (1024x1024 JPEG, >300 KB Each)

| Creative File | News Hook | Best Channels |
|---|---|---|
| `marketing/assets/ads_dec2026/ad_01_easydns_dns_drift.jpg` | easyDNS 600 AWS keys + 28,941 unsalted hashes | X Ads, Meta Feed, LinkedIn |
| `marketing/assets/ads_dec2026/ad_02_bazaarvoice_dmarc_phish.jpg` | Bazaarvoice order leak + post-BFCM DMARC spoofing | X Ads, Meta Feed, LinkedIn |
| `marketing/assets/ads_dec2026/ad_03_shopify_dec1_cutoff.jpg` | Shopify Dec 1 `allowed_sources` rule + agency MRR | Meta Feed, X Ads, Shopify Agency Cold Email |
| `marketing/assets/ads_dec2026/ad_04_cisa_kev_72hr_clock.jpg` | CISA KEV `CVE-2026-61500` Dec 3 deadline + GitHub Action | X Ads, Dev/CTOs, LinkedIn |
| `marketing/assets/ads_dec2026/ad_05_enterprise_meltdown_retainer.jpg` | BRED, Pacific Blue Cross (1.7M), pCloud Pass wave | Meta Feed, LinkedIn, Agency Owners |

---

## 1. X (Twitter) Promoted & High-Grip Organic Ads (<= 280 chars)

### X-01: easyDNS Zero-Key Perimeter Pitch (253 chars)
Attach: `ad_01_easydns_dns_drift.jpg`
```text
easyDNS just lost ~600 customer AWS keys and 28,941 unsalted mail hashes.

Orbit Security audits client DNS, DMARC, SSL, and dangling CNAMEs over passive DoH with zero API keys required.

Run a free scan:
https://cmfh009.github.io/Orbit-Security/?utm_source=x&utm_medium=promoted_tweet&utm_campaign=dec2026_easydns
```

### X-02: Bazaarvoice Post-Cyber-Five DMARC Spoofing (264 chars)
Attach: `ad_02_bazaarvoice_dmarc_phish.jpg`
```text
Bazaarvoice leaked real customer names, emails, and order numbers across major retailers right after Cyber Monday.

If a client domain still runs DMARC p=none, fake refund emails land straight in the inbox.

Audit free:
https://cmfh009.github.io/Orbit-Security/?utm_source=x&utm_medium=promoted_tweet&utm_campaign=dec2026_bazaarvoice
```

### X-03: Shopify Dec 1 Enforcement -> Agency Retainer (262 chars)
Attach: `ad_03_shopify_dec1_cutoff.jpg`
```text
Shopify started rejecting non-compliant storefront apps yesterday ahead of the Jan 1 delisting cutoff.

Pair your client app audit with automated monthly DNS, CSP, and SSL PDFs for $1.48/site.

Try free:
https://cmfh009.github.io/Orbit-Security/?utm_source=x&utm_medium=promoted_tweet&utm_campaign=dec2026_shopify
```

### X-04: CISA KEV 72-Hour Clock & GitHub Action (266 chars)
Attach: `ad_04_cisa_kev_72hr_clock.jpg`
```text
CISA gave agencies 72 hours to patch CVE-2026-61500 (Dec 3 deadline) as AI tooling weaponizes KEV flaws in minutes.

Add Orbit v1.2.5 to GitHub Actions for free AST, secret, and CISA KEV gating with SARIF 2.1.0:
https://cmfh009.github.io/Orbit-Security/?utm_source=x&utm_medium=promoted_tweet&utm_campaign=dec2026_kev
```

### X-05: Enterprise Breach Wave -> Agency Proof (269 chars)
Attach: `ad_05_enterprise_meltdown_retainer.jpg`
```text
This week alone: BRED bank offline, Pacific Blue Cross disrupted for 1.7M members, and pCloud Pass vaults exfiltrated.

Your web clients see these headlines. Hand them a white-label Orbit audit PDF on the 1st:
https://cmfh009.github.io/Orbit-Security/?utm_source=x&utm_medium=promoted_tweet&utm_campaign=dec2026_wave
```

### X-06: Rapid-Fire Organic Builder Take (187 chars, no link)
```text
easyDNS had 28,941 unsalted SHA-256 mail hashes leaked and 600 BYOK AWS keys abused in under 24 hours. Passive external monitoring should never require handing over cloud write keys.
```

### X-07: Rapid-Fire Organic DMARC Reality Check (191 chars, no link)
```text
Bazaarvoice took 5 weeks to tell retailers order numbers leaked. You cannot control a vendor's incident timeline, but you can move client DMARC off p=none before spoofed refund mail hits.
```

---

## 2. X Breaking-News Breakdown Threads (Organic Reach Drivers)

### Thread A: The easyDNS Breach & Why Agencies Leak at the DNS Layer (5 posts)

**1/5** (Attach `ad_01_easydns_dns_drift.jpg`)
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
Even when core DNS stays online, post-launch drift creates silent openings. Old promo subdomains point to canceled Unbounce or S3 endpoints. SPF records hit lookup limits. DMARC sits at p=none while credential dumps circulate.
```

**4/5**
```text
That is why we built orbit-recon as 100% passive external reconnaissance over DNS-over-HTTPS. No registrar passwords, no AWS keys, and no server agents. You run one command and see what an attacker sees in 10 seconds.
```

**5/5**
```text
Check your client domains for dangling CNAMEs, broken DMARC, and exposed .env or .git paths for free.

Open-source CLI or managed agency cloud ($29-$99/mo):
https://cmfh009.github.io/Orbit-Security/?utm_source=x&utm_medium=organic_thread&utm_campaign=dec2026_easydns_thread
```

### Thread B: Bazaarvoice + Holiday Phishing (4 posts)

**1/4** (Attach `ad_02_bazaarvoice_dmarc_phish.jpg`)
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
We built Orbit Security to check DMARC enforcement, SPF syntax, dangling subdomains, and SSL expiry across 15 to 100 client domains automatically and ship a co-branded PDF on the 1st of every month.

Run a free check:
https://cmfh009.github.io/Orbit-Security/?utm_source=x&utm_medium=organic_thread&utm_campaign=dec2026_bazaarvoice_thread
```

---

## 3. Meta (Facebook & Instagram Feed) Paid Ad Variations

All headlines strictly `<= 40` chars and descriptions `<= 45` chars per Meta Ads gates.

### META-01: easyDNS Zero-Key Perimeter Angle
- **Creative:** `ad_01_easydns_dns_drift.jpg`
- **Headline (36/40):** `Audit Client DNS With Zero API Keys`
- **Description (41/45):** `Passive 10s scans + white-label PDF reports`
- **CTA:** `Learn More`
- **URL:** `https://cmfh009.github.io/Orbit-Security/?utm_source=meta&utm_medium=feed&utm_campaign=dec2026_easydns&utm_content=card_01`
- **Primary Text:**
```text
Last week's easyDNS breach exposed ~600 customer AWS keys, 100,000 accounts, and 28,941 unsalted mail password hashes after an internal monitoring server was compromised.

Every third-party dashboard holding your agency's cloud keys is another blast radius.

Orbit Security audits your client domains from the outside using passive DNS-over-HTTPS. No cloud credentials, no WordPress plugins, and no server agents to maintain.

In 10 seconds, you catch dangling CNAME takeovers, weak DMARC policies, exposed .env files, and expiring SSL certificates, then export a co-branded PDF for your client's monthly care plan.

Run a free audit on one of your client domains today.
```

### META-02: Bazaarvoice Post-BFCM Phishing Angle
- **Creative:** `ad_02_bazaarvoice_dmarc_phish.jpg`
- **Headline (37/40):** `Stop Spoofed Emails On Client Domains`
- **Description (40/45):** `Check DMARC, SPF & dangling CNAMEs free`
- **CTA:** `Learn More`
- **URL:** `https://cmfh009.github.io/Orbit-Security/?utm_source=meta&utm_medium=feed&utm_campaign=dec2026_bazaarvoice&utm_content=card_02`
- **Primary Text:**
```text
Retailers just warned shoppers after the Bazaarvoice supply-chain breach exposed real customer names, emails, and exact order numbers right after Cyber Monday.

When real order data leaks, scammers immediately launch fake refund and delivery phishing campaigns wearing the retailer's domain. If your client's DMARC record is still sitting at p=none, those spoofed emails slip through.

Orbit Security monitors 15, 40, or 100 client domains continuously for DMARC gaps, SPF errors, subdomain takeover risks, and missing security headers. On the 1st of every month, it sends executive-ready PDF reports under your agency logo.

Check your client roster in 10 seconds before the holiday phishing wave peaks.
```

### META-03: Shopify Dec 1 Storefront Policy -> Retainer Upsell
- **Creative:** `ad_03_shopify_dec1_cutoff.jpg`
- **Headline (38/40):** `Turn Shopify's Dec 1 Rule Into Retainers`
- **Description (42/45):** `40 client sites monitored for $59/mo total`
- **CTA:** `Learn More`
- **URL:** `https://cmfh009.github.io/Orbit-Security/#pricing?utm_source=meta&utm_medium=feed&utm_campaign=dec2026_shopify&utm_content=card_03`
- **Primary Text:**
```text
On December 1, Shopify began rejecting new storefront app deploys that do not declare allowed_sources ahead of the January 1 delisting cutoff.

Merchants are suddenly paying attention to storefront perimeter security. That gives Shopify Plus agencies a clean reason to offer a $250/mo continuous security care plan.

Orbit Security handles the ongoing external audit layer for $59/mo across 40 client sites ($1.48 per site). Passive DNS, DMARC, CSP headers, SSL expiry, and dangling subdomain monitoring run automatically, exporting white-label PDF audits with your agency branding.

Preview a live scan or grab the free open-source CLI.
```

### META-04: CISA KEV 72-Hour Clock & GitHub Action (Dev/CTO Targeting)
- **Creative:** `ad_04_cisa_kev_72hr_clock.jpg`
- **Headline (38/40):** `Free CISA KEV & Secret Gate For GitHub`
- **Description (43/45):** `SARIF 2.1.0 + AST + KEV checks in one step`
- **CTA:** `Learn More`
- **URL:** `https://cmfh009.github.io/Orbit-Security/?utm_source=meta&utm_medium=feed&utm_campaign=dec2026_kev&utm_content=card_04`
- **Primary Text:**
```text
CISA added CVE-2026-61500 (Rejetto HFS CVSS 9.3 RCE) to the KEV catalog on November 30 with a December 3 federal patch deadline. Automated AI-driven tooling is now weaponizing newly listed KEV flaws within minutes.

Quarterly manual security reviews cannot keep pace with 72-hour patch mandates.

Orbit Security v1.2.5 ships a free, open-source composite GitHub Action that runs AST code hygiene, secret scanning, and CISA KEV checks on every pull request, uploading native SARIF 2.1.0 results straight to GitHub Code Scanning.

Drop it into your workflow in two minutes.
```

### META-05: Enterprise Breach Wave -> Agency Proof
- **Creative:** `ad_05_enterprise_meltdown_retainer.jpg`
- **Headline (39/40):** `Clients See Breaches. Send Proof Monthly`
- **Description (42/45):** `White-label security PDFs from $29/month`
- **CTA:** `Learn More`
- **URL:** `https://cmfh009.github.io/Orbit-Security/#pricing?utm_source=meta&utm_medium=feed&utm_campaign=dec2026_wave&utm_content=card_05`
- **Primary Text:**
```text
Over the past seven days, BRED Banque Populaire took online banking offline after a cyberattack, Pacific Blue Cross disrupted claims for 1.7 million members, and pCloud confirmed backend vault exfiltration.

Your agency's clients are reading those exact headlines and asking whether their site is next.

Instead of waiting for an awkward renewal call where a client asks what their $250/mo care plan covers, deliver a co-branded Orbit Security Perimeter Audit PDF on the 1st of every month. Automated passive scans cover DNS drift, DMARC spoofing risk, exposed .env files, and SSL certificates starting at $29/mo.

See a live sample report now.
```

---

## 4. LinkedIn Sponsored Posts & Connection Notes (Founder Voice)

### LI-01: Sponsored Post (Shopify & Agency Owners)
Attach: `ad_03_shopify_dec1_cutoff.jpg`
```text
Three things happened in the past 7 days that every web agency founder should pay attention to:

1. easyDNS disclosed a breach where attackers stole ~600 customer AWS BYOK keys and 28,941 unsalted mail hashes via an internal monitoring server.
2. Retailers began emailing shoppers after the Bazaarvoice supply-chain breach exposed real order numbers right after Cyber Monday, fueling brand-spoofing refund scams.
3. Yesterday (Dec 1), Shopify began enforcing Network Access Declarations (allowed_sources) on storefront apps ahead of the Jan 1 delisting deadline.

Clients are suddenly asking hard questions about domain security, third-party scripts, and email spoofing.

We built Orbit Security so Shopify and WordPress agencies can answer those questions with empirical proof on the 1st of every month. It runs 100% passive external checks (DNS-over-HTTPS, DMARC/SPF enforcement, 52-provider dangling CNAME takeover signatures, exposed .env/.git paths, and SSL expiry) with zero API keys to store and exports a white-label PDF under your agency logo.

The CLI and GitHub Action are free and MIT-licensed. Managed cloud monitoring starts at $29/mo (or $59/mo for 40 client domains).

Try a 10-second scan here: https://cmfh009.github.io/Orbit-Security/?utm_source=linkedin&utm_medium=sponsored&utm_campaign=dec2026_digest
```

### LI-02: Sponsored Post (Engineering Leads & CTOs)
Attach: `ad_04_cisa_kev_72hr_clock.jpg`
```text
On Nov 30, CISA added CVE-2026-61500 (Rejetto HFS CVSS 9.3, caused by a weak Math.random() session cookie generator) to the KEV catalog with a 72-hour Dec 3 federal deadline. Alongside BOD 26-04, CISA explicitly warned that agentic offensive frameworks are compressing the gap between disclosure and active exploitation.

If your team still checks dependencies and external DNS once a quarter, your window is gone.

Orbit Security v1.2.5 includes a drop-in composite GitHub Action (CmfH009/Orbit-Security@v1.2.5) that gates pull requests on AST flaws, leaked secrets, and CISA KEV exposure with native SARIF 2.1.0 export, plus external perimeter checks for staging drift and dangling CNAMEs.

MIT licensed and free to self-host: https://cmfh009.github.io/Orbit-Security/?utm_source=linkedin&utm_medium=sponsored&utm_campaign=dec2026_kev_cto
```

### LinkedIn Connection Notes (Strictly <= 200 chars each)

- **LI-Note-1 (Shopify Plus agency founder, 179 chars):**
  `Saw your team builds Shopify Plus stores. With Shopify's Dec 1 storefront network rule live, I built an open-source passive DNS and DMARC auditor for agency care plans. Happy to connect.`
- **LI-Note-2 (WordPress / digital agency CTO, 181 chars):**
  `After the easyDNS and Bazaarvoice leaks this week, a lot of agencies are auditing client DMARC and stale CNAMEs. I maintain Orbit Security (free CLI + white-label PDFs). Worth connecting.`
- **LI-Note-3 (Security / DevOps lead, 172 chars):**
  `Shipped a free GitHub Action in Orbit Security v1.2.5 for PR CISA KEV and secret gating with SARIF 2.1.0 after the Dec 3 BOD 26-04 deadlines. Always glad to connect with builders.`

---

## 5. Short-Form Video / Reel / X Video Scripts (15-25 Seconds)

### Video 1: "600 AWS Keys in 24 Hours" (20s — X Video / IG Reel / YouTube Short)
- **0-3s (Visual: Red alert flash on `ad_01_easydns_dns_drift.jpg`, fast zoom):**
  *VO:* "Last week easyDNS lost 600 customer AWS keys and 28,941 unsalted email password hashes in one breach."
- **3-9s (Visual: Terminal recording of `orbit-recon example.com` running in <2 seconds):**
  *VO:* "If your agency pastes cloud keys into monitoring dashboards, you are expanding your clients' blast radius."
- **9-16s (Visual: Orbit Security white-label audit PDF scrolling past DMARC + CNAME + SSL checks):**
  *VO:* "Orbit Security audits client DNS, DMARC, SSL, and dangling CNAMEs over passive DNS-over-HTTPS. Zero API keys required."
- **16-20s (Visual: Astro-Cat pounce logo + URL overlay `cmfh009.github.io/Orbit-Security`):**
  *VO:* "Run a free 10-second scan or automate 40 client PDFs for 59 bucks a month."

### Video 2: "Real Order Numbers, Fake Refund Emails" (22s — Agency / Ecommerce Hook)
- **0-4s (Visual: Headline overlay "Bazaarvoice breached Oct 15-22. Retailers told Nov 28."):**
  *VO:* "Bazaarvoice took five weeks to warn retailers that real customer names, emails, and order numbers leaked right before Black Friday."
- **4-10s (Visual: Split screen showing a fake refund email vs `_dmarc.store.com -> p=none` in red):**
  *VO:* "Scammers do not need credit cards when they know your exact order total. If a store's DMARC is stuck on p=none, spoofed refund emails land right in the inbox."
- **10-18s (Visual: Orbit Fleet Dashboard showing 40 client domains grading green/red + PDF export):**
  *VO:* "Orbit Security checks every client's DMARC, SPF, and stale subdomains automatically and sends branded monthly reports under your agency logo."
- **18-22s (Visual: CTA card `ad_02_bazaarvoice_dmarc_phish.jpg`):**
  *VO:* "Test one client domain free in 10 seconds at the link below."

### Video 3: "Shopify's Dec 1 Deadline Just Handed Agencies a New Retainer" (20s)
- **0-4s (Visual: `shopify.app.toml` snippet highlighting `allowed_sources` + Dec 1 stamp):**
  *VO:* "Yesterday Shopify started rejecting storefront apps that do not declare allowed_sources, with delistings hitting January 1."
- **4-11s (Visual: Orbit PDF care plan report + `$1.48/site` callout):**
  *VO:* "Every Shopify merchant is suddenly thinking about storefront security. Agencies are pairing app reviews with Orbit's automated monthly DNS, CSP, and SSL PDFs."
- **11-17s (Visual: Pricing math: $59/mo cost -> 40 sites -> $250/mo client care plans):**
  *VO:* "59 dollars a month covers 40 client sites. One retained care plan pays for the whole year."
- **17-20s (Visual: `ad_03_shopify_dec1_cutoff.jpg`):**
  *VO:* "Run your first free scan at Orbit Security."

---

## 6. Cold Email / Outbound Agency Snippets (Timely News Openers)

### Cold Opener A: Shopify Plus Agency (Dec 1 Rule + Free Audit)
- **Subject:** `Shopify's Dec 1 storefront rule + quick perimeter check for [ClientDomain]`
- **Body:**
```text
Hi [Name],

With Shopify enforcing Network Access Declarations starting yesterday (Dec 1) ahead of the Jan 1 delisting cutoff, a few Shopify Plus agencies I talk to are bundling a quick security review into their Q1 client check-ins.

I ran a passive 10-second external check on [ClientDomain] using Orbit Security (no login or keys needed) and spotted [1-2 verified findings, e.g., DMARC at p=none / missing CSP header].

Happy to send over the 2-page PDF if useful for your team. Zero strings attached.

Carson
Founder, Orbit Security
https://cmfh009.github.io/Orbit-Security/
```

### Cold Opener B: E-Commerce / WordPress Agency (Bazaarvoice + DMARC)
- **Subject:** `Post-Bazaarvoice phishing risk on [ClientDomain]`
- **Body:**
```text
Hi [Name],

After the Bazaarvoice order-data leak disclosures this week, retail brands are seeing a spike in spoofed refund and delivery emails.

I checked [ClientDomain]'s public DNS records and noticed DMARC is currently set to [p=none / missing], which lets attackers spoof the domain directly into customer inboxes.

I put together a quick passive perimeter brief with the exact DNS record fix. Want me to send it over?

Carson
Orbit Security
https://cmfh009.github.io/Orbit-Security/
```

---

## Recommended Micro-Budget Deployment Plan ($20 Split Test, 4 Days)

| Channel | Ad IDs | Daily Budget | 4-Day Total | Targeting Focus |
|---|---|---|---|---|
| X Ads | `x_01_easydns`, `x_03_shopify`, `x_04_kev` | $2.50/day | $10.00 | `@ShopifyDevs`, `@troyhunt`, `@BleepinComputer`, `@TheHackersNews`, `@dhh` lookalikes; keywords `Shopify Plus`, `CISA KEV`, `DMARC`, `easyDNS`, `subdomain takeover` |
| Meta Feed (FB/IG) | `meta_02_bazaarvoice`, `meta_03_shopify`, `meta_05_wave` | $2.50/day | $10.00 | US/UK/CA, ages 25-54, Agency Owner / Founder / CTO / Lead Dev, interests `Shopify Plus`, `WordPress`, `Web development`, `Cybersecurity` |

Run `python scripts/stage_newsjack_ad_campaign.py --verify` before launching any placement, or `--copy <ad_id>` to copy ready-to-paste copy straight to your clipboard.
