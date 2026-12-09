# Orbit Security — Engineering & Revenue Roadmap

> **Version:** `v1.4.0` | **Updated:** `2026-12-07` | **Owner Direction:** **Agency Cloud + Open-Core CLI**
> **Baseline:** Release `v1.4.0` (AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial dual-licensing with SPDX CI gate, perimeter SSRF/CLI/CI/billing/CSP security hardening, offline Ed25519 commercial license verification with pinned `k1` keyring and Cloudflare Worker Web Crypto minting, AGPLv3 Section 7(b) attribution vs `--white-label` enforcement, deterministic SHA-256 audit provenance receipts, plus all `v1.3.1` / `v1.3.0` capabilities)

---

## 0. Ground-Truth Baseline (Honest Accounting)

Earlier roadmap revisions (`v1.1.0`, `2026-11-06` and `v1.2.0`, `2026-11-13`) ran an outbound cold email experiment and explored bug-bounty automation. Both are permanently retired so engineering and distribution stay focused on inbound agency retainers:

### 0.1 Retired Guardrails (Permanent)
- **Cold Email Result (Historical):** `178` sent, `43` hard bounces (`24.2%`), `0` conversations, `$0` revenue.
- **Cold Outreach Policy Invariant:** `COMMERCIAL_OUTREACH_FROZEN: bool = True` in `src/orbit_security/private_alerting.py`. Unsolicited cold email / bulk domain prospecting remains permanently frozen.
- **Bug Bounty Retirement:** Bug-bounty radar, `disclose` CLI flows, `bounty_vault_generator.py`, and HackerOne/Bugcrowd CTAs are permanently retired from public surfaces and active roadmap.

### 0.2 Current Ground Truth (`scripts/orbit_readiness_audit.py --verify-cutover`)
- **KYC & Stripe Live Status:** `ORBIT_KYC_STATUS = VERIFIED`, Stripe `charges_enabled = True`, `payouts_enabled = True`, `details_submitted = True`, `Stripe Live Checkout Ready = True`.
- **Reconciled Commercial Tiers (`COMMERCIAL_PRICING_CATALOG`):**
  - **Agency Starter:** `$29.00/mo` (`15` client domains, `1st-of-month` white-label PDF audit).
  - **Agency Growth:** `$59.00/mo` (`40` client domains, `$1.48/site`, co-branded client portals, Slack/Discord perimeter drift alerts).
  - **Agency Pro:** `$99.00/mo` (`100` client domains, priority support, custom SLA & security reviews).
- **Paid Subscribers (`data/subscribers.json`):** `0`
- **Client Registry (`data/clients.json`):** `0` active client entries (`clean=True`, `0` synthetic leaks).
- **Public Showcase & Parity:** Live on GitHub Pages (`https://cmfh009.github.io/Orbit-Security/`, `scripts/verify_release.py --live` passing) and Cloudflare Pages (`https://orbit-security.pages.dev`, `tools/orbit-recon.py` scores `100/100 Grade A+` with `7/7` enforcing HTTP security headers and `0` header warnings; `landing/` <-> `docs/` parity verified).
- **Shipped in `v1.4.0`:**
  - Hardened perimeter SSRF validation, CLI/CI injection boundaries, billing webhook auth, and landing CSP across Python and edge runtimes.
  - Adopted dual-licensing (`AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial`) with full legal/governance stack (`LICENSE`, `LICENSE-COMMERCIAL.md`, `NOTICE`, `TRADEMARKS.md`, `LICENSING.md`, `CLA.md`, `CONTRIBUTING.md`) and automated SPDX CI gate (`v1.3.1` and earlier remain permanently MIT).
  - Shipped zero-phone-home offline Ed25519 commercial licensing (`orbit-security license --show/--verify/--notice`), Cloudflare Worker Web Crypto license minting on Stripe checkout, pinned `k1` production public keyring, AGPLv3 Section 7(b) vs `--white-label` output gating, and deterministic SHA-256 `audit_receipt` provenance across Markdown/PDF/HTML/JSON/SARIF outputs.
  - Closed Gate 2 first-subscriber edge fulfillment and telemetry readiness: added `src/orbit_security/billing/edge_fulfillment.py` and `orbit-security edge-ops` (`--telemetry` read-only `ORBIT_FUNNEL_KV` / `ORBIT_STRIPE_KV` conversion summary and `--sync` idempotent subscriber, co-branded portal, SLA PDF, and human-gated welcome email staging under `data/remediation/fulfillment/`), plus optional fail-open `ORBIT_ALERT_WEBHOOK_URL` paid-checkout operator alerts (PII/key-free) in `infra/cloudflare_worker_edge_headers.js`.
- **Shipped in `v1.3.1` (Patch on `v1.3.0`):**
  - Modularized all 4 Python modules >1,200 lines into `bundling/`, `inbox/`, `sentinels/`, and `telemetry/` subpackages with backward-compatible facades and zero grandfathered line-count caps.
  - Deployed zero-dollar Cloudflare Pages (`https://orbit-security.pages.dev`) with enforcing CSP + all 7 security headers, signed Cloudflare Pages Functions (`/api/health`, `/api/orbit/funnel`, `/api/orbit/onboarding`, `/api/stripe/webhook`), and live Stripe webhook `we_1UUzmSAP6kIX0oll9Ib1Dkk2` verified end-to-end.
  - Fixed TLS/CT SARIF driver version metadata (`1.3.0-dev` -> `1.3.1`) and synced all 6 version parity sources + MainWP `1.3.1` connector.
- **Shipped in `v1.3.0`:**
  - Passive TLS certificate expiry/chain/cipher inspector and Certificate Transparency (`crt.sh`) delta monitor (`--tls-ct`).
  - Versioned fleet baseline JSON snapshot diff (`orbit-security diff`) with Slack, Discord, and HMAC-SHA256 webhook drift alerts.
  - Passive WordPress/CMS exposure and CISA KEV risk mapper (`--cms-kev`) aligned with the MainWP 1.3.0 connector.
  - Upgraded dual-mode composite GitHub Action (`CmfH009/Orbit-Security@v1.3.0`) with sticky PR scorecards, `.orbit-baseline.json` suppression, and SARIF 2.1.0 export.
  - Scheduled 1st-of-month white-label executive PDF dispatch (`orbit-security monthly-dispatch`) and revamped zero-install Google Colab audit notebook.
  - Clean modular core (`perimeter/`, `billing/`, `cli_handlers/`), spotless PyPI wheel, live browser RFC-8484 DoH scanner, `9` active partner portals, and `3` Agency GEO guides.

---

## 1. Strategic Focus: Agency Cloud + Open-Core CLI

Orbit Security follows the open-core model (similar to Sentry, Plausible, and PostHog):

1. **Free Self-Hosted CLI & CI/CD (`$0`):** Full Python `3.12+` / `3.13` CLI (`orbit-security`, `orbit-recon`, `agency-sentry`), passive DoH/DMARC/takeover/TLS-CT/CMS-KEV engine, 52-provider takeover table, BIND/Terraform fixpacks, fleet diff, GitHub Action (`CmfH009/Orbit-Security@v1.4.0`), and MainWP `1.4.0` connector.
2. **Managed Agency Cloud (`$29 / $59 / $99 per mo`):** Zero-ops continuous perimeter monitoring across `15`, `40`, or `100` client domains, hosted co-branded portals (`/portals/<agency>.html`), automated 1st-of-month executive PDF dispatch, and real-time Slack/Discord drift alerts.

### 1.1 Competitive Positioning Note (2026-12-07 — `awesome-dns` Field Audit)

Direct comparison against all ~80 tools listed on `okhosting/awesome-dns` establishes our clearest product moat and two post-freeze differentiation opportunities:

- **Do NOT chase the crowded email-DNS checker lane:** ~30+ free web tools on `awesome-dns` already specialize deeply in SPF/DKIM/DMARC/MTA-STS/BIMI checking (24–40 DKIM selectors, DNSSEC visualizers). Competing head-on as "another SPF/DMARC checker" is low-leverage noise.
- **Double down on our actual differentiator:** Almost nobody on the list audits subdomain takeovers — only one CLI-only peer (`dns-hygiene-checker`) covers dangling CNAMEs, and only across 6 providers. Orbit Security's core edge is **52-provider dangling CNAME takeover detection + `crt.sh` Certificate Transparency shadow certs + dual Python CLI and zero-backend browser RFC-8484 DoH scanner + SARIF/GitHub Actions + white-label agency reporting** with zero signup wall. Lead all future messaging, demos, and product work with this moat.
- **Post-Freeze Feature Candidates (after `2026-12-14` Go/Pivot gate — do not break the 7-day freeze):**
  1. **Lightweight Public MCP Server / CLI-as-MCP Hook:** Six newer `awesome-dns` peers (`DNSai`, `DomainCanary`, `Warnwell`, `DomScan`, `Whisper`, `APIVerve`) now expose free remote MCP servers for AI coding agents — a major 2026 developer distribution channel.
  2. **Copy-Paste DNS Remediation Snippets in Browser Results:** Surface exact, paste-ready Cloudflare/Route53 fix records alongside CLI BIND/Terraform fixpacks directly inside the zero-backend browser scanner output.

---

## 2. Sequenced Execution Gates (Phase 1 -> Phase 4)

- **Gate 1 — Clean Technical Floor & Live Stripe Reconciliation (`DONE — 2026-12-02`)**
  - Hermetic test persistence isolation (`_runtime_paths.py`, `conftest.py`, `BillingOnboarding` workspace isolation) keeping live `data/` and `docs/` untouched during test runs.
  - Live Stripe Checkout links and `COMMERCIAL_PRICING_CATALOG` reconciled (`$29 / $59 / $99`), KYC & payouts verified (`charges_enabled=True`, `payouts_enabled=True`), and `orbit_readiness_audit.py --verify-cutover` passing with `Active Blockers: NONE`.
  - Deep landing audit remediated across core pages, client JS, legal (`Missoula County, Montana` venue), GEO guides, and `9` partner portals; `Orbit Security CI`, `Perimeter Sentinel`, `Secure Deploy API`, and `pages-build-deployment` green.
- **Gate 2 — Organic Distribution, Edge Hardening & First Paid Agency Account (`CURRENT`)**
  1. **Organic Distribution (Track B — DONE):** Published PyPI Trusted Publisher release (`orbit-security`), GitHub Marketplace listing (`CmfH009/Orbit-Security`), and deterministic MainWP connector ZIP (`integrations/mainwp-orbit-security/`).
  2. **Edge Security Headers & Funnel Telemetry (Track C / Slice 2.6 — DONE at `$0`):** Deployed `https://orbit-security.pages.dev` with enforcing CSP + all `7` HTTP security headers (`0` `orbit-recon` header warnings, `100/100 Grade A+`) and privacy-safe conversion telemetry (`/api/orbit/funnel`).
  3. **Live Stripe Fulfillment Cutover & Edge Sync (Track D — DONE):** Verified live Checkout links (`$29 / $59 / $99`), bound `STRIPE_WEBHOOK_SECRET`, `ORBIT_LICENSE_ED25519_PRIVATE_KEY`, `ORBIT_FUNNEL_KV`, and `ORBIT_STRIPE_KV` on Cloudflare Pages Functions, repointed live Stripe webhook `we_1UUzmSAP6kIX0oll9Ib1Dkk2` to `https://orbit-security.pages.dev/api/stripe/webhook`, wired optional fail-open paid-checkout operator alerts (`ORBIT_ALERT_WEBHOOK_URL`), and shipped `orbit-security edge-ops --sync | --telemetry` for idempotent human-gated fulfillment staging and live funnel conversion reporting.
  4. **Exit Criteria:** First real `$29–$99/mo` Stripe subscription settled end-to-end with verified portal + SLA PDF + Fixpack ZIP + staged welcome email delivery.
- **Gate 3 — Disciplined Repeatable Revenue (`LOCKED UNTIL GATE 2 PASSES`)**
  - Automate 1st-of-month white-label PDF dispatch, Slack/Discord perimeter drift alerts, and MainWP fleet sync for active subscribers.
  - Grow to `15–25` paying agency accounts (`$1,500+/mo` recurring revenue).
- **Gate 4 — Selective Expansion (`LOCKED UNTIL GATE 3`)**
  - Only unfreeze peripheral features when backed by paying customer pull or measurable retention lift.

---

## 3. What We Are Explicitly NOT Doing (Frozen Scope)

1. **No Cold Email Blasting:** `COMMERCIAL_OUTREACH_FROZEN = True` remains locked.
2. **No Bug Bounty Radar / Disclosure Automation:** Permanently retired; zero bug-bounty scopes or CTAs on public surfaces.
3. **No Automated Podcast / Social Spam Daemons:** Automated `hypernote_briefing.py` media pipelines and `social_daemon.py` outbound auto-posting remain disabled.
4. **No Non-Revenue Cross-Repo Visualizer Expansions:** Peripheral telemetry/game bridges stay out of scope until Gate 3 revenue targets are met.

---

## 4. Next 14 Days Action Plan

1. **v1.4.0 Dual-License & Hardening Release (`DONE — 2026-12-05`):** Live across GitHub Release `v1.4.0`, PyPI (`orbit-security==1.4.0`), GitHub Marketplace (`@v1.4.0`), GitHub Pages, and Cloudflare Pages (`https://orbit-security.pages.dev`) with `ORBIT_LICENSE_ED25519_PRIVATE_KEY` bound.
2. **Free Cloudflare Pages KV & Telemetry CLI (`DONE — 2026-12-05`):** `ORBIT_FUNNEL_KV` and `ORBIT_STRIPE_KV` bound live, GitHub Pages telemetry routed to Cloudflare Pages, and `orbit-security edge-ops --telemetry | --sync` verified against live KV via Wrangler OAuth.
3. **Execute Zero-Dollar Organic Launch (`IN PROGRESS — 2026-12-07`):**
   - **Conversion & Discovery Fixes Live (`22c4395`):** Rewrote `README.md` top fold to lead with 30s quickstart and reproducible benchmark, cleaned B2B labels on `signup.html`, enabled 1-click live demo scans on `orbit-security.pages.dev`, and expanded GitHub repository topics from `7` to `20`.
   - **Channels Live / Submitted (`2026-12-07`–`2026-12-08`):** Dev.to benchmark write-up (`https://dev.to/_arsoncode/we-replayed-our-security-grader-over-52-audits-87-of-findings-were-hygiene-noise-2p8o`), Hashnode cross-post (`https://orbitsecurity.hashnode.dev/we-replayed-our-security-grader-over-52-audits-87-of-findings-were-hygiene-noise`), `r/netsec` monthly discussion & tool thread (`https://www.reddit.com/r/netsec/comments/1ya4qcu/rnetsec_monthly_discussion_tool_thread/`), `r/devops` Weekly Self Promotion Thread (`https://www.reddit.com/r/devops/comments/1yex58p/weekly_self_promotion_thread/`), MainWP Community Dev category topic `#10953` (**APPROVED & LIVE** `2026-12-08 04:59 MST`, `https://community.mainwp.com/t/open-source-mainwp-extension-passive-dmarc-spf-and-dns-over-https-checker-inside-your-dashboard/10953`), AlternativeTo submission (email verified `2026-12-08`, in review queue), `okhosting/awesome-dns` PR `#81` (**MERGED** `2026-12-07 21:30 MST`, `https://github.com/okhosting/awesome-dns/pull/81`), `okhosting/awesome-cyber-security` PR `#105` (**MERGED** `2026-12-08 08:34 MST`, `https://github.com/okhosting/awesome-cyber-security/pull/105`), 8 other awesome-list PRs OPEN (`jivoi/awesome-osint#1534`, `enaqx/awesome-pentest#826`, `qazbnm456/awesome-web-security#320` `auto/format-ok 6/6`, `decalage2/awesome-security-hardening#235`, `rmusser01/Infosec_Reference#79`, `Astrosp/Awesome-OSINT-List#441`, `fabionoth/awesome-cyber-security#84`, `servicelogon/awesome-recon-tools#36`), `vavkamil/awesome-bugbounty-tools` PR `#179` (CLOSED `2026-12-08` on 50-star bot gate; re-submit at `>= 50` stars), Console.dev editorial pitch (`hello@console.dev`, receipt confirmed), and `tl;dr sec` submission (`clint@tldrsec.com`).
   - **Deferred Until Star Threshold (`>= 50` GitHub Stars + Custom Domain):** OpenAlternative (`50+` / `250+` star rule and custom domain requirement) and `analysis-tools-dev/static-analysis` (`20+` stars and `>1` human contributor rule).
   - **Next Scheduled Launch:** Show HN on Wednesday `2026-12-09` (`6:00-8:00 AM MST`), `r/selfhosted` Wednesday megathread, X (`@_arsoncode`) launch thread, and TLDR InfoSec tip, followed by the Go/Pivot evaluation on `2026-12-14` (`>= 300` non-bot visits target; `2026-12-08` checkpoint: `13` human visits/24h, `12` `audit_run`, `0` `pdf_export`, `0` `signup_view`, `0` `stripe_click`).
4. **Convert Inbound Funnel Traffic:** Monitor privacy-safe `audit_run` -> `pdf_export` -> `signup_view` -> `stripe_click` conversion steps via `orbit-security edge-ops --telemetry` and fulfill the first paying agency subscriber via `orbit-security edge-ops --sync`.
