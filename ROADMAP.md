# Orbit Security — Engineering & Revenue Roadmap

> **Version:** `v1.3.0` | **Updated:** `2026-12-04` | **Owner Direction:** **Agency Cloud + Open-Core CLI**
> **Baseline:** Release `v1.3.0` (passive TLS/CT monitor, fleet baseline diff + Slack/Discord/HMAC webhooks, passive WordPress/CMS KEV risk mapper, sticky GitHub Action PR scorecard + baseline suppression, scheduled monthly PDF dispatch, and zero-install Colab notebook)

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
- **Public Showcase & Parity:** Live on GitHub Pages at `https://cmfh009.github.io/Orbit-Security/` (`scripts/verify_release.py --live` passing; `landing/` <-> `docs/` parity verified; `tools/orbit-recon.py` scores `100/100 Grade A+` with 6 HTTP header warnings inherent to raw GitHub Pages hosting, targeted by Track C).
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

1. **Free Self-Hosted CLI & CI/CD (`$0`):** Full Python `3.12+` / `3.13` CLI (`orbit-security`, `orbit-recon`, `agency-sentry`), passive DoH/DMARC/takeover/TLS-CT/CMS-KEV engine, 52-provider takeover table, BIND/Terraform fixpacks, fleet diff, GitHub Action (`CmfH009/Orbit-Security@v1.3.0`), and MainWP 1.3.0 connector.
2. **Managed Agency Cloud (`$29 / $59 / $99 per mo`):** Zero-ops continuous perimeter monitoring across `15`, `40`, or `100` client domains, hosted co-branded portals (`/portals/<agency>.html`), automated 1st-of-month executive PDF dispatch, and real-time Slack/Discord drift alerts.

---

## 2. Sequenced Execution Gates (Phase 1 -> Phase 4)

- **Gate 1 — Clean Technical Floor & Live Stripe Reconciliation (`DONE — 2026-12-02`)**
  - Hermetic test persistence isolation (`_runtime_paths.py`, `conftest.py`, `BillingOnboarding` workspace isolation) keeping live `data/` and `docs/` untouched during test runs.
  - Live Stripe Checkout links and `COMMERCIAL_PRICING_CATALOG` reconciled (`$29 / $59 / $99`), KYC & payouts verified (`charges_enabled=True`, `payouts_enabled=True`), and `orbit_readiness_audit.py --verify-cutover` passing with `Active Blockers: NONE`.
  - Deep landing audit remediated across core pages, client JS, legal (`Missoula County, Montana` venue), GEO guides, and `9` partner portals; `Orbit Security CI`, `Perimeter Sentinel`, `Secure Deploy API`, and `pages-build-deployment` green.
- **Gate 2 — Organic Distribution, Edge Hardening & First Paid Agency Account (`CURRENT`)**
  1. **Organic Distribution (Track B):** Publish PyPI Trusted Publisher release (`orbit-security==1.3.0`), GitHub Marketplace listing kit (`CmfH009/Orbit-Security@v1.3.0`), and MainWP connector ZIP packaging (`integrations/mainwp-orbit-security/`).
  2. **Custom Domain, Edge Security Headers & Funnel Telemetry (Track C):** Stage Cloudflare Worker / Transform Rules to eliminate all `6` GitHub Pages HTTP security header warnings (`HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `COOP`), bind a custom domain, and ship privacy-safe conversion telemetry (`audit_run` -> `pdf_export` -> `signup_view` -> `stripe_click`).
  3. **Live Stripe Fulfillment Cutover (Track D):** Verify live Checkout session creation, signed `stripe_webhook.py` provisioning, and update the Stripe webhook endpoint from the non-resolving `orbitsecurity.net` URL to the live API/custom-domain endpoint.
  4. **Exit Criteria:** First real `$29–$99/mo` Stripe subscription settled end-to-end with verified portal + SLA PDF + Fixpack ZIP delivery.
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

1. **Publish Organic Channels (Track B):** Run `publish-pypi.yml` for `orbit-security==1.3.0`, publish `CmfH009/Orbit-Security@v1.3.0` to GitHub Marketplace, and distribute `orbit-security-mainwp-1.3.0.zip`.
2. **Cut Over Custom Domain & Security Headers (Track C):** Add domain to Cloudflare, run `scripts/setup_custom_domain.py <domain> --cloudflare-headers`, and verify `0` HTTP header warnings via `tools/orbit-recon.py <domain>`.
3. **Cut Over Live Stripe Webhook (Track D):** Point the Stripe webhook endpoint to the live reachable `/api/stripe/webhook` URL and run `scripts/verify_stripe_live.py --verify-all` after each infrastructure change.
4. **Convert Inbound Funnel Traffic:** Monitor privacy-safe `audit_run` -> `pdf_export` -> `signup_view` -> `stripe_click` conversion steps and land the first paying agency subscriber.
