# Orbit Security Licensing & CI/CD FAQ

**SPDX Expression:** `AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial`  
**Copyright:** `Copyright (c) 2026 Carson (CmfH009)`

This plain-English guide explains how Orbit Security's dual license works in day-to-day CLI, GitHub Actions, agency, and SaaS workflows. It is an informational summary; the governing legal texts are `LICENSE` (GNU AGPLv3) and `LICENSE-COMMERCIAL.md`.

---

## Quick Decision Matrix

| How you use Orbit Security | License Needed | Cost |
|---|---|---|
| Run `orbit-security` / `orbit-recon` locally or in private CI/CD to audit your own repos, domains, or client websites | `AGPL-3.0-or-later` | **$0** |
| Run the composite GitHub Action (`CmfH009/Orbit-Security`) on private or public repositories | `AGPL-3.0-or-later` | **$0** |
| Use the MainWP WordPress plugin on your agency dashboard (keeping Orbit Security attribution intact) | `AGPL-3.0-or-later` | **$0** |
| Modify Orbit Security and keep all modifications open under `AGPL-3.0-or-later` (providing source to network users per Section 13 and keeping Section 7(b) notices) | `AGPL-3.0-or-later` | **$0** |
| Strip or replace Orbit Security attribution to deliver **white-label** PDF/HTML/Markdown/JSON/SARIF reports under your own agency brand | `LicenseRef-Orbit-Commercial` | **$29–$99/mo** |
| Modify Orbit Security and run it as a closed-source hosted SaaS / client portal without publishing your modifications under AGPLv3 Section 13 | `LicenseRef-Orbit-Commercial` | **$29–$99/mo** (or Custom OEM) |
| Embed Orbit Security inside proprietary closed-source software distributed to customers | `LicenseRef-Orbit-Commercial` | Custom OEM (`LICENSE-COMMERCIAL.md`) |

---

## Frequently Asked Questions

### 1. Does running the Orbit Security CLI or GitHub Action in CI/CD trigger AGPLv3 on my proprietary code or websites?

**No. Never.**

Executing Orbit Security (`pip install orbit-security`, `orbit-security scan`, `orbit-recon`, or `uses: CmfH009/Orbit-Security@...` in GitHub Actions / GitLab CI) to scan your source code, PRs, DNS records, or client websites is **normal program execution**, not creating a derivative work of Orbit Security.

- Your proprietary repository stays 100% yours under whatever license you choose.
- Your client websites and scanned domains are completely unaffected by AGPLv3.
- Generated SARIF, JSON, Markdown, and PDF audit data describing **your** targets remain yours to inspect and act on.

AGPLv3 copyleft obligations apply **only** to Orbit Security's own source code (and derivative works of Orbit Security itself) when you redistribute modified versions or offer a modified version as a network service under AGPLv3 **Section 13**.

---

### 2. Why did Orbit Security adopt `AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial` after `v1.3.1`?

- **100% open scanning for everyone:** Developers, defenders, and agencies can audit, verify, self-host, and run every scanner check for `$0` with zero crippled paywalled checks.
- **Protection against proprietary wrapper clones:** Pure MIT lets third parties strip attribution, wrap Orbit Security into a closed-source paid SaaS, and contribute nothing back. AGPLv3 ensures anyone offering a modified hosted service shares improvements with the community — or funds ongoing development via a fair **$29–$99/mo** Commercial License.

---

### 3. What about Orbit Security `v1.3.1` and earlier releases?

**`v1.3.1` (commit `2aa6df6`) and all earlier tags remain permanently licensed under the MIT License.**

Open-source licenses granted on prior releases are irrevocable. If you pinned `orbit-security==1.3.1` or forked from `v1.3.1`, your rights under the MIT License for that snapshot never expire. Dual-licensing (`AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial`) applies prospectively to commits after `v1.3.1` and releases `v1.4.0` onward.

---

### 4. What does AGPLv3 Section 7(b) mean for generated reports and `--white-label`?

Under **Section 7(b)** of GNU AGPLv3 (and `NOTICE`), reasonable legal notices and author attributions ("Powered by Orbit Security") displayed in free CLI output, executive PDFs, HTML portals, Markdown, JSON, and SARIF reports must remain intact when using the free AGPLv3 edition.

If your agency wants clean **white-label** deliverables branded solely with your agency's logo, palette, and care-plan identity (removing Orbit Security attribution), purchase any active Commercial License tier (`$29 / $59 / $99 per month` — see `LICENSE-COMMERCIAL.md`).

---

### 5. What about the MainWP WordPress Connector (`integrations/mainwp-orbit-security/`)?

The MainWP connector is dual-licensed under `AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial`. AGPLv3 is compatible with GPLv3 (used across the WordPress ecosystem), and commercial subscribers also receive commercial white-label rights under `LICENSE-COMMERCIAL.md`.

---

### 6. Can I fork Orbit Security?

Yes! Under `AGPL-3.0-or-later`, you are free to fork, modify, and redistribute the code provided you comply with AGPLv3 (including Section 7(b) notices and Section 13 network-service source access) and follow `TRADEMARKS.md` (use your own distinct name/logo rather than impersonating official Orbit Security).

---

### 7. How do contributions work under a dual license?

To keep Orbit Security able to offer both `AGPL-3.0-or-later` and `LicenseRef-Orbit-Commercial`, contributors agree to our lightweight Contributor License Agreement (`CLA.md`) when opening a pull request. You keep 100% ownership of your copyright while granting Carson (CmfH009) permission to distribute your contribution under both licenses. See `CONTRIBUTING.md`.
