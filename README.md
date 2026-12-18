# 🛡️ Orbit Security: Read-Only Attack Surface & Perimeter Hygiene Auditor

[![Orbit Security Perimeter Sentinel](https://github.com/CmfH009/Orbit-Security/actions/workflows/orbit-perimeter-sentinel.yml/badge.svg)](https://github.com/CmfH009/Orbit-Security/actions/workflows/orbit-perimeter-sentinel.yml)
[![GitHub release (latest by date)](https://img.shields.io/github/v/release/CmfH009/Orbit-Security?color=cyan&label=release)](https://github.com/CmfH009/Orbit-Security/releases/latest)
[![PyPI version](https://img.shields.io/pypi/v/orbit-security?color=10B981&label=PyPI)](https://pypi.org/project/orbit-security/)
[![License: AGPL-3.0-or-later OR Commercial](https://img.shields.io/badge/License-AGPLv3%20%2F%20Commercial-10B981.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![Live Browser Scanner](https://img.shields.io/badge/Live%20DoH%20Scanner-Try%20Now-10B981)](https://orbit-security.pages.dev/)
[![PR Scorecard](https://img.shields.io/badge/PR%20Scorecard-AST%20%7C%20Secrets%20%7C%20CISA%20KEV-0EA5E9)](https://github.com/CmfH009/Orbit-Security/actions/workflows/orbit-perimeter-sentinel.yml)
[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/CmfH009/Orbit-Security/blob/main/tools/orbit_cloud_recon_colab.ipynb)

**Orbit Security** is a read-only external perimeter auditor and CI/CD security gate in Python 3.12+ built for engineering teams, sysadmins, and web agencies. It runs passive audits in a **4.06 s median** with **zero cloud write keys** and a zero-backend **RFC-8484 DoH** browser scanner, shipping a full-featured **$0 AGPL-3.0-or-later** tier (CI/CD PR gating, CISA KEV checks, MainWP integration, 52-provider / 76-fingerprint dangling CNAME takeover detection, DMARC/SPF/CAA inspection, `--tls-ct` shadow-cert monitoring, and exposed `.env`/`.git` checks).

- **Try in browser (zero backend, RFC-8484 DoH):** <https://orbit-security.pages.dev/> (GitHub Pages mirror: <https://cmfh009.github.io/Orbit-Security/>)
- **Try in Google Colab (zero local install):** [Open Colab Notebook](https://colab.research.google.com/github/CmfH009/Orbit-Security/blob/main/tools/orbit_cloud_recon_colab.ipynb)
- **Sample Client Audit Report:** [Markdown (`sample_audit.md`)](sample_audit.md) · [Executive PDF (`sample_audit.pdf`)](sample_audit.pdf)
- **Reproducible Benchmark & Raw JSON:** [`docs/benchmark/BENCHMARK.md`](docs/benchmark/BENCHMARK.md) · <https://orbit-security.pages.dev/benchmark/>
- **Curated Security Resources & Standards:** [`docs/SECURITY_RESOURCES.md`](docs/SECURITY_RESOURCES.md)

---

## 🚀 Quickstart (30 Seconds)

```bash
pip install orbit-security
# Replace yourdomain.com with a domain you own or are authorized to audit
# (RFC 2606 reserved domains like example.com are intentionally skipped by the guard)
orbit-security scan yourdomain.com --tls-ct --cms-kev --output-md audit.md
```

### Sample Terminal Output

```text
Orbit Security v1.4.0 | Read-Only Perimeter Audit (0 write keys)
Target: yourdomain.com | Active Latency: 4.06 s | Grade: B+ (86/100)

  [PASS] Subdomain Takeover   0 dangling CNAMEs (52 providers / 76 fingerprints)
  [WARN] Email Auth (DMARC)   p=none monitoring-only; SPF softfail (~all)
  [PASS] Exposed Files        /.env, /.git/HEAD, /wp-config.php.bak -> 404
  [PASS] TLS & CT Monitor     Valid (68d left) | 0 shadow certs in crt.sh
  [PASS] CMS & CISA KEV       No actively exploited KEV signatures detected
  [INFO] Provenance Receipt   sha256:9f86d081884c... -> saved audit.md
```

`pip install orbit-security` (published via PyPI OIDC Trusted Publisher) installs three unified CLI entrypoints:
- `orbit-security`: primary CLI for domain scans, fleet baseline `diff`, PDF/SARIF/Markdown reports, and `monthly-dispatch`.
- `orbit-recon`: fast standalone perimeter scanner for single domains or batch `--targets-file` runs.
- `agency-sentry`: alias for `orbit-security` tailored to agency fleet workflows.

```bash
# Diff current fleet posture against a saved baseline and alert on net-new drift only
orbit-security diff --baseline baseline.json --targets-file domains.txt --slack-webhook "$SLACK_URL"

# Generate an executive PDF report and BIND/Terraform DNS fixpack for a client domain
orbit-security scan myclient.com --agency-name "Apex Digital Studio" --output-pdf client_audit.pdf

# Install unreleased main branch directly from GitHub
pip install "orbit-security @ git+https://github.com/CmfH009/Orbit-Security.git"
```

### Development Install
```bash
git clone https://github.com/CmfH009/Orbit-Security.git
cd Orbit-Security
uv sync
```

---

## 📊 Reproducible Benchmark (Measured, Not Asserted Claims)

Every number below comes from a single reproducible harness (`scripts/run_benchmark.py`) with raw JSON published beside it in [`docs/benchmark/benchmark_results.json`](docs/benchmark/benchmark_results.json) (see full limits and caveats in [`docs/benchmark/BENCHMARK.md`](docs/benchmark/BENCHMARK.md)):

| Measurement | Measured Value | Notes |
|---|---|---|
| **Active Audit Latency (median)** | `4.06 s` | Network + scanner work; `19.19 s` wall clock with hard `1 req/s` politeness throttle |
| **Takeover Signatures** | `52` providers / `76` fingerprints | `69` dangling hostname classes; requires both CNAME match and provider fingerprint/NXDOMAIN |
| **Exploitability Grading vs Noise** | `447 / 514` (`87%`) hygiene-only | Replayed over `52` stored audits; rescued `13 / 18` domains from false D/F grades |
| **False-Positive & SSRF Guards** | `21 / 21` guard tests passing | Blocks loopback/private/cloud-metadata IPs, `13` static CDN suffixes, `8` parked-page patterns |

---

## 📍 Project Artifacts & v1.4.0 Capabilities

| Artifact | What it is |
|---|---|
| [`ROADMAP.md`](ROADMAP.md) | Release milestones, completed gates, and current execution plan |
| [`SECURITY.md`](SECURITY.md) | Coordinated Vulnerability Disclosure policy, RFC 9116 `security.txt`, and Safe Harbor rules |
| [`LICENSING.md`](LICENSING.md) | Plain-English Dual-License (`AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial`) & CI/CD FAQ |
| [`integrations/mainwp-orbit-security/`](integrations/mainwp-orbit-security/) | Native MainWP `1.4.0` WordPress agency dashboard extension (ZIP attached to GitHub Releases) |

**What ships in `v1.4.0`:**
- **Read-Only Perimeter Engine:** 52-provider dangling CNAME takeover checks, RFC 7489 DMARC/SPF/CAA checks, exposed `.env`/`.git` screening, socket TLS expiry + `crt.sh` Certificate Transparency shadow-cert deltas (`--tls-ct`), and passive WordPress/CMS CISA KEV risk mapping (`--cms-kev`).
- **Drift Detection & Fixpacks:** Versioned fleet baseline JSON diff (`orbit-security diff`) with Slack/Discord/HMAC-SHA256 webhooks, deterministic SHA-256 `audit_receipt` provenance, and copy-ready BIND/Terraform DNS fixpacks.
- **CI/CD & Agency Connectors:** Composite GitHub Action (`CmfH009/Orbit-Security@v1.4.0`) with static AST/secrets/KEV gating, sticky PR scorecards, `.orbit-baseline.json` suppression, SARIF 2.1.0 export, scheduled 1st-of-month PDF dispatch (`orbit-security monthly-dispatch`), and MainWP `1.4.0` connector.
- **Hardening & Offline Licensing:** Enforced SSRF host/IP blocking, Cloudflare Pages enforcing CSP + 7/7 security headers (`100/100 Grade A+`), and zero-phone-home offline Ed25519 commercial license verification (`orbit-security license`).

---

## ⚖️ Open-Core Model & Dual Licensing

Orbit Security uses the same open-core model as Sentry, Plausible, and PostHog:

| Capability | Free Self-Hosted (`v1.4.0`, `$0`) | Managed Agency Cloud (`$29 / $59 / $99 per mo`) |
|---|---|---|
| **Core Scanner & Fixpacks** | Full Python 3.12+ CLI, read-only DNS/DMARC/takeover engine, 52-provider table, BIND/Terraform fixpacks, GitHub Action, MainWP connector | Everything in the open-source engine, managed for you |
| **Scheduling & Operations** | Self-hosted CLI/cron across your own domain list | Continuous monitoring across 15, 40, or 100 client domains |
| **White-Label Delivery** | Reports include standard AGPLv3 attribution | Clean `--white-label` client PDFs, hosted co-branded portals, automated 1st-of-month dispatch |
| **Alerting & Support** | Self-configured Slack/Discord/HMAC webhooks | Priority support and custom SLA/security reviews (Pro tier) |

Details & plans: <https://orbit-security.pages.dev/#pricing>

### Dual Licensing (`AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial`)

Starting with `v1.4.0`, Orbit Security is dual-licensed by **Carson Haynes (CmfH009)**:

- **Open Source (`$0`):** [`LICENSE`](LICENSE) (`AGPL-3.0-or-later`). All scanning, DNS/DMARC/takeover checks, TLS/CT monitoring, CMS/KEV mapping, MainWP connector, and GitHub Action CI/CD gates are 100% free. Running the CLI or GitHub Action against your own repositories or client domains **never** triggers AGPLv3 copyleft on your code or websites (see [`LICENSING.md`](LICENSING.md)).
- **Commercial License (`$29 / $59 / $99 per mo` or Custom OEM):** [`LICENSE-COMMERCIAL.md`](LICENSE-COMMERCIAL.md) (`LicenseRef-Orbit-Commercial`). Unlocks clean `--white-label` removal of AGPLv3 Section 7(b) output attribution, hosted SaaS/network modifications without Section 13 source disclosure, and non-AGPL redistribution via offline Ed25519 license keys.
- **Historical Boundary:** Releases `v1.3.1` (`2aa6df6`) and earlier remain permanently licensed under the MIT License.
- **Governance & Attribution:** See [`NOTICE`](NOTICE) (Section 7(b) attribution and third-party notices), [`TRADEMARKS.md`](TRADEMARKS.md), [`CLA.md`](CLA.md), and [`CONTRIBUTING.md`](CONTRIBUTING.md).

---

## 🔍 Core Security & Hygiene Checks

1. **Subdomain Takeovers (Dangling CNAMEs):**
   - Resolves subdomains against known vulnerable SaaS signatures (Unbounce, GitHub Pages, AWS S3, Heroku, Webflow, Shopify, Zendesk, Pantheon, Netlify, Surge).
   - Probes endpoints for unattached provider 404 error strings.
2. **Email Spoofing & Phishing Resistance:**
   - DMARC inspection (`_dmarc.<domain>`), distinguishing between active enforcement (`p=quarantine`/`p=reject`) and monitoring-only mode (`p=none`).
   - SPF inspection (`v=spf1`), alerting on missing or dangerously permissive (`+all`) rules.
3. **Exposed Critical Files:**
   - Detects publicly accessible `/.env`, `/.git/HEAD`, and `/wp-config.php.bak`.
4. **Transport & Application Headers:**
   - HSTS (`Strict-Transport-Security`), Content Security Policy (`Content-Security-Policy`), and Clickjacking mitigation (`X-Frame-Options`).
5. **SSL/TLS Certificate Validity:**
   - Validates socket TLS certificates, calculating exact days until expiration.

---

## ⚡ Autonomous CLI Scanner (`orbit-recon`)

`orbit-recon` is our standalone, zero-dependency external attack surface scanner installed with `pip install orbit-security`:

```bash
# Scan a single domain
orbit-recon yourdomain.com

# Scan multiple domains with Markdown matrix export & CI/CD gate
orbit-recon --targets-file domains.txt --markdown fleet_matrix.md --fail-on-critical
```

*Running directly from a git checkout without installing the package? Substitute `python tools/orbit-recon.py` for `orbit-recon`.*

---

## 🤖 CI/CD GitHub Action (`action.yml`)

Orbit Security `v1.4.0` ships a dual-mode composite GitHub Action (`CmfH009/Orbit-Security@v1.4.0`) that supports both **Static PR Code & CISA KEV Gating with sticky PR scorecards, `.orbit-baseline.json` suppression, and SARIF 2.1.0 export** and **External Domain Perimeter Auditing**:

### 1. PR Static AST, Secret & CISA KEV Gate + SARIF 2.1.0 Code Scanning
```yaml
name: Orbit Security PR Gate

on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  security-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 2

      - name: Run Orbit Security CI/CD Gate
        uses: CmfH009/Orbit-Security@v1.4.0
        with:
          target-path: 'src'
          scan-types: 'ast,secrets,cisa-kev'
          fail-on-findings: 'true'
          sarif-output: 'orbit-security.sarif'

      - name: Upload SARIF 2.1.0 to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: orbit-security.sarif
```

### 2. External Domain Perimeter Sentinel
Gate deployments by verifying that no staging subdomains, broken CNAMEs, or exposed secrets slip into production:

```yaml
name: Orbit Security Perimeter Sentinel

on: [push, pull_request]

jobs:
  perimeter-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Audit External Perimeter
        uses: CmfH009/Orbit-Security@v1.4.0
        with:
          target: 'myagency.com'
          # Or specify a list of client domains:
          # targets-file: '.orbit-targets.txt'
          fail-on-critical: 'true'
          markdown-summary: 'true'
```
*When `markdown-summary` is enabled, the formatted audit table is automatically rendered right inside the GitHub Actions run summary tab!*

### Native GitHub Actions Workflow (`.github/workflows/orbit-perimeter-sentinel.yml`)

The repository also ships a native GitHub Actions workflow that runs on every push/PR to `main` and `develop`. It reads targets from `.orbit-targets.txt` (RFC 2606 reserved domains by default — never third-party production sites), executes the composite action with `fail-on-critical: true`, and uploads the Markdown audit report as a workflow artifact:

```yaml
on:
  push:
    branches: [main, develop]
  pull_request:
    branches: [main, develop]
jobs:
  perimeter-audit:
    runs-on: ubuntu-latest
    continue-on-error: false
    steps:
      - uses: actions/checkout@v4
      - name: Read target domains
        id: targets
        run: |
          # Reads .orbit-targets.txt (comments + blanks stripped)
          # Falls back to repo's GitHub Pages domain or example.com
      - name: Run Orbit Security Perimeter Audit
        uses: ./
        with:
          targets-file: ${{ steps.targets.outputs.targets-file }}
          fail-on-critical: 'true'
          markdown-summary: 'true'
          export-markdown: 'orbit-perimeter-audit.md'
      - name: Upload audit report artifact
        uses: actions/upload-artifact@v4
        with:
          name: orbit-perimeter-audit
          path: orbit-perimeter-audit.md
```

---

## 🕵️ Passive OSINT Intelligence

Every `orbit-security scan` cross-references the target against the bundled `public-apis` JSON catalog (`data/public_apis_resources.json`, 1,690+ indexed APIs when present). The OSINT section in the terminal, Markdown, and PDF reports shows:

- **Catalog APIs indexed** and **security/OSINT endpoints** count
- **Domain matches**: catalog APIs whose name/domain/link mention the target
- **Pivot domains**: unique host domains across security/OSINT catalog entries for attack-surface expansion

This is purely passive (local file lookup, no network to the target) and gives agencies a ready-made list of recon tooling to recommend to clients.

---

## 🧪 Testing

Run the offline automated test suite (1,430+ tests):
```powershell
python -m pytest -m "not live"
```

---

## 🌐 Live Platform & Demos

- **Live Production App & Scanner (Cloudflare Pages):** [https://orbit-security.pages.dev/](https://orbit-security.pages.dev/) (GitHub Pages mirror: [https://cmfh009.github.io/Orbit-Security/](https://cmfh009.github.io/Orbit-Security/))
- **Sample Client Audit Report:** [sample_audit.md](sample_audit.md) · [sample_audit.pdf](sample_audit.pdf)
- **Curated Security Resources & Standards:** [docs/SECURITY_RESOURCES.md](docs/SECURITY_RESOURCES.md)
- **Reproducible Benchmark & Raw JSON:** [https://orbit-security.pages.dev/benchmark/](https://orbit-security.pages.dev/benchmark/)
- **Terms of Service:** [https://orbit-security.pages.dev/terms.html](https://orbit-security.pages.dev/terms.html)
- **Privacy Policy:** [https://orbit-security.pages.dev/privacy.html](https://orbit-security.pages.dev/privacy.html)
- **RFC Safe Harbor:** [https://orbit-security.pages.dev/disclaimer.html](https://orbit-security.pages.dev/disclaimer.html)

