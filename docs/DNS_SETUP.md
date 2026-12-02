# Orbit Security: Custom Domain, Cloudflare Edge Headers & DNS Cutover Guide

This guide explains how to connect a custom brand domain (e.g. `orbitsecurity.ai` or `orbitsecurity.net`) to Orbit Security behind Cloudflare so all `6` GitHub Pages HTTP security header warnings (`HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `COOP`) are closed at the edge.

---

### Step 1: Add the Domain Zone in Cloudflare & Point DNS to GitHub Pages

Add your domain to Cloudflare, set SSL/TLS mode to **Full (strict)** once GitHub provisions TLS, and create these **Proxied (Orange Cloud ON)** records:

#### Apex / Root Domain (`@`)
| Record Type | Host / Name | IP Address | Proxy |
| :--- | :--- | :--- | :--- |
| **A** | `@` | `185.199.108.153` | Proxied |
| **A** | `@` | `185.199.109.153` | Proxied |
| **A** | `@` | `185.199.110.153` | Proxied |
| **A** | `@` | `185.199.111.153` | Proxied |

#### Subdomain (`www`)
| Record Type | Host / Name | Target / Value | Proxy |
| :--- | :--- | :--- | :--- |
| **CNAME** | `www` | `cmfh009.github.io` | Proxied |

---

### Step 2: 1-Command Cutover (CNAME + Cloudflare Transform Rules)

Preview the cutover first:
```powershell
.venv\Scripts\python.exe scripts\setup_custom_domain.py <your-domain.com> --cloudflare-headers --dry-run
```

Run live once the Cloudflare zone is active:
```powershell
.venv\Scripts\python.exe scripts\setup_custom_domain.py <your-domain.com> --cloudflare-headers
```

This writes `docs/CNAME`, binds the domain via the GitHub Pages API, creates proxied DNS records, and applies `infra/cloudflare_transform_rules.json`:
- `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload` *(recommended: start at `max-age=300` during initial DNS cutover, then increase to `31536000`)*
- `X-Frame-Options: DENY`
- `X-Content-Type-Options: nosniff`
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Permissions-Policy: camera=(), geolocation=(), microphone=()`
- `Cross-Origin-Opener-Policy: same-origin-allow-popups`

---

### Step 3: Optional Edge Worker (Security Headers + `/api/orbit/funnel`)

If you also want edge-hosted privacy-safe funnel telemetry (`/api/orbit/funnel`), deploy `infra/cloudflare_worker_edge_headers.js` with `infra/wrangler.edge-headers.toml`:
```powershell
npx wrangler deploy --config infra/wrangler.edge-headers.toml
```

---

### Step 4: Verify Zero HTTP Header Warnings

```powershell
.venv\Scripts\python.exe tools\orbit-recon.py <your-domain.com>
```
Confirm `100/100 Grade A+` with `0` missing security header findings.
