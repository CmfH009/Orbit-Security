# Orbit Security for MainWP

Lightweight WordPress / MainWP Dashboard extension that runs passive RFC-8484 DNS-over-HTTPS checks for client DMARC (RFC 7489) and SPF (RFC 7208) posture directly inside an agency's MainWP console.

## Install from ZIP (Recommended)
1. Build the release ZIP locally (or download `orbit-security-mainwp-1.2.4.zip` from GitHub Releases):
   ```powershell
   .venv\Scripts\python.exe scripts\package_mainwp_connector.py
   ```
2. In WordPress Admin on your MainWP Dashboard site, go to **Plugins -> Add New -> Upload Plugin** and upload `dist/orbit-security-mainwp-1.2.4.zip`.
3. Activate **Orbit Security for MainWP** and open **MainWP -> Orbit Security**.

## Manual Install
1. Copy `integrations/mainwp-orbit-security/` into `wp-content/plugins/orbit-security-mainwp/` on your MainWP Dashboard site.
2. Activate **Orbit Security for MainWP** in WordPress Plugins.
3. Open **MainWP -> Orbit Security** to run instant passive DoH checks or link your continuous Orbit Security agency retainer (`https://cmfh009.github.io/Orbit-Security/`).

## Security Design
- Strictly passive DNS-over-HTTPS queries (`cloudflare-dns.com/dns-query`, JSON `TXT` only).
- Enforces `manage_options` capability checks, WordPress CSRF nonces (`wp_nonce_field` / `check_admin_referer`), and output escaping (`esc_html`, `esc_attr`, `esc_url`).
- Includes `index.php` directory guard and `uninstall.php` option cleanup (`orbit_security_mainwp_settings`).
