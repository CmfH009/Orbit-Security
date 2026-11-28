# Orbit Security for MainWP

Lightweight WordPress / MainWP Dashboard extension that runs passive RFC-8484 DNS-over-HTTPS checks for client DMARC (RFC 7489) and SPF (RFC 7208) posture directly inside an agency's MainWP console.

## Install
1. Copy `integrations/mainwp-orbit-security/` into `wp-content/plugins/orbit-security-mainwp/` on your MainWP Dashboard site.
2. Activate **Orbit Security for MainWP** in WordPress Plugins.
3. Open **MainWP -> Orbit Security** to run instant passive DoH checks or link your continuous Orbit Security agency retainer (`https://cmfh009.github.io/Orbit-Security/`).

## Security Design
- Strictly passive DNS-over-HTTPS queries (`cloudflare-dns.com/dns-query`, JSON `TXT` only).
- Enforces `manage_options` capability checks, WordPress CSRF nonces (`wp_nonce_field` / `check_admin_referer`), and output escaping (`esc_html`, `esc_attr`, `esc_url`).
