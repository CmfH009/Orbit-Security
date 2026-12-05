=== Orbit Security for MainWP ===
Contributors: cmfh009
Tags: mainwp, security, dmarc, spf, dns
Requires at least: 6.2
Tested up to: 6.7
Requires PHP: 7.4
Stable tag: 1.4.0
License: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
License URI: https://github.com/CmfH009/Orbit-Security/blob/main/LICENSE

Lightweight passive RFC-8484 DNS-over-HTTPS DMARC and SPF perimeter hygiene widget for MainWP agency dashboards.

== Description ==

Orbit Security for MainWP lets WordPress agencies audit client domains for DMARC (RFC 7489) and SPF (RFC 7208) posture directly from their MainWP Dashboard using strictly passive DNS-over-HTTPS (`cloudflare-dns.com/dns-query`).

* Zero intrusive active scanning or agent installation on child sites.
* Enforces `manage_options` capability checks, WordPress CSRF nonces, and escaped output.
* Optional connection to your Orbit Security Managed Agency Cloud retainer portal.

== Installation ==

1. Upload `orbit-security-mainwp-1.4.0.zip` via **Plugins -> Add New -> Upload Plugin** in WordPress.
2. Activate **Orbit Security for MainWP**.
3. Open **MainWP -> Orbit Security** to run passive DoH audits or save your Agency Cloud settings.

== Frequently Asked Questions ==

= Does this plugin send active probes to client websites? =
No. It queries only passive public TXT records over RFC-8484 DNS-over-HTTPS (`cloudflare-dns.com/dns-query`).

== Changelog ==

= 1.4.0 =
* Align plugin version with Orbit Security v1.4.0 dual-license release (`AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial`), perimeter SSRF/CI security hardening, offline Ed25519 commercial licensing, and deterministic SHA-256 audit receipts.

= 1.3.1 =
* Align plugin version with Orbit Security v1.3.1 patch release (modularized core engine subpackages, live Cloudflare Pages enforcing CSP and 7/7 security headers, live Stripe webhook cutover, and TLS SARIF version metadata fix).

= 1.3.0 =
* Align plugin version with Orbit Security v1.3.0 release (passive TLS/CT monitoring, fleet baseline diff + webhook alerts, passive WordPress/CMS KEV mapping, sticky GitHub Action PR scorecards, and scheduled monthly executive PDF dispatch).

= 1.2.5 =
* Align plugin version with Orbit Security v1.2.5 patch release (lean core CLI dependencies, Stripe live verifier fix, and version parity).

= 1.2.4 =
* Align plugin version with Orbit Security v1.2.4 Agency Cloud + Open-Core CLI release.
* Add WordPress uninstall cleanup (`uninstall.php`), `index.php` guard, and deterministic ZIP packager.

= 1.2.0 =
* Initial MainWP passive DoH DMARC/SPF connector release.
