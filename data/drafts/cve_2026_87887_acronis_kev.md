# Orbit Security Draft: Acronis Backup CVE-2026-87887 (CISA KEV)

Status: PUBLISHED (X + LinkedIn, 2026-12-05)
Date: 2026-12-05
Primary Sources:
- CISA KEV addition (Dec 3-4, 2026) / Acronis SEC-12645
- Canadian Centre for Cyber Security AV26-1230: https://www.cyber.gc.ca/en/alerts-advisories/acronis-security-advisory-av26-1230

## 1. X / Twitter Rapid-Fire Post (184 chars, stop-slop compliant)

CISA just put Acronis CVE-2026-87887 on KEV. Agencies on cPanel/WHM (<1.9.3.1031 or 1.9.4) or Plesk (<1.8.12.659) should patch now and check Backup Options for rogue pre/post commands.

## 2. Agency LinkedIn / DM Hook (174 chars, stop-slop compliant)

Saw CISA added Acronis CVE-2026-87887 to KEV for cPanel/WHM and Plesk backup plugins. If your team runs shared client hosting, check 1.9.4 downgrade steps and Backup Options.

## 3. Short Agency Advisory / Email Body

Subject: Acronis cPanel/Plesk backup plugin hit CISA KEV (CVE-2026-87887)

CISA added CVE-2026-87887 (CVSS 7.5, CWE-863 improper authorization) to the Known Exploited Vulnerabilities catalog after confirmed in-the-wild exploitation against Linux web hosting panels running Acronis Backup plugins. Unprivileged remote attackers can trigger sensitive information disclosure without user interaction.

Two patching details are easy to miss on multi-tenant agency servers. On Plesk, upgrade the Acronis Backup extension to build 1.8.12.659 or newer. On cPanel and WHM, upgrade to build 1.9.3.1031 or newer, and note that servers already on branch 1.9.4 (through 1.9.4.1022) must downgrade to 1.9.3 first before updating to 1.9.3.1031.

After patching, audit Acronis Backup Options and protection plans for unexpected edits or unauthorized pre/post-commands. If you want a fast passive perimeter check across your hosted client domains (exposed panels, dangling CNAMEs, DMARC gaps), reply with your primary domain and I will send back a clean findings report from Orbit Security.
