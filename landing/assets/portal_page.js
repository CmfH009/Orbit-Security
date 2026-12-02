/**
 * Orbit Security — Shared White-Label Partner Portal Runtime
 * Handles client-side DNS fixpack downloads and opt-in demo white-labeling
 * without hijacking showcase agency portals via global localStorage defaults.
 */
(function () {
    'use strict';

    function downloadClientFixPack(domain) {
        const clean = String(domain || '').trim().toLowerCase().replace(/[^a-z0-9.-]/g, '');
        if (!clean) return;

        if (window.RemediationBundleBuilder && typeof window.RemediationBundleBuilder.downloadBundle === 'function') {
            window.RemediationBundleBuilder.downloadBundle(clean);
            return;
        }

        const content = [
            `; Orbit Security — Passive DNS Remediation Fixpack for ${clean}`,
            `; Generated client-side (Sample / Demo Showcase)`,
            ``,
            `; 1. Enforce DMARC (RFC 7489)`,
            `_dmarc.${clean}. 300 IN TXT "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; fo=1"`,
            ``,
            `; 2. Audit SPF (RFC 7208 — keep <= 10 DNS lookups)`,
            `; ${clean}. 300 IN TXT "v=spf1 include:_spf.google.com -all"`,
            ``,
            `; 3. Remove any dangling CNAME pointers to retired SaaS hosts`,
            `; Check: blog.${clean}, shop.${clean}, status.${clean}`
        ].join('\n');

        const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `${clean.replace(/[^a-z0-9_-]/g, '_')}_remediation.zone`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    }

    function applyDemoCustomization() {
        try {
            const params = new URLSearchParams(window.location.search);
            const isCustomizableDemo = document.documentElement.dataset.customizableDemo === 'true';
            const queryAgency = (params.get('agency') || '').trim();
            const queryColorRaw = (params.get('color') || params.get('brand_color') || '').trim();

            // Only customize agency name if explicitly passed via URL param OR on the interactive Orbit Core demo
            const agency = queryAgency || (isCustomizableDemo ? (localStorage.getItem('orbit_agency_name') || '').trim() : '');
            if (agency) {
                document.title = `${agency} | Client Security Audit Portal — Orbit Security`;
                const nameEl = document.querySelector('.brand-name');
                if (nameEl) nameEl.textContent = agency;
                const footerAgency = document.getElementById('portalAgencyFooter');
                if (footerAgency) footerAgency.textContent = agency;
            }

            // Only override portal accent color when explicitly requested via ?color= or on customizable demo
            let brandColor = queryColorRaw || (isCustomizableDemo ? (localStorage.getItem('orbit_brand_color') || '').trim() : '');
            if (brandColor) {
                if (!brandColor.startsWith('#')) brandColor = '#' + brandColor;
                if (/^#[0-9a-f]{3}$/i.test(brandColor)) {
                    brandColor = '#' + brandColor[1] + brandColor[1] + brandColor[2] + brandColor[2] + brandColor[3] + brandColor[3];
                }
                if (/^#[0-9a-f]{6}$/i.test(brandColor)) {
                    const brandMark = document.querySelector('.brand-mark');
                    if (brandMark) brandMark.style.background = `linear-gradient(135deg, ${brandColor}, #0f172a)`;

                    const r = parseInt(brandColor.slice(1, 3), 16) || 0;
                    const g = parseInt(brandColor.slice(3, 5), 16) || 0;
                    const b = parseInt(brandColor.slice(5, 7), 16) || 0;
                    const lum = (0.299 * r + 0.587 * g + 0.114 * b) / 255;
                    const textColor = lum >= 0.5 ? '#090b12' : '#ffffff';

                    document.querySelectorAll('.btn-primary').forEach((btn) => {
                        btn.style.backgroundColor = brandColor;
                        btn.style.borderColor = brandColor;
                        btn.style.color = textColor;
                    });
                    document.querySelectorAll('.meta-link, .nav-btn-highlight').forEach((el) => {
                        el.style.color = brandColor;
                        el.style.borderColor = brandColor + '55';
                    });
                }
            }

            if (isCustomizableDemo) {
                const logo = localStorage.getItem('orbit_agency_logo');
                if (logo && (/^(data:image\/|https?:\/\/|\.\.?\/)/i.test(logo))) {
                    const brandMark = document.querySelector('.brand-mark');
                    if (brandMark) {
                        const img = document.createElement('img');
                        img.src = logo;
                        img.alt = `${agency || 'Agency'} Logo`;
                        img.style.width = '100%';
                        img.style.height = '100%';
                        img.style.objectFit = 'contain';
                        img.style.padding = '2px';
                        img.style.borderRadius = '8px';
                        brandMark.textContent = '';
                        brandMark.appendChild(img);
                    }
                }
            }
        } catch (_) {}
    }

    document.addEventListener('click', (e) => {
        const btn = e.target && e.target.closest ? e.target.closest('[data-fixpack-domain]') : null;
        if (!btn) return;
        e.preventDefault();
        downloadClientFixPack(btn.getAttribute('data-fixpack-domain'));
    });

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', applyDemoCustomization);
    } else {
        applyDemoCustomization();
    }

    window.downloadClientFixPack = downloadClientFixPack;
})();
