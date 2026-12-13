(() => {
  'use strict';

  const form = document.getElementById('sample-pack-form');
  if (!form) return;

  const resultPanel = document.getElementById('request-ready-panel');
  const mailtoBtn = document.getElementById('open-email-client-btn');
  const copyBtn = document.getElementById('copy-request-btn');
  const copyStatus = document.getElementById('copy-status');
  const previewPre = document.getElementById('request-preview-text');

  // --- Accessible Error Announcement synced with CSS :user-invalid ---
  const linkError = (el, shown) => {
    const errorId = el.dataset.error;
    if (!errorId) return;
    const ids = (el.getAttribute('aria-describedby') || '')
      .split(/\s+/)
      .filter((id) => id && id !== errorId);
    if (shown) ids.push(errorId);
    if (ids.length) el.setAttribute('aria-describedby', ids.join(' '));
    else el.removeAttribute('aria-describedby');
  };

  const announcer = document.createElement('div');
  announcer.setAttribute('aria-live', 'polite');
  announcer.classList.add('visually-hidden');
  document.body.append(announcer);
  let announceTimer;
  let announcedField;

  const spokenText = (node) => {
    const copy = node.cloneNode(true);
    copy.querySelectorAll('[aria-hidden="true"]').forEach((n) => n.remove());
    copy.querySelectorAll('[role="img"][aria-label]').forEach((n) => {
      n.replaceWith(`${n.getAttribute('aria-label')}: `);
    });
    return copy.textContent.replace(/\s+/g, ' ').trim();
  };

  const announceError = (el) => {
    const error = document.getElementById(el.dataset.error);
    if (!error) return;
    const label = el.labels?.[0] ? `${spokenText(el.labels[0])}: ` : '';
    clearTimeout(announceTimer);
    announcer.textContent = '';
    announcedField = el;
    announceTimer = setTimeout(() => {
      announcer.textContent = label + spokenText(error);
    }, 500);
  };

  const flagged = new WeakSet();
  const announced = new WeakSet();
  const supportsUserInvalid = typeof CSS !== 'undefined' && CSS.supports('selector(:user-invalid)');

  const syncAria = (el, announce = false) => {
    if (!el.matches?.('input, select, textarea')) return;
    const invalid = supportsUserInvalid
      ? el.matches(':user-invalid')
      : el.classList.contains('user-invalid-fallback');
    if (invalid) {
      if (announce && !announced.has(el)) {
        announceError(el);
        announced.add(el);
      }
      el.setAttribute('aria-invalid', 'true');
      linkError(el, true);
      flagged.add(el);
    } else if (flagged.has(el) || el.getAttribute('aria-invalid') !== 'true') {
      el.setAttribute('aria-invalid', 'false');
      linkError(el, false);
      flagged.delete(el);
      announced.delete(el);
      if (announcedField === el) {
        clearTimeout(announceTimer);
        announcer.textContent = '';
      }
    }
  };

  form.querySelectorAll('input, select, textarea').forEach((el) => syncAria(el));

  form.addEventListener('blur', (e) => syncAria(e.target, true), true);
  form.addEventListener('input', (e) => {
    if (e.target.hasAttribute('aria-invalid')) syncAria(e.target);
  });
  form.addEventListener('change', (e) => syncAria(e.target, true), true);
  form.addEventListener('invalid', (e) => {
    announced.add(e.target);
    syncAria(e.target);
  }, true);

  // --- Clean domain normalization ---
  const cleanDomain = (raw) => {
    return (raw || '')
      .trim()
      .replace(/^https?:\/\//i, '')
      .replace(/\/.*$/, '')
      .toLowerCase();
  };

  let lastBodyText = '';

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    if (!form.checkValidity()) {
      const firstInvalid = form.querySelector(':invalid');
      if (firstInvalid) firstInvalid.focus();
      form.reportValidity();
      return;
    }

    const agency = (document.getElementById('agency-name')?.value || '').trim();
    const email = (document.getElementById('work-email')?.value || '').trim();
    const domains = ['domain-1', 'domain-2', 'domain-3']
      .map((id) => cleanDomain(document.getElementById(id)?.value))
      .filter(Boolean);

    const subject = `Orbit Security 3-Domain Sample Pack — ${agency}`;
    const bodyLines = [
      `Hi Carson,`,
      ``,
      `Please run a co-branded Site & Email Health Sample Pack for our agency:`,
      ``,
      `Agency Name: ${agency}`,
      `Reply Email: ${email}`,
      `Domains to Check:`,
      ...domains.map((d, idx) => `${idx + 1}. ${d}`),
      ``,
      `Thanks!`
    ];
    lastBodyText = bodyLines.join('\n');

    const mailtoHref =
      `mailto:carsonmail009@gmail.com?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(lastBodyText)}`;

    if (mailtoBtn) mailtoBtn.setAttribute('href', mailtoHref);
    if (previewPre) previewPre.textContent = `To: carsonmail009@gmail.com\nSubject: ${subject}\n\n${lastBodyText}`;
    if (resultPanel) {
      resultPanel.hidden = false;
      resultPanel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }
    if (copyStatus) copyStatus.textContent = '';

    // Open user's default mail client directly while keeping the copy fallback visible
    window.location.href = mailtoHref;
  });

  if (copyBtn) {
    copyBtn.addEventListener('click', async () => {
      if (!lastBodyText) return;
      try {
        await navigator.clipboard.writeText(lastBodyText);
        if (copyStatus) copyStatus.textContent = 'Copied to clipboard. Paste into your email to carsonmail009@gmail.com.';
      } catch {
        if (copyStatus) copyStatus.textContent = 'Select and copy the text box above to send via webmail.';
      }
    });
  }
})();
