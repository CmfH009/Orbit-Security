import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import workerDefault, {
  buildContentSecurityPolicy,
  buildSecurityHeaders,
  canonicalJsonStringify,
  handleFunnelTelemetry,
  handleHealth,
  handleOnboarding,
  handleStripeWebhook,
  isAllowedPublicHttpsUrl,
  mintCommercialLicenseKey,
  resolveStripeTierToLicensePlan,
  verifyStripeSignature,
} from '../infra/cloudflare_worker_edge_headers.js';

import { onRequest as healthFn } from '../functions/api/health.js';
import { onRequest as funnelFn } from '../functions/api/orbit/funnel.js';
import { onRequest as onboardingFn } from '../functions/api/orbit/onboarding.js';
import { onRequest as stripeWebhookFn } from '../functions/api/stripe/webhook.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

function makeStripeHeader(rawBody, secret, timestamp = Math.floor(Date.now() / 1000)) {
  const sig = crypto
    .createHmac('sha256', secret)
    .update(`${timestamp}.${rawBody}`)
    .digest('hex');
  return `t=${timestamp},v1=${sig}`;
}

function makeMemoryKv() {
  const store = new Map();
  return {
    store,
    async get(k) {
      return store.has(k) ? store.get(k) : null;
    },
    async put(k, v) {
      store.set(k, String(v));
    },
  };
}

function makeCtx() {
  const pending = [];
  return {
    pending,
    waitUntil(p) {
      pending.push(Promise.resolve(p));
    },
    async flush() {
      await Promise.all(pending);
    },
  };
}

test('buildSecurityHeaders enforces all 7 required Orbit headers including CSP', () => {
  const headers = buildSecurityHeaders({}, 'text/html; charset=utf-8', '/');
  for (const name of [
    'Strict-Transport-Security',
    'Content-Security-Policy',
    'X-Frame-Options',
    'X-Content-Type-Options',
    'Referrer-Policy',
    'Permissions-Policy',
    'Cross-Origin-Opener-Policy',
  ]) {
    assert.ok(headers[name], `Missing enforcing header ${name}`);
  }
  assert.equal(headers['Content-Security-Policy-Report-Only'], undefined);
  assert.equal(headers['X-Frame-Options'], 'DENY');
  assert.equal(headers['X-Content-Type-Options'], 'nosniff');
  assert.equal(headers['Cross-Origin-Opener-Policy'], 'same-origin-allow-popups');
  assert.ok(headers['Content-Security-Policy'].includes('https://dns.google'));
  assert.ok(headers['Content-Security-Policy'].includes("frame-ancestors 'none'"));
  assert.ok(!headers['Content-Security-Policy'].includes('https://js.puter.com'));

  const auditCsp = buildContentSecurityPolicy('/audit.html');
  assert.ok(auditCsp.includes('https://js.puter.com'));
  assert.ok(auditCsp.includes('https://*.puter.com'));
});

test('landing/_headers and docs/_headers are byte-identical and enforce all 7 headers', () => {
  const landingHeaders = fs.readFileSync(path.join(REPO_ROOT, 'landing', '_headers'), 'utf8');
  const docsHeaders = fs.readFileSync(path.join(REPO_ROOT, 'docs', '_headers'), 'utf8');
  assert.equal(landingHeaders, docsHeaders);
  for (const h of [
    'Strict-Transport-Security:',
    'Content-Security-Policy:',
    'X-Frame-Options: DENY',
    'X-Content-Type-Options: nosniff',
    'Referrer-Policy: strict-origin-when-cross-origin',
    'Permissions-Policy: camera=(), geolocation=(), microphone=()',
    'Cross-Origin-Opener-Policy: same-origin-allow-popups',
  ]) {
    assert.ok(landingHeaders.includes(h), `Missing ${h} in _headers`);
  }
  assert.ok(!landingHeaders.includes('Content-Security-Policy-Report-Only'));
});

test('SSRF guard blocks non-https and private/metadata upstream URLs', () => {
  assert.equal(isAllowedPublicHttpsUrl('https://webhook.orbit.example/api/stripe'), true);
  assert.equal(isAllowedPublicHttpsUrl('http://webhook.orbit.example/api/stripe'), false);
  assert.equal(isAllowedPublicHttpsUrl('https://127.0.0.1/hook'), false);
  assert.equal(isAllowedPublicHttpsUrl('https://169.254.169.254/latest/meta-data'), false);
  assert.equal(isAllowedPublicHttpsUrl('https://10.0.0.1/internal'), false);
  assert.equal(isAllowedPublicHttpsUrl('https://100.64.0.1/cgnat'), false);
  assert.equal(isAllowedPublicHttpsUrl('https://localhost:8080/hook'), false);
  assert.equal(isAllowedPublicHttpsUrl('https://[::1]/hook'), false);
  assert.equal(isAllowedPublicHttpsUrl('https://[fe80::1]/hook'), false);
  assert.equal(isAllowedPublicHttpsUrl('https://[fd00:ec2::254]/latest'), false);
  assert.equal(isAllowedPublicHttpsUrl('https://[::ffff:127.0.0.1]/hook'), false);
  assert.equal(isAllowedPublicHttpsUrl('https://[::ffff:169.254.169.254]/meta'), false);
});

test('handleHealth & Pages Function /api/health respond 200 on GET and 405 on POST', async () => {
  const getResp = await healthFn({
    request: new Request('https://orbit-security.pages.dev/api/health', { method: 'GET' }),
  });
  assert.equal(getResp.status, 200);
  const body = await getResp.json();
  const pkgVersion = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8')).version;
  assert.equal(body.ok, true);
  assert.equal(body.version, pkgVersion);
  assert.ok(body.endpoints.includes('/api/stripe/webhook'));

  const postResp = await handleHealth(
    new Request('https://orbit-security.pages.dev/api/health', { method: 'POST' })
  );
  assert.equal(postResp.status, 405);
});

test('handleFunnelTelemetry & Pages Function strip PII, enforce CORS allowlist, and increment KV', async () => {
  const kv = makeMemoryKv();
  const ctx = makeCtx();
  const req = new Request('https://orbit-security.pages.dev/api/orbit/funnel', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Origin: 'https://cmfh009.github.io',
    },
    body: JSON.stringify({
      events: [
        { step: 'audit_run', grade: 'A+', email: 'pii@example.com', domain: 'secret.com' },
        { step: 'stripe_click', tier: 'Growth' },
        { step: 'evil_unknown_step', tier: 'Pro' },
      ],
    }),
  });
  const resp = await funnelFn({ request: req, env: { ORBIT_FUNNEL_KV: kv }, waitUntil: ctx.waitUntil });
  await ctx.flush();

  assert.equal(resp.status, 202);
  assert.equal(resp.headers.get('Access-Control-Allow-Origin'), 'https://cmfh009.github.io');
  const data = await resp.json();
  assert.deepEqual(data, { ok: true, accepted: 2 });

  const kvEntries = Array.from(kv.store.entries());
  assert.equal(kvEntries.length, 2);
  assert.ok(kvEntries.some(([k, v]) => k.endsWith(':audit_run') && v === '1'));
  assert.ok(kvEntries.some(([k, v]) => k.endsWith(':stripe_click') && v === '1'));

  // Untrusted origin gets no Access-Control-Allow-Origin
  const untrusted = await handleFunnelTelemetry(
    new Request('https://orbit-security.pages.dev/api/orbit/funnel', {
      method: 'OPTIONS',
      headers: { Origin: 'https://evil.example' },
    }),
    {},
    ctx
  );
  assert.equal(untrusted.status, 204);
  assert.equal(untrusted.headers.get('Access-Control-Allow-Origin'), null);
});

test('handleOnboarding & Pages Function accept sanitized agency onboarding metadata', async () => {
  const kv = makeMemoryKv();
  const ctx = makeCtx();
  const req = new Request('https://orbit-security.pages.dev/api/orbit/onboarding', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: 'https://orbit-security.pages.dev' },
    body: JSON.stringify({
      client_reference_id: 'acme-web-1234abcd',
      agency_id: 'acme-web',
      agency_name: 'Acme Web Studio',
      tier: 'Growth',
      primary_color: '#0B132B',
      accent_color: '#10B981',
    }),
  });
  const resp = await onboardingFn({ request: req, env: { ORBIT_FUNNEL_KV: kv }, waitUntil: ctx.waitUntil });
  await ctx.flush();
  assert.equal(resp.status, 202);
  const data = await resp.json();
  assert.equal(data.ok, true);
  assert.equal(data.client_reference_id, 'acme-web-1234abcd');
  assert.ok(kv.store.has('onboarding:acme-web-1234abcd'));

  const badResp = await handleOnboarding(
    new Request('https://orbit-security.pages.dev/api/orbit/onboarding', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    }),
    {},
    ctx
  );
  assert.equal(badResp.status, 422);
});

test('handleStripeWebhook fails closed without secret, rejects bad/expired sigs, verifies HMAC-SHA256, and deduplicates', async () => {
  const secret = 'whsec_test_orbit_v130_secret_key';
  const payload = JSON.stringify({
    id: 'evt_test_130_001',
    type: 'checkout.session.completed',
    livemode: false,
    data: { object: { client_reference_id: 'acme-web-1234abcd' } },
  });

  // 1. Fail closed if STRIPE_WEBHOOK_SECRET is unset
  const noSecretResp = await stripeWebhookFn({
    request: new Request('https://orbit-security.pages.dev/api/stripe/webhook', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: payload,
    }),
    env: {},
    waitUntil() {},
  });
  assert.equal(noSecretResp.status, 503);

  // 2. Reject invalid signature
  const badSigResp = await handleStripeWebhook(
    new Request('https://orbit-security.pages.dev/api/stripe/webhook', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Stripe-Signature': `t=${Math.floor(Date.now() / 1000)},v1=${'0'.repeat(64)}`,
      },
      body: payload,
    }),
    { STRIPE_WEBHOOK_SECRET: secret },
    makeCtx()
  );
  assert.equal(badSigResp.status, 400);

  // 3. Reject expired timestamp (replay protection)
  const oldTs = Math.floor(Date.now() / 1000) - 3600;
  const expiredCheck = await verifyStripeSignature(payload, makeStripeHeader(payload, secret, oldTs), secret, {
    toleranceSeconds: 600,
  });
  assert.equal(expiredCheck.valid, false);
  assert.equal(expiredCheck.reason, 'timestamp_out_of_tolerance');

  // 4. Accept valid HMAC-SHA256 signature (including multiple v1 rotation headers) + deduplicate in KV
  const kv = makeMemoryKv();
  const ctx = makeCtx();
  const nowTs = Math.floor(Date.now() / 1000);
  const validHeader = `${makeStripeHeader(payload, 'whsec_old_rotated', nowTs)},v1=${
    makeStripeHeader(payload, secret, nowTs).split('v1=')[1]
  }`;

  const okResp = await stripeWebhookFn({
    request: new Request('https://orbit-security.pages.dev/api/stripe/webhook', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Stripe-Signature': validHeader,
      },
      body: payload,
    }),
    env: { STRIPE_WEBHOOK_SECRET: secret, ORBIT_STRIPE_KV: kv },
    waitUntil: ctx.waitUntil,
  });
  await ctx.flush();
  assert.equal(okResp.status, 200);
  const okData = await okResp.json();
  assert.equal(okData.ok, true);
  assert.equal(okData.duplicate, false);
  assert.equal(okData.event_id, 'evt_test_130_001');
  assert.ok(kv.store.has('stripe_event:evt_test_130_001'));

  // Re-deliver same event ID -> idempotent duplicate=true
  const dupResp = await stripeWebhookFn({
    request: new Request('https://orbit-security.pages.dev/api/stripe/webhook', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Stripe-Signature': validHeader,
      },
      body: payload,
    }),
    env: { STRIPE_WEBHOOK_SECRET: secret, ORBIT_STRIPE_KV: kv },
    waitUntil: ctx.waitUntil,
  });
  assert.equal(dupResp.status, 200);
  const dupData = await dupResp.json();
  assert.equal(dupData.duplicate, true);
});

test('worker default fetch blocks path traversal, rejects non-GET/HEAD, and injects all 7 headers on proxied HTML', async () => {
  const ctx = makeCtx();
  const origFetch = globalThis.fetch;
  let fetchCalled = 0;
  globalThis.fetch = async () => {
    fetchCalled += 1;
    return new Response('<!doctype html><html><body>Orbit</body></html>', {
      status: 200,
      headers: { 'Content-Type': 'text/html; charset=utf-8' },
    });
  };
  try {
    const travResp = await workerDefault.fetch(
      new Request('https://orbit-edge.workers.dev/assets/%2e%2e%2fsecret', { method: 'GET' }),
      {},
      ctx
    );
    assert.equal(travResp.status, 400);
    assert.equal(fetchCalled, 0);

    const putResp = await workerDefault.fetch(
      new Request('https://orbit-edge.workers.dev/index.html', { method: 'PUT' }),
      {},
      ctx
    );
    assert.equal(putResp.status, 405);
    assert.equal(fetchCalled, 0);

    const proxied = await workerDefault.fetch(
      new Request('https://orbit-edge.workers.dev/', { method: 'GET' }),
      { ORIGIN_BASE_URL: 'https://cmfh009.github.io/Orbit-Security' },
      ctx
    );
    assert.equal(proxied.status, 200);
    assert.equal(fetchCalled, 1);
    for (const h of [
      'strict-transport-security',
      'content-security-policy',
      'x-frame-options',
      'x-content-type-options',
      'referrer-policy',
      'permissions-policy',
      'cross-origin-opener-policy',
    ]) {
      assert.ok(proxied.headers.get(h), `Proxied response missing ${h}`);
    }
    assert.equal(proxied.headers.get('content-security-policy-report-only'), null);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('mintCommercialLicenseKey signs domain-separated canonical Ed25519 tokens and handleStripeWebhook mints on checkout completion', async () => {
  const kp = await crypto.webcrypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const pkcs8B64 = Buffer.from(await crypto.webcrypto.subtle.exportKey('pkcs8', kp.privateKey)).toString('base64');

  // Verify canonicalJsonStringify sorts keys deterministically
  assert.equal(canonicalJsonStringify({ b: 2, a: 1 }), '{"a":1,"b":2}');

  // Verify tier mapping across $29 / $59 / $99 plans
  assert.equal(resolveStripeTierToLicensePlan({ data: { object: { amount_total: 2900 } } }).tier, 'starter');
  assert.equal(resolveStripeTierToLicensePlan({ data: { object: { amount_total: 5900 } } }).tier, 'growth');
  assert.equal(resolveStripeTierToLicensePlan({ data: { object: { amount_total: 9900 } } }).tier, 'pro');

  // Direct mint + WebCrypto verify with domain separation
  const nowSec = Math.floor(Date.now() / 1000);
  const token = await mintCommercialLicenseKey(
    { tier: 'growth', holder: 'Edge Agency', email: 'edge@agency.example', sub_id: 'sub_edge_1' },
    pkcs8B64,
    { kid: 'k1', nowSeconds: nowSec }
  );
  assert.ok(token.startsWith('ORBIT1.'));
  const parts = token.split('.');
  assert.equal(parts.length, 3);
  const payloadBytes = Buffer.from(parts[1], 'base64url');
  const sigBytes = Buffer.from(parts[2], 'base64url');
  const domainMsg = Buffer.concat([Buffer.from('orbit-security-license-v1\n', 'utf8'), payloadBytes]);
  const verified = await crypto.webcrypto.subtle.verify('Ed25519', kp.publicKey, sigBytes, domainMsg);
  assert.equal(verified, true);

  // Stripe webhook checkout.session.completed mints & persists license metadata in KV
  const secret = 'whsec_test_ed25519_mint_secret';
  const kv = makeMemoryKv();
  const ctx = makeCtx();
  const eventPayload = JSON.stringify({
    id: 'evt_checkout_mint_001',
    type: 'checkout.session.completed',
    livemode: false,
    data: {
      object: {
        id: 'cs_test_001',
        subscription: 'sub_live_001',
        amount_total: 5900,
        client_reference_id: 'edge-agency-01',
        customer_details: { name: 'Edge Agency LLC', email: 'owner@edgeagency.example' },
      },
    },
  });
  const resp = await handleStripeWebhook(
    new Request('https://orbit-security.pages.dev/api/stripe/webhook', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Stripe-Signature': makeStripeHeader(eventPayload, secret),
      },
      body: eventPayload,
    }),
    {
      STRIPE_WEBHOOK_SECRET: secret,
      ORBIT_STRIPE_KV: kv,
      ORBIT_LICENSE_ED25519_PRIVATE_KEY: pkcs8B64,
      ORBIT_LICENSE_KID: 'k1',
    },
    ctx
  );
  await ctx.flush();
  assert.equal(resp.status, 200);
  const body = await resp.json();
  assert.equal(body.license_minted, true);
  assert.equal(body.license_tier, 'growth');
  assert.equal(body.license_kid, 'k1');
  assert.ok(kv.store.has('license:sub_live_001'));
  const stored = JSON.parse(kv.store.get('license:sub_live_001'));
  assert.ok(stored.license_key.startsWith('ORBIT1.'));
  assert.equal(stored.tier, 'growth');
});

test('handleStripeWebhook dispatches optional fail-open operator alert on paid events without leaking PII or keys', async () => {
  const kp = await crypto.webcrypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const pkcs8B64 = Buffer.from(await crypto.webcrypto.subtle.exportKey('pkcs8', kp.privateKey)).toString('base64');
  const secret = 'whsec_test_operator_alert_secret';
  const kv = makeMemoryKv();

  const capturedAlerts = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    capturedAlerts.push({ url, init, body: JSON.parse(init.body) });
    return new Response('ok', { status: 200 });
  };

  try {
    const eventPayload = JSON.stringify({
      id: 'evt_alert_paid_001',
      type: 'checkout.session.completed',
      livemode: true,
      data: {
        object: {
          id: 'cs_live_alert_001',
          subscription: 'sub_live_alert_001',
          amount_total: 9900,
          client_reference_id: 'northstar-agency-a1b2c3d4',
          customer_details: {
            name: 'Northstar Digital Agency',
            email: 'founder@northstar-secret.example',
          },
        },
      },
    });
    const ctx = makeCtx();
    const resp = await handleStripeWebhook(
      new Request('https://orbit-security.pages.dev/api/stripe/webhook', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Stripe-Signature': makeStripeHeader(eventPayload, secret),
        },
        body: eventPayload,
      }),
      {
        STRIPE_WEBHOOK_SECRET: secret,
        ORBIT_STRIPE_KV: kv,
        ORBIT_LICENSE_ED25519_PRIVATE_KEY: pkcs8B64,
        ORBIT_LICENSE_KID: 'k1',
        ORBIT_ALERT_WEBHOOK_URL: 'https://hooks.alerts.example/orbit-paid',
      },
      ctx
    );
    await ctx.flush();

    assert.equal(resp.status, 200);
    const body = await resp.json();
    assert.equal(body.operator_alerted, true);
    assert.equal(capturedAlerts.length, 1);

    const alertBody = capturedAlerts[0].body;
    const serialized = JSON.stringify(alertBody);
    assert.equal(alertBody.tier, 'pro');
    assert.equal(alertBody.sub_id, 'sub_live_alert_001');
    assert.equal(alertBody.kid, 'k1');
    assert.ok(alertBody.agency_label && alertBody.agency_label.includes('***'));
    // Must never leak raw email, full agency name, private key, or ORBIT1 license token
    assert.equal(serialized.includes('founder@northstar-secret.example'), false);
    assert.equal(serialized.includes('Northstar Digital Agency'), false);
    assert.equal(serialized.includes('ORBIT1.'), false);
    assert.equal(serialized.includes(pkcs8B64.slice(0, 16)), false);

    // Duplicate delivery must NOT re-alert
    const dupCtx = makeCtx();
    const dupResp = await handleStripeWebhook(
      new Request('https://orbit-security.pages.dev/api/stripe/webhook', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Stripe-Signature': makeStripeHeader(eventPayload, secret),
        },
        body: eventPayload,
      }),
      {
        STRIPE_WEBHOOK_SECRET: secret,
        ORBIT_STRIPE_KV: kv,
        ORBIT_LICENSE_ED25519_PRIVATE_KEY: pkcs8B64,
        ORBIT_LICENSE_KID: 'k1',
        ORBIT_ALERT_WEBHOOK_URL: 'https://hooks.alerts.example/orbit-paid',
      },
      dupCtx
    );
    await dupCtx.flush();
    assert.equal(dupResp.status, 200);
    assert.equal((await dupResp.json()).operator_alerted, false);
    assert.equal(capturedAlerts.length, 1);

    // Private/internal alert URL must be blocked by SSRF guard (isAllowedPublicHttpsUrl)
    const invoicePayload = JSON.stringify({
      id: 'evt_alert_ssrf_002',
      type: 'invoice.paid',
      livemode: false,
      data: { object: { id: 'in_002', subscription: 'sub_ssrf_002', amount_paid: 2900 } },
    });
    const ssrfCtx = makeCtx();
    const ssrfResp = await handleStripeWebhook(
      new Request('https://orbit-security.pages.dev/api/stripe/webhook', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Stripe-Signature': makeStripeHeader(invoicePayload, secret),
        },
        body: invoicePayload,
      }),
      {
        STRIPE_WEBHOOK_SECRET: secret,
        ORBIT_STRIPE_KV: kv,
        ORBIT_ALERT_WEBHOOK_URL: 'https://127.0.0.1/internal-alert',
      },
      ssrfCtx
    );
    await ssrfCtx.flush();
    assert.equal(ssrfResp.status, 200);
    assert.equal((await ssrfResp.json()).operator_alerted, false);
    assert.equal(capturedAlerts.length, 1);

    // Fail-open: webhook fetch rejection still returns 200 OK to Stripe
    globalThis.fetch = async () => {
      throw new Error('upstream_alert_timeout');
    };
    const failOpenPayload = JSON.stringify({
      id: 'evt_alert_failopen_003',
      type: 'invoice.paid',
      livemode: true,
      data: { object: { id: 'in_003', subscription: 'sub_failopen_003', amount_paid: 5900 } },
    });
    const failCtx = makeCtx();
    const failResp = await handleStripeWebhook(
      new Request('https://orbit-security.pages.dev/api/stripe/webhook', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Stripe-Signature': makeStripeHeader(failOpenPayload, secret),
        },
        body: failOpenPayload,
      }),
      {
        STRIPE_WEBHOOK_SECRET: secret,
        ORBIT_STRIPE_KV: kv,
        ORBIT_ALERT_WEBHOOK_URL: 'https://hooks.alerts.example/orbit-paid',
      },
      failCtx
    );
    await failCtx.flush();
    assert.equal(failResp.status, 200);
    assert.equal((await failResp.json()).ok, true);
  } finally {
    globalThis.fetch = origFetch;
  }
});
