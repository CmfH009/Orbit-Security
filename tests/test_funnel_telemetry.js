const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const SCRIPT_PATH = path.join(__dirname, '..', 'landing', 'assets', 'funnel_telemetry.js');
const code = fs.readFileSync(SCRIPT_PATH, 'utf8');

function createHarness(options = {}) {
    const store = {};
    const fetchLaterCalls = [];
    const fetchCalls = [];
    const listeners = {};

    const sessionStorageMock = {
        getItem: (k) => (Object.prototype.hasOwnProperty.call(store, k) ? store[k] : null),
        setItem: (k, v) => { store[k] = String(v); },
        removeItem: (k) => { delete store[k]; }
    };

    const sandbox = {
        console,
        JSON,
        Date,
        Math,
        URLSearchParams,
        setTimeout,
        clearTimeout,
        AbortController: class {
            constructor() {
                this.signal = { aborted: false, addEventListener: () => {} };
            }
            abort() {
                this.signal.aborted = true;
            }
        },
        sessionStorage: sessionStorageMock,
        localStorage: { getItem: () => null, setItem: () => {} },
        navigator: {
            globalPrivacyControl: Boolean(options.gpc),
            sendBeacon: () => true
        },
        document: {
            visibilityState: options.visibilityState || 'visible',
            addEventListener: (ev, fn) => { listeners[ev] = fn; },
            removeEventListener: (ev) => { delete listeners[ev]; }
        },
        fetch: (url, init) => {
            fetchCalls.push({ url, init });
            return Promise.resolve({ ok: true });
        },
        window: null
    };

    if (options.nativeFetchLater !== false) {
        sandbox.fetchLater = (url, init) => {
            fetchLaterCalls.push({ url, init });
            return { activated: false };
        };
    }

    sandbox.window = sandbox;
    sandbox.globalThis = sandbox;
    sandbox.location = {
        protocol: 'https:',
        hostname: options.hostname || 'orbitsecurity.ai',
        origin: options.origin || 'https://orbitsecurity.ai',
        pathname: '/index.html',
        search: options.search || ''
    };

    vm.runInNewContext(code, sandbox);
    return { sandbox, fetchLaterCalls, fetchCalls, listeners };
}

// 1. Batching via native fetchLater + AbortController cancellation on subsequent events
{
    const { sandbox, fetchLaterCalls } = createHarness();
    const t = sandbox.OrbitFunnelTelemetry;
    const ev1 = t.track('audit_run', { grade: 'A+', email: 'secret@leak.com', domain: 'secret.com' });
    assert.strictEqual(ev1.step, 'audit_run');
    assert.strictEqual(ev1.grade, 'A+');
    assert.strictEqual(ev1.email, undefined);
    assert.strictEqual(ev1.domain, undefined);

    const ev2 = t.track('pdf_export', { source: 'radar_pdf' });
    t.track('signup_view', { tier: 'Growth' });
    t.track('stripe_click', { tier: 'Growth', source: 'pricing_cta' });
    assert.strictEqual(ev2.step, 'pdf_export');
    assert.strictEqual(t.getEvents().length, 4);

    assert.strictEqual(fetchLaterCalls.length, 4);
    assert.strictEqual(fetchLaterCalls[0].init.signal.aborted, true);
    assert.strictEqual(fetchLaterCalls[3].init.signal.aborted, false);
    assert.strictEqual(fetchLaterCalls[3].url, 'https://orbitsecurity.ai/api/orbit/funnel');
    const finalPayload = JSON.parse(fetchLaterCalls[3].init.body);
    assert.strictEqual(finalPayload.events.length, 4);
}

// 2. Polyfill fallback when fetchLater is unavailable
{
    const { sandbox, fetchCalls, listeners } = createHarness({ nativeFetchLater: false });
    assert.strictEqual(typeof sandbox.fetchLater, 'function');
    sandbox.OrbitFunnelTelemetry.track('audit_run', { grade: 'B' });
    assert.strictEqual(typeof listeners.visibilitychange, 'function');
    listeners.visibilitychange();
    assert.strictEqual(fetchCalls.length, 1);
}

// 3. GPC & ?telemetry=off suppression + unknown step rejection
{
    const gpcHarness = createHarness({ gpc: true });
    assert.strictEqual(gpcHarness.sandbox.OrbitFunnelTelemetry.isOptedOut(), true);
    assert.strictEqual(gpcHarness.sandbox.OrbitFunnelTelemetry.track('audit_run', { grade: 'A' }), null);

    const optOutHarness = createHarness({ search: '?telemetry=off' });
    assert.strictEqual(optOutHarness.sandbox.OrbitFunnelTelemetry.track('stripe_click', { tier: 'Pro' }), null);

    const invalidHarness = createHarness();
    assert.strictEqual(invalidHarness.sandbox.OrbitFunnelTelemetry.track('evil_step', {}), null);
}

// 4. Official GitHub Pages mirror falls back to Cloudflare Pages funnel endpoint;
//    third-party github.io forks stay silent unless explicitly configured.
{
    const { sandbox, fetchLaterCalls } = createHarness({
        hostname: 'cmfh009.github.io',
        origin: 'https://cmfh009.github.io'
    });
    const res = sandbox.OrbitFunnelTelemetry.track('audit_run', { grade: 'A' });
    assert.strictEqual(res.step, 'audit_run');
    assert.strictEqual(fetchLaterCalls.length, 1);
    assert.strictEqual(
        fetchLaterCalls[0].url,
        'https://orbit-security.pages.dev/api/orbit/funnel'
    );
    assert.strictEqual(sandbox.OrbitFunnelTelemetry.getEvents().length, 1);
}

{
    const { sandbox, fetchLaterCalls } = createHarness({
        hostname: 'otheruser.github.io',
        origin: 'https://otheruser.github.io'
    });
    const res = sandbox.OrbitFunnelTelemetry.track('audit_run', { grade: 'A' });
    assert.strictEqual(res.step, 'audit_run');
    assert.strictEqual(fetchLaterCalls.length, 0);
    assert.strictEqual(sandbox.OrbitFunnelTelemetry.resolveFunnelEndpoint(), null);
    assert.strictEqual(sandbox.OrbitFunnelTelemetry.getEvents().length, 1);
}

{
    const { sandbox, fetchLaterCalls } = createHarness({
        hostname: 'cmfh009.github.io',
        origin: 'https://cmfh009.github.io'
    });
    sandbox.ORBIT_FUNNEL_ENDPOINT = 'https://custom.example.com/api/orbit/funnel';
    sandbox.OrbitFunnelTelemetry.track('stripe_click', { tier: 'Growth' });
    assert.strictEqual(fetchLaterCalls.length, 1);
    assert.strictEqual(
        fetchLaterCalls[0].url,
        'https://custom.example.com/api/orbit/funnel'
    );
}

console.log('ALL FUNNEL TELEMETRY JS TESTS PASSED');
