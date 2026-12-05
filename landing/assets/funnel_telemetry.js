/**
 * Orbit Security // Privacy-Safe Funnel Conversion Telemetry
 * Tracks non-PII conversion steps: audit_run -> pdf_export -> signup_view -> stripe_click
 * Uses fetchLater() with activateAfter batching and a minimal visibilitychange polyfill.
 */
(function (globalScope) {
    'use strict';

    const ALLOWED_STEPS = new Set([
        'audit_run',
        'pdf_export',
        'signup_view',
        'stripe_click'
    ]);
    const BATCH_WINDOW_MS = 5000;
    const MAX_QUEUE_SIZE = 50;
    const STORAGE_KEY = 'orbit_funnel_events_v1';
    const SESSION_KEY = 'orbit_funnel_session_anon';
    const OPTOUT_KEY = 'orbit_radar_telemetry_optout';
    const OFFICIAL_GITHUB_PAGES_HOST = 'cmfh009.github.io';
    const DEFAULT_PAGES_FUNNEL_ENDPOINT = 'https://orbit-security.pages.dev/api/orbit/funnel';

    if (typeof globalScope.fetchLater !== 'function' && typeof document !== 'undefined') {
        globalScope.fetchLater = function fetchLater(url, init) {
            const opts = init || {};
            let timeoutHandle;
            let activated = false;

            function sendNow() {
                if (!(opts.signal && opts.signal.aborted)) {
                    if (
                        (typeof Request !== 'undefined' && 'keepalive' in Request.prototype) ||
                        opts.method !== 'POST' ||
                        opts.headers
                    ) {
                        if (typeof fetch === 'function') {
                            fetch(url, Object.assign({}, opts, { keepalive: true })).catch(function () {});
                            activated = true;
                        }
                    } else if (typeof navigator !== 'undefined' && typeof navigator.sendBeacon === 'function') {
                        activated = navigator.sendBeacon(url, opts.body);
                    }
                }
                destroy();
            }

            function destroy() {
                document.removeEventListener('visibilitychange', sendNow);
                clearTimeout(timeoutHandle);
            }

            if (document.visibilityState === 'hidden') {
                queueMicrotask(sendNow);
            } else {
                document.addEventListener('visibilitychange', sendNow);
                if (typeof opts.activateAfter === 'number' && opts.activateAfter >= 0) {
                    timeoutHandle = setTimeout(sendNow, opts.activateAfter);
                }
            }

            if (opts.signal && typeof opts.signal.addEventListener === 'function') {
                opts.signal.addEventListener('abort', destroy);
            }

            return {
                get activated() {
                    return activated;
                }
            };
        };
    }

    const eventQueue = [];
    let fetchLaterResult = null;
    let fetchLaterController = null;

    function isOptedOut() {
        try {
            if (globalScope.ORBIT_DISABLE_TELEMETRY === true) return true;
            if (typeof navigator !== 'undefined' && navigator.globalPrivacyControl === true) {
                return true;
            }
            if (globalScope.location && globalScope.location.search) {
                const param = new URLSearchParams(globalScope.location.search).get('telemetry');
                if (param === 'off' || param === '0' || param === 'false') {
                    return true;
                }
            }
            if (typeof localStorage !== 'undefined' && localStorage.getItem) {
                if (localStorage.getItem(OPTOUT_KEY) === '1') return true;
            }
        } catch (_) {}
        return false;
    }

    function getSessionAnon() {
        try {
            if (typeof sessionStorage !== 'undefined' && sessionStorage.getItem) {
                let sid = sessionStorage.getItem(SESSION_KEY);
                if (!sid) {
                    const rand = Math.random().toString(36).slice(2, 10);
                    sid = 'fnl_' + rand + '_' + Date.now().toString(36);
                    sessionStorage.setItem(SESSION_KEY, sid);
                }
                return sid;
            }
        } catch (_) {}
        return 'fnl_ephemeral';
    }

    function resolveFunnelEndpoint() {
        if (globalScope.ORBIT_FUNNEL_ENDPOINT) {
            return String(globalScope.ORBIT_FUNNEL_ENDPOINT);
        }
        if (globalScope.location) {
            const proto = String(globalScope.location.protocol || '').toLowerCase();
            const host = String(globalScope.location.hostname || '').toLowerCase();
            if (proto === 'https:' || proto === 'http:') {
                if (host === OFFICIAL_GITHUB_PAGES_HOST) {
                    return DEFAULT_PAGES_FUNNEL_ENDPOINT;
                }
                if (host && host !== 'github.io' && !host.endsWith('.github.io')) {
                    return globalScope.location.origin + '/api/orbit/funnel';
                }
            }
        }
        return null;
    }

    function sanitizeProps(raw) {
        const props = raw && typeof raw === 'object' ? raw : {};
        const page = (globalScope.location && globalScope.location.pathname)
            ? String(globalScope.location.pathname).split('?')[0].slice(0, 120)
            : '/';
        const clean = {
            page: page,
            ts_bucket: new Date().toISOString().slice(0, 13),
            session_anon: getSessionAnon()
        };
        if (props.tier) {
            clean.tier = String(props.tier).replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 24);
        }
        if (props.grade) {
            clean.grade = String(props.grade).replace(/[^a-zA-Z+]/g, '').slice(0, 4);
        }
        if (props.source) {
            clean.source = String(props.source).replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 40);
        }
        return clean;
    }

    function persistLocalEvent(eventObj) {
        try {
            if (typeof sessionStorage === 'undefined' || !sessionStorage.getItem) return;
            let list = [];
            try {
                list = JSON.parse(sessionStorage.getItem(STORAGE_KEY) || '[]');
                if (!Array.isArray(list)) list = [];
            } catch (_) {
                list = [];
            }
            list.push(eventObj);
            if (list.length > MAX_QUEUE_SIZE) {
                list = list.slice(list.length - MAX_QUEUE_SIZE);
            }
            sessionStorage.setItem(STORAGE_KEY, JSON.stringify(list));
        } catch (_) {}
    }

    function getEvents() {
        try {
            if (typeof sessionStorage === 'undefined' || !sessionStorage.getItem) return [];
            const list = JSON.parse(sessionStorage.getItem(STORAGE_KEY) || '[]');
            return Array.isArray(list) ? list : [];
        } catch (_) {
            return [];
        }
    }

    function scheduleBatch() {
        const endpoint = resolveFunnelEndpoint();
        if (!endpoint || typeof globalScope.fetchLater !== 'function' || eventQueue.length === 0) {
            return false;
        }
        if (fetchLaterController) {
            fetchLaterController.abort();
        }
        fetchLaterController = typeof AbortController !== 'undefined' ? new AbortController() : null;
        try {
            const init = {
                method: 'POST',
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify({ events: eventQueue.slice(0, MAX_QUEUE_SIZE) }),
                activateAfter: BATCH_WINDOW_MS
            };
            if (fetchLaterController) {
                init.signal = fetchLaterController.signal;
            }
            fetchLaterResult = globalScope.fetchLater(endpoint, init);
            return true;
        } catch (_) {
            return false;
        }
    }

    function track(step, props) {
        const cleanStep = String(step || '').trim();
        if (!ALLOWED_STEPS.has(cleanStep) || isOptedOut()) {
            return null;
        }
        if ((fetchLaterResult && fetchLaterResult.activated) || eventQueue.length >= MAX_QUEUE_SIZE) {
            fetchLaterController = null;
            fetchLaterResult = null;
            eventQueue.length = 0;
        }
        const eventObj = Object.assign({ step: cleanStep }, sanitizeProps(props));
        eventQueue.push(eventObj);
        persistLocalEvent(eventObj);
        scheduleBatch();
        return eventObj;
    }

    function flush() {
        const endpoint = resolveFunnelEndpoint();
        if (!endpoint || eventQueue.length === 0 || isOptedOut()) return false;
        if (fetchLaterController) {
            fetchLaterController.abort();
            fetchLaterController = null;
        }
        const payload = JSON.stringify({ events: eventQueue.splice(0, MAX_QUEUE_SIZE) });
        if (typeof fetch === 'function') {
            fetch(endpoint, {
                method: 'POST',
                headers: { 'content-type': 'application/json' },
                body: payload,
                keepalive: true
            }).catch(function () {});
            return true;
        }
        return false;
    }

    globalScope.OrbitFunnelTelemetry = {
        ALLOWED_STEPS: Array.from(ALLOWED_STEPS),
        track: track,
        getEvents: getEvents,
        flush: flush,
        isOptedOut: isOptedOut,
        resolveFunnelEndpoint: resolveFunnelEndpoint
    };
})(typeof window !== 'undefined' ? window : globalThis);
