/**
 * Orbit Security // Cloudflare Edge Security Headers & Funnel Telemetry Worker
 * =============================================================================
 * Closes all 6 GitHub Pages HTTP security header warnings (HSTS, X-Frame-Options,
 * X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP) and serves
 * the privacy-safe /api/orbit/funnel conversion telemetry endpoint.
 */

const DEFAULT_ORIGIN_BASE = "https://cmfh009.github.io/Orbit-Security";
const ALLOWED_FUNNEL_STEPS = new Set([
  "audit_run",
  "pdf_export",
  "signup_view",
  "stripe_click",
]);

function resolveAllowedOrigins(env, requestUrl) {
  const allowed = new Set([
    "https://cmfh009.github.io",
    requestUrl.origin,
  ]);
  const extra = String(env.ALLOWED_ORIGINS || "");
  for (const item of extra.split(",")) {
    const trimmed = item.trim();
    if (trimmed) allowed.add(trimmed);
  }
  return allowed;
}

function buildSecurityHeaders(env, contentType) {
  // Start with a short max-age (e.g. "300") during initial DNS cutover, then ramp to 31536000.
  const hstsMaxAge = String(env.HSTS_MAX_AGE || "31536000").replace(/[^0-9]/g, "") || "31536000";
  const headers = {
    "Strict-Transport-Security": `max-age=${hstsMaxAge}; includeSubDomains; preload`,
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), geolocation=(), microphone=()",
    "Cross-Origin-Opener-Policy": "same-origin-allow-popups",
  };
  if (contentType && contentType.toLowerCase().includes("text/html")) {
    headers["Cross-Origin-Resource-Policy"] = "same-origin";
    headers["Content-Security-Policy-Report-Only"] =
      "object-src 'none'; base-uri 'none'; frame-ancestors 'none';";
  }
  return headers;
}

function sanitizeFunnelEvent(raw) {
  if (!raw || typeof raw !== "object") return null;
  const step = String(raw.step || "").trim();
  if (!ALLOWED_FUNNEL_STEPS.has(step)) return null;
  const page = String(raw.page || "/").split("?")[0].slice(0, 120);
  const tier = String(raw.tier || "").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 24) || null;
  const grade = String(raw.grade || "").replace(/[^a-zA-Z+]/g, "").slice(0, 4) || null;
  const source = String(raw.source || "").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 40) || null;
  const tsBucket = String(raw.ts_bucket || "").slice(0, 20) || new Date().toISOString().slice(0, 13);
  const sessionAnon = String(raw.session_anon || "").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 32) || "anon";
  return { step, page, tier, grade, source, ts_bucket: tsBucket, session_anon: sessionAnon };
}

async function handleFunnelTelemetry(request, env, ctx, url) {
  const origin = request.headers.get("Origin") || "";
  const allowedOrigins = resolveAllowedOrigins(env, url);
  const corsHeaders = {
    Vary: "Origin",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Cache-Control": "no-store",
  };
  if (origin && allowedOrigins.has(origin)) {
    corsHeaders["Access-Control-Allow-Origin"] = origin;
  }

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders });
  }
  if (request.method !== "POST") {
    return new Response(JSON.stringify({ ok: false, error: "Method not allowed" }), {
      status: 405,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return new Response(JSON.stringify({ ok: false, error: "Invalid JSON" }), {
      status: 400,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  }

  const rawList = Array.isArray(body?.events) ? body.events.slice(0, 50) : [body];
  const accepted = rawList.map(sanitizeFunnelEvent).filter(Boolean);

  if (env.ORBIT_FUNNEL_KV && accepted.length > 0) {
    ctx.waitUntil(
      (async () => {
        const day = new Date().toISOString().slice(0, 10);
        for (const ev of accepted) {
          const kvKey = `funnel:${day}:${ev.step}`;
          const prev = parseInt((await env.ORBIT_FUNNEL_KV.get(kvKey)) || "0", 10);
          await env.ORBIT_FUNNEL_KV.put(kvKey, String(prev + 1), { expirationTtl: 60 * 60 * 24 * 90 });
        }
      })()
    );
  }

  if (env.TELEMETRY_UPSTREAM_URL && accepted.length > 0) {
    ctx.waitUntil(
      fetch(env.TELEMETRY_UPSTREAM_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ events: accepted }),
      }).catch(() => {})
    );
  }

  return new Response(JSON.stringify({ ok: true, accepted: accepted.length }), {
    status: 202,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname === "/api/orbit/funnel") {
      return handleFunnelTelemetry(request, env, ctx, url);
    }

    const originBase = String(env.ORIGIN_BASE_URL || DEFAULT_ORIGIN_BASE).replace(/\/+$/, "");
    const targetUrl = `${originBase}${url.pathname}${url.search}`;
    const upstreamResp = await fetch(targetUrl, {
      method: request.method,
      headers: {
        Accept: request.headers.get("Accept") || "*/*",
        "User-Agent": request.headers.get("User-Agent") || "Orbit-Edge-Worker/1.0",
      },
      redirect: "follow",
    });

    const respHeaders = new Headers(upstreamResp.headers);
    const securityHeaders = buildSecurityHeaders(env, respHeaders.get("Content-Type") || "");
    for (const [k, v] of Object.entries(securityHeaders)) {
      respHeaders.set(k, v);
    }

    return new Response(upstreamResp.body, {
      status: upstreamResp.status,
      statusText: upstreamResp.statusText,
      headers: respHeaders,
    });
  },
};
