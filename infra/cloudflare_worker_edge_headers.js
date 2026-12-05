// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
// SPDX-FileCopyrightText: 2026 Carson (CmfH009)
/**
 * Orbit Security // Cloudflare Edge Security Headers, Funnel Telemetry & Stripe Webhook Worker
 * ============================================================================================
 * Shared zero-dollar edge module used both as a standalone Cloudflare Worker (*.workers.dev)
 * and by Cloudflare Pages Functions (functions/api/* on *.pages.dev).
 *
 * Capabilities:
 * 1. Enforces all 7 HTTP security headers audited by tools/orbit-recon.py & http_surface.py:
 *    - Strict-Transport-Security
 *    - Content-Security-Policy (enforcing, path-aware for /audit.html)
 *    - X-Frame-Options
 *    - X-Content-Type-Options
 *    - Referrer-Policy
 *    - Permissions-Policy
 *    - Cross-Origin-Opener-Policy
 * 2. Serves privacy-safe POST /api/orbit/funnel conversion telemetry (PII-stripped).
 * 3. Serves POST /api/orbit/onboarding pre-checkout agency metadata capture.
 * 4. Serves fail-closed POST /api/stripe/webhook with Web Crypto HMAC-SHA256 verification.
 * 5. Serves GET /api/health status probe.
 */

export const EDGE_VERSION = "1.4.0";
export const DEFAULT_ORIGIN_BASE = "https://cmfh009.github.io/Orbit-Security";
export const DEFAULT_STRIPE_TOLERANCE_SECONDS = 600;
export const LICENSE_TOKEN_PREFIX = "ORBIT1";
export const LICENSE_DOMAIN_SEPARATOR = "orbit-security-license-v1\n";
const MAX_FUNNEL_BODY_BYTES = 64 * 1024;
const MAX_WEBHOOK_BODY_BYTES = 512 * 1024;

const LICENSE_TIERS = Object.freeze({
  starter: { tier: "starter", max_domains: 15, monthly_usd: 29 },
  growth: { tier: "growth", max_domains: 40, monthly_usd: 59 },
  pro: { tier: "pro", max_domains: 100, monthly_usd: 99 },
  oem: { tier: "oem", max_domains: 10000, monthly_usd: 0 },
});

const DEFAULT_LICENSE_FEATURES = Object.freeze(["commercial_saas", "non_agpl", "white_label"]);

export const ALLOWED_FUNNEL_STEPS = new Set([
  "audit_run",
  "pdf_export",
  "signup_view",
  "stripe_click",
]);

export const BASE_CONTENT_SECURITY_POLICY =
  "default-src 'self'; " +
  "script-src 'self' https://static.cloudflareinsights.com; " +
  "style-src 'self' 'unsafe-inline'; " +
  "font-src 'self' data:; " +
  "img-src 'self' data: blob: https://cmfh009.github.io; " +
  "media-src 'self' blob:; " +
  "connect-src 'self' https://dns.google https://cloudflare-dns.com https://api.stripe.com " +
  "https://checkout.stripe.com https://buy.stripe.com https://raw.githubusercontent.com " +
  "https://api.github.com https://cloudflareinsights.com https://discord.com; " +
  "object-src 'none'; " +
  "base-uri 'self'; " +
  "frame-ancestors 'none'; " +
  "form-action 'self' https://checkout.stripe.com https://buy.stripe.com; " +
  "upgrade-insecure-requests";

export const AUDIT_CONTENT_SECURITY_POLICY =
  "default-src 'self'; " +
  "script-src 'self' https://js.puter.com https://static.cloudflareinsights.com; " +
  "style-src 'self' 'unsafe-inline'; " +
  "font-src 'self' data:; " +
  "img-src 'self' data: blob: https://cmfh009.github.io; " +
  "media-src 'self' blob:; " +
  "connect-src 'self' https://dns.google https://cloudflare-dns.com https://api.puter.com " +
  "https://*.puter.com https://cloudflareinsights.com; " +
  "object-src 'none'; " +
  "base-uri 'self'; " +
  "frame-ancestors 'none'; " +
  "form-action 'self'; " +
  "upgrade-insecure-requests";

const API_SECURITY_HEADERS = Object.freeze({
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=(), geolocation=(), microphone=()",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cache-Control": "no-store",
});

export function buildContentSecurityPolicy(pathname = "/") {
  const cleanPath = String(pathname || "/").split("?")[0].toLowerCase();
  if (cleanPath === "/audit" || cleanPath === "/audit.html" || cleanPath.endsWith("/audit.html")) {
    return AUDIT_CONTENT_SECURITY_POLICY;
  }
  return BASE_CONTENT_SECURITY_POLICY;
}

export function buildSecurityHeaders(env = {}, contentType = "", pathname = "/") {
  const hstsMaxAge =
    String((env && env.HSTS_MAX_AGE) || "31536000").replace(/[^0-9]/g, "") || "31536000";
  const headers = {
    "Strict-Transport-Security": `max-age=${hstsMaxAge}; includeSubDomains; preload`,
    "Content-Security-Policy": buildContentSecurityPolicy(pathname),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), geolocation=(), microphone=()",
    "Cross-Origin-Opener-Policy": "same-origin-allow-popups",
  };
  const ct = String(contentType || "").toLowerCase();
  if (ct.includes("text/html") || !ct) {
    headers["Cross-Origin-Resource-Policy"] = "same-origin";
  } else {
    headers["Cross-Origin-Resource-Policy"] = "cross-origin";
  }
  return headers;
}

export function resolveAllowedOrigins(env, requestUrl) {
  const allowed = new Set([
    "https://cmfh009.github.io",
    requestUrl.origin,
  ]);
  const extra = String((env && env.ALLOWED_ORIGINS) || "");
  for (const item of extra.split(",")) {
    const trimmed = item.trim();
    if (trimmed) allowed.add(trimmed);
  }
  return allowed;
}

export function isAllowedPublicHttpsUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return false;
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return false;
  }
  if (parsed.protocol !== "https:") return false;
  const host = parsed.hostname.toLowerCase();
  const bare = host.replace(/^\[|\]$/g, "").split("%")[0];
  if (
    !bare ||
    bare === "localhost" ||
    bare.endsWith(".local") ||
    bare.endsWith(".internal") ||
    bare.endsWith(".localhost") ||
    bare === "::1" ||
    bare === "::" ||
    /^fe[89ab][0-9a-f]:/.test(bare) ||
    /^f[cd][0-9a-f]{2}:/.test(bare) ||
    /^::ffff:/.test(bare) ||
    /^127\./.test(bare) ||
    /^10\./.test(bare) ||
    /^192\.168\./.test(bare) ||
    /^169\.254\./.test(bare) ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(bare) ||
    /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(bare) ||
    /^0\./.test(bare)
  ) {
    return false;
  }
  return true;
}

export function sanitizeFunnelEvent(raw) {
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

export function sanitizeOnboardingPayload(raw) {
  if (!raw || typeof raw !== "object") return null;
  const clientRef = String(raw.client_reference_id || "").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 64);
  const tier = String(raw.tier || "").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 24);
  if (!clientRef && !tier) return null;
  return {
    event: "AGENCY_ONBOARDING",
    client_reference_id: clientRef || "unknown",
    agency_id: String(raw.agency_id || "").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 64),
    agency_name: String(raw.agency_name || "").trim().slice(0, 80),
    tier: tier || "Growth",
    custom_domain: String(raw.custom_domain || "").trim().slice(0, 120),
    primary_color: /^#[0-9a-fA-F]{6}$/.test(String(raw.primary_color || "")) ? raw.primary_color : "#0B132B",
    accent_color: /^#[0-9a-fA-F]{6}$/.test(String(raw.accent_color || "")) ? raw.accent_color : "#10B981",
    saved_at: new Date().toISOString(),
  };
}

function buildCorsHeaders(request, env, url, methods = "POST, OPTIONS") {
  const origin = request.headers.get("Origin") || "";
  const allowedOrigins = resolveAllowedOrigins(env, url);
  const corsHeaders = {
    ...API_SECURITY_HEADERS,
    Vary: "Origin",
    "Access-Control-Allow-Methods": methods,
    "Access-Control-Allow-Headers": "Content-Type",
  };
  if (origin && allowedOrigins.has(origin)) {
    corsHeaders["Access-Control-Allow-Origin"] = origin;
  }
  return corsHeaders;
}

function jsonResponse(payload, status, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      ...API_SECURITY_HEADERS,
      "Content-Type": "application/json; charset=utf-8",
      ...extraHeaders,
    },
  });
}

function constantTimeEqualHex(a, b) {
  const left = String(a || "").toLowerCase();
  const right = String(b || "").toLowerCase();
  if (!left || left.length !== right.length) return false;
  let diff = 0;
  for (let i = 0; i < left.length; i += 1) {
    diff |= left.charCodeAt(i) ^ right.charCodeAt(i);
  }
  return diff === 0;
}

function bytesToHex(buffer) {
  const bytes = new Uint8Array(buffer);
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export async function verifyStripeSignature(
  rawBody,
  sigHeader,
  secret,
  options = {}
) {
  if (!secret || typeof secret !== "string" || !secret.trim()) {
    return { valid: false, reason: "secret_unconfigured" };
  }
  if (!sigHeader || typeof sigHeader !== "string") {
    return { valid: false, reason: "missing_signature" };
  }

  let timestamp = null;
  const v1Sigs = [];
  for (const part of sigHeader.split(",")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key === "t" && /^\d+$/.test(val)) {
      timestamp = Number.parseInt(val, 10);
    } else if (key === "v1" && /^[0-9a-fA-F]{64}$/.test(val)) {
      v1Sigs.push(val.toLowerCase());
    }
  }

  if (timestamp === null || v1Sigs.length === 0) {
    return { valid: false, reason: "malformed_signature" };
  }

  const rawTol = Number.parseInt(String(options.toleranceSeconds ?? DEFAULT_STRIPE_TOLERANCE_SECONDS), 10);
  const tolerance = Number.isFinite(rawTol) ? Math.min(Math.max(rawTol, 60), 3600) : DEFAULT_STRIPE_TOLERANCE_SECONDS;
  const nowSec = typeof options.nowSeconds === "number" ? options.nowSeconds : Math.floor(Date.now() / 1000);

  if (Math.abs(nowSec - timestamp) > tolerance) {
    return { valid: false, reason: "timestamp_out_of_tolerance" };
  }

  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret.trim()),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signedPayload = encoder.encode(`${timestamp}.${rawBody}`);
  const macBuffer = await crypto.subtle.sign("HMAC", key, signedPayload);
  const expectedHex = bytesToHex(macBuffer);

  const matched = v1Sigs.some((candidate) => constantTimeEqualHex(expectedHex, candidate));
  if (!matched) {
    return { valid: false, reason: "signature_mismatch" };
  }
  return { valid: true, reason: "ok", timestamp };
}

export async function handleHealth(request) {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
  }
  return jsonResponse(
    {
      ok: true,
      service: "orbit-security-edge",
      version: EDGE_VERSION,
      endpoints: [
        "/api/health",
        "/api/orbit/funnel",
        "/api/orbit/onboarding",
        "/api/stripe/webhook",
      ],
    },
    200
  );
}

export async function handleFunnelTelemetry(request, env = {}, ctx = null, url = null) {
  const reqUrl = url || new URL(request.url);
  const corsHeaders = buildCorsHeaders(request, env, reqUrl, "POST, OPTIONS");

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders });
  }
  if (request.method !== "POST") {
    return jsonResponse({ ok: false, error: "Method not allowed" }, 405, corsHeaders);
  }

  const declaredLen = Number.parseInt(request.headers.get("Content-Length") || "0", 10);
  if (Number.isFinite(declaredLen) && declaredLen > MAX_FUNNEL_BODY_BYTES) {
    return jsonResponse({ ok: false, error: "Payload too large" }, 413, corsHeaders);
  }
  const rawText = await request.text();
  if (new TextEncoder().encode(rawText).byteLength > MAX_FUNNEL_BODY_BYTES) {
    return jsonResponse({ ok: false, error: "Payload too large" }, 413, corsHeaders);
  }

  let body;
  try {
    body = JSON.parse(rawText);
  } catch {
    return jsonResponse({ ok: false, error: "Invalid JSON" }, 400, corsHeaders);
  }

  const rawList = Array.isArray(body && body.events) ? body.events.slice(0, 50) : [body];
  const accepted = rawList.map(sanitizeFunnelEvent).filter(Boolean);

  const schedule = (promise) => {
    if (ctx && typeof ctx.waitUntil === "function") {
      ctx.waitUntil(promise);
    }
  };

  if (env && env.ORBIT_FUNNEL_KV && accepted.length > 0) {
    schedule(
      (async () => {
        const day = new Date().toISOString().slice(0, 10);
        for (const ev of accepted) {
          const kvKey = `funnel:${day}:${ev.step}`;
          const prev = Number.parseInt((await env.ORBIT_FUNNEL_KV.get(kvKey)) || "0", 10);
          await env.ORBIT_FUNNEL_KV.put(kvKey, String(prev + 1), { expirationTtl: 60 * 60 * 24 * 90 });
        }
      })().catch((err) => console.error("orbit_funnel_kv_error", String(err)))
    );
  }

  if (env && isAllowedPublicHttpsUrl(env.TELEMETRY_UPSTREAM_URL) && accepted.length > 0) {
    schedule(
      fetch(env.TELEMETRY_UPSTREAM_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ events: accepted }),
      }).catch((err) => console.error("orbit_funnel_upstream_error", String(err)))
    );
  }

  return jsonResponse({ ok: true, accepted: accepted.length }, 202, corsHeaders);
}

export async function handleOnboarding(request, env = {}, ctx = null, url = null) {
  const reqUrl = url || new URL(request.url);
  const corsHeaders = buildCorsHeaders(request, env, reqUrl, "POST, OPTIONS");

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders });
  }
  if (request.method !== "POST") {
    return jsonResponse({ ok: false, error: "Method not allowed" }, 405, corsHeaders);
  }

  const declaredLen = Number.parseInt(request.headers.get("Content-Length") || "0", 10);
  if (Number.isFinite(declaredLen) && declaredLen > MAX_FUNNEL_BODY_BYTES) {
    return jsonResponse({ ok: false, error: "Payload too large" }, 413, corsHeaders);
  }
  const rawText = await request.text();
  if (new TextEncoder().encode(rawText).byteLength > MAX_FUNNEL_BODY_BYTES) {
    return jsonResponse({ ok: false, error: "Payload too large" }, 413, corsHeaders);
  }

  let body;
  try {
    body = JSON.parse(rawText);
  } catch {
    return jsonResponse({ ok: false, error: "Invalid JSON" }, 400, corsHeaders);
  }

  const record = sanitizeOnboardingPayload(body);
  if (!record) {
    return jsonResponse({ ok: false, error: "Missing onboarding reference" }, 422, corsHeaders);
  }

  const schedule = (promise) => {
    if (ctx && typeof ctx.waitUntil === "function") {
      ctx.waitUntil(promise);
    }
  };

  if (env && env.ORBIT_FUNNEL_KV) {
    schedule(
      env.ORBIT_FUNNEL_KV.put(
        `onboarding:${record.client_reference_id}`,
        JSON.stringify(record),
        { expirationTtl: 60 * 60 * 24 * 30 }
      ).catch((err) => console.error("orbit_onboarding_kv_error", String(err)))
    );
  }

  if (env && isAllowedPublicHttpsUrl(env.ONBOARDING_UPSTREAM_URL)) {
    schedule(
      fetch(env.ONBOARDING_UPSTREAM_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(record),
      }).catch((err) => console.error("orbit_onboarding_upstream_error", String(err)))
    );
  }

  return jsonResponse(
    { ok: true, client_reference_id: record.client_reference_id, status: "accepted" },
    202,
    corsHeaders
  );
}

export async function handleStripeWebhook(request, env = {}, ctx = null) {
  if (request.method !== "POST") {
    return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
  }

  const secret = String((env && env.STRIPE_WEBHOOK_SECRET) || "").trim();
  if (!secret) {
    // Fail closed: never accept unsigned Stripe webhooks on a public edge endpoint.
    return jsonResponse({ ok: false, error: "Webhook signing secret not configured" }, 503);
  }

  const declaredLen = Number.parseInt(request.headers.get("Content-Length") || "0", 10);
  if (Number.isFinite(declaredLen) && declaredLen > MAX_WEBHOOK_BODY_BYTES) {
    return jsonResponse({ ok: false, error: "Payload too large" }, 413);
  }
  const rawBody = await request.text();
  if (new TextEncoder().encode(rawBody).byteLength > MAX_WEBHOOK_BODY_BYTES) {
    return jsonResponse({ ok: false, error: "Payload too large" }, 413);
  }

  const sigHeader = request.headers.get("Stripe-Signature") || "";
  const toleranceSeconds = Number.parseInt(
    String((env && env.STRIPE_WEBHOOK_TOLERANCE) || DEFAULT_STRIPE_TOLERANCE_SECONDS),
    10
  );
  const verification = await verifyStripeSignature(rawBody, sigHeader, secret, {
    toleranceSeconds,
  });

  if (!verification.valid) {
    return jsonResponse({ ok: false, error: "Invalid Stripe signature" }, 400);
  }

  let event;
  try {
    event = JSON.parse(rawBody);
  } catch {
    return jsonResponse({ ok: false, error: "Invalid JSON payload" }, 400);
  }

  const eventId = typeof event?.id === "string" ? event.id.slice(0, 128) : "";
  const eventType = typeof event?.type === "string" ? event.type.slice(0, 128) : "";
  if (!eventId || !eventType) {
    return jsonResponse({ ok: false, error: "Malformed Stripe event" }, 422);
  }

  const schedule = (promise) => {
    if (ctx && typeof ctx.waitUntil === "function") {
      ctx.waitUntil(promise);
    }
  };

  let duplicate = false;
  if (env && env.ORBIT_STRIPE_KV) {
    const receiptKey = `stripe_event:${eventId}`;
    const existing = await env.ORBIT_STRIPE_KV.get(receiptKey);
    if (existing) {
      duplicate = true;
    } else {
      const receipt = {
        id: eventId,
        type: eventType,
        livemode: Boolean(event.livemode),
        received_at: new Date().toISOString(),
      };
      await env.ORBIT_STRIPE_KV.put(receiptKey, JSON.stringify(receipt), {
        expirationTtl: 60 * 60 * 24 * 30,
      });
    }
  }

  let licenseMinted = false;
  let licenseTier = null;
  let licenseKid = null;
  let licenseExp = null;
  const ed25519PrivateKey = String((env && env.ORBIT_LICENSE_ED25519_PRIVATE_KEY) || "").trim();
  const isPaidLicenseEvent =
    eventType === "checkout.session.completed" || eventType === "invoice.paid";

  if (!duplicate && isPaidLicenseEvent && ed25519PrivateKey) {
    try {
      const plan = resolveStripeTierToLicensePlan(event);
      const obj = (event && event.data && event.data.object) || {};
      const customerDetails = obj.customer_details || {};
      const metadata = obj.metadata || {};
      const holder =
        String(
          metadata.agency_name ||
            customerDetails.name ||
            obj.customer_name ||
            obj.client_reference_id ||
            "Orbit Commercial Licensee"
        )
          .trim()
          .slice(0, 160) || "Orbit Commercial Licensee";
      const email = String(
        customerDetails.email || obj.customer_email || metadata.email || ""
      )
        .trim()
        .slice(0, 160);
      const subId = String(obj.subscription || obj.id || eventId).trim().slice(0, 128);
      const kid = String((env && env.ORBIT_LICENSE_KID) || "k1").trim() || "k1";
      const nowSec = Math.floor(Date.now() / 1000);
      const expSec = nowSec + 35 * 86400;

      const mintedKey = await mintCommercialLicenseKey(
        {
          tier: plan.tier,
          holder,
          email,
          max_domains: plan.max_domains,
          sub_id: subId,
        },
        ed25519PrivateKey,
        { kid, nowSeconds: nowSec, validityDays: 35 }
      );

      licenseMinted = true;
      licenseTier = plan.tier;
      licenseKid = kid;
      licenseExp = expSec;

      if (env && env.ORBIT_STRIPE_KV) {
        const licenseRecord = {
          license_key: mintedKey,
          tier: plan.tier,
          max_domains: plan.max_domains,
          holder,
          email,
          kid,
          sub_id: subId,
          event_id: eventId,
          issued_at: nowSec,
          expires_at: expSec,
        };
        await env.ORBIT_STRIPE_KV.put(`license:${subId}`, JSON.stringify(licenseRecord), {
          expirationTtl: 60 * 60 * 24 * 40,
        });
      }
    } catch (err) {
      console.error("orbit_license_mint_error", eventId, String(err));
    }
  }

  let forwarded = false;
  let operatorAlerted = false;
  if (!duplicate && isPaidLicenseEvent && env && isAllowedPublicHttpsUrl(env.ORBIT_ALERT_WEBHOOK_URL)) {
    const alertPlan = resolveStripeTierToLicensePlan(event);
    const alertObj = (event && event.data && event.data.object) || {};
    const alertCust = alertObj.customer_details || {};
    const alertMeta = alertObj.metadata || {};
    const alertTier = licenseTier || alertPlan.tier;
    const alertSubId = String(alertObj.subscription || alertObj.id || eventId).trim().slice(0, 128);
    const maskedAgency = maskAgencyLabel(
      alertMeta.agency_name ||
        alertCust.name ||
        alertObj.customer_name ||
        alertObj.client_reference_id ||
        ""
    );
    const summaryLine = `Orbit Security paid event (${eventType}): tier=${alertTier} sub=${alertSubId} kid=${licenseKid || "none"} agency=${maskedAgency}`;
    const alertBody = {
      event: "orbit_paid_checkout",
      event_id: eventId,
      event_type: eventType,
      livemode: Boolean(event.livemode),
      tier: alertTier,
      sub_id: alertSubId,
      kid: licenseKid,
      license_minted: licenseMinted,
      agency_label: maskedAgency,
      text: summaryLine,
      content: summaryLine,
    };
    operatorAlerted = true;
    schedule(
      fetch(env.ORBIT_ALERT_WEBHOOK_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(alertBody),
      })
        .then((resp) => {
          if (!resp.ok) {
            console.error("orbit_operator_alert_status", eventId, resp.status);
          }
        })
        .catch((err) => console.error("orbit_operator_alert_error", eventId, String(err)))
    );
  }

  if (!duplicate && env && isAllowedPublicHttpsUrl(env.STRIPE_UPSTREAM_WEBHOOK_URL)) {
    forwarded = true;
    schedule(
      fetch(env.STRIPE_UPSTREAM_WEBHOOK_URL, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Stripe-Signature": sigHeader,
          "X-Orbit-Edge-Verified": "1",
        },
        body: rawBody,
      })
        .then((resp) => {
          if (!resp.ok) {
            console.error("orbit_stripe_upstream_status", eventId, resp.status);
          }
        })
        .catch((err) => console.error("orbit_stripe_upstream_error", eventId, String(err)))
    );
  }

  return jsonResponse(
    {
      ok: true,
      received: true,
      duplicate,
      forwarded,
      operator_alerted: operatorAlerted,
      event_id: eventId,
      event_type: eventType,
      license_minted: licenseMinted,
      license_tier: licenseTier,
      license_kid: licenseKid,
      license_exp: licenseExp,
    },
    200
  );
}

export function maskAgencyLabel(rawLabel) {
  const cleaned = String(rawLabel || "")
    .replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, "")
    .replace(/[^a-zA-Z0-9 _-]/g, " ")
    .trim();
  if (!cleaned) return "ag***";
  const tokens = cleaned.split(/\s+/).filter(Boolean).slice(0, 4);
  const masked = tokens
    .map((tok) => `${tok.slice(0, Math.min(2, tok.length))}***`)
    .join(" ");
  return masked.slice(0, 48) || "ag***";
}

function bytesToBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function decodeBase64OrPemToBytes(rawInput) {
  const cleaned = String(rawInput || "")
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, "")
    .replace(/-----END [A-Z0-9 ]+-----/g, "")
    .replace(/\s+/g, "")
    .replace(/-/g, "+")
    .replace(/_/g, "/");
  const pad = "=".repeat((4 - (cleaned.length % 4)) % 4);
  const bin = atob(cleaned + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function canonicalJsonStringify(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJsonStringify(item)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys
    .map((k) => `${JSON.stringify(k)}:${canonicalJsonStringify(value[k])}`)
    .join(",")}}`;
}

export function resolveStripeTierToLicensePlan(event) {
  const obj = (event && event.data && event.data.object) || {};
  const meta = obj.metadata || {};
  const rawTier = String(meta.tier || meta.plan || "").trim().toLowerCase();
  if (rawTier.includes("pro") || rawTier.includes("enterprise")) return LICENSE_TIERS.pro;
  if (rawTier.includes("growth") || rawTier.includes("scale") || rawTier.includes("remediation")) {
    return LICENSE_TIERS.growth;
  }
  if (rawTier.includes("starter") || rawTier.includes("monitoring")) return LICENSE_TIERS.starter;

  const cents = Number(obj.amount_total ?? obj.amount_paid ?? obj.amount_subtotal ?? 0);
  if (Number.isFinite(cents)) {
    if (cents >= 9900) return LICENSE_TIERS.pro;
    if (cents >= 5900) return LICENSE_TIERS.growth;
    if (cents >= 2900) return LICENSE_TIERS.starter;
  }
  return LICENSE_TIERS.starter;
}

export async function mintCommercialLicenseKey(
  payloadInput,
  privateKeyPkcs8B64OrPem,
  { kid = "k1", nowSeconds = Math.floor(Date.now() / 1000), validityDays = 35 } = {}
) {
  const tierKey = String((payloadInput && payloadInput.tier) || "starter").trim().toLowerCase();
  const tierSpec = LICENSE_TIERS[tierKey] || LICENSE_TIERS.starter;
  const holder = String((payloadInput && payloadInput.holder) || "").trim().slice(0, 160);
  if (!holder) {
    throw new Error("License holder is required");
  }
  const iat = Math.floor(Number(nowSeconds));
  const exp = iat + Math.max(1, Math.floor(Number(validityDays))) * 86400;
  const maxDomains = Number(payloadInput.max_domains || tierSpec.max_domains);
  const features = Array.isArray(payloadInput.features) && payloadInput.features.length
    ? Array.from(new Set(payloadInput.features.map((f) => String(f).trim()).filter(Boolean))).sort()
    : Array.from(DEFAULT_LICENSE_FEATURES);

  const canonicalPayload = {
    email: String(payloadInput.email || "").trim().slice(0, 160),
    exp,
    features,
    holder,
    iat,
    kid: String(kid || "k1").trim(),
    max_domains: maxDomains,
    sub_id: String(payloadInput.sub_id || "").trim().slice(0, 128),
    tier: tierSpec.tier,
    v: 1,
  };

  const encoder = new TextEncoder();
  const payloadBytes = encoder.encode(canonicalJsonStringify(canonicalPayload));
  const domainBytes = encoder.encode(LICENSE_DOMAIN_SEPARATOR);
  const signingInput = new Uint8Array(domainBytes.length + payloadBytes.length);
  signingInput.set(domainBytes, 0);
  signingInput.set(payloadBytes, domainBytes.length);

  const pkcs8Bytes = decodeBase64OrPemToBytes(privateKeyPkcs8B64OrPem);
  const signingKey = await crypto.subtle.importKey(
    "pkcs8",
    pkcs8Bytes,
    { name: "Ed25519" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign("Ed25519", signingKey, signingInput);
  const sigBytes = new Uint8Array(sigBuf);

  return `${LICENSE_TOKEN_PREFIX}.${bytesToBase64Url(payloadBytes)}.${bytesToBase64Url(sigBytes)}`;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname === "/api/health") {
      return handleHealth(request);
    }
    if (url.pathname === "/api/orbit/funnel") {
      return handleFunnelTelemetry(request, env, ctx, url);
    }
    if (url.pathname === "/api/orbit/onboarding") {
      return handleOnboarding(request, env, ctx, url);
    }
    if (url.pathname === "/api/stripe/webhook") {
      return handleStripeWebhook(request, env, ctx);
    }

    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
    }
    let decodedPath = url.pathname;
    try {
      for (let i = 0; i < 2; i += 1) {
        const next = decodeURIComponent(decodedPath);
        if (next === decodedPath) break;
        decodedPath = next;
      }
    } catch {
      return jsonResponse({ ok: false, error: "Invalid path" }, 400);
    }
    if (url.pathname.includes("..") || decodedPath.includes("..") || decodedPath.includes("\\")) {
      return jsonResponse({ ok: false, error: "Invalid path" }, 400);
    }

    const originBase = String((env && env.ORIGIN_BASE_URL) || DEFAULT_ORIGIN_BASE).replace(/\/+$/, "");
    const targetUrl = `${originBase}${url.pathname}${url.search}`;
    const upstreamResp = await fetch(targetUrl, {
      method: request.method,
      headers: {
        Accept: request.headers.get("Accept") || "*/*",
        "User-Agent": request.headers.get("User-Agent") || `Orbit-Edge-Worker/${EDGE_VERSION}`,
      },
      redirect: "follow",
    });

    const respHeaders = new Headers(upstreamResp.headers);
    const securityHeaders = buildSecurityHeaders(
      env,
      respHeaders.get("Content-Type") || "",
      url.pathname
    );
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
