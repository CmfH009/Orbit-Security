import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import {
  resolveSafeRepoFile,
  evaluateOrbitSecOutput,
  parsePytestOutput,
} from './devStatusMetrics.mjs';
import {
  ROOT_DIR,
  ROADMAP_PATH,
  resolvePythonExe,
  collectDevStatus,
  renderLiveDashboardHtml,
  readCachedGateRuns,
  runCorePytestAsync,
} from './devStatusCollector.mjs';

const PORT = Number(process.env.PORT) || 5185;
const HOST = process.env.HOST || '127.0.0.1';

const clients = new Set();
const watchers = [];
let testRunInProgress = false;
let activeGate = null;
let activeGateStartedAt = null;
let gateRuns = readCachedGateRuns();
let debounceTimer = null;
const gateLogs = new Map();

function appendGateLog(gateId, chunk) {
  if (!gateId || !chunk) return;
  const prev = gateLogs.get(gateId) || '';
  const next = prev + String(chunk);
  gateLogs.set(gateId, next.length > 50_000 ? next.slice(-50_000) : next);
}

function buildLiveSnapshot(opts = {}) {
  return collectDevStatus({
    skipTests: true,
    ...opts,
    extra: {
      liveServer: true,
      serverPort: PORT,
      testRunInProgress,
      activeGate,
      activeGateStartedAt,
      gateRuns,
      ...(opts.extra || {}),
    },
  });
}

function broadcastSnapshot(snapshot = buildLiveSnapshot()) {
  if (clients.size === 0) return;
  const frame = `event: status\ndata: ${JSON.stringify(snapshot)}\n\n`;
  for (const res of clients) {
    try {
      res.write(frame);
    } catch {
      clients.delete(res);
    }
  }
}

function broadcastLog(channel, text) {
  if (clients.size === 0 || !text) return;
  const frame = `event: log\ndata: ${JSON.stringify({ channel, text, ts: Date.now() })}\n\n`;
  for (const res of clients) {
    try {
      res.write(frame);
    } catch {
      clients.delete(res);
    }
  }
}

function scheduleBroadcast() {
  if (debounceTimer) clearTimeout(debounceTimer);
  debounceTimer = setTimeout(() => {
    debounceTimer = null;
    try {
      broadcastSnapshot(buildLiveSnapshot());
    } catch {
      // ignore transient editor save race
    }
  }, 350);
}

function readJsonBody(req, maxBytes = 65536) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk.toString();
      if (raw.length > maxBytes) {
        reject(new Error('Request body too large'));
        req.destroy();
      }
    });
    req.on('end', () => {
      if (!raw.trim()) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('Invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function getGateSpecs() {
  const py = resolvePythonExe();
  return Object.freeze({
    landing: { label: 'Landing Check', cmd: 'npm', args: ['run', 'check:landing'] },
    'pytest-core': {
      label: 'Core Pytest',
      cmd: py,
      args: [
        '-m', 'pytest', '-o', 'addopts=', '--tb=short',
        'tests/test_pypi_packaging.py',
        'tests/test_verify_stripe_live.py',
        'tests/test_orbit_readiness_audit.py',
        'tests/test_opencode_remediation.py',
        'tests/test_audit_scoring.py',
        'tests/test_phase1_security_hardening.py',
        'tests/test_phase3_licensing_and_provenance.py',
        'tests/test_spdx_and_licensing_metadata.py',
        'tests/test_edge_fulfillment.py',
        'tests/test_tls_monitor.py',
        'tests/test_baseline_diff.py',
        'tests/test_cms_kev.py',
      ],
    },
    'pytest-full': { label: 'Full Pytest', cmd: py, args: ['-m', 'pytest', '-o', 'addopts=', '--tb=short', '-m', 'not live'] },
    spdx: { label: 'SPDX License', cmd: py, args: ['-m', 'pytest', '-o', 'addopts=', '-q', 'tests/test_spdx_and_licensing_metadata.py'] },
    ratchet: { label: 'Arch Ratchet', cmd: 'node', args: ['scripts/check_architecture_ratchet.mjs'] },
    'edge-worker': { label: 'Edge Worker', cmd: 'node', args: ['--test', 'tests/test_cloudflare_edge_worker.mjs'] },
    'v14-security': {
      label: 'v1.4 Hardening',
      cmd: py,
      args: [
        '-m', 'pytest', '-o', 'addopts=', '-q',
        'tests/test_phase1_security_hardening.py',
        'tests/test_phase3_licensing_and_provenance.py',
        'tests/test_edge_fulfillment.py',
      ],
    },
    'edge-telemetry': { label: 'Edge KV Telemetry', cmd: py, args: ['-m', 'orbit_security.cli', 'edge-ops', '--telemetry', '--json'] },
    readiness: { label: 'Readiness Audit', cmd: py, args: ['scripts/orbit_readiness_audit.py', '--verify-cutover'] },
    release: { label: 'Release Gate', cmd: py, args: ['scripts/verify_release.py'] },
    mainwp: { label: 'MainWP Check', cmd: py, args: ['scripts/package_mainwp_connector.py', '--check'] },
    'ast-gate': {
      label: 'AST/KEV Gate',
      cmd: py,
      args: [
        'scripts/github_action_entrypoint.py',
        '--target-path', 'src/orbit_security',
        '--scan-types', 'ast,secrets,cisa-kev',
        '--sarif-output', 'reports/orbit-security.sarif',
      ],
    },
    ruff: { label: 'Ruff Syntax', cmd: 'ruff', args: ['check', '--select', 'E9,F63,F7,F82', 'src/orbit_security'] },
    'stripe-live': { label: 'Stripe Live', cmd: py, args: ['scripts/verify_stripe_live.py', '--verify-all'] },
    sec: { label: 'Orbit Sec', cmd: 'orbit-sec', args: ['--scan-repo'] },
  });
}

function runAllowlistedGateAsync(gateId) {
  const specs = getGateSpecs();
  const spec = specs[gateId];
  if (!spec) return Promise.reject(new Error(`Unknown gate: ${gateId}`));
  gateLogs.set(gateId, `[${spec.label}] Starting...\n`);
  return new Promise((resolve) => {
    const isDirectExe = path.isAbsolute(spec.cmd) || spec.cmd === process.execPath;
    const useShell = process.platform === 'win32' && !isDirectExe;
    const child = spawn(spec.cmd, spec.args, { cwd: ROOT_DIR, shell: useShell });
    let combined = '';
    const pushChunk = (d) => {
      const txt = d.toString();
      combined += txt;
      if (combined.length > 80_000) combined = combined.slice(-80_000);
      appendGateLog(gateId, txt);
      broadcastLog(gateId, txt);
    };
    child.stdout?.on('data', pushChunk);
    child.stderr?.on('data', pushChunk);
    child.on('close', (code) => {
      const doneLine = `\n[${spec.label}] exited with code ${code}\n`;
      appendGateLog(gateId, doneLine);
      broadcastLog(gateId, doneLine);
      resolve({ ok: code === 0, code: Number(code) || 0, output: combined });
    });
    child.on('error', (err) => {
      const errLine = `\n[${spec.label}] error: ${err.message}\n`;
      appendGateLog(gateId, errLine);
      broadcastLog(gateId, errLine);
      resolve({ ok: false, code: 1, error: err.message, output: combined });
    });
  });
}

function toggleRoadmapTask(sliceId, taskId) {
  if (!fs.existsSync(ROADMAP_PATH)) return { ok: false, message: 'roadmap.json not found' };
  const roadmap = JSON.parse(fs.readFileSync(ROADMAP_PATH, 'utf8'));
  const containers = [
    ...(Array.isArray(roadmap.blocks)
      ? roadmap.blocks.flatMap((b) => (b.stacks || []).flatMap((s) => s.phases || [s]))
      : []),
    ...(Array.isArray(roadmap.stacks) ? roadmap.stacks.flatMap((s) => s.phases || [s]) : []),
  ];
  for (const c of containers) {
    for (const sl of c.slices || []) {
      if (sliceId && sl.id !== sliceId) continue;
      for (const t of sl.tasks || []) {
        if (t.id === taskId) {
          t.status = t.status === 'done' ? 'pending' : 'done';
          fs.writeFileSync(ROADMAP_PATH, JSON.stringify(roadmap, null, 2) + '\n', 'utf8');
          return { ok: true, task: t };
        }
      }
    }
  }
  return { ok: false, message: 'Task not found' };
}

async function probeEndpoint(url, timeoutMs = 1200) {
  const start = Date.now();
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: ctrl.signal });
    const latencyMs = Date.now() - start;
    if (!res.ok) return { online: false, status: res.status, latencyMs };
    const data = await res.json().catch(() => null);
    return { online: true, status: res.status, latencyMs, data };
  } catch (err) {
    return { online: false, latencyMs: Date.now() - start, error: err?.message || 'offline' };
  } finally {
    clearTimeout(timer);
  }
}

function cleanBinaryVersion(rawLine = '') {
  const first = String(rawLine || '').split(/\r?\n/)[0].trim();
  const verMatch = /v?\d+\.\d+(?:\.\d+)?/.exec(first);
  if (verMatch) return verMatch[0];
  return first.slice(0, 32);
}

function probeBinary(cmd, args = ['--version']) {
  try {
    const out = execFileSync(cmd, args, {
      cwd: ROOT_DIR,
      encoding: 'utf8',
      timeout: 3000,
      shell: process.platform === 'win32' && !path.isAbsolute(cmd),
    }).trim();
    return { available: true, version: cleanBinaryVersion(out) };
  } catch {
    return { available: false, version: null };
  }
}

function setupWatchers() {
  const targets = [
    ROADMAP_PATH,
    path.join(ROOT_DIR, 'pyproject.toml'),
    path.join(ROOT_DIR, 'package.json'),
    path.join(ROOT_DIR, 'ROADMAP.md'),
    path.join(ROOT_DIR, 'wrangler.toml'),
    path.join(ROOT_DIR, 'src', 'orbit_security'),
    path.join(ROOT_DIR, 'ops'),
    path.join(ROOT_DIR, 'scripts'),
    path.join(ROOT_DIR, 'tests'),
    path.join(ROOT_DIR, 'landing'),
    path.join(ROOT_DIR, 'docs'),
    path.join(ROOT_DIR, 'functions'),
    path.join(ROOT_DIR, 'infra'),
    path.join(ROOT_DIR, 'marketing'),
    path.join(ROOT_DIR, 'tools'),
    path.join(ROOT_DIR, 'integrations'),
    path.join(ROOT_DIR, '.git', 'HEAD'),
  ];

  for (const target of targets) {
    if (!fs.existsSync(target)) continue;
    try {
      const stat = fs.statSync(target);
      const opts = stat.isDirectory() ? { recursive: true } : {};
      const w = fs.watch(target, opts, (_eventType, filename) => {
        const name = String(filename || '').toLowerCase();
        if (
          name.includes('dev-status') ||
          name.includes('__pycache__') ||
          name.endsWith('.pyc') ||
          name.endsWith('.tmp')
        ) {
          return;
        }
        scheduleBroadcast();
      });
      w.on('error', () => {});
      watchers.push(w);
    } catch {
      // ignore unsupported recursive watch
    }
  }
}

function isLoopbackHostHeader(rawHost) {
  const host = String(rawHost || '').trim().toLowerCase().split(':')[0];
  return host === '127.0.0.1' || host === 'localhost' || host === '[::1]' || host === '::1';
}

function isAllowedLocalOrigin(rawOrigin) {
  if (!rawOrigin) return true;
  try {
    const parsed = new URL(rawOrigin);
    return ['http:', 'https:'].includes(parsed.protocol) && isLoopbackHostHeader(parsed.hostname);
  } catch {
    return false;
  }
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || '/', `http://${HOST}:${PORT}`);
  const pathname = url.pathname;

  if (req.method === 'POST') {
    if (!isLoopbackHostHeader(req.headers.host) || !isAllowedLocalOrigin(req.headers.origin)) {
      sendJson(res, 403, { ok: false, message: 'Forbidden: cross-origin or non-loopback POST blocked' });
      return;
    }
  }

  if (req.method === 'GET' && (pathname === '/' || pathname === '/dev-status.html')) {
    try {
      const snap = buildLiveSnapshot();
      const html = renderLiveDashboardHtml(snap);
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      res.end(html);
    } catch (err) {
      res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end(`Failed to render dashboard: ${err.message}`);
    }
    return;
  }

  if (req.method === 'GET' && (pathname === '/api/status' || pathname === '/dev-status.json')) {
    try {
      sendJson(res, 200, buildLiveSnapshot());
    } catch (err) {
      sendJson(res, 500, { ok: false, message: err.message });
    }
    return;
  }

  if (req.method === 'GET' && pathname === '/api/events') {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
    });
    res.write('retry: 2000\n');
    try {
      res.write(`event: status\ndata: ${JSON.stringify(buildLiveSnapshot())}\n\n`);
    } catch {
      // client receives next update
    }
    clients.add(res);
    req.on('close', () => clients.delete(res));
    return;
  }

  if (req.method === 'POST' && pathname === '/api/run-tests') {
    if (testRunInProgress || activeGate) {
      sendJson(res, 409, { ok: false, message: 'A verification run is already in progress' });
      return;
    }
    testRunInProgress = true;
    broadcastSnapshot(buildLiveSnapshot());
    try {
      const testResults = await runCorePytestAsync();
      testRunInProgress = false;
      const fresh = buildLiveSnapshot({ precomputedTests: testResults, writeArtifacts: true });
      broadcastSnapshot(fresh);
      sendJson(res, 200, fresh);
    } catch (err) {
      testRunInProgress = false;
      broadcastSnapshot(buildLiveSnapshot());
      sendJson(res, 500, { ok: false, message: err.message });
    }
    return;
  }

  if (req.method === 'POST' && pathname === '/api/run-gate') {
    if (activeGate || testRunInProgress) {
      sendJson(res, 409, { ok: false, message: `Gate already running: ${activeGate || 'tests'}` });
      return;
    }
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch (err) {
      sendJson(res, 400, { ok: false, message: err.message });
      return;
    }
    const gateId = String(body?.gate || '').trim();
    const specs = getGateSpecs();
    if (!specs[gateId]) {
      sendJson(res, 400, { ok: false, message: `Unknown gate: ${gateId}` });
      return;
    }

    activeGate = gateId;
    activeGateStartedAt = new Date().toISOString();
    broadcastSnapshot(buildLiveSnapshot());
    const startMs = Date.now();
    try {
      const result = await runAllowlistedGateAsync(gateId);
      const durationMs = Date.now() - startMs;
      let status = result.ok ? 'ok' : 'fail';
      let detail = result.ok ? 'PASS' : `EXIT ${result.code}`;
      let ok = result.ok;
      let parsedTests;

      if (gateId === 'sec') {
        const evalSec = evaluateOrbitSecOutput(result.output, result.code, 'orbit-security');
        ok = evalSec.ok;
        status = evalSec.status;
        detail = evalSec.detail;
      } else if (gateId === 'pytest-core' || gateId === 'pytest-full') {
        const parsed = parsePytestOutput(result.output);
        if (parsed) {
          parsedTests = { ...parsed, scope: gateId === 'pytest-full' ? 'full' : 'core' };
          detail = `${parsed.passedTests}/${parsed.totalTests} passed`;
        }
      } else if (gateId === 'edge-telemetry') {
        try {
          const parsed = JSON.parse(result.output);
          const f = parsed.funnel_totals || {};
          detail = `audits=${f.audit_run ?? 0} · signups=${f.signup_view ?? 0} · clicks=${f.stripe_click ?? 0} · licenses=${parsed.license_count ?? 0}`;
        } catch {
          // keep default detail
        }
      } else if (gateId === 'stripe-live') {
        try {
          const parsed = JSON.parse(result.output);
          if (parsed.all_ok) {
            detail = 'ALL OK';
          } else if (parsed.core_checkout_and_fulfillment_ok) {
            status = 'warn';
            detail = 'CORE OK (Webhook DNS)';
          }
        } catch {
          // keep default detail
        }
      }

      gateRuns = {
        ...gateRuns,
        [gateId]: {
          ok,
          status,
          detail,
          code: result.code,
          durationMs,
          ranAt: new Date().toISOString(),
          hasLog: true,
        },
      };
      activeGate = null;
      activeGateStartedAt = null;
      const fresh = buildLiveSnapshot({
        precomputedTests: parsedTests,
        writeArtifacts: true,
      });
      broadcastSnapshot(fresh);
      sendJson(res, 200, { ok: true, gate: gateId, result: gateRuns[gateId], snapshot: fresh });
    } catch (err) {
      activeGate = null;
      activeGateStartedAt = null;
      broadcastSnapshot(buildLiveSnapshot());
      sendJson(res, 500, { ok: false, message: err.message });
    }
    return;
  }

  if (req.method === 'GET' && pathname === '/api/gate-log') {
    const gate = String(url.searchParams.get('gate') || '').trim();
    sendJson(res, 200, {
      ok: true,
      gate,
      log: gateLogs.get(gate) || '',
      meta: gateRuns[gate] || null,
    });
    return;
  }

  if (req.method === 'POST' && pathname === '/api/toggle-task') {
    try {
      const body = await readJsonBody(req);
      const resToggle = toggleRoadmapTask(
        body?.sliceId ? String(body.sliceId) : '',
        String(body?.taskId || '')
      );
      if (!resToggle.ok) {
        sendJson(res, 404, resToggle);
        return;
      }
      const fresh = buildLiveSnapshot({ writeArtifacts: true });
      broadcastSnapshot(fresh);
      sendJson(res, 200, { ok: true, task: resToggle.task, snapshot: fresh });
    } catch (err) {
      sendJson(res, 400, { ok: false, message: err.message });
    }
    return;
  }

  if (req.method === 'GET' && pathname === '/api/diff') {
    const file = url.searchParams.get('file') || '';
    const requestedMode = String(url.searchParams.get('mode') || 'working').toLowerCase();
    if (file) {
      const check = resolveSafeRepoFile(ROOT_DIR, file);
      if (!check.ok) {
        sendJson(res, 403, { ok: false, message: check.reason });
        return;
      }
    }
    try {
      const runDiff = (gitArgs) =>
        execFileSync('git', file ? [...gitArgs, '--', file] : gitArgs, {
          cwd: ROOT_DIR,
          encoding: 'utf8',
          maxBuffer: 2 * 1024 * 1024,
        });

      let mode = requestedMode;
      let diff = '';
      if (requestedMode === 'file' && file) {
        const check = resolveSafeRepoFile(ROOT_DIR, file);
        if (!fs.existsSync(check.absPath) || !fs.statSync(check.absPath).isFile()) {
          sendJson(res, 404, { ok: false, message: 'File not found' });
          return;
        }
        const buf = fs.readFileSync(check.absPath);
        if (buf.includes(0)) {
          sendJson(res, 415, { ok: false, message: 'Binary file preview not supported' });
          return;
        }
        diff = buf.toString('utf8');
        mode = 'file';
      } else if (requestedMode === 'staged') {
        diff = runDiff(['diff', '--cached']);
      } else if (requestedMode === 'last') {
        diff = runDiff(['show', '--format=oneline', '--patch', 'HEAD']);
      } else {
        diff = runDiff(['diff']);
        if (!diff.trim()) {
          const staged = runDiff(['diff', '--cached']);
          if (staged.trim()) {
            diff = staged;
            mode = 'staged';
          } else {
            diff = runDiff(['show', '--format=oneline', '--patch', 'HEAD']);
            mode = 'last';
          }
        }
      }
      if (diff.length > 120_000) diff = `${diff.slice(0, 120_000)}\n... [truncated]`;
      sendJson(res, 200, { ok: true, file: file || null, mode, diff });
    } catch (err) {
      sendJson(res, 500, { ok: false, message: err.message });
    }
    return;
  }

  if (req.method === 'GET' && pathname === '/api/file') {
    const relPath = url.searchParams.get('path') || '';
    const check = resolveSafeRepoFile(ROOT_DIR, relPath);
    if (!check.ok) {
      sendJson(res, 403, { ok: false, message: check.reason });
      return;
    }
    try {
      if (!fs.existsSync(check.absPath) || !fs.statSync(check.absPath).isFile()) {
        sendJson(res, 404, { ok: false, message: 'File not found' });
        return;
      }
      const buf = fs.readFileSync(check.absPath);
      if (buf.includes(0)) {
        sendJson(res, 415, { ok: false, message: 'Binary file not supported' });
        return;
      }
      let content = buf.toString('utf8');
      if (content.length > 120_000) content = `${content.slice(0, 120_000)}\n... [truncated]`;
      sendJson(res, 200, { ok: true, path: check.relPath, content });
    } catch (err) {
      sendJson(res, 500, { ok: false, message: err.message });
    }
    return;
  }

  if (req.method === 'GET' && pathname === '/api/tooling-health') {
    const ollama = await probeEndpoint('http://127.0.0.1:11434/api/tags');
    const ollamaModels = Array.isArray(ollama.data?.models)
      ? ollama.data.models.map((m) => m.name)
      : [];
    const pyExe = resolvePythonExe();
    sendJson(res, 200, {
      ok: true,
      ollama: {
        online: ollama.online,
        latencyMs: ollama.latencyMs,
        modelCount: ollamaModels.length,
        models: ollamaModels.slice(0, 8),
      },
      python: probeBinary(pyExe),
      node: { available: true, version: process.version },
      uv: probeBinary('uv'),
      ruff: probeBinary('ruff'),
      gh: probeBinary('gh'),
    });
    return;
  }

  sendJson(res, 404, { ok: false, message: 'Not found' });
});

setupWatchers();

const keepAliveTimer = setInterval(() => {
  for (const res of clients) {
    try {
      res.write(': keepalive\n\n');
    } catch {
      clients.delete(res);
    }
  }
}, 25000);

server.listen(PORT, HOST, () => {
  console.log(`[orbit-status-server] Live SSE dashboard running at http://${HOST}:${PORT}/`);
});

function shutdown() {
  clearInterval(keepAliveTimer);
  for (const w of watchers) {
    try {
      w.close();
    } catch {
      // ignore
    }
  }
  for (const res of clients) {
    try {
      res.end();
    } catch {
      // ignore
    }
  }
  server.close(() => process.exit(0));
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
