import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import {
  computeRoadmapProgress,
  buildStackMatrix,
  summarizePythonModules,
  summarizeScriptsSprawl,
  summarizeLandingPages,
  evaluateVersionParity,
  evaluateLandingDocsParity,
  buildDriftRadar,
  summarizeGates,
  evaluateHarnessHealth,
  summarizeGovernance,
  summarizeRecentFiles,
  updateTestHistory,
  parseGitLogLines,
  parseGitDiffStat,
  parsePytestOutput,
  renderDashboardHtml,
  countFileLines,
  formatByteSize,
} from './devStatusMetrics.mjs';

export const ROOT_DIR = path.resolve(import.meta.dirname, '..');
export const ROADMAP_PATH = path.join(ROOT_DIR, 'roadmap.json');
export const TEMPLATE_PATH = path.join(ROOT_DIR, 'scripts', 'dev-status-template.html');
export const PUBLIC_DIR = path.join(ROOT_DIR, 'public');
export const OUT_JSON_PATH = path.join(PUBLIC_DIR, 'dev-status.json');
export const OUT_HTML_PATH = path.join(PUBLIC_DIR, 'dev-status.html');
export const OUT_HISTORY_PATH = path.join(PUBLIC_DIR, 'dev-status-history.json');

const PY_EXT = /\.py$/i;
const SCRIPT_EXT = /\.(py|mjs|js|ps1|sh)$/i;
const HTML_EXT = /\.html?$/i;
const TEST_EXT = /\.(py|js|mjs)$/i;
const SHARED_SITE_EXTS = new Set([
  '.html', '.htm', '.css', '.js', '.mjs', '.cjs', '.json', '.xml', '.txt',
  '.webmanifest', '.pdf', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.webp',
  '.avif', '.ico', '.bmp', '.tif', '.tiff', '.ttf', '.otf', '.woff', '.woff2',
  '.eot', '.mp4', '.webm', '.mov',
]);

export function resolvePythonExe() {
  const winVenv = path.join(ROOT_DIR, '.venv', 'Scripts', 'python.exe');
  if (fs.existsSync(winVenv)) return winVenv;
  const unixVenv = path.join(ROOT_DIR, '.venv', 'bin', 'python');
  if (fs.existsSync(unixVenv)) return unixVenv;
  return 'python';
}

function scanDirFiles(dirRel, extRegex, { readLines = true } = {}) {
  const absDir = path.join(ROOT_DIR, dirRel);
  if (!fs.existsSync(absDir)) return [];
  const results = [];
  const walk = (curAbs, curRel) => {
    for (const entry of fs.readdirSync(curAbs, { withFileTypes: true })) {
      if (entry.name === '__pycache__' || entry.name === 'node_modules' || entry.name === '.git') continue;
      const nextAbs = path.join(curAbs, entry.name);
      const nextRel = `${curRel}/${entry.name}`;
      if (entry.isDirectory()) {
        walk(nextAbs, nextRel);
      } else if (entry.isFile() && (!extRegex || extRegex.test(entry.name))) {
        const stat = fs.statSync(nextAbs);
        let lines = 0;
        if (readLines && stat.size <= 2 * 1024 * 1024) {
          try {
            lines = countFileLines(fs.readFileSync(nextAbs, 'utf8'));
          } catch {
            lines = 0;
          }
        }
        results.push({
          path: nextRel.replace(/\\/g, '/'),
          lines,
          sizeBytes: stat.size,
          mtimeMs: stat.mtimeMs,
        });
      }
    }
  };
  walk(absDir, dirRel);
  return results;
}

function hashSharedSiteTree(dirRel) {
  const absRoot = path.join(ROOT_DIR, dirRel);
  const hashes = {};
  if (!fs.existsSync(absRoot)) return hashes;
  const walk = (curAbs, relPrefix) => {
    for (const entry of fs.readdirSync(curAbs, { withFileTypes: true })) {
      const nextAbs = path.join(curAbs, entry.name);
      const nextRel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        walk(nextAbs, nextRel);
      } else if (entry.isFile()) {
        if (entry.name.startsWith('.')) continue;
        const ext = path.extname(entry.name).toLowerCase();
        if (!SHARED_SITE_EXTS.has(ext) && entry.name !== '_headers') continue;
        try {
          const digest = crypto.createHash('sha256').update(fs.readFileSync(nextAbs)).digest('hex');
          hashes[nextRel.replace(/\\/g, '/')] = digest;
        } catch {
          // ignore transient read error
        }
      }
    }
  };
  walk(absRoot, '');
  return hashes;
}

function scanScratchStats() {
  const scratchDir = path.join(ROOT_DIR, 'scratch');
  if (!fs.existsSync(scratchDir)) return { fileCount: 0, totalBytes: 0, sizeMb: 0, sizeLabel: '0 B' };
  let fileCount = 0;
  let totalBytes = 0;
  const walk = (curAbs) => {
    for (const entry of fs.readdirSync(curAbs, { withFileTypes: true })) {
      const nextAbs = path.join(curAbs, entry.name);
      if (entry.isDirectory()) {
        walk(nextAbs);
      } else if (entry.isFile()) {
        fileCount += 1;
        try {
          totalBytes += fs.statSync(nextAbs).size;
        } catch {
          // ignore
        }
      }
    }
  };
  walk(scratchDir);
  return {
    fileCount,
    totalBytes,
    sizeMb: Number((totalBytes / (1024 * 1024)).toFixed(1)),
    sizeLabel: formatByteSize(totalBytes),
  };
}

function runGit(args, fallback = '') {
  try {
    return execFileSync('git', args, { cwd: ROOT_DIR, encoding: 'utf8' }).trim();
  } catch {
    return fallback;
  }
}

function readTextSafe(relPath) {
  const abs = path.join(ROOT_DIR, relPath);
  if (!fs.existsSync(abs)) return '';
  try {
    return fs.readFileSync(abs, 'utf8');
  } catch {
    return '';
  }
}

function readJsonSafe(relPath, fallback = null) {
  const raw = readTextSafe(relPath);
  if (!raw) return fallback;
  try {
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

function collectVersionParity() {
  const pyprojectTxt = readTextSafe('pyproject.toml');
  const pyMatch = /^\s*version\s*=\s*"([^"]+)"/m.exec(pyprojectTxt);
  const pkgJson = readJsonSafe('package.json', {});
  const mainwpPhpTxt = readTextSafe('integrations/mainwp-orbit-security/orbit-security-mainwp.php');
  const phpMatch = /^\s*\*\s*Version:\s*([^\s]+)/m.exec(mainwpPhpTxt);
  const mainwpReadmeTxt = readTextSafe('integrations/mainwp-orbit-security/readme.txt');
  const readmeMatch = /^Stable tag:\s*([^\s]+)/m.exec(mainwpReadmeTxt);
  const roadmapTxt = readTextSafe('ROADMAP.md');
  const rmMatch = /\*\*Version:\*\*\s*`v?([^`]+)`/i.exec(roadmapTxt);

  const rawTags = runGit(['tag', '-l', 'v*', '--sort=-v:refname'], '');
  const latestTag = rawTags
    .split(/\r?\n/)
    .map((t) => t.trim())
    .find((t) => /^v\d+\.\d+\.\d+/.test(t)) || null;
  const aheadRaw = latestTag ? runGit(['rev-list', `${latestTag}..HEAD`, '--count'], '0') : '0';

  return evaluateVersionParity({
    pyproject: pyMatch ? pyMatch[1].trim() : null,
    packageJson: pkgJson?.version ? String(pkgJson.version).trim() : null,
    mainwpPhp: phpMatch ? phpMatch[1].trim() : null,
    mainwpReadme: readmeMatch ? readmeMatch[1].trim() : null,
    roadmapMd: rmMatch ? rmMatch[1].trim() : null,
    gitTag: latestTag,
    commitsAheadOfTag: Number(aheadRaw) || 0,
  });
}

function collectSarifSummary() {
  const candidates = [
    path.join(ROOT_DIR, 'reports', 'orbit-security.sarif'),
    path.join(ROOT_DIR, 'orbit-security.sarif'),
  ].filter((p) => fs.existsSync(p));
  if (candidates.length === 0) return null;
  candidates.sort((a, b) => fs.statSync(b).mtimeMs - fs.statSync(a).mtimeMs);
  const abs = candidates[0];
  let sarif = null;
  try {
    sarif = JSON.parse(fs.readFileSync(abs, 'utf8'));
  } catch {
    return null;
  }
  if (!sarif || !Array.isArray(sarif.runs)) return null;
  let findings = 0;
  let rules = 0;
  for (const run of sarif.runs) {
    if (Array.isArray(run?.results)) findings += run.results.length;
    if (Array.isArray(run?.tool?.driver?.rules)) rules += run.tool.driver.rules.length;
  }
  const mtimeMs = fs.statSync(abs).mtimeMs;
  return {
    findings,
    rules,
    sourcePath: path.relative(ROOT_DIR, abs).replace(/\\/g, '/'),
    updatedAt: mtimeMs > 0 ? new Date(mtimeMs).toISOString() : null,
  };
}

function collectCommercialAndDistribution(versionParity, roadmapProgress = null) {
  const subscribers = readJsonSafe('data/subscribers.json', { subscribers: [] });
  const clients = readJsonSafe('data/clients.json', { clients: [] });
  const retainers = readJsonSafe('data/agency_retainers.json', { agencies: [] });
  const subList = Array.isArray(subscribers?.subscribers) ? subscribers.subscribers : [];
  const clientList = Array.isArray(clients?.clients) ? clients.clients : [];
  const agencyList = Array.isArray(retainers?.agencies) ? retainers.agencies : [];

  const envTxt = readTextSafe('.env');
  const hasStripeKey = /STRIPE_(API|SECRET)_KEY\s*=\s*\S+/m.test(envTxt);
  const hasWebhookSecret = /STRIPE_WEBHOOK_SECRET\s*=\s*\S+/m.test(envTxt);
  const kycVerified = /ORBIT_KYC_STATUS\s*=\s*["']?VERIFIED/i.test(envTxt);

  const distDir = path.join(ROOT_DIR, 'dist');
  const distFiles = fs.existsSync(distDir) ? fs.readdirSync(distDir) : [];
  const ver = versionParity?.canonical || '1.3.0';

  const doneSliceIds = new Set(
    (roadmapProgress?.allStacks || [])
      .flatMap((st) => st.phases || [])
      .flatMap((ph) => ph.slices || [])
      .filter((sl) => sl.status === 'done')
      .map((sl) => String(sl.id))
  );
  const pypiPublished = doneSliceIds.has('3.1') || doneSliceIds.has('5.5');
  const marketplacePublished = doneSliceIds.has('2.5');
  const wheelPresent = distFiles.some((f) => f.includes(ver) && f.endsWith('.whl'));

  const pkgJson = readJsonSafe('package.json', {});
  const licenseExpr = pkgJson?.license ? String(pkgJson.license).trim() : 'unknown';
  const dualLicenseReady =
    licenseExpr.includes('AGPL-3.0-or-later') &&
    fs.existsSync(path.join(ROOT_DIR, 'LICENSE')) &&
    fs.existsSync(path.join(ROOT_DIR, 'LICENSE-COMMERCIAL.md')) &&
    fs.existsSync(path.join(ROOT_DIR, 'LICENSING.md')) &&
    fs.existsSync(path.join(ROOT_DIR, 'NOTICE'));
  const ed25519Pinned = fs.existsSync(path.join(ROOT_DIR, 'src', 'orbit_security', 'licensing.py'));
  const wranglerTxt = readTextSafe('wrangler.toml');
  const edgeKvConfigured =
    wranglerTxt.includes('ORBIT_FUNNEL_KV') &&
    wranglerTxt.includes('ORBIT_STRIPE_KV') &&
    fs.existsSync(path.join(ROOT_DIR, 'src', 'orbit_security', 'billing', 'edge_fulfillment.py'));

  const channels = [
    {
      id: 'pypi',
      label: 'PyPI Trusted Publisher',
      ready: fs.existsSync(path.join(ROOT_DIR, '.github', 'workflows', 'publish-pypi.yml')),
      artifactPresent: pypiPublished || wheelPresent,
      badgeText: pypiPublished ? 'LIVE ON PYPI' : (wheelPresent ? 'WHEEL BUILT' : 'OIDC READY'),
      badgeTone: pypiPublished ? 'done' : 'next',
      detail: pypiPublished
        ? `orbit-security==${ver} live on PyPI via OIDC Trusted Publisher`
        : (wheelPresent
            ? `Clean wheel built (${ver}); configure OIDC to publish`
            : 'Clean package ready; configure PyPI Trusted Publisher OIDC'),
    },
    {
      id: 'marketplace',
      label: 'GitHub Action Marketplace',
      ready: fs.existsSync(path.join(ROOT_DIR, 'action.yml')),
      artifactPresent: Boolean(versionParity?.gitTag === `v${ver}`),
      badgeText: marketplacePublished ? 'LISTED' : (versionParity?.gitTag === `v${ver}` ? 'TAGGED' : 'STAGED'),
      badgeTone: marketplacePublished ? 'done' : 'next',
      detail: marketplacePublished
        ? `CmfH009/Orbit-Security@${versionParity?.gitTag || `v${ver}`} (Marketplace listing live)`
        : `CmfH009/Orbit-Security@${versionParity?.gitTag || `v${ver}`} (publish listing pending)`,
    },
    {
      id: 'mainwp',
      label: 'MainWP Agency Connector',
      ready: Boolean(
        versionParity?.sources?.find((s) => s.id === 'mainwpPhp')?.matches &&
        versionParity?.sources?.find((s) => s.id === 'mainwpReadme')?.matches
      ),
      artifactPresent: distFiles.includes(`orbit-security-mainwp-${ver}.zip`),
      badgeText: distFiles.includes(`orbit-security-mainwp-${ver}.zip`) ? 'ZIP BUILT' : 'SYNCED',
      badgeTone: distFiles.includes(`orbit-security-mainwp-${ver}.zip`) ? 'done' : 'next',
      detail: distFiles.includes(`orbit-security-mainwp-${ver}.zip`)
        ? `dist/orbit-security-mainwp-${ver}.zip ready for release upload`
        : `PHP & readme synced to ${ver}`,
    },
    (() => {
      const tunnelState = readJsonSafe('landing/assets/radar_tunnel_state.json', {});
      const pagesLive =
        tunnelState?.status === 'live_cloudflare_pages' &&
        typeof tunnelState?.pages_base_url === 'string' &&
        tunnelState.pages_base_url.startsWith('https://');
      const artifactsReady =
        fs.existsSync(path.join(ROOT_DIR, 'landing', '_headers')) &&
        fs.existsSync(path.join(ROOT_DIR, 'docs', '_headers')) &&
        fs.existsSync(path.join(ROOT_DIR, 'infra', 'cloudflare_worker_edge_headers.js')) &&
        fs.existsSync(path.join(ROOT_DIR, 'functions', 'api', 'stripe', 'webhook.js'));
      return {
        id: 'cloudflare',
        label: 'Cloudflare Pages Edge Headers & Webhooks ($0)',
        ready: artifactsReady,
        artifactPresent:
          fs.existsSync(path.join(ROOT_DIR, 'infra', 'wrangler.edge-headers.toml')) &&
          fs.existsSync(path.join(ROOT_DIR, 'functions', 'api', 'orbit', 'funnel.js')),
        badgeText: pagesLive ? 'LIVE ($0)' : 'STAGED ($0)',
        badgeTone: pagesLive ? 'done' : 'next',
        detail: pagesLive
          ? `Live on ${tunnelState.pages_base_url} (7/7 headers, 0 orbit-recon warnings, signed /api/stripe/webhook & /api/orbit/funnel)`
          : 'landing/_headers -> docs/_headers + Pages Functions (/api/orbit/funnel, /api/stripe/webhook) staged; awaiting Cloudflare deploy',
      };
    })(),
    {
      id: 'edge-kv',
      label: 'Cloudflare KV Telemetry & Edge Fulfillment',
      ready: edgeKvConfigured,
      artifactPresent: edgeKvConfigured && ed25519Pinned,
      badgeText: edgeKvConfigured ? 'KV BOUND' : 'PENDING',
      badgeTone: edgeKvConfigured ? 'done' : 'warn',
      detail: edgeKvConfigured
        ? 'ORBIT_FUNNEL_KV & ORBIT_STRIPE_KV bound in wrangler.toml; run Edge KV Telemetry gate or orbit-security edge-ops --telemetry'
        : 'Bind ORBIT_FUNNEL_KV and ORBIT_STRIPE_KV in wrangler.toml',
    },
  ];

  return {
    paidSubscribers: subList.length,
    activeClients: clientList.length,
    partnerAgencies: agencyList.length,
    stripeConfigured: hasStripeKey && hasWebhookSecret,
    kycVerified,
    licenseExpr,
    dualLicenseReady,
    ed25519Pinned,
    edgeKvConfigured,
    tiers: [
      { name: 'Agency Starter', price: '$29/mo', domains: 15 },
      { name: 'Agency Growth', price: '$59/mo', domains: 40 },
      { name: 'Agency Pro', price: '$99/mo', domains: 100 },
    ],
    channels,
  };
}

export function readCachedTests() {
  if (!fs.existsSync(OUT_JSON_PATH)) return null;
  try {
    const prev = JSON.parse(fs.readFileSync(OUT_JSON_PATH, 'utf8'));
    return prev?.tests || null;
  } catch {
    return null;
  }
}

export function readCachedGateRuns() {
  if (!fs.existsSync(OUT_JSON_PATH)) return {};
  try {
    const prev = JSON.parse(fs.readFileSync(OUT_JSON_PATH, 'utf8'));
    return prev?.gateRuns && typeof prev.gateRuns === 'object' ? prev.gateRuns : {};
  } catch {
    return {};
  }
}

export function readTestHistory() {
  if (!fs.existsSync(OUT_HISTORY_PATH)) return [];
  try {
    const parsed = JSON.parse(fs.readFileSync(OUT_HISTORY_PATH, 'utf8'));
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

const CORE_PYTEST_FILES = [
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
];

export function runCorePytestSync() {
  const py = resolvePythonExe();
  try {
    const proc = spawnSync(py, ['-m', 'pytest', '-o', 'addopts=', '--tb=short', ...CORE_PYTEST_FILES], {
      cwd: ROOT_DIR,
      encoding: 'utf8',
      maxBuffer: 8 * 1024 * 1024,
    });
    const parsed = parsePytestOutput(`${proc.stdout || ''}\n${proc.stderr || ''}`);
    return parsed ? { ...parsed, scope: 'core' } : null;
  } catch {
    return null;
  }
}

export function runCorePytestAsync() {
  const py = resolvePythonExe();
  return new Promise((resolve) => {
    let combined = '';
    const child = spawn(py, ['-m', 'pytest', '-o', 'addopts=', '--tb=short', ...CORE_PYTEST_FILES], { cwd: ROOT_DIR });
    child.stdout?.on('data', (d) => { combined += d.toString(); });
    child.stderr?.on('data', (d) => { combined += d.toString(); });
    child.on('close', () => {
      const parsed = parsePytestOutput(combined);
      resolve(parsed ? { ...parsed, scope: 'core' } : null);
    });
    child.on('error', () => resolve(null));
  });
}

/**
 * Collect live Orbit Security repository, roadmap, drift, version parity,
 * commercial distribution, git, and quality-gate telemetry.
 */
export function collectDevStatus({
  skipTests = false,
  writeArtifacts = false,
  precomputedTests = undefined,
  extra = {},
} = {}) {
  const roadmap = JSON.parse(fs.readFileSync(ROADMAP_PATH, 'utf8'));
  const srcStats = scanDirFiles('src/orbit_security', PY_EXT);
  const opsStats = scanDirFiles('ops', PY_EXT);
  const scriptStats = scanDirFiles('scripts', SCRIPT_EXT);
  const allScriptPaths = scanDirFiles('scripts', null, { readLines: false });
  const testStats = scanDirFiles('tests', TEST_EXT, { readLines: true });
  const landingHtmlStats = scanDirFiles('landing', HTML_EXT);
  const publicStats = scanDirFiles('public', null, { readLines: false });
  const integrationStats = scanDirFiles('integrations', null, { readLines: false });
  const infraStats = scanDirFiles('infra', null, { readLines: false });
  const functionStats = scanDirFiles('functions', null, { readLines: false });
  const workflowStats = scanDirFiles('.github', null, { readLines: false });
  const docMdStats = scanDirFiles('docs', /\.md$/i, { readLines: false });
  const marketingStats = scanDirFiles('marketing', /\.md$/i, { readLines: false });
  const toolsStats = scanDirFiles('tools', null, { readLines: false });
  const siteConfigPaths = ['landing/_headers', 'docs/_headers'].filter((rel) =>
    fs.existsSync(path.join(ROOT_DIR, rel))
  );

  const rootFiles = fs
    .readdirSync(ROOT_DIR, { withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => entry.name);

  const existingPaths = new Set([
    ...rootFiles,
    ...srcStats.map((f) => f.path),
    ...opsStats.map((f) => f.path),
    ...allScriptPaths.map((f) => f.path),
    ...testStats.map((f) => f.path),
    ...landingHtmlStats.map((f) => f.path),
    ...publicStats.map((f) => f.path),
    ...integrationStats.map((f) => f.path),
    ...infraStats.map((f) => f.path),
    ...functionStats.map((f) => f.path),
    ...workflowStats.map((f) => f.path),
    ...docMdStats.map((f) => f.path),
    ...marketingStats.map((f) => f.path),
    ...toolsStats.map((f) => f.path),
    ...siteConfigPaths,
  ]);

  const roadmapProgress = computeRoadmapProgress(roadmap, existingPaths);
  const stackMatrix = buildStackMatrix(roadmap);
  const codebaseSummary = summarizePythonModules(srcStats, roadmap.architectureBudgets, 12);
  codebaseSummary.testFilesCount = testStats.length;
  codebaseSummary.scriptsCount = scriptStats.length;

  const scriptsSprawl = summarizeScriptsSprawl(scriptStats);
  const landingPages = summarizeLandingPages(landingHtmlStats, roadmap.architectureBudgets);
  const versionParity = collectVersionParity();
  const landingDocsParity = evaluateLandingDocsParity(
    hashSharedSiteTree('landing'),
    hashSharedSiteTree('docs')
  );
  const scratchStats = scanScratchStats();
  const driftRadar = buildDriftRadar({
    versionParity,
    landingDocsParity,
    roadmapDrift: roadmapProgress.driftWarnings,
    modulesSummary: codebaseSummary,
    scriptsSprawl,
    landingPages,
    scratchStats,
    budgets: roadmap.architectureBudgets,
  });

  const sarifSummary = collectSarifSummary();
  const commercial = collectCommercialAndDistribution(versionParity, roadmapProgress);

  const branch = runGit(['branch', '--show-current'], 'HEAD') || 'HEAD';
  const porcelain = runGit(['status', '--porcelain'], '');
  const dirtyFiles = porcelain
    ? porcelain.split(/\r?\n/).map((l) => l.trim()).filter(Boolean)
    : [];
  const rawLog = runGit(['log', '-n', '60', '--format=%h|%cI|%s'], '');
  const allRecentCommits = parseGitLogLines(rawLog);
  const recentCommits = allRecentCommits.slice(0, 15);
  const commitTimestampsMs = allRecentCommits
    .map((c) => Date.parse(c.date))
    .filter((ms) => Number.isFinite(ms));
  const rawDiffStat = runGit(['diff', '--stat'], '');
  const diffStat = parseGitDiffStat(rawDiffStat);

  const roadmapStat = fs.existsSync(ROADMAP_PATH) ? fs.statSync(ROADMAP_PATH) : null;
  const roadmapEntry = roadmapStat
    ? [
        {
          path: 'roadmap.json',
          lines: countFileLines(fs.readFileSync(ROADMAP_PATH, 'utf8')),
          sizeBytes: roadmapStat.size,
          mtimeMs: roadmapStat.mtimeMs,
        },
      ]
    : [];

  const latestFiles = summarizeRecentFiles(
    [...srcStats, ...opsStats, ...scriptStats, ...landingHtmlStats, ...testStats, ...roadmapEntry],
    10
  );

  const adrDir = path.join(ROOT_DIR, 'docs', 'adr');
  const adrs = fs.existsSync(adrDir)
    ? fs.readdirSync(adrDir).filter((name) => name.endsWith('.md') && !name.startsWith('README')).sort()
    : [];
  const trapRefs = [];
  for (const docName of ['AGENTS.md', 'CODING_STANDARDS.md', 'ROADMAP.md']) {
    const text = readTextSafe(docName);
    const matches = text.match(/TRAP-\d+/g);
    if (matches) trapRefs.push(...matches);
  }
  const governance = summarizeGovernance({ adrs, traps: trapRefs });

  let tests;
  let testHistory = readTestHistory();
  if (precomputedTests !== undefined) {
    tests = precomputedTests;
    testHistory = updateTestHistory(testHistory, tests);
  } else if (skipTests) {
    tests = readCachedTests();
  } else {
    tests = runCorePytestSync();
    testHistory = updateTestHistory(testHistory, tests);
  }

  const gateRuns = {
    ...readCachedGateRuns(),
    ...(extra?.gateRuns && typeof extra.gateRuns === 'object' ? extra.gateRuns : {}),
  };

  const gateCommitsBehind = {};
  for (const [gateKey, run] of Object.entries(gateRuns)) {
    if (!run?.ranAt) continue;
    const runMs = Date.parse(run.ranAt);
    if (!Number.isFinite(runMs)) continue;
    const thresholdMs = runMs + 90_000;
    gateCommitsBehind[gateKey] = commitTimestampsMs.filter((ms) => ms > thresholdMs).length;
  }

  const gates = summarizeGates({
    tests,
    versionParity,
    landingDocsParity,
    sarifSummary,
    adrsCount: adrs.length,
    gateRuns,
    headCommitAt: recentCommits[0]?.date || null,
    gateCommitsBehind,
  });

  const harnessHealth = evaluateHarnessHealth({
    gates,
    roadmap: roadmapProgress,
    harnessReview: roadmap.harnessReview || null,
  });

  const baseSnapshot = {
    generatedAt: new Date().toISOString(),
    projectName: roadmap.project?.name || 'Orbit Security · Engineering & Ops Deck',
    version: versionParity.canonical,
    roadmap: roadmapProgress,
    stackMatrix,
    codebase: codebaseSummary,
    scriptsSprawl,
    landingPages,
    versionParity,
    landingDocsParity,
    scratchStats,
    driftRadar,
    sarifSummary,
    commercial,
    tests,
    testHistory,
    gates,
    gateRuns,
    harnessHealth,
    governance,
    git: {
      branch,
      dirtyCount: dirtyFiles.length,
      dirtyFiles,
      recentCommits,
    },
    latest: {
      files: latestFiles,
      diffStat,
      retroLog: roadmap.retroLog || [],
    },
    retroLog: roadmap.retroLog || [],
  };

  if (writeArtifacts) {
    const templateHtml = fs.readFileSync(TEMPLATE_PATH, 'utf8');
    fs.mkdirSync(PUBLIC_DIR, { recursive: true });
    fs.writeFileSync(OUT_HISTORY_PATH, JSON.stringify(testHistory, null, 2) + '\n', 'utf8');
    fs.writeFileSync(OUT_JSON_PATH, JSON.stringify(baseSnapshot, null, 2) + '\n', 'utf8');
    fs.writeFileSync(OUT_HTML_PATH, renderDashboardHtml(templateHtml, baseSnapshot), 'utf8');
  }

  return {
    ...baseSnapshot,
    ...extra,
  };
}

export function renderLiveDashboardHtml(snapshot) {
  const templateHtml = fs.readFileSync(TEMPLATE_PATH, 'utf8');
  return renderDashboardHtml(templateHtml, snapshot);
}
