import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  computeRoadmapProgress,
  buildStackMatrix,
  summarizePythonModules,
  summarizeScriptsSprawl,
  summarizeLandingPages,
  evaluateVersionParity,
  evaluateLandingDocsParity,
  buildDriftRadar,
  parsePytestOutput,
  parseGitLogLines,
  parseGitDiffStat,
  summarizeGates,
  updateTestHistory,
  resolveSafeRepoFile,
  renderDashboardHtml,
} from '../scripts/devStatusMetrics.mjs';

const ROOT_DIR = path.resolve(import.meta.dirname, '..');

test('computeRoadmapProgress supports blocks -> stacks -> phases -> slices -> tasks and detects disk drift', () => {
  const roadmap = {
    project: { name: 'Orbit', activeStack: 'stack-2' },
    blocks: [
      {
        id: 'block-1',
        name: 'Block 1',
        status: 'done',
        stacks: [
          {
            id: 'stack-1',
            name: 'Stack 1',
            status: 'done',
            phases: [
              {
                id: 'p1',
                number: 1,
                name: 'P1',
                slices: [
                  {
                    id: '1.1',
                    title: 'Old Slice',
                    status: 'done',
                    modules: ['src/orbit_security/missing_old.py'],
                    tests: [],
                  },
                ],
              },
            ],
          },
        ],
      },
      {
        id: 'block-2',
        name: 'Block 2',
        status: 'active',
        stacks: [
          {
            id: 'stack-2',
            name: 'Stack 2',
            status: 'active',
            phases: [
              {
                id: 'p2',
                number: 1,
                name: 'P2',
                slices: [
                  {
                    id: '2.1',
                    title: 'Done Slice',
                    status: 'done',
                    modules: ['pyproject.toml'],
                    tests: ['tests/test_pypi_packaging.py'],
                    tasks: [
                      { id: '2.1.a', title: 'Task A', status: 'done' },
                      { id: '2.1.b', title: 'Task B', status: 'pending' },
                    ],
                  },
                  {
                    id: '2.2',
                    title: 'Next Slice',
                    status: 'next',
                    modules: [],
                    tests: [],
                  },
                ],
              },
            ],
          },
        ],
      },
    ],
  };

  const progress = computeRoadmapProgress(roadmap, new Set(['pyproject.toml', 'tests/test_pypi_packaging.py']));
  assert.equal(progress.activeStackId, 'stack-2');
  assert.equal(progress.doneCount, 1);
  assert.equal(progress.totalSlices, 2);
  assert.equal(progress.percent, 50);
  assert.equal(progress.doneTasks, 1);
  assert.equal(progress.totalTasks, 2);
  assert.equal(progress.nextSlice.id, '2.2');
  assert.equal(progress.driftWarnings.length, 1);
  assert.equal(progress.driftWarnings[0].path, 'src/orbit_security/missing_old.py');

  const matrix = buildStackMatrix(roadmap);
  assert.equal(matrix.blocks.length, 2);
  assert.equal(matrix.blocks[1].stacks[0].slices.length, 2);
});

test('evaluateVersionParity catches version drift and commits ahead of tag', () => {
  const clean = evaluateVersionParity({
    pyproject: '1.2.5',
    packageJson: '1.2.5',
    mainwpPhp: '1.2.5',
    mainwpReadme: '1.2.5',
    roadmapMd: '1.2.5',
    gitTag: 'v1.2.5',
    commitsAheadOfTag: 0,
  });
  assert.equal(clean.ok, true);
  assert.equal(clean.status, 'ok');

  const ahead = evaluateVersionParity({
    pyproject: '1.2.5',
    packageJson: '1.2.5',
    mainwpPhp: '1.2.5',
    mainwpReadme: '1.2.5',
    roadmapMd: '1.2.5',
    gitTag: 'v1.2.5',
    commitsAheadOfTag: 3,
  });
  assert.equal(ahead.ok, false);
  assert.equal(ahead.status, 'warn');

  const mismatch = evaluateVersionParity({
    pyproject: '1.2.5',
    packageJson: '1.0.0',
    mainwpPhp: '1.2.5',
    mainwpReadme: '1.2.5',
    roadmapMd: '1.2.5',
    gitTag: 'v1.2.4',
    commitsAheadOfTag: 1,
  });
  assert.equal(mismatch.status, 'fail');
  assert.equal(mismatch.mismatches.length, 2);
});

test('summarizePythonModules, summarizeScriptsSprawl, summarizeLandingPages, and buildDriftRadar flag sprawl accurately', () => {
  const mods = summarizePythonModules(
    [
      { path: 'src/orbit_security/scanner.py', lines: 1990 },
      { path: 'src/orbit_security/social_daemon.py', lines: 500 },
      { path: 'src/orbit_security/models.py', lines: 200 },
    ],
    { moduleTargetLines: 800, moduleWarnLines: 1200 }
  );
  assert.equal(mods.overWarnCount, 1);
  assert.equal(mods.retiredFiles, 1);
  assert.equal(mods.status, 'over');

  const sprawl = summarizeScriptsSprawl([
    { path: 'scripts/run_cohort_outreach.py', lines: 300 },
    { path: 'scripts/verify_release.py', lines: 220 },
    { path: 'scripts/package_mainwp_connector.py', lines: 127 },
  ]);
  assert.equal(sprawl.legacy_marketing, 1);
  assert.equal(sprawl.verification, 1);
  assert.equal(sprawl.distribution, 1);

  const pages = summarizeLandingPages(
    [
      { path: 'landing/index.html', sizeBytes: 315000, lines: 3405 },
      { path: 'landing/portals/barrel.html', sizeBytes: 18000, lines: 300 },
      { path: 'landing/guides/dangling-cname-checklist.html', sizeBytes: 22000, lines: 320 },
    ],
    { landingHtmlWarnKb: 100 }
  );
  assert.equal(pages.bloatedCount, 1);
  assert.equal(pages.portalCount, 1);
  assert.equal(pages.guideCount, 1);

  const parity = evaluateLandingDocsParity({ 'index.html': 'aaa', 'about.html': 'bbb' }, { 'index.html': 'aaa', 'about.html': 'ccc' });
  assert.equal(parity.inSync, false);
  assert.equal(parity.mismatchedCount, 1);

  const radar = buildDriftRadar({
    landingDocsParity: parity,
    modulesSummary: mods,
    scriptsSprawl: sprawl,
    landingPages: pages,
    scratchStats: { fileCount: 250, sizeMb: 220 },
    budgets: { scratchWarnMb: 100 },
  });
  assert.equal(radar.status, 'fail');
  assert.ok(radar.alerts.some((a) => a.id === 'landing-docs-drift'));
  assert.ok(radar.alerts.some((a) => a.id === 'module-bloat'));
  assert.ok(radar.alerts.some((a) => a.id === 'retired-src-modules'));
  assert.ok(radar.alerts.some((a) => a.id === 'landing-html-bloat'));
});

test('resolveSafeRepoFile blocks traversal, .git, .env, and private keys', () => {
  assert.equal(resolveSafeRepoFile(ROOT_DIR, 'pyproject.toml').ok, true);
  assert.equal(resolveSafeRepoFile(ROOT_DIR, '.env').ok, false);
  assert.equal(resolveSafeRepoFile(ROOT_DIR, '.env.local').ok, false);
  assert.equal(resolveSafeRepoFile(ROOT_DIR, '.git/config').ok, false);
  assert.equal(resolveSafeRepoFile(ROOT_DIR, '../outside.txt').ok, false);
  assert.equal(resolveSafeRepoFile(ROOT_DIR, 'certs/private.pem').ok, false);
  assert.equal(resolveSafeRepoFile(ROOT_DIR, 'data/storage_state.json').ok, false);
});

test('parsePytestOutput, git parsers, gates, history, and safe HTML embedding work cleanly', () => {
  const pt = parsePytestOutput('........\n72 passed, 1 skipped in 3.45s\n');
  assert.equal(pt.passedTests, 72);
  assert.equal(pt.pendingTests, 1);
  assert.equal(pt.failedTests, 0);
  assert.equal(pt.durationMs, 3450);

  const hist = updateTestHistory([], pt, { nowIso: '2026-12-03T18:00:00Z' });
  assert.equal(hist.length, 1);

  const commits = parseGitLogLines('abc1234|2026-12-03T18:00:00Z|feat(dashboard): add SSE status deck\n');
  assert.equal(commits.length, 1);
  assert.equal(commits[0].type, 'feat');
  assert.equal(commits[0].scope, 'dashboard');

  const diffStat = parseGitDiffStat(' README.md | 4 ++--\n 1 file changed, 2 insertions(+), 2 deletions(-)\n');
  assert.equal(diffStat.filesChanged, 1);
  assert.equal(diffStat.insertions, 2);

  const gates = summarizeGates({
    tests: pt,
    landingDocsParity: { inSync: true, identicalCount: 94, sharedCount: 94 },
    versionParity: { status: 'ok', canonical: '1.2.5', mismatches: [], commitsAheadOfTag: 0 },
    adrsCount: 1,
  });
  assert.ok(gates.items.every((g) => g.status === 'ok' || g.id === 'sarif'));

  const html = renderDashboardHtml('<script>const X = __SNAPSHOT_JSON__;</script>', { evil: '</script><img onerror=alert(1)>' });
  assert.ok(!html.includes('</script><img'));
  assert.ok(html.includes('\\u003c/script>'));
});

test('repository roadmap.json parses and references real disk paths with zero drift', () => {
  const roadmapPath = path.join(ROOT_DIR, 'roadmap.json');
  const roadmap = JSON.parse(fs.readFileSync(roadmapPath, 'utf8'));
  const existing = new Set();
  const walk = (dir, relBase) => {
    if (!fs.existsSync(dir)) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (['node_modules', '.git', '.venv', '__pycache__', 'scratch'].includes(entry.name)) continue;
      const abs = path.join(dir, entry.name);
      const rel = relBase ? `${relBase}/${entry.name}` : entry.name;
      if (entry.isDirectory()) walk(abs, rel);
      else existing.add(rel);
    }
  };
  walk(ROOT_DIR, '');
  const progress = computeRoadmapProgress(roadmap, existing);
  assert.deepEqual(progress.driftWarnings, []);
  assert.ok(Array.isArray(progress.allStacks) && progress.allStacks.length >= 5);
  assert.ok(progress.totalDoneSlicesAllStacks >= progress.doneCount);
});

test('pluralization, SARIF staleness, and harness multi-stack cadence compute accurately', async () => {
  const { plural, evaluateHarnessHealth } = await import('../scripts/devStatusMetrics.mjs');
  assert.equal(plural(1, 'commit'), '1 commit');
  assert.equal(plural(4, 'commit'), '4 commits');
  assert.equal(plural(1, 'mismatch', 'mismatches'), '1 mismatch');
  assert.equal(plural(2, 'mismatch', 'mismatches'), '2 mismatches');

  const hh = evaluateHarnessHealth({
    gates: { items: [] },
    roadmap: { doneCount: 4, totalDoneSlicesAllStacks: 8 },
    harnessReview: { lastReviewedDoneCount: 6, cadenceSlices: 4, lastReviewedAt: '2026-12-03', lastReviewedSlice: '2.2' },
  });
  assert.equal(hh.slicesSinceReview, 2);
  assert.equal(hh.reviewDue, false);

  const staleGates = summarizeGates({
    tests: { passedTests: 73, totalTests: 73, failedTests: 0, scope: 'core', ranAt: '2026-12-03T10:00:00Z' },
    landingDocsParity: { inSync: true, identicalCount: 94, sharedCount: 94 },
    versionParity: { status: 'ok', canonical: '1.2.5', mismatches: [], commitsAheadOfTag: 0 },
    sarifSummary: { findings: 0, rules: 6, updatedAt: '2026-11-01T00:00:00Z' },
    headCommitAt: '2026-12-03T19:00:00Z',
  });
  const sarifGate = staleGates.items.find((g) => g.id === 'sarif');
  assert.equal(sarifGate.status, 'warn');
  assert.ok(sarifGate.detail.includes('stale'));
  const pytestGate = staleGates.items.find((g) => g.id === 'pytest');
  assert.equal(pytestGate.label, 'Core Pytest');
  assert.equal(pytestGate.status, 'warn');
});

test('evaluateArchitectureRatchet enforces zero retired modules and monotonic line/HTML caps', async () => {
  const { evaluateArchitectureRatchet } = await import('../scripts/check_architecture_ratchet.mjs');
  const clean = evaluateArchitectureRatchet({
    codebase: { totalFiles: 86, withinTargetPct: 90, overWarnCount: 4, retiredFiles: 0, warnLines: 1200, topModules: [{ path: 'src/orbit_security/radar_telemetry.py', lines: 2088 }] },
    scriptsSprawl: { legacy_marketing: 0 },
    landingPages: { warnKb: 100, bloatedCount: 1, bloatedPages: [{ path: 'landing/index.html', kb: 308.4 }] },
    landingDocsParity: { inSync: true, mismatchedCount: 0 },
    roadmap: { driftWarnings: [] },
  });
  assert.equal(clean.ok, true);

  const regressed = evaluateArchitectureRatchet({
    codebase: { totalFiles: 87, withinTargetPct: 88, overWarnCount: 5, retiredFiles: 1, warnLines: 1200, topModules: [{ path: 'src/orbit_security/new_monolith.py', lines: 1350 }] },
    scriptsSprawl: { legacy_marketing: 1 },
    landingPages: { warnKb: 100, bloatedCount: 2, bloatedPages: [{ path: 'landing/features.html', kb: 125.0 }] },
    landingDocsParity: { inSync: true, mismatchedCount: 0 },
    roadmap: { driftWarnings: [] },
  });
  assert.equal(regressed.ok, false);
  assert.equal(regressed.failures.length, 4);
});
