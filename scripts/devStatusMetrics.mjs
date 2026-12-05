/**
 * Pure metrics, roadmap progress, drift/redundancy radar, version parity,
 * pytest parsing, and safe HTML rendering helpers for Orbit Security Dev Status Deck.
 * Zero side effects so node:test can verify every transform directly.
 */

import fs from 'node:fs';
import path from 'node:path';

const CONVENTIONAL_RE =
  /^(feat|fix|refactor|test|docs|chore|build|ci|perf|style)(?:\(([^)]+)\))?(!)?:\s*/i;

const RETIRED_SCRIPT_PATTERNS = [
  /outreach/i,
  /cohort/i,
  /bounce/i,
  /followup/i,
  /reconnect/i,
  /retarget/i,
  /roast/i,
  /fb_cover|facebook/i,
  /x_thread|x_ad|x_campaign|x_navigate|x_profile|x_post|x_vulnerability|video_trilogy|video_post|x_images|_x\.py$/i,
  /twitter|tweet/i,
  /linkedin/i,
  /meta_ad/i,
  /newsjack/i,
  /cat_voice|record_user_voice/i,
  /bounty|mine_js_secrets/i,
  /prospects|^prospect_/i,
  /^dispatch_(?:remediation_emails|security_txt_advisories)/i,
  /lead_enrichment/i,
];

const ACTIVE_AD_SCRIPTS = new Set([
  'stage_x_ad_campaign.py',
  'stage_meta_ad_campaign.py',
  'stage_newsjack_ad_campaign.py',
]);

const RETIRED_MODULE_PATTERNS = [
  /(^|\/)briefing\//i,
  /social_daemon\.py$/i,
  /social_swarm\.py$/i,
  /social_state\.py$/i,
  /social_lead_enricher\.py$/i,
  /desktop_x_bridge\.py$/i,
  /voice_model\.py$/i,
  /video_generator\.py$/i,
  /media_generator\.py$/i,
  /hypernote_briefing\.py$/i,
  /growth_swarm\.py$/i,
  /marketing_strategy\.py$/i,
  /content_queue\.py$/i,
  /creative_engine\.py$/i,
  /draft_manager\.py$/i,
  /flywheel_optimizer\.py$/i,
  /relevance_engine\.py$/i,
  /feed_harvester\.py$/i,
];

const VERIFICATION_SCRIPT_PATTERNS = [
  /^verify_/i,
  /^check_/i,
  /readiness_audit/i,
  /benchmark/i,
  /test_/i,
  /sync_landing/i,
  /dev-status|devStatus|generate-dev-status/i,
];

const DISTRIBUTION_SCRIPT_PATTERNS = [
  /package_mainwp/i,
  /github_action/i,
  /custom_domain/i,
  /stripe/i,
  /portal/i,
  /sync_github/i,
  /setup-secure/i,
];

const SENSITIVE_FILE_PATTERNS = [
  /(^|\/)\.env($|\.)/i,
  /(^|\/)\.git($|\/)/i,
  /(^|\/)credentials($|\/)/i,
  /\.(pem|key|p12|pfx|jks|kdbx)$/i,
  /(^|\/)storage_state\.json$/i,
];

export function plural(count, singular, pluralWord = `${singular}s`) {
  return `${count} ${Number(count) === 1 ? singular : pluralWord}`;
}

export function formatByteSize(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

export function countFileLines(content = '') {
  if (!content || typeof content !== 'string') return 0;
  const trimmed = content.replace(/\r?\n$/, '');
  if (!trimmed) return 0;
  return trimmed.split(/\r?\n/).length;
}

/**
 * Compute active stack phase/slice/task progress and detect disk drift on done slices.
 * Supports both universal `blocks[].stacks[].phases[].slices[].tasks[]` and flat `stacks[]`.
 */
export function computeRoadmapProgress(roadmap, existingPaths = new Set()) {
  const existing = existingPaths instanceof Set ? existingPaths : new Set(existingPaths || []);
  const legacyStacks = Array.isArray(roadmap?.stacks) ? roadmap.stacks : [];
  const blockStacks = Array.isArray(roadmap?.blocks)
    ? roadmap.blocks.flatMap((block) =>
        (Array.isArray(block?.stacks) ? block.stacks : []).map((st) => ({
          ...st,
          blockId: block.id,
          blockName: block.name,
        }))
      )
    : [];
  const stacks = legacyStacks.length > 0 ? legacyStacks : blockStacks;

  const requestedId = roadmap?.project?.activeStack;
  const activeStack =
    stacks.find((s) => s.id === requestedId) ||
    stacks.find((s) => s.status === 'active') ||
    stacks[0] || { id: 'stack-1', name: 'Stack 1', phases: [] };

  const backburnerStacks = stacks
    .filter((s) => s.id !== activeStack.id)
    .map((s) => ({
      id: s.id,
      name: s.name,
      blockName: s.blockName || '',
      status: s.status || 'planned',
      summary: s.summary || '',
    }));

  // Build normalized phase/slice/task views for every stack so the UI can switch stacks interactively
  const normalizeStackPhases = (targetStack, collectDrift = false) => {
    const stRawPhases = Array.isArray(targetStack.phases)
      ? targetStack.phases
      : Array.isArray(targetStack.slices)
        ? [
            {
              id: targetStack.id,
              number: 1,
              name: targetStack.name,
              goal: targetStack.summary || '',
              slices: targetStack.slices,
            },
          ]
        : [];

    let stTotalSlices = 0;
    let stDoneCount = 0;
    let stInProgressCount = 0;
    let stTotalTasks = 0;
    let stDoneTasks = 0;
    let stFirstInProgress = null;
    let stFirstNext = null;
    let stFirstPlanned = null;

    const stPhases = stRawPhases.map((phase) => {
      let phaseDone = 0;
      let phaseInProgress = 0;
      const rawSlices = Array.isArray(phase.slices) ? phase.slices : [];

      const slices = rawSlices.map((sl) => {
        stTotalSlices += 1;
        const status = sl.status || 'planned';
        if (status === 'done') {
          stDoneCount += 1;
          phaseDone += 1;
        } else if (status === 'in_progress') {
          stInProgressCount += 1;
          phaseInProgress += 1;
          if (!stFirstInProgress) stFirstInProgress = { id: sl.id, title: sl.title, phaseNumber: phase.number };
        } else if (status === 'next') {
          if (!stFirstNext) stFirstNext = { id: sl.id, title: sl.title, phaseNumber: phase.number };
        } else if (status === 'planned') {
          if (!stFirstPlanned) stFirstPlanned = { id: sl.id, title: sl.title, phaseNumber: phase.number };
        }

        const moduleStatuses = (sl.modules || []).map((p) => {
          const exists = existing.has(p);
          if (collectDrift && status === 'done' && !exists) {
            driftWarnings.push({ sliceId: sl.id, title: sl.title, kind: 'module', path: p });
          }
          return { path: p, exists };
        });

        const testStatuses = (sl.tests || []).map((p) => {
          const exists = existing.has(p);
          if (collectDrift && status === 'done' && !exists) {
            driftWarnings.push({ sliceId: sl.id, title: sl.title, kind: 'test', path: p });
          }
          return { path: p, exists };
        });

        const rawTasks = Array.isArray(sl.tasks) ? sl.tasks : [];
        const tasks = rawTasks.map((t) => ({
          id: String(t?.id || ''),
          title: String(t?.title || ''),
          status: String(t?.status || 'pending'),
        }));
        const tasksDone = tasks.filter((t) => t.status === 'done').length;
        stTotalTasks += tasks.length;
        stDoneTasks += tasksDone;

        return {
          id: sl.id,
          title: sl.title,
          status,
          completedAt: sl.completedAt || null,
          summary: sl.summary || '',
          moduleStatuses,
          testStatuses,
          tasks,
          tasksTotal: tasks.length,
          tasksDone,
        };
      });

      const phaseTotal = slices.length;
      return {
        id: phase.id,
        number: phase.number,
        name: phase.name,
        goal: phase.goal || '',
        totalSlices: phaseTotal,
        doneCount: phaseDone,
        inProgressCount: phaseInProgress,
        percent: phaseTotal > 0 ? Math.round((phaseDone / phaseTotal) * 100) : 0,
        slices,
      };
    });

    const computedStatus =
      targetStack.status === 'done'
        ? 'done'
        : targetStack.status === 'active'
          ? 'active'
          : stInProgressCount > 0
            ? 'in_progress'
            : targetStack.status || 'planned';

    return {
      id: targetStack.id,
      name: targetStack.name,
      blockId: targetStack.blockId || '',
      blockName: targetStack.blockName || '',
      status: computedStatus,
      summary: targetStack.summary || '',
      totalSlices: stTotalSlices,
      doneCount: stDoneCount,
      inProgressCount: stInProgressCount,
      totalTasks: stTotalTasks,
      doneTasks: stDoneTasks,
      percent: stTotalSlices > 0 ? Math.round((stDoneCount / stTotalSlices) * 100) : 0,
      nextSlice: stFirstNext || stFirstInProgress || stFirstPlanned || null,
      phases: stPhases,
    };
  };

  const driftWarnings = [];
  const allStacks = stacks.map((st) => normalizeStackPhases(st, true));
  const activeNorm = allStacks.find((s) => s.id === activeStack.id) || normalizeStackPhases(activeStack, false);
  const totalDoneSlicesAllStacks = allStacks.reduce((acc, st) => acc + st.doneCount, 0);

  return {
    activeStackId: activeNorm.id,
    activeStackName: activeNorm.name,
    activeBlockName: activeNorm.blockName || '',
    totalSlices: activeNorm.totalSlices,
    doneCount: activeNorm.doneCount,
    totalDoneSlicesAllStacks,
    inProgressCount: activeNorm.inProgressCount,
    totalTasks: activeNorm.totalTasks,
    doneTasks: activeNorm.doneTasks,
    percent: activeNorm.percent,
    nextSlice: activeNorm.nextSlice,
    phases: activeNorm.phases,
    allStacks,
    driftWarnings,
    backburnerStacks,
  };
}

/**
 * Build a 2D Block -> Stack -> Phase -> Slice -> Atomic Tasks matrix.
 */
export function buildStackMatrix(roadmap) {
  const rawBlocks = Array.isArray(roadmap?.blocks)
    ? roadmap.blocks
    : [
        {
          id: 'block-1',
          name: roadmap?.project?.name || 'Block 1',
          status: 'active',
          stacks: Array.isArray(roadmap?.stacks) ? roadmap.stacks : [],
        },
      ];

  const blocks = rawBlocks.map((block, bIdx) => {
    const rawStacks = Array.isArray(block?.stacks) ? block.stacks : [];
    const stacks = rawStacks.map((st, sIdx) => {
      const slices = Array.isArray(st?.slices)
        ? st.slices
        : Array.isArray(st?.phases)
          ? st.phases.flatMap((ph) => (Array.isArray(ph?.slices) ? ph.slices : []))
          : [];
      const normSlices = slices.map((sl) => {
        const tasks = Array.isArray(sl?.tasks)
          ? sl.tasks.map((t) => ({
              id: String(t?.id || ''),
              title: String(t?.title || ''),
              status: String(t?.status || 'pending'),
            }))
          : [];
        return {
          id: String(sl?.id || ''),
          title: String(sl?.title || ''),
          status: String(sl?.status || 'planned'),
          tasks,
        };
      });
      const doneSlices = normSlices.filter((s) => s.status === 'done').length;
      const hasInProgress = normSlices.some((s) => s.status === 'in_progress');
      const derivedStatus =
        st?.status === 'done'
          ? 'done'
          : st?.status === 'active'
            ? 'active'
            : hasInProgress
              ? 'in_progress'
              : String(st?.status || 'planned');
      const phases = Array.isArray(st?.phases)
        ? st.phases.map((ph, pIdx) => {
            const pSlices = Array.isArray(ph?.slices) ? ph.slices : [];
            const pDone = pSlices.filter((s) => s?.status === 'done').length;
            return {
              id: String(ph?.id || `phase-${pIdx + 1}`),
              number: Number(ph?.number) || pIdx + 1,
              name: String(ph?.name || `Phase ${pIdx + 1}`),
              doneCount: pDone,
              totalSlices: pSlices.length,
              percent: pSlices.length > 0 ? Math.round((pDone / pSlices.length) * 100) : 0,
            };
          })
        : [];
      return {
        id: String(st?.id || `stack-${sIdx + 1}`),
        name: String(st?.name || `Stack ${sIdx + 1}`),
        summary: String(st?.summary || ''),
        status: derivedStatus,
        row: Number(st?.row) || 1,
        col: Number(st?.col) || sIdx + 1,
        lane: String(st?.lane || 'core'),
        dependsOn: Array.isArray(st?.dependsOn) ? st.dependsOn.map(String) : [],
        doneSlices,
        totalSlices: normSlices.length,
        percent: normSlices.length > 0 ? Math.round((doneSlices / normSlices.length) * 100) : 0,
        phases,
        slices: normSlices,
      };
    });
    const blockHasProgress = stacks.some((s) => s.status === 'active' || s.status === 'in_progress');
    const blockStatus =
      block?.status === 'done'
        ? 'done'
        : block?.status === 'active'
          ? 'active'
          : blockHasProgress
            ? 'in_progress'
            : String(block?.status || 'planned');
    return {
      id: String(block?.id || `block-${bIdx + 1}`),
      name: String(block?.name || `Block ${bIdx + 1}`),
      status: blockStatus,
      stacks,
    };
  });

  return { blocks };
}

/**
 * Summarize Python modules under src/orbit_security/, line budgets, and retired surface bloat.
 */
export function summarizePythonModules(fileStats = [], budgets = {}, topLimit = 12) {
  const targetLines = Number(budgets?.moduleTargetLines) || 800;
  const warnLines = Number(budgets?.moduleWarnLines) || 1200;

  const list = Array.isArray(fileStats)
    ? fileStats.map((f) => {
        const p = String(f.path || '').replace(/\\/g, '/');
        const lines = Number(f.lines) || 0;
        const retired = RETIRED_MODULE_PATTERNS.some((re) => re.test(p));
        let budgetStatus = 'ok';
        if (lines > warnLines) budgetStatus = 'over';
        else if (lines > targetLines) budgetStatus = 'warn';
        return { path: p, lines, retired, budgetStatus };
      })
    : [];

  const sorted = [...list].sort((a, b) => b.lines - a.lines || a.path.localeCompare(b.path));
  const totalLines = sorted.reduce((acc, f) => acc + f.lines, 0);
  const overWarnCount = sorted.filter((f) => f.lines > warnLines).length;
  const overTargetCount = sorted.filter((f) => f.lines > targetLines).length;
  const withinTargetCount = sorted.length - overTargetCount;
  const withinTargetPct = sorted.length > 0 ? Math.round((withinTargetCount / sorted.length) * 100) : 100;
  const retiredModules = sorted.filter((f) => f.retired);
  const retiredLines = retiredModules.reduce((acc, f) => acc + f.lines, 0);
  const coreModules = sorted.filter((f) => !f.retired);
  const heaviest = sorted[0] || { path: 'src/orbit_security/scanner.py', lines: 0 };

  let overallStatus = 'ok';
  if (overWarnCount > 0) overallStatus = 'over';
  else if (overTargetCount > 0) overallStatus = 'warn';

  return {
    totalFiles: sorted.length,
    coreFiles: coreModules.length,
    retiredFiles: retiredModules.length,
    totalLines,
    retiredLines,
    withinTargetCount,
    withinTargetPct,
    overTargetCount,
    overWarnCount,
    targetLines,
    warnLines,
    status: overallStatus,
    heaviest,
    topModules: sorted.slice(0, topLimit),
    retiredList: retiredModules.slice(0, 12),
  };
}

/**
 * Classify scripts/ files into core, verification, distribution, and retired/marketing sprawl.
 */
export function summarizeScriptsSprawl(scriptStats = []) {
  const counts = {
    total: 0,
    verification: 0,
    distribution: 0,
    legacy_marketing: 0,
    core: 0,
  };
  const legacyList = [];
  for (const f of Array.isArray(scriptStats) ? scriptStats : []) {
    const p = String(f.path || '').replace(/\\/g, '/');
    const name = path.posix.basename(p);
    counts.total += 1;
    if (ACTIVE_AD_SCRIPTS.has(name)) {
      counts.distribution += 1;
    } else if (RETIRED_SCRIPT_PATTERNS.some((re) => re.test(name))) {
      counts.legacy_marketing += 1;
      legacyList.push({ path: p, name, lines: Number(f.lines) || 0 });
    } else if (VERIFICATION_SCRIPT_PATTERNS.some((re) => re.test(name))) {
      counts.verification += 1;
    } else if (DISTRIBUTION_SCRIPT_PATTERNS.some((re) => re.test(name))) {
      counts.distribution += 1;
    } else {
      counts.core += 1;
    }
  }
  legacyList.sort((a, b) => b.lines - a.lines || a.path.localeCompare(b.path));
  const legacyRatioPct = counts.total > 0 ? Math.round((counts.legacy_marketing / counts.total) * 100) : 0;
  return {
    ...counts,
    legacyRatioPct,
    legacyTop: legacyList.slice(0, 12),
  };
}

/**
 * Summarize landing/ HTML pages, flagging bloated monoliths (e.g. index.html > 100 KB).
 */
export function summarizeLandingPages(pageStats = [], budgets = {}) {
  const warnKb = Number(budgets?.landingHtmlWarnKb) || 100;
  const pages = (Array.isArray(pageStats) ? pageStats : []).map((f) => {
    const p = String(f.path || '').replace(/\\/g, '/');
    const sizeBytes = Number(f.sizeBytes) || 0;
    const kb = Number((sizeBytes / 1024).toFixed(1));
    const lines = Number(f.lines) || 0;
    const kind = p.includes('/portals/')
      ? 'portal'
      : p.includes('/guides/')
        ? 'guide'
        : p.includes('/benchmark/') || p.includes('/ghostdns/') || p.includes('/stealthbridge/')
          ? 'microsite'
          : 'core';
    return {
      path: p,
      name: p.replace(/^landing\//i, ''),
      kind,
      sizeBytes,
      kb,
      lines,
      bloated: kb > warnKb,
    };
  });
  pages.sort((a, b) => b.sizeBytes - a.sizeBytes || a.path.localeCompare(b.path));
  const totalBytes = pages.reduce((acc, p) => acc + p.sizeBytes, 0);
  const bloatedPages = pages.filter((p) => p.bloated);
  const portalCount = pages.filter((p) => p.kind === 'portal' && !p.name.endsWith('portals/index.html')).length;
  const guideCount = pages.filter((p) => p.kind === 'guide').length;
  return {
    totalPages: pages.length,
    portalCount,
    guideCount,
    totalBytes,
    totalSizeLabel: formatByteSize(totalBytes),
    warnKb,
    bloatedCount: bloatedPages.length,
    bloatedPages,
    topPages: pages.slice(0, 12),
  };
}

/**
 * Verify single-source version parity across Python, Node, MainWP, Roadmap, and git tag.
 */
export function evaluateVersionParity({
  pyproject = null,
  packageJson = null,
  mainwpPhp = null,
  mainwpReadme = null,
  roadmapMd = null,
  gitTag = null,
  commitsAheadOfTag = 0,
} = {}) {
  const canonical = pyproject || packageJson || 'unknown';
  const normTag = gitTag ? String(gitTag).replace(/^v/i, '') : null;

  const sources = [
    { id: 'pyproject', label: 'pyproject.toml', version: pyproject },
    { id: 'packageJson', label: 'package.json', version: packageJson },
    { id: 'mainwpPhp', label: 'MainWP PHP', version: mainwpPhp },
    { id: 'mainwpReadme', label: 'MainWP readme.txt', version: mainwpReadme },
    { id: 'roadmapMd', label: 'ROADMAP.md', version: roadmapMd },
    { id: 'gitTag', label: 'Latest Git Tag', version: normTag },
  ].map((s) => ({
    ...s,
    matches: Boolean(s.version && s.version === canonical),
  }));

  const mismatches = sources.filter((s) => !s.matches);
  const ahead = Math.max(0, Number(commitsAheadOfTag) || 0);
  const ok = mismatches.length === 0 && ahead === 0;
  const status = mismatches.length > 0 ? 'fail' : ahead > 0 ? 'warn' : 'ok';

  return {
    canonical,
    gitTag: gitTag || null,
    commitsAheadOfTag: ahead,
    sources,
    mismatches,
    ok,
    status,
  };
}

/**
 * Evaluate landing/ <-> docs/ byte parity from two maps of { relPath -> sha256 }.
 */
export function evaluateLandingDocsParity(landingHashes = {}, docsHashes = {}) {
  const landingKeys = Object.keys(landingHashes || {});
  const docsKeys = Object.keys(docsHashes || {});
  const docsSet = new Set(docsKeys);
  const shared = landingKeys.filter((k) => docsSet.has(k)).sort();
  const mismatched = [];
  for (const rel of shared) {
    if (landingHashes[rel] !== docsHashes[rel]) {
      mismatched.push(rel);
    }
  }
  return {
    inSync: mismatched.length === 0 && shared.length > 0,
    sharedCount: shared.length,
    identicalCount: shared.length - mismatched.length,
    mismatchedCount: mismatched.length,
    mismatched,
  };
}

/**
 * Build unified Redundancy & Drift Radar alerts across every Orbit Security surface.
 */
export function buildDriftRadar({
  versionParity = null,
  landingDocsParity = null,
  roadmapDrift = [],
  modulesSummary = null,
  scriptsSprawl = null,
  landingPages = null,
  scratchStats = null,
  budgets = {},
} = {}) {
  const alerts = [];
  const scratchWarnMb = Number(budgets?.scratchWarnMb) || 100;

  if (versionParity && versionParity.mismatches.length > 0) {
    alerts.push({
      id: 'version-mismatch',
      severity: 'fail',
      category: 'Version Parity',
      title: `${plural(versionParity.mismatches.length, 'version source')} drifted from ${versionParity.canonical}`,
      detail: versionParity.mismatches.map((m) => `${m.label}=${m.version || 'missing'}`).join(', '),
    });
  } else if (versionParity && versionParity.commitsAheadOfTag > 0) {
    alerts.push({
      id: 'tag-ahead',
      severity: 'warn',
      category: 'Release Tag',
      title: `${plural(versionParity.commitsAheadOfTag, 'commit')} ahead of ${versionParity.gitTag || 'latest tag'}`,
      detail: 'Unreleased commits sit on main past the latest version tag.',
    });
  }

  if (landingDocsParity && !landingDocsParity.inSync) {
    alerts.push({
      id: 'landing-docs-drift',
      severity: 'fail',
      category: 'Landing Parity',
      title: `${plural(landingDocsParity.mismatchedCount, 'drifted file')} between landing/ and docs/`,
      detail: landingDocsParity.mismatched.slice(0, 5).join(', ') || 'Run npm run sync:docs',
    });
  }

  if (Array.isArray(roadmapDrift) && roadmapDrift.length > 0) {
    alerts.push({
      id: 'roadmap-disk-drift',
      severity: 'fail',
      category: 'Roadmap Drift',
      title: `${plural(roadmapDrift.length, 'missing file')} referenced by completed roadmap slices`,
      detail: roadmapDrift.slice(0, 4).map((d) => `${d.sliceId}: ${d.path}`).join(' · '),
    });
  }

  if (modulesSummary && modulesSummary.overWarnCount > 0) {
    const verb = modulesSummary.overWarnCount === 1 ? 'exceeds' : 'exceed';
    alerts.push({
      id: 'module-bloat',
      severity: 'warn',
      category: 'Module Budget',
      title: `${plural(modulesSummary.overWarnCount, 'Python module')} ${verb} ${modulesSummary.warnLines.toLocaleString()} lines`,
      detail: `Heaviest: ${modulesSummary.heaviest.path} (${modulesSummary.heaviest.lines.toLocaleString()}L)`,
    });
  }

  if (modulesSummary && modulesSummary.retiredFiles > 0) {
    alerts.push({
      id: 'retired-src-modules',
      severity: 'warn',
      category: 'Redundancy',
      title: `${plural(modulesSummary.retiredFiles, 'retired/ops module')} still in src/orbit_security (${modulesSummary.retiredLines.toLocaleString()} lines)`,
      detail: 'Candidate for Block 3 separation from the open-core security engine.',
    });
  }

  if (scriptsSprawl && scriptsSprawl.legacy_marketing > 0) {
    alerts.push({
      id: 'legacy-scripts',
      severity: 'warn',
      category: 'Script Sprawl',
      title: `${scriptsSprawl.legacy_marketing}/${scriptsSprawl.total} scripts (${scriptsSprawl.legacyRatioPct}%) are retired outreach or campaign utilities`,
      detail: 'Archive or move out of scripts/ in v1.3.0 to keep tooling crisp.',
    });
  }

  if (landingPages && landingPages.bloatedCount > 0) {
    const verb = landingPages.bloatedCount === 1 ? 'exceeds' : 'exceed';
    alerts.push({
      id: 'landing-html-bloat',
      severity: 'warn',
      category: 'Landing Weight',
      title: `${plural(landingPages.bloatedCount, 'HTML page')} ${verb} ${landingPages.warnKb} KB`,
      detail: landingPages.bloatedPages.map((p) => `${p.name} (${p.kb} KB)`).join(', '),
    });
  }

  if (scratchStats && scratchStats.sizeMb > scratchWarnMb) {
    alerts.push({
      id: 'scratch-bloat',
      severity: 'info',
      category: 'Disk Hygiene',
      title: `scratch/ holds ${plural(scratchStats.fileCount, 'file')} (${scratchStats.sizeMb} MB)`,
      detail: `Exceeds ${scratchWarnMb} MB local scratch warning threshold.`,
    });
  }

  const failCount = alerts.filter((a) => a.severity === 'fail').length;
  const warnCount = alerts.filter((a) => a.severity === 'warn').length;
  const status = failCount > 0 ? 'fail' : warnCount > 0 ? 'warn' : 'ok';

  return {
    status,
    failCount,
    warnCount,
    totalCount: alerts.length,
    alerts,
  };
}

/**
 * Parse pytest summary lines into structured counts and duration.
 */
export function parsePytestOutput(rawOutput = '') {
  if (typeof rawOutput !== 'string' || !rawOutput.trim()) return null;
  const text = rawOutput;
  const passedMatch = /(\d+)\s+passed/i.exec(text);
  const failedMatch = /(\d+)\s+failed/i.exec(text);
  const errorMatch = /(\d+)\s+errors?/i.exec(text);
  const skippedMatch = /(\d+)\s+skipped/i.exec(text);
  const durMatch = /in\s+([\d.]+)s/i.exec(text);

  if (!passedMatch && !failedMatch && !errorMatch) return null;

  const passedTests = passedMatch ? Number(passedMatch[1]) : 0;
  const failedTests = (failedMatch ? Number(failedMatch[1]) : 0) + (errorMatch ? Number(errorMatch[1]) : 0);
  const pendingTests = skippedMatch ? Number(skippedMatch[1]) : 0;
  const totalTests = passedTests + failedTests + pendingTests;
  const durationMs = durMatch ? Math.round(Number(durMatch[1]) * 1000) : 0;

  return {
    totalSuites: 1,
    passedSuites: failedTests === 0 ? 1 : 0,
    failedSuites: failedTests === 0 ? 0 : 1,
    totalTests,
    passedTests,
    failedTests,
    pendingTests,
    durationMs,
    ranAt: new Date().toISOString(),
  };
}

/**
 * Parse git log --format=%h|%cI|%s lines with Conventional Commit type tagging.
 */
export function parseGitLogLines(rawLines = '') {
  if (typeof rawLines !== 'string' || !rawLines.trim()) return [];
  const commits = [];
  for (const line of rawLines.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const firstSep = trimmed.indexOf('|');
    const secondSep = firstSep >= 0 ? trimmed.indexOf('|', firstSep + 1) : -1;
    if (firstSep < 0 || secondSep < 0) continue;

    const hash = trimmed.slice(0, firstSep);
    const date = trimmed.slice(firstSep + 1, secondSep);
    const subject = trimmed.slice(secondSep + 1);
    const match = CONVENTIONAL_RE.exec(subject);

    commits.push({
      hash,
      date,
      type: match ? match[1].toLowerCase() : 'other',
      scope: match && match[2] ? match[2] : null,
      subject,
    });
  }
  return commits;
}

/**
 * Parse git diff --stat text into structured counts and file entries.
 */
export function parseGitDiffStat(rawText = '') {
  if (typeof rawText !== 'string' || !rawText.trim()) {
    return { filesChanged: 0, insertions: 0, deletions: 0, entries: [] };
  }
  const entries = [];
  let filesChanged = 0;
  let insertions = 0;
  let deletions = 0;

  for (const line of rawText.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const summaryMatch = /(\d+)\s+files?\s+changed/i.exec(trimmed);
    if (summaryMatch) {
      filesChanged = Number(summaryMatch[1]) || 0;
      const insMatch = /(\d+)\s+insertions?\(\+\)/i.exec(trimmed);
      const delMatch = /(\d+)\s+deletions?\(-\)/i.exec(trimmed);
      insertions = insMatch ? Number(insMatch[1]) || 0 : 0;
      deletions = delMatch ? Number(delMatch[1]) || 0 : 0;
      continue;
    }
    const pipeIdx = trimmed.indexOf('|');
    if (pipeIdx > 0) {
      const filePath = trimmed.slice(0, pipeIdx).trim();
      const changes = trimmed.slice(pipeIdx + 1).trim();
      if (filePath) entries.push({ path: filePath, changes });
    }
  }

  return { filesChanged, insertions, deletions, entries };
}

export function summarizeRecentFiles(entries = [], limit = 10) {
  if (!Array.isArray(entries) || entries.length === 0) return [];
  const sorted = [...entries]
    .map((e) => ({
      path: String(e.path),
      mtimeMs: Number(e.mtimeMs) || 0,
      lines: Number(e.lines) || 0,
    }))
    .sort((a, b) => b.mtimeMs - a.mtimeMs || a.path.localeCompare(b.path));

  return sorted.slice(0, Math.max(0, limit)).map((e) => ({
    path: e.path,
    lines: e.lines,
    mtimeMs: e.mtimeMs,
    updatedAt: e.mtimeMs > 0 ? new Date(e.mtimeMs).toISOString() : null,
  }));
}

export function updateTestHistory(history = [], tests = null, { maxEntries = 20, nowIso } = {}) {
  const list = Array.isArray(history) ? history.filter((e) => e && typeof e === 'object') : [];
  if (!tests || typeof tests !== 'object' || !Number.isFinite(Number(tests.totalTests)) || Number(tests.totalTests) === 0) {
    return list.slice(-Math.max(1, maxEntries));
  }
  const ts = typeof nowIso === 'string' && nowIso ? nowIso : new Date().toISOString();
  const entry = {
    ts,
    passedTests: Number(tests.passedTests) || 0,
    totalTests: Number(tests.totalTests) || 0,
    failedTests: Number(tests.failedTests) || 0,
    durationMs: Number(tests.durationMs) || 0,
  };
  const prev = list[list.length - 1];
  if (prev) {
    const prevMs = Date.parse(prev.ts || '');
    const curMs = Date.parse(ts);
    const sameCounts =
      prev.passedTests === entry.passedTests &&
      prev.totalTests === entry.totalTests &&
      prev.failedTests === entry.failedTests &&
      prev.durationMs === entry.durationMs;
    if (sameCounts && Number.isFinite(prevMs) && Number.isFinite(curMs) && Math.abs(curMs - prevMs) < 2000) {
      return list.slice(-Math.max(1, maxEntries));
    }
  }
  return [...list, entry].slice(-Math.max(1, maxEntries));
}

export const GATE_CADENCE_COMMITS = Object.freeze({
  landing: 1,
  'pytest-core': 1,
  'pytest-full': 6,
  readiness: 2,
  release: 2,
  mainwp: 4,
  'ast-gate': 2,
  ruff: 1,
  'stripe-live': 8,
  sec: 6,
});

export function summarizeGates({
  tests = null,
  versionParity = null,
  landingDocsParity = null,
  sarifSummary = null,
  adrsCount = 0,
  gateRuns = null,
  headCommitAt = null,
  gateCommitsBehind = null,
} = {}) {
  const headMs = headCommitAt ? Date.parse(headCommitAt) : NaN;
  const testRanMs = tests?.ranAt ? Date.parse(tests.ranAt) : NaN;
  const testStale = Boolean(tests && Number.isFinite(headMs) && Number.isFinite(testRanMs) && testRanMs < headMs - 60_000);
  const testScopeLabel = tests?.scope === 'full' ? 'Full Pytest' : 'Core Pytest';

  const testStatus = !tests
    ? 'warn'
    : tests.failedTests > 0
      ? 'fail'
      : testStale
        ? 'warn'
        : 'ok';
  const testDetail = !tests
    ? 'Not run yet'
    : `${tests.passedTests}/${tests.totalTests} passed${testStale ? ' (stale)' : ''}`;

  const parityStatus = landingDocsParity?.inSync ? 'ok' : 'fail';
  const parityDetail = landingDocsParity
    ? `${landingDocsParity.identicalCount}/${landingDocsParity.sharedCount} identical`
    : 'Not scanned';

  const verStatus = versionParity?.status || 'warn';
  const verDetail = versionParity
    ? versionParity.mismatches.length > 0
      ? plural(versionParity.mismatches.length, 'mismatch', 'mismatches')
      : versionParity.commitsAheadOfTag > 0
        ? `v${versionParity.canonical} (+${versionParity.commitsAheadOfTag})`
        : `v${versionParity.canonical} synced`
    : 'Unknown';

  const sarifMs = sarifSummary?.updatedAt ? Date.parse(sarifSummary.updatedAt) : NaN;
  const sarifStale = Boolean(
    sarifSummary &&
      ((Number.isFinite(headMs) && Number.isFinite(sarifMs) && sarifMs < headMs - 24 * 3600 * 1000) ||
        (Number.isFinite(sarifMs) && Date.now() - sarifMs > 7 * 24 * 3600 * 1000))
  );
  const sarifStatus = !sarifSummary
    ? 'warn'
    : sarifSummary.findings > 0
      ? 'fail'
      : sarifStale
        ? 'warn'
        : 'ok';
  const sarifDetail = !sarifSummary
    ? 'No SARIF report'
    : `${plural(sarifSummary.findings, 'finding')}${sarifStale ? ' (stale)' : ''}`;

  const items = [
    { id: 'pytest', label: testScopeLabel, status: testStatus, detail: testDetail, targetView: 'overview' },
    { id: 'parity', label: 'Landing/Docs', status: parityStatus, detail: parityDetail, targetView: 'security' },
    { id: 'version', label: 'Version Parity', status: verStatus, detail: verDetail, targetView: 'security' },
    { id: 'sarif', label: 'AST/KEV SARIF', status: sarifStatus, detail: sarifDetail, targetView: 'security' },
  ];

  const gateLabels = {
    landing: 'Landing Check',
    'pytest-core': 'Core Pytest',
    'pytest-full': 'Full Pytest',
    readiness: 'Readiness Audit',
    release: 'Release Gate',
    mainwp: 'MainWP Check',
    'ast-gate': 'AST/KEV Gate',
    ruff: 'Ruff Syntax',
    'stripe-live': 'Stripe Live',
    sec: 'Orbit Sec',
  };

  if (gateRuns && typeof gateRuns === 'object') {
    const headMs = headCommitAt ? Date.parse(headCommitAt) : NaN;
    for (const [id, run] of Object.entries(gateRuns)) {
      if (!run || typeof run !== 'object') continue;
      const runMs = run.ranAt ? Date.parse(run.ranAt) : NaN;
      const cadenceLimit = GATE_CADENCE_COMMITS[id] ?? 3;
      const hasCommitCount =
        gateCommitsBehind &&
        typeof gateCommitsBehind[id] === 'number' &&
        Number.isFinite(gateCommitsBehind[id]);
      const commitsBehind = hasCommitCount ? Math.max(0, Math.round(gateCommitsBehind[id])) : null;
      const timeStale = Boolean(Number.isFinite(headMs) && Number.isFinite(runMs) && runMs < headMs - 60_000);
      const overdue = commitsBehind !== null ? commitsBehind > cadenceLimit : timeStale;
      const status =
        run.status === 'ok' || run.status === 'warn' || run.status === 'fail'
          ? run.status
          : run.ok
            ? 'ok'
            : 'fail';
      const detail = typeof run.detail === 'string' && run.detail ? run.detail : run.ok ? 'PASS' : 'FAIL';
      items.push({
        id: `gate-${id}`,
        gateKey: id,
        label: gateLabels[id] || id,
        status,
        detail,
        ranAt: run.ranAt || null,
        durationMs: Number(run.durationMs) || 0,
        stale: overdue,
        overdue,
        commitsBehind,
        cadenceLimit,
        hasLog: Boolean(run.hasLog),
      });
    }
  }

  return { items };
}

export function evaluateHarnessHealth({ gates = null, roadmap = null, harnessReview = null } = {}) {
  const gateItems = Array.isArray(gates?.items) ? gates.items : [];
  const overdueGates = gateItems
    .filter((g) => g.overdue)
    .map((g) => ({
      id: g.gateKey || g.id,
      label: g.label,
      commitsBehind: g.commitsBehind,
      cadenceLimit: g.cadenceLimit,
    }));

  const cadenceSlices = Math.max(1, Number(harnessReview?.cadenceSlices) || 4);
  const lastReviewedDoneCount =
    typeof harnessReview?.lastReviewedDoneCount === 'number'
      ? harnessReview.lastReviewedDoneCount
      : 0;
  const doneCount =
    typeof roadmap?.totalDoneSlicesAllStacks === 'number'
      ? roadmap.totalDoneSlicesAllStacks
      : Number(roadmap?.doneCount) || 0;
  const slicesSinceReview = Math.max(0, doneCount - lastReviewedDoneCount);
  const reviewDue = slicesSinceReview >= cadenceSlices || overdueGates.length >= 2;

  return {
    status: overdueGates.length > 0 || reviewDue ? 'warn' : 'ok',
    overdueCount: overdueGates.length,
    overdueGates,
    lastReviewedAt: harnessReview?.lastReviewedAt || null,
    lastReviewedSlice: harnessReview?.lastReviewedSlice || null,
    slicesSinceReview,
    cadenceSlices,
    reviewDue,
  };
}

export function summarizeGovernance({ adrs = [], traps = [] } = {}) {
  const cleanAdrs = Array.isArray(adrs) ? adrs.map((a) => String(a)) : [];
  const cleanTraps = Array.isArray(traps) ? [...new Set(traps.map((t) => String(t)))].sort() : [];
  return {
    adrCount: cleanAdrs.length,
    adrs: cleanAdrs,
    trapCount: cleanTraps.length,
    traps: cleanTraps,
  };
}

export function evaluateOrbitSecOutput(rawOutput = '', exitCode = 0, repoSlug = 'orbit-security') {
  const lines = String(rawOutput || '').split(/\r?\n/);
  const slugLower = String(repoSlug || '').toLowerCase();
  const hostWarnings = [];
  let repoFlagged = false;

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const lower = trimmed.toLowerCase();
    if (trimmed.startsWith('[!]')) hostWarnings.push(trimmed);
    if (
      slugLower &&
      lower.includes(slugLower) &&
      (lower.includes('osv=') ||
        lower.includes('gitleaks=') ||
        lower.includes('vulns') ||
        lower.includes('alert') ||
        lower.includes('fail'))
    ) {
      repoFlagged = true;
    }
  }

  if (repoFlagged) {
    return { ok: false, status: 'fail', detail: 'REPO FAIL', repoClean: false, hostWarnings };
  }
  if (Number(exitCode) === 0 && hostWarnings.length === 0) {
    return { ok: true, status: 'ok', detail: 'PASS', repoClean: true, hostWarnings: [] };
  }
  return { ok: true, status: 'warn', detail: 'REPO OK (Host Adv)', repoClean: true, hostWarnings };
}

/**
 * Validate a relative repository file path for /api/file and /api/diff.
 * Strictly blocks traversal, .git/, .env secrets, and key files.
 */
export function resolveSafeRepoFile(rootDir, relPath) {
  if (!rootDir || typeof relPath !== 'string') return { ok: false, reason: 'Missing file path' };
  if (relPath.includes('\0')) return { ok: false, reason: 'Invalid null byte' };
  const norm = relPath.replace(/\\/g, '/').replace(/^\.\//, '').trim();
  if (
    !norm ||
    norm.startsWith('/') ||
    /^[A-Za-z]:/.test(norm) ||
    norm.split('/').includes('..')
  ) {
    return { ok: false, reason: 'Invalid or traversal path disallowed' };
  }
  if (SENSITIVE_FILE_PATTERNS.some((re) => re.test(norm))) {
    return { ok: false, reason: 'Restricted or secret file blocked' };
  }
  const resolvedRoot = path.resolve(rootDir);
  const absPath = path.resolve(resolvedRoot, norm);
  const rel = path.relative(resolvedRoot, absPath);
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    return { ok: false, reason: 'Path escapes repository root' };
  }
  try {
    const realRoot = fs.realpathSync(resolvedRoot);
    const realAbs = fs.realpathSync(absPath);
    const realRel = path.relative(realRoot, realAbs);
    if (!realRel || realRel.startsWith('..') || path.isAbsolute(realRel)) {
      return { ok: false, reason: 'Symlink escapes repository root' };
    }
  } catch {
    // Non-existent path is handled by caller after containment check
  }
  return { ok: true, relPath: norm, absPath };
}

/**
 * Safely embed JSON snapshot into HTML without risking script-tag breakout.
 */
export function renderDashboardHtml(templateHtml, snapshot) {
  const safeJson = JSON.stringify(snapshot)
    .replace(/</g, '\\u003c')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
  return String(templateHtml).replace('__SNAPSHOT_JSON__', safeJson);
}
