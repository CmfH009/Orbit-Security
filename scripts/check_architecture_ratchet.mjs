#!/usr/bin/env node
/**
 * Orbit Security Architecture Budget Ratchet Gate (Slice 3.3).
 *
 * Enforces:
 * 1. Zero retired ops/briefing/social modules inside src/orbit_security/
 * 2. Zero retired outreach/social scripts inside scripts/
 * 3. Zero landing/ <-> docs/ byte drift and zero roadmap disk drift
 * 4. Monotonic module line-count ratchet (no new file > 1,200L; grandfathered files cannot grow)
 * 5. Monotonic landing HTML weight ratchet (no new HTML page > 100 KB; grandfathered index.html cannot grow)
 */

import { collectDevStatus } from './devStatusCollector.mjs';

const GRANDFATHERED_PY_CAPS = Object.freeze({
  'src/orbit_security/radar_telemetry.py': 2088,
  'src/orbit_security/client_bundle_exporter.py': 1436,
  'src/orbit_security/cloud_sentinels.py': 1405,
  'src/orbit_security/inbox_agent.py': 1271,
});

const GRANDFATHERED_HTML_KB_CAPS = Object.freeze({
  'landing/index.html': 310.0,
});

export function evaluateArchitectureRatchet(snapshot) {
  const failures = [];
  const cb = snapshot.codebase || {};
  const sp = snapshot.scriptsSprawl || {};
  const lp = snapshot.landingPages || {};
  const warnLines = Number(cb.warnLines) || 1200;
  const warnKb = Number(lp.warnKb) || 100;

  if ((cb.retiredFiles || 0) > 0) {
    failures.push(`Retired modules leaked into src/orbit_security/: ${cb.retiredFiles} file(s)`);
  }

  if ((sp.legacy_marketing || 0) > 0) {
    failures.push(`Retired outreach/social scripts leaked into scripts/: ${sp.legacy_marketing} script(s)`);
  }

  if (snapshot.landingDocsParity && !snapshot.landingDocsParity.inSync) {
    failures.push(`landing/ <-> docs/ parity drift: ${snapshot.landingDocsParity.mismatchedCount} file(s)`);
  }

  const roadmapDrift = snapshot.roadmap?.driftWarnings || [];
  if (roadmapDrift.length > 0) {
    failures.push(`Roadmap disk drift on done slices: ${roadmapDrift.map((d) => d.path).join(', ')}`);
  }

  for (const mod of cb.topModules || []) {
    if (mod.lines <= warnLines) continue;
    const cap = GRANDFATHERED_PY_CAPS[mod.path];
    if (cap === undefined) {
      failures.push(`New Python module bloat (> ${warnLines}L): ${mod.path} is ${mod.lines}L`);
    } else if (mod.lines > cap) {
      failures.push(`Grandfathered module grew past ratchet cap (${cap}L): ${mod.path} is ${mod.lines}L`);
    }
  }

  for (const page of lp.bloatedPages || []) {
    const capKb = GRANDFATHERED_HTML_KB_CAPS[page.path];
    if (capKb === undefined) {
      failures.push(`New HTML page bloat (> ${warnKb} KB): ${page.path} is ${page.kb} KB`);
    } else if (page.kb > capKb) {
      failures.push(`Grandfathered HTML page grew past ratchet cap (${capKb} KB): ${page.path} is ${page.kb} KB`);
    }
  }

  return {
    ok: failures.length === 0,
    failures,
    summary: {
      totalPyModules: cb.totalFiles || 0,
      withinTargetPct: cb.withinTargetPct ?? 100,
      overWarnCount: cb.overWarnCount || 0,
      retiredPyModules: cb.retiredFiles || 0,
      retiredScripts: sp.legacy_marketing || 0,
      bloatedHtmlPages: lp.bloatedCount || 0,
    },
  };
}

function main() {
  const snapshot = collectDevStatus({ skipTests: true, writeArtifacts: false });
  const result = evaluateArchitectureRatchet(snapshot);
  const s = result.summary;
  console.log(
    `[orbit-ratchet] py=${s.totalPyModules} (${s.withinTargetPct}% <=800L, ${s.overWarnCount} >1200L, ${s.retiredPyModules} retired) · legacy_scripts=${s.retiredScripts} · bloated_html=${s.bloatedHtmlPages}`
  );
  if (!result.ok) {
    for (const f of result.failures) {
      console.error(`[FAIL] ${f}`);
    }
    process.exit(1);
  }
  console.log('[OK] Architecture budget ratchet passed.');
}

if (import.meta.url === `file://${process.argv[1].replace(/\\/g, '/')}` || process.argv[1]?.endsWith('check_architecture_ratchet.mjs')) {
  main();
}
