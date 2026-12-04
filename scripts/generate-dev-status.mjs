import path from 'node:path';
import {
  ROOT_DIR,
  OUT_JSON_PATH,
  OUT_HTML_PATH,
  collectDevStatus,
} from './devStatusCollector.mjs';

function main() {
  const skipTests = process.argv.includes('--skip-tests');
  const snapshot = collectDevStatus({ skipTests, writeArtifacts: true });
  const rm = snapshot.roadmap;
  const tests = snapshot.tests;
  const drift = snapshot.driftRadar;

  const testLine = tests
    ? `${tests.passedTests}/${tests.totalTests} core tests`
    : 'tests cached/skipped';
  console.log(
    `[orbit-status] v${snapshot.version} · ${rm.activeStackName || rm.activeStackId}: ${rm.doneCount}/${rm.totalSlices} (${rm.percent}%) · Next: ${rm.nextSlice?.id || 'done'}`
  );
  console.log(
    `[orbit-status] Verification: ${testLine} · Landing/Docs: ${snapshot.landingDocsParity.identicalCount}/${snapshot.landingDocsParity.sharedCount} · Drift alerts: ${drift.totalCount} (${drift.failCount} fail, ${drift.warnCount} warn)`
  );
  console.log(
    `[orbit-status] Wrote ${path.relative(ROOT_DIR, OUT_JSON_PATH)} & ${path.relative(ROOT_DIR, OUT_HTML_PATH)}`
  );
}

main();
