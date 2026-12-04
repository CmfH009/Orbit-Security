import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  assembleHtml,
  loadPartials,
  parseDirectiveAttrs,
  readPackageVersion,
  renderPartial,
  runPartialAssembler,
  DEFAULT_ASSET_VERSION,
} from '../scripts/build-landing-partials.mjs';

test('parseDirectiveAttrs extracts quoted key/value pairs cleanly', () => {
  assert.deepEqual(parseDirectiveAttrs(' active="features" prefix="../" footnotes="true" '), {
    active: 'features',
    prefix: '../',
    footnotes: 'true',
  });
});

test('renderPartial resolves prefix, aria-current, package version, and footnotes', () => {
  const partials = loadPartials();
  const version = readPackageVersion();

  const header = renderPartial('header', { active: 'features', prefix: '../' }, partials, {
    version,
    assetVersion: DEFAULT_ASSET_VERSION,
  });
  assert.match(header, /href="\.\.\/features\.html" aria-current="page"/);
  assert.match(header, /href="\.\.\/index\.html#pricing"/);
  assert.match(header, /id="header-tour-btn"/);
  assert.match(header, /id="mobile-header-tour-btn"/);
  assert.match(header, /id="audio-toggle-btn"/);
  assert.doesNotMatch(header, /aria-label="Primary Navigation"/);

  const footer = renderPartial('footer', { footnotes: 'true', prefix: '' }, partials, {
    version,
    assetVersion: DEFAULT_ASSET_VERSION,
  });
  assert.match(footer, new RegExp(`v${version.replace(/\./g, '\\.')}`));
  assert.match(footer, /2026-10-22/);
  assert.match(footer, /benchmark\/index\.html/);
  assert.match(footer, /refunds\.html/);

  const meta = renderPartial('meta', { prefix: '../' }, partials, {
    version,
    assetVersion: DEFAULT_ASSET_VERSION,
  });
  assert.match(meta, new RegExp(`\\.\\./assets/styles\\.min\\.css\\?v=${DEFAULT_ASSET_VERSION}`));
});

test('assembleHtml is idempotent and runPartialAssembler detects drift in --check mode', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'orbit-partials-'));
  try {
    const landingDir = path.join(tmpDir, 'landing');
    fs.mkdirSync(landingDir, { recursive: true });
    const samplePage = path.join(landingDir, 'demo.html');
    fs.writeFileSync(
      samplePage,
      [
        '<!DOCTYPE html>',
        '<html lang="en">',
        '<head>',
        '  <!-- @partial:meta prefix="" -->',
        '  <!-- /@partial:meta -->',
        '</head>',
        '<body>',
        '  <!-- @partial:header active="features" prefix="" -->',
        '  <!-- /@partial:header -->',
        '  <main id="main-content"><h1>Demo</h1></main>',
        '  <!-- @partial:footer footnotes="false" prefix="" -->',
        '  <!-- /@partial:footer -->',
        '</body>',
        '</html>',
      ].join('\n'),
      'utf8'
    );

    const driftBefore = runPartialAssembler({ landingDir, check: true });
    assert.equal(driftBefore.ok, false);
    assert.deepEqual(driftBefore.drifted, ['demo.html']);

    const assembled = runPartialAssembler({ landingDir, check: false });
    assert.equal(assembled.ok, true);
    assert.equal(assembled.totalDirectives, 3);
    assert.deepEqual(assembled.touched, ['demo.html']);

    const checkAfter = runPartialAssembler({ landingDir, check: true });
    assert.equal(checkAfter.ok, true);
    assert.deepEqual(checkAfter.drifted, []);

    const once = fs.readFileSync(samplePage, 'utf8');
    const partials = loadPartials();
    const twice = assembleHtml(once, partials, { version: readPackageVersion() });
    assert.equal(twice.changed, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
