#!/usr/bin/env node
/**
 * Orbit Security Zero-Dep HTML Partial Assembler (Slice 4.1).
 *
 * Replaces bounded comment directives in landing/*.html with canonical partials
 * from landing/partials/ (meta, header, nav, footer) while resolving relative
 * path prefixes, active aria-current navigation state, package.json version,
 * and unified asset ?v= tokens.
 *
 * Directive syntax:
 *   <!-- @partial:meta prefix="" -->
 *   ...assembled HTML...
 *   <!-- /@partial:meta -->
 *
 *   <!-- @partial:header active="index" prefix="" -->
 *   ...assembled HTML...
 *   <!-- /@partial:header -->
 *
 *   <!-- @partial:footer footnotes="true" prefix="" -->
 *   ...assembled HTML...
 *   <!-- /@partial:footer -->
 *
 * Usage:
 *   node scripts/build-landing-partials.mjs          # Assemble in-place
 *   node scripts/build-landing-partials.mjs --check  # Verify zero drift (CI)
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
export const REPO_ROOT = path.resolve(__dirname, '..');
export const DEFAULT_LANDING_DIR = path.join(REPO_ROOT, 'landing');
export const DEFAULT_PARTIALS_DIR = path.join(DEFAULT_LANDING_DIR, 'partials');
export const DEFAULT_ASSET_VERSION = '20261202v2';

const DIRECTIVE_RE =
  /([ \t]*)<!--\s*@partial:([a-zA-Z0-9_-]+)([^>]*?)-->[\s\S]*?<!--\s*\/@partial:\2\s*-->/g;

export function parseDirectiveAttrs(rawAttrs = '') {
  const attrs = {};
  const attrRe = /([a-zA-Z0-9_-]+)\s*=\s*"([^"]*)"/g;
  let match;
  while ((match = attrRe.exec(rawAttrs)) !== null) {
    attrs[match[1]] = match[2];
  }
  return attrs;
}

export function loadPartials(partialsDir = DEFAULT_PARTIALS_DIR) {
  const partials = {};
  if (!fs.existsSync(partialsDir)) {
    throw new Error(`Partials directory not found: ${partialsDir}`);
  }
  for (const name of ['meta', 'nav', 'header', 'footer']) {
    const fp = path.join(partialsDir, `${name}.html`);
    if (!fs.existsSync(fp)) {
      throw new Error(`Missing required partial: ${fp}`);
    }
    partials[name] = fs.readFileSync(fp, 'utf8').replace(/\r\n/g, '\n').trimEnd();
  }
  return partials;
}

export function readPackageVersion(repoRoot = REPO_ROOT) {
  const pkgPath = path.join(repoRoot, 'package.json');
  if (!fs.existsSync(pkgPath)) return '1.2.5';
  try {
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    return String(pkg.version || '1.2.5');
  } catch {
    return '1.2.5';
  }
}

export function buildFootnotesHtml(prefix = '') {
  return [
    '        <div class="mt-8 pt-6 border-t border-slate-800/80 text-xs text-slate-400 font-sans space-y-2 mb-6">',
    '            <p>',
    '                <strong class="text-slate-300">* Latency Methodology Note (Measured 2026-10-22):</strong>',
    `                4.1s (4,063 ms) median active processing time per domain audit (scanner + network, throttle sleeps removed; 5,907 ms p95) across 25 live audits. Wall-clock duration is ~19.2s when governed by the strict 1 req/sec per host politeness limit. Open benchmark data published at <a href="${prefix}benchmark/index.html" class="text-cyan-400 hover:underline">/benchmark/</a>.`,
    '            </p>',
    '            <p>',
    '                <strong class="text-slate-300">&dagger; Signature Coverage Methodology Note (Audited 2026-10-22):</strong>',
    '                52 provider signatures carrying 76 distinct provider fingerprints and 69 distinct dangling hostname classes, with 3 providers additionally verified by NXDOMAIN. Takeover reported only upon confirmed CNAME pattern match AND provider fingerprint response.',
    '            </p>',
    '            <p>',
    '                <strong class="text-slate-300">&ddagger; Retainer Economics Methodology Note (Illustrative Model, 2026-10-22):</strong>',
    '                Illustrative agency model based on 25 client domains on a $250/mo security care plan ($75,000/yr gross retainer billings) against an Orbit Growth tier subscription ($59/mo, or $708/yr fixed software cost), leaving $74,292/yr before agency labor and overhead. Projection only — not measured customer ROI.',
    '            </p>',
    '        </div>',
  ].join('\n');
}

export function renderPartial(name, attrs = {}, partials, context = {}) {
  const prefix = attrs.prefix ?? '';
  const active = attrs.active ?? '';
  const version = context.version ?? '1.2.5';
  const assetVersion = context.assetVersion ?? DEFAULT_ASSET_VERSION;
  const homeHref = active === 'index' ? '#' : `${prefix}index.html`;
  const pricingHref = active === 'index' ? '#pricing' : `${prefix}index.html#pricing`;

  const applyTokens = (tpl) =>
    tpl
      .replace(/\{\{PREFIX\}\}/g, prefix)
      .replace(/\{\{VERSION\}\}/g, version)
      .replace(/\{\{ASSET_VERSION\}\}/g, assetVersion)
      .replace(/\{\{HOME_HREF\}\}/g, homeHref)
      .replace(/\{\{PRICING_HREF\}\}/g, pricingHref)
      .replace(/\{\{ACTIVE:([a-zA-Z0-9_-]+)\}\}/g, (_m, key) =>
        key === active ? ' aria-current="page"' : ''
      );

  if (name === 'nav') {
    return applyTokens(partials.nav);
  }
  if (name === 'header') {
    const navRendered = applyTokens(partials.nav)
      .split('\n')
      .map((line, idx) => (idx === 0 ? line : `        ${line}`))
      .join('\n');
    return applyTokens(partials.header).replace('{{NAV_PARTIAL}}', navRendered);
  }
  if (name === 'footer') {
    const includeFootnotes = attrs.footnotes === 'true';
    const footnotesBlock = includeFootnotes ? `${buildFootnotesHtml(prefix)}\n` : '';
    return applyTokens(partials.footer).replace('{{FOOTNOTES}}', footnotesBlock);
  }
  if (name === 'meta') {
    return applyTokens(partials.meta);
  }
  throw new Error(`Unknown partial directive: @partial:${name}`);
}

export function assembleHtml(html, partials, context = {}) {
  const eol = html.includes('\r\n') ? '\r\n' : '\n';
  const normalized = html.replace(/\r\n/g, '\n');
  let replacements = 0;

  const updated = normalized.replace(DIRECTIVE_RE, (_full, indent, name, rawAttrs) => {
    const attrs = parseDirectiveAttrs(rawAttrs);
    const rendered = renderPartial(name, attrs, partials, context);
    const indented = rendered
      .split('\n')
      .map((line) => (line.length ? `${indent}${line}` : ''))
      .join('\n');
    replacements += 1;
    return `${indent}<!-- @partial:${name}${rawAttrs}-->\n${indented}\n${indent}<!-- /@partial:${name} -->`;
  });

  const restored = eol === '\r\n' ? updated.replace(/\n/g, '\r\n') : updated;
  return {
    html: restored,
    changed: restored !== html,
    replacements,
  };
}

function collectHtmlFiles(rootDir) {
  const files = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === 'partials' || entry.name === 'assets') continue;
        walk(full);
      } else if (entry.isFile() && entry.name.endsWith('.html')) {
        files.push(full);
      }
    }
  };
  walk(rootDir);
  return files.sort();
}

export function runPartialAssembler({
  landingDir = DEFAULT_LANDING_DIR,
  partialsDir = DEFAULT_PARTIALS_DIR,
  repoRoot = REPO_ROOT,
  check = false,
  assetVersion = DEFAULT_ASSET_VERSION,
} = {}) {
  const partials = loadPartials(partialsDir);
  const version = readPackageVersion(repoRoot);
  const htmlFiles = collectHtmlFiles(landingDir);
  const touched = [];
  const drifted = [];
  let totalDirectives = 0;

  for (const fp of htmlFiles) {
    const original = fs.readFileSync(fp, 'utf8');
    if (!original.includes('@partial:')) continue;
    const { html, changed, replacements } = assembleHtml(original, partials, {
      version,
      assetVersion,
    });
    totalDirectives += replacements;
    const rel = path.relative(landingDir, fp).replace(/\\/g, '/');
    if (changed) {
      drifted.push(rel);
      if (!check) {
        fs.writeFileSync(fp, html, 'utf8');
        touched.push(rel);
      }
    }
  }

  return {
    ok: !check || drifted.length === 0,
    version,
    assetVersion,
    scannedFiles: htmlFiles.length,
    totalDirectives,
    touched,
    drifted,
  };
}

function main() {
  const check = process.argv.includes('--check');
  const result = runPartialAssembler({ check });
  if (check) {
    if (!result.ok) {
      console.error(
        `[FAIL] Partial chrome drift in ${result.drifted.length} page(s): ${result.drifted.join(', ')}. Run: npm run build:partials`
      );
      process.exit(1);
    }
    console.log(
      `[OK] Landing partials verified (${result.totalDirectives} directive(s) across ${result.scannedFiles} HTML page(s), v${result.version}, assets ?v=${result.assetVersion}).`
    );
    return;
  }
  console.log(
    `[OK] Assembled ${result.totalDirectives} partial directive(s); updated ${result.touched.length} page(s) (v${result.version}, assets ?v=${result.assetVersion}).`
  );
}

if (
  import.meta.url === `file://${process.argv[1]?.replace(/\\/g, '/')}` ||
  process.argv[1]?.endsWith('build-landing-partials.mjs')
) {
  main();
}
