/**
 * Orbit Security - SimpleCat Visuals & Horizontal Scroll Verification Suite
 * Empirically tests:
 * 1. Horizontal scroll mask classes & responsive indicators
 * 2. SimpleCat floating dock (#simple-cat-dock) z-index, safe-area insets, and modal suppression
 * 3. SimpleCat modal layout, mobile collision protection, and touch scrolling
 * 4. Astro-Cat copilot HUD flip and speech bubble viewport boundary clamping
 * 5. 100% byte-for-byte SHA-256 parity between docs/ and landing/
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const assert = require('assert');

console.log('--- STARTING SIMPLECAT VISUALS & HORIZONTAL SCROLL TEST SUITE ---');

// Helper to compute sha256
function sha256(filePath) {
    return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

const docsIndexPath = path.join(__dirname, '..', 'docs', 'index.html');
const landingIndexPath = path.join(__dirname, '..', 'landing', 'index.html');
const docsCatPath = path.join(__dirname, '..', 'docs', 'assets', 'simple_cat.js');
const landingCatPath = path.join(__dirname, '..', 'landing', 'assets', 'simple_cat.js');
const docsCatDataPath = path.join(__dirname, '..', 'docs', 'assets', 'simple_cat_data.js');
const landingCatDataPath = path.join(__dirname, '..', 'landing', 'assets', 'simple_cat_data.js');
const docsRadarPath = path.join(__dirname, '..', 'docs', 'assets', 'orbit_radar.js');
const landingRadarPath = path.join(__dirname, '..', 'landing', 'assets', 'orbit_radar.js');

const docsLandingUiPath = path.join(__dirname, '..', 'docs', 'assets', 'landing_ui.js');
const landingLandingUiPath = path.join(__dirname, '..', 'landing', 'assets', 'landing_ui.js');

const docsIndexHtml = fs.readFileSync(docsIndexPath, 'utf8');
const docsFeaturesHtml = fs.readFileSync(path.join(__dirname, '..', 'docs', 'features.html'), 'utf8');
const docsShowcaseHtml = fs.readFileSync(path.join(__dirname, '..', 'docs', 'showcase.html'), 'utf8');
const docsFaqHtml = fs.readFileSync(path.join(__dirname, '..', 'docs', 'faq.html'), 'utf8');
const docsCatJs = fs.readFileSync(docsCatPath, 'utf8');
const docsCatDataJs = fs.readFileSync(docsCatDataPath, 'utf8');
const docsRadarJs = fs.readFileSync(docsRadarPath, 'utf8');
const docsLandingUiJs = fs.readFileSync(docsLandingUiPath, 'utf8');
const docsStylesCss = fs.readFileSync(path.join(__dirname, '..', 'docs', 'assets', 'styles.min.css'), 'utf8');
const docsCatAll = docsCatDataJs + '\n' + docsCatJs + '\n' + docsStylesCss;

let testCount = 0;
function test(name, fn) {
    testCount++;
    try {
        fn();
        console.log(`✓ [${testCount}] ${name}`);
    } catch (e) {
        console.error(`✗ [${testCount}] FAILED: ${name}`);
        console.error(e);
        process.exit(1);
    }
}

// 1. HORIZONTAL SCROLL MASK UTILITIES
test('Universal horizontal scroll mask utilities present in compiled styles.min.css', () => {
    assert(docsStylesCss.includes('.scroll-indicate-x'), 'Missing .scroll-indicate-x in styles.min.css');
    assert(docsStylesCss.includes('.scroll-fade-r'), 'Missing .scroll-fade-r in styles.min.css');
    assert(docsStylesCss.includes('.scroll-fade-l'), 'Missing .scroll-fade-l in styles.min.css');
    assert(docsStylesCss.includes('.scroll-fade-both'), 'Missing .scroll-fade-both in styles.min.css');
    assert(docsStylesCss.includes('.scroll-cyber-x'), 'Missing .scroll-cyber-x in styles.min.css');
});

test('Universal horizontal scroll mask utilities compiled into styles.min.css', () => {
    assert(docsStylesCss.includes('.scroll-indicate-x'), 'Missing .scroll-indicate-x in styles.min.css');
    assert(docsStylesCss.includes('.scroll-fade-r'), 'Missing .scroll-fade-r in styles.min.css');
    assert(docsStylesCss.includes('.scroll-fade-l'), 'Missing .scroll-fade-l in styles.min.css');
    assert(docsStylesCss.includes('.scroll-fade-both'), 'Missing .scroll-fade-both in styles.min.css');
    assert(docsStylesCss.includes('.scroll-cyber-x'), 'Missing .scroll-cyber-x in styles.min.css');
});

// 2. HORIZONTAL SCROLL CONTAINERS HOOKED UP
test('SimpleCat quick-jump chips have horizontal scroll mask & cyber scrollbar', () => {
    assert(docsCatJs.includes('id="cat-quick-chips" class="flex items-center gap-1.5 py-2.5 overflow-x-auto border-b border-slate-800 text-[10px] font-mono no-scrollbar scroll-indicate-x scroll-fade-r scroll-cyber-x"'), 'Quick chips missing scroll classes');
});

test('SimpleCat modal tabs have horizontal scroll mask & cyber scrollbar', () => {
    assert(docsCatJs.includes('overflow-x-auto text-xs font-mono no-scrollbar scroll-indicate-x scroll-fade-r scroll-cyber-x"'), 'Modal tabs missing scroll classes');
});

test('Audit HUD tabs in orbit_radar.js have horizontal scroll mask & cyber scrollbar', () => {
    assert(docsRadarJs.includes('overflow-x-auto pb-1.5 -mx-1 px-1 no-scrollbar scroll-indicate-x scroll-fade-r scroll-cyber-x'), 'Audit HUD tabs missing scroll classes');
});

test('Scenario Simulator Report Views have horizontal scroll mask & cyber scrollbar', () => {
    assert(docsFeaturesHtml.includes('overflow-x-auto pb-2 lg:pb-0 -mx-2 px-2 no-scrollbar scroll-indicate-x scroll-fade-r scroll-cyber-x'), 'Report views missing scroll classes');
});

test('Steal Our Pitch drawer tabs have horizontal scroll mask & cyber scrollbar', () => {
    assert(docsFeaturesHtml.includes('overflow-x-auto pb-1 md:pb-0 no-scrollbar scroll-indicate-x scroll-fade-r scroll-cyber-x'), 'Pitch tabs missing scroll classes');
});

test('Flipbook Page 2 Subdomain Matrix table has horizontal scroll mask & cyber scrollbar', () => {
    assert(docsFeaturesHtml.includes('overflow-x-auto scroll-indicate-x scroll-fade-r scroll-cyber-x'), 'Flipbook table missing scroll classes');
});

// 3. SIMPLECAT FLOATING DOCK & MODAL COLLISION ISOLATION
test('#simple-cat-dock uses z-45 to avoid colliding with z-50 modals & navigation', () => {
    assert(docsCatJs.includes('dockEl.className = "fixed bottom-4 right-4 sm:bottom-6 sm:right-6 z-45 flex items-center gap-2";'), 'Dock should use z-45');
    assert(docsStylesCss.includes('#simple-cat-dock{'), 'styles.min.css must target #simple-cat-dock');
    assert(!docsIndexHtml.includes('#simple-cat-floating {'), 'Stale #simple-cat-floating selector should be removed');
});

test('#simple-cat-dock includes safe-area-inset padding for mobile home indicator bars', () => {
    assert(docsStylesCss.includes('safe-area-inset-bottom'), 'Missing safe-area-inset-bottom on dock in styles.min.css');
    assert(docsStylesCss.includes('safe-area-inset-right'), 'Missing safe-area-inset-right on dock in styles.min.css');
});

test('body.modal-open and body.drawer-open cleanly suppress #simple-cat-dock', () => {
    assert(docsStylesCss.includes('body.drawer-open #simple-cat-dock'), 'Drawer open rule missing in styles.min.css');
    assert(docsStylesCss.includes('body.modal-open #simple-cat-dock'), 'Modal open rule missing in styles.min.css');
});

test('showSimpleCatDialog and hideSimpleCatDialog toggle body.modal-open', () => {
    assert(docsCatJs.includes("document.body.classList.add('modal-open');"), 'showSimpleCatDialog should add modal-open');
    assert(docsCatJs.includes("document.body.classList.remove('modal-open');"), 'hideSimpleCatDialog should remove modal-open');
});

test('openPdfFlipbookModal and closePdfFlipbookModal toggle body.modal-open', () => {
    assert(docsLandingUiJs.includes("document.body.classList.add('modal-open');"), 'openPdfFlipbookModal should add modal-open');
    assert(docsLandingUiJs.includes("document.body.classList.remove('modal-open');"), 'closePdfFlipbookModal should remove modal-open');
});

test('showKeyboardHud and hideKeyboardHud toggle body.modal-open', () => {
    assert(docsRadarJs.includes("document.body.classList.add('modal-open');"), 'showKeyboardHud should add modal-open');
    assert(docsRadarJs.includes("document.body.classList.remove('modal-open');"), 'hideKeyboardHud should remove modal-open');
});

// 4. SIMPLECAT MODAL LAYOUT & MOBILE COLLISION PREVENTION
test('SimpleCat dialog modal header has pr-12 to prevent title overlap with close button on mobile', () => {
    assert(docsCatJs.includes('<div class="flex items-center gap-3 pr-12 sm:pr-0">'), 'Modal header missing pr-12 collision protection');
});

test('SimpleCat dialog scrollable content container includes -webkit-overflow-scrolling: touch', () => {
    assert(docsCatJs.includes('-webkit-overflow-scrolling: touch;'), 'Modal tab content missing touch momentum scroll');
});

// 5. ASTRO-CAT COPILOT HUD & SPEECH BUBBLE VIEWPORT BOUNDARY CLAMPING
test('Astro-Cat Copilot HUD dynamically flips above cat when near bottom edge', () => {
    assert(docsCatJs.includes('visualY > window.innerHeight - 130'), 'Missing HUD flip threshold check');
    assert(docsCatJs.includes('hud.classList.add("astro-hud-above")'), 'Missing astro-hud-above class addition');
    assert(docsStylesCss.includes('.astro-hud.astro-hud-above'), 'Missing .astro-hud.astro-hud-above style in styles.min.css');
});

test('Astro-Cat Copilot HUD clamps horizontal offset to prevent off-screen clipping', () => {
    assert(docsCatJs.includes('catCenterX - hudHalfWidth < 12'), 'Missing left edge HUD clamping');
    assert(docsCatJs.includes('catCenterX + hudHalfWidth > window.innerWidth - 12'), 'Missing right edge HUD clamping');
});

test('Astro-Cat Speech Bubble strictly clamps bubbleY within viewport boundaries and clears sticky header', () => {
    assert(docsCatJs.includes('bubbleY = Math.max(minBubbleY, Math.min(window.innerHeight - bubbleH - 12, bubbleY));'), 'Speech bubble missing header-safe Y viewport clamping');
});

// 6. PUBLIC API & SCROLL OBSERVER EXPORTS
test('SimpleCat public API exports initScrollIndicators and updateScrollMask', () => {
    assert(docsCatJs.includes('initScrollIndicators: initAllScrollIndicators'), 'Missing initScrollIndicators export');
    assert(docsCatJs.includes('updateScrollMask: updateScrollMask'), 'Missing updateScrollMask export');
});

// 7. WHITE-LABEL FLIPBOOK RESPONSIVE HEADER REFACTORING
test('Flipbook modal header separates title and close button on mobile with dedicated scrollbar', () => {
    assert(docsFeaturesHtml.includes('class="sm:hidden text-slate-400 hover:text-white font-arcade text-xs min-w-[40px] min-h-[40px] px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 cursor-pointer flex items-center justify-center">✕</button>'), 'Flipbook modal missing mobile close button');
    assert(docsFeaturesHtml.includes('class="hidden sm:inline-flex text-slate-400 hover:text-white font-arcade text-xs min-w-[38px] min-h-[38px] px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 cursor-pointer items-center justify-center">✕</button>'), 'Flipbook modal missing desktop close button');
});

test('Flipbook modal footer clean Tailwind classes without malformed inline styles', () => {
    assert(!docsFeaturesHtml.includes('sm:flex-direction:row'), 'Malformed inline style sm:flex-direction:row must be removed');
});

// 7b. SIMPLECAT CLOSE BUTTON & ARCADE STYLING
test('SimpleCat dialog close button (#cat-close-btn) matches flipbook 38x38px arcade styling', () => {
    assert(docsCatJs.includes('id="cat-close-btn"'), 'Missing #cat-close-btn');
    assert(docsCatJs.includes('min-w-[38px] min-h-[38px]'), 'cat-close-btn must be 38x38px');
    assert(docsCatJs.includes('font-arcade text-xs'), 'cat-close-btn must use font-arcade text-xs');
});

// 7c. RETRO 16-BIT ORBITAL SPACE STATION DOCK
test('Space Station Dock (#space-station-pod) contains observation dome and solar wings', () => {
    assert(docsCatJs.includes('id="space-station-pod"'), 'Missing #space-station-pod');
    assert(docsCatJs.includes('getSpaceStationSVG'), 'Missing getSpaceStationSVG helper');
    assert(docsCatJs.includes('station-cat-pilot'), 'Missing station-cat-pilot in space station SVG');
    assert(docsCatJs.includes('solar-wing-left'), 'Missing solar wings in space station SVG');
    assert(docsCatJs.includes('station-beacon'), 'Missing antenna beacon in space station SVG');
});

// 7d. MOBILE TOUCHSCREEN ACTION DRAWER (>=44PX TOUCH TARGETS)
test('Mobile touchscreen action drawer (#station-touch-drawer) provides ergonomic >=44px touch targets', () => {
    assert(docsCatJs.includes('station-touch-drawer'), 'Missing #station-touch-drawer');
    assert(docsCatJs.includes('id="touch-launch-btn"'), 'Missing #touch-launch-btn');
    assert(docsCatJs.includes('id="touch-tour-btn"'), 'Missing #touch-tour-btn');
    assert(docsCatJs.includes('id="touch-treats-btn"'), 'Missing #touch-treats-btn');
    assert(docsCatJs.includes('id="touch-pet-btn"'), 'Missing #touch-pet-btn');
    assert(docsCatJs.includes('id="touch-patrol-btn"'), 'Missing #touch-patrol-btn');
    assert(docsCatJs.includes('id="touch-decode-btn"'), 'Missing #touch-decode-btn');
    assert(docsCatJs.includes('min-h-[46px]'), 'Touch drawer buttons must enforce ergonomic >=44px touch targets');
});

// 7e. ASTRO-CAT GUIDED SITE TOUR
test('Astro-Cat guided site tour (startTour) defined with tactical spotlight, page-aware routes, Back/Next/keys, and clean copy', () => {
    assert(docsCatJs.includes('startSiteTour'), 'Missing startSiteTour');
    assert(docsCatDataJs.includes('TOUR_STEPS'), 'Missing TOUR_STEPS definition');
    assert(docsCatDataJs.includes('TOUR_ROUTES'), 'Missing page-aware TOUR_ROUTES definition');
    assert(docsCatDataJs.includes('audit-terminal'), 'Tour must visit audit-terminal');
    assert(docsCatDataJs.includes('sentinels'), 'Tour must visit sentinels');
    assert(docsCatDataJs.includes('security-labs'), 'Tour must visit security-labs');
    assert(docsCatDataJs.includes('open-source-proof'), 'Tour must visit open-source-proof');
    assert(docsCatDataJs.includes('pricing'), 'Tour must visit pricing');
    assert(docsCatDataJs.includes('simple-cat'), 'Tour must visit simple-cat');
    assert(docsCatDataJs.includes('kev-epss-radar'), 'Labs tour route must visit kev-epss-radar');
    assert(!docsCatAll.includes('Instant MRR boost!'), 'Stale hype copy must remain removed from guided tour');
    assert(docsCatJs.includes('astro-tour-spotlight'), 'Missing #astro-tour-spotlight overlay');
    assert(docsCatJs.includes('id="astro-tour-controls"'), 'Missing astro-tour-controls in speech bubble');
    assert(docsCatJs.includes('id="tour-prev-btn"'), 'Missing tour-prev-btn');
    assert(docsCatJs.includes('id="tour-next-btn"'), 'Missing tour-next-btn');
    assert(docsCatJs.includes('id="tour-exit-btn"'), 'Missing tour-exit-btn');
    assert(docsCatJs.includes('id="tour-step-pips"'), 'Missing tour-step-pips');
    assert(docsCatJs.includes('id="tour-action-btn"'), 'Missing cross-page tour-action-btn');
    assert(docsCatJs.includes('ArrowRight') && docsCatJs.includes('ArrowLeft'), 'Tour must support ArrowRight/ArrowLeft navigation');
    assert(docsCatDataJs.includes('labs.html?tour=1'), 'Tour must support cross-page ?tour=1 handoff');
});

// 7f. COSMIC TREATS MINI-GAME & TOUCH-SCREEN PETTING
test('Cosmic treats mini-game (startTreats) enables tap-to-feed interaction with score tracking', () => {
    assert(docsCatJs.includes('startTreatsGame'), 'Missing startTreatsGame');
    assert(docsCatJs.includes('dropCosmicTreat'), 'Missing dropCosmicTreat');
    assert(docsCatJs.includes('showFloatingScore'), 'Missing showFloatingScore');
    assert(docsCatJs.includes('spawnHearts'), 'Missing spawnHearts');
    assert(docsCatJs.includes('petStationCat'), 'Missing petStationCat');
    assert(docsStylesCss.includes('astro-cosmic-treat'), 'Missing astro-cosmic-treat styling in styles.min.css');
    assert(docsStylesCss.includes('astro-floating-score'), 'Missing astro-floating-score styling in styles.min.css');
});

// 7g. PUBLIC API EXPORTS
test('SimpleCat public API exports startTour, startTreats, petStation, and getSpaceStationSVG', () => {
    assert(docsCatJs.includes('startTour: startSiteTour'), 'Missing startTour export');
    assert(docsCatJs.includes('startTreats: startTreatsGame'), 'Missing startTreats export');
    assert(docsCatJs.includes('petStation: petStationCat'), 'Missing petStation export');
    assert(docsCatJs.includes('getSpaceStationSVG: getSpaceStationSVG'), 'Missing getSpaceStationSVG export');
});

// 7h. SCREEN RECORDER FOR X TABS & SURFACE CONSTRAINTS
test('Screen recorder (startScreenRecording) includes preferCurrentTab and selfBrowserSurface: include for Chrome tabs', () => {
    assert(docsCatJs.includes('preferCurrentTab: true'), 'Missing preferCurrentTab in getDisplayMedia');
    assert(docsCatJs.includes('selfBrowserSurface: "include"'), 'Missing selfBrowserSurface in getDisplayMedia');
    assert(docsCatJs.includes('surfaceSwitching: "include"'), 'Missing surfaceSwitching in getDisplayMedia');
});

// 7i. MINI-GAME MUTUAL EXCLUSIVITY & ACTIVE CLASS HYGIENE
test('Mini-game mutual exclusivity: clearActiveGameModes cleanly strips active states and elements', () => {
    assert(docsCatJs.includes('clearActiveGameModes'), 'Missing clearActiveGameModes function');
    assert(docsCatJs.includes('clearActiveModes: clearActiveGameModes'), 'clearActiveModes must be exported in SimpleCat API');
    assert(docsCatJs.includes('laserHudBtn.classList.remove("astro-hud-btn-active")'), 'Laser button active state must be cleared');
    assert(docsCatJs.includes('treatsHudBtn.classList.remove("astro-hud-btn-active")'), 'Treats button active state must be cleared');
    assert(docsCatJs.includes('patrolHudBtn.classList.remove("astro-hud-btn-active")'), 'Patrol button active state must be cleared');
    assert(docsCatJs.includes('tourHudBtn.classList.remove("astro-hud-btn-active")'), 'Tour button active state must be cleared');
});

// 7j. DYNAMIC SPEECH BUBBLE TITLE RESOLUTION & STALE HEADER PREVENTION
test('Dynamic Speech Bubble Title Updates: showSpeechBubble assigns contextual titles to prevent stale headers', () => {
    assert(docsCatJs.includes('showSpeechBubble(text, duration = 7500, isTour = false, customTitle = null)'), 'showSpeechBubble must accept customTitle');
    assert(docsCatJs.includes('ASTRO-CAT // TREATS'), 'Treat mode must set title to ASTRO-CAT // TREATS');
    assert(docsCatJs.includes('ASTRO-CAT // THREAT PATROL'), 'Patrol mode must set title to ASTRO-CAT // THREAT PATROL');
    assert(docsCatJs.includes('ASTRO-CAT // LASER CHASE'), 'Laser mode must set title to ASTRO-CAT // LASER CHASE');
    assert(docsCatJs.includes('ASTRO-CAT // COMMS'), 'Default floating mode must set title to ASTRO-CAT // COMMS');
});

// 7k. VIEWPORT SAFE-BOUNDARY CLAMPING & TREAT CHOMP COLLISION
test('Viewport safe-boundary clamping for dropped treats and responsive chomp collision distance', () => {
    assert(docsCatJs.includes('const safeX = Math.max(50, Math.min(window.innerWidth - 70, x))'), 'Treats must be clamped to safe X viewport');
    assert(docsCatJs.includes('const safeY = Math.max(90, Math.min(window.innerHeight - 100, y))'), 'Treats must be clamped to safe Y viewport');
    assert(docsCatJs.includes('if (dist > 46)'), 'Treat chomp collision distance must be >= 46px');
    assert(docsCatJs.includes('minX = 15') && docsCatJs.includes('maxX = window.innerWidth - 85'), 'Universal screen edge bounce must clamp X');
    assert(docsCatJs.includes('minY = 65') && docsCatJs.includes('maxY = window.innerHeight - 95'), 'Universal screen edge bounce must clamp Y');
});

// 7l. COORDINATED HUD AND SPEECH BUBBLE OVERLAP PREVENTION
test('Coordinated HUD and Speech Bubble layout prevents occlusion in high viewport positions', () => {
    assert(docsCatJs.includes('forceHudAbove = (visualY > window.innerHeight - 130) || (bubbleVisible && visualY < bubbleH + 32)'), 'forceHudAbove must coordinate bubble and HUD geometry');
    assert(docsCatJs.includes('targetY = window.innerWidth > 640 ? 190 : 210'), 'Tour step targetY must provide >=190px top clearance');
});

// 7m. GLOBAL ASTRO-CAT DOCK PERSISTENCE ACROSS ALL PAGES
test('Space Station Dock & SimpleCat persistence across about.html and signup.html', () => {
    const aboutHtml = fs.readFileSync(path.join(__dirname, '..', 'docs', 'about.html'), 'utf8');
    const signupHtml = fs.readFileSync(path.join(__dirname, '..', 'docs', 'signup.html'), 'utf8');
    assert(aboutHtml.includes('assets/simple_cat.js'), 'docs/about.html must include assets/simple_cat.js');
    assert(signupHtml.includes('assets/simple_cat.js'), 'docs/signup.html must include assets/simple_cat.js');
});

// 7n. ABOVE-THE-FOLD ASTRO-CAT SENTINEL SHOWCASE & 4 ROLES
test('Above-the-fold Sentinel Patrol Bar showcases 4 Sentinel Roles with telemetry & audio triggers', () => {
    assert(docsIndexHtml.includes('id="sentinel-patrol-bar"'), 'Missing #sentinel-patrol-bar above the fold');
    assert(docsIndexHtml.includes('Radar Scout'), 'Missing Radar Scout role in patrol bar');
    assert(docsIndexHtml.includes('Takeover Interceptor'), 'Missing Takeover Interceptor role in patrol bar');
    assert(docsIndexHtml.includes('Spoof Shield'), 'Missing Spoof Shield role in patrol bar');
    assert(docsIndexHtml.includes('MX Sentinel'), 'Missing MX Sentinel role in patrol bar');
    assert(docsIndexHtml.includes('16/16 Active'), 'Missing Radar Scout telemetry in patrol bar');
    assert(docsIndexHtml.includes('0 Dangling'), 'Missing Takeover Interceptor telemetry in patrol bar');
    assert(docsIndexHtml.includes('p=reject'), 'Missing Spoof Shield telemetry in patrol bar');
    assert(docsIndexHtml.includes('Null-MX'), 'Missing MX Sentinel telemetry in patrol bar');
    assert(docsIndexHtml.includes('data-sc-hover="tick"') || docsIndexHtml.includes('SimpleCat.playHoverTick'), 'Patrol bar must include hover sound cues');
});

test('Creative Sentinels section showcases 4 dedicated Sentinel Roles with 16-bit badges and actions', () => {
    assert(docsFeaturesHtml.includes('SYS.ID: SENTINEL-01'), 'Missing SENTINEL-01');
    assert(docsFeaturesHtml.includes('SYS.ID: SENTINEL-02'), 'Missing SENTINEL-02');
    assert(docsFeaturesHtml.includes('SYS.ID: SENTINEL-03'), 'Missing SENTINEL-03');
    assert(docsFeaturesHtml.includes('SYS.ID: SENTINEL-04'), 'Missing SENTINEL-04');
    assert(docsFeaturesHtml.includes('data-cat-term="dns"'), 'Radar Scout must link to dns term');
    assert(docsFeaturesHtml.includes('data-cat-term="cname"'), 'Takeover Interceptor must link to cname term');
    assert(docsFeaturesHtml.includes('data-cat-term="dmarc"'), 'Spoof Shield must link to dmarc term');
    assert(docsFeaturesHtml.includes('data-cat-term="mx"'), 'MX Sentinel must link to mx term');
});

// 7o. ARCADE PERIMETER DEFENSE MODE MINI-GAME
test('Arcade Perimeter Defense Mode mini-game engine, threats, controls & scoring in simple_cat.js', () => {
    assert(docsCatDataJs.includes('DEFENSE_THREAT_SPECS'), 'Missing DEFENSE_THREAT_SPECS in simple_cat_data.js');
    assert(docsCatDataJs.includes('Dangling CNAME'), 'Missing Dangling CNAME threat spec');
    assert(docsCatDataJs.includes('Spoofed MX'), 'Missing Spoofed MX threat spec');
    assert(docsCatDataJs.includes('SPF PermError'), 'Missing SPF PermError threat spec');
    assert(docsCatDataJs.includes('Abandoned S3 Bucket'), 'Missing Abandoned S3 Bucket threat spec');
    assert(docsCatJs.includes('ensureArcadeDefenseDOM'), 'Missing ensureArcadeDefenseDOM helper');
    assert(docsCatJs.includes('startArcadeDefenseMode'), 'Missing startArcadeDefenseMode');
    assert(docsCatJs.includes('stopArcadeDefenseMode'), 'Missing stopArcadeDefenseMode');
    assert(docsCatJs.includes('toggleArcadeDefenseMode'), 'Missing toggleArcadeDefenseMode');
    assert(docsCatJs.includes('fireDefensePulse'), 'Missing fireDefensePulse');
    assert(docsCatJs.includes('triggerDefenseGameOver'), 'Missing triggerDefenseGameOver');
    assert(docsCatJs.includes('triggerDefenseVictory'), 'Missing triggerDefenseVictory');
    assert(docsCatJs.includes('combo'), 'Missing combo scoring tracking');
    assert(docsCatJs.includes('maxCombo'), 'Missing maxCombo tracking');
    assert(docsCatJs.includes('scanlines'), 'Missing CRT scanline styling in arcade overlay');
});

test('Arcade Perimeter Defense Mode overlay in showcase.html with >=44px touch targets', () => {
    assert(docsShowcaseHtml.includes('id="arcadeDefenseMode"'), 'Missing #arcadeDefenseMode container in showcase.html');
    assert(docsShowcaseHtml.includes('id="defenseCanvas"'), 'Missing #defenseCanvas in showcase.html');
    assert(docsShowcaseHtml.includes('id="defense-touch-left"'), 'Missing #defense-touch-left touch control');
    assert(docsShowcaseHtml.includes('id="defense-touch-right"'), 'Missing #defense-touch-right touch control');
    assert(docsShowcaseHtml.includes('id="defense-touch-fire"'), 'Missing #defense-touch-fire touch control');
    assert(docsShowcaseHtml.includes('min-h-[48px]'), 'Arcade defense touch targets must be >=44px (min-h-[48px])');
    assert(docsShowcaseHtml.includes('id="defense-gameover-overlay"'), 'Missing game over overlay');
    assert(docsShowcaseHtml.includes('id="defense-victory-overlay"'), 'Missing victory debrief overlay');
});

test('Arcade Defense Mode public API exports and hash deep-linking', () => {
    assert(docsCatJs.includes('startDefense: startArcadeDefenseMode'), 'Missing startDefense export');
    assert(docsCatJs.includes('stopDefense: stopArcadeDefenseMode'), 'Missing stopDefense export');
    assert(docsCatJs.includes('toggleDefense: toggleArcadeDefenseMode'), 'Missing toggleDefense export');
    assert(docsCatJs.includes('window.location.hash === \'#arcadeDefenseMode\''), 'Missing hashchange deep link support in simple_cat.js');
    assert(docsLandingUiJs.includes('#arcadeDefenseMode'), 'landing_ui.js must handle #arcadeDefenseMode');
});

// 7p. GLOBAL AUDIO SYNTHESIZER POLISH & SOUND TOGGLE
test('Web Audio API 8-bit sound effects (deflect, alarm, victory, game over) implemented', () => {
    assert(docsCatJs.includes('function playDeflect()'), 'Missing playDeflect synth method');
    assert(docsCatJs.includes('function playAlarm()'), 'Missing playAlarm synth method');
    assert(docsCatJs.includes('function playVictory()'), 'Missing playVictory synth method');
    assert(docsCatJs.includes('function playGameOver()'), 'Missing playGameOver synth method');
    assert(docsCatJs.includes('playDeflect: playDeflect'), 'Missing playDeflect export');
    assert(docsCatJs.includes('playAlarm: playAlarm'), 'Missing playAlarm export');
    assert(docsCatJs.includes('playVictory: playVictory'), 'Missing playVictory export');
    assert(docsCatJs.includes('playGameOver: playGameOver'), 'Missing playGameOver export');
    assert(docsCatJs.includes('isSoundEnabled: function'), 'Missing isSoundEnabled export');
});

test('Global audio persistence in localStorage.orbit_audio_enabled and toggle buttons', () => {
    assert(docsCatJs.includes('orbit_audio_enabled'), 'simple_cat.js must read and persist orbit_audio_enabled');
    assert(docsCatJs.includes('updateSoundToggleButtons'), 'Missing updateSoundToggleButtons in simple_cat.js');
    assert(docsIndexHtml.includes('id="audio-toggle-btn"'), 'Missing #audio-toggle-btn in index.html desktop nav');
    assert(docsIndexHtml.includes('id="sound-toggle-btn"'), 'Missing #sound-toggle-btn in index.html mobile nav');
    assert(docsCatJs.includes('id="dock-audio-btn"'), 'Missing #dock-audio-btn in space station dock');
    assert(docsCatJs.includes('id="touch-audio-btn"'), 'Missing #touch-audio-btn in mobile touch drawer');
    assert(docsCatJs.includes('e.key === \'m\' || e.key === \'M\''), 'Missing hotkey M toggle in simple_cat.js');
});

// 7q. CORE SCANNER MILESTONE AUDIO HOOKS
test('Scanner milestone audio hooks wired to DoH query start, critical alert, and color switch', () => {
    assert(docsRadarJs.includes('SimpleCat.playChirp()'), 'DoH query start must trigger SimpleCat.playChirp');
    assert(docsRadarJs.includes('SimpleCat.playAlarm()'), 'Critical alerts must trigger SimpleCat.playAlarm');
    assert(docsRadarJs.includes('applyPortalBrandColor') && docsRadarJs.includes('SimpleCat.playBlip()'), 'Portal brand color switch must trigger SimpleCat.playBlip');
    assert(docsRadarJs.includes('OrbitAttackTree.setStep') && docsRadarJs.includes('SimpleCat.playBlip()'), 'Exploit simulator step must trigger SimpleCat.playBlip');
});

// 7r. ARCADE DEFENSE & WEB AUDIO ROBUSTNESS GUARDS
test('stopArcadeDefenseMode guards against spurious purr & modal-open stripping when inactive', () => {
    assert(docsCatJs.includes('const wasActive = defenseState.active;'), 'stopArcadeDefenseMode must track wasActive');
    assert(docsCatJs.includes('document.body.classList.remove("modal-open");') && docsCatJs.includes('wasActive'), 'modal-open should only be removed if defense was active');
    assert(docsCatJs.includes('playPurr();') && docsCatJs.includes('wasActive'), 'playPurr should only fire if defense was active');
});

test('Arcade Defense Mode includes responsive resizeDefenseCanvas for mobile orientation changes', () => {
    assert(docsCatJs.includes('function resizeDefenseCanvas()'), 'Missing resizeDefenseCanvas');
    assert(docsCatJs.includes('window.addEventListener("resize", resizeDefenseCanvas)'), 'Missing resize listener in defense mode');
    assert(docsCatJs.includes('window.removeEventListener("resize", resizeDefenseCanvas)'), 'Missing resize listener removal in stopArcadeDefenseMode');
});

test('Defense victory triggers when all threats spawned and zero active threats remain with shield > 0', () => {
    assert(docsCatJs.includes('const allSpawned = defenseState.threatsSpawned >= defenseState.threatsTotal;'), 'Missing allSpawned check');
    assert(docsCatJs.includes('const noneRemaining = defenseState.threats.length === 0;'), 'Missing noneRemaining check');
    assert(docsCatJs.includes('allSpawned && noneRemaining && defenseState.shieldHp > 0'), 'Victory must trigger when shield survives partial damage');
});

test('Arcade Defense Mode prevents listener accumulation on retry and cleans up touch intervals', () => {
    assert(docsCatJs.includes('window.removeEventListener("keydown", defenseKeyHandler);') && docsCatJs.includes('window.removeEventListener("keyup", defenseKeyUpHandler);'), 'Must remove listeners before adding to prevent duplicates');
    assert(docsCatJs.includes('pointercancel'), 'Touch controls must listen for pointercancel');
    assert(docsCatJs.includes('touchLeftInterval') && docsCatJs.includes('touchRightInterval'), 'Touch intervals must be tracked on defenseState');
});

test('createSoundToggle checks orbit_audio_enabled and updateSoundToggleButtons preserves mobile drawer structure', () => {
    assert(docsCatJs.includes('localStorage.getItem("orbit_audio_enabled") ?? localStorage.getItem("orbit_sound_enabled")'), 'createSoundToggle must check orbit_audio_enabled');
    assert(docsCatJs.includes('soundToggleBtn.setAttribute(\'aria-pressed\''), 'Toggle buttons must update aria-pressed');
    assert(docsCatJs.includes('Audio SFX (${soundEnabled ? \'Mute\' : \'Unmute\'})'), 'Mobile drawer button must preserve descriptive label');
});

test('Hashchange handler exits defense mode when navigating away from #arcadeDefenseMode', () => {
    assert(docsCatJs.includes('stopArcadeDefenseMode') && docsCatJs.includes('defenseState.active'), 'Hashchange must stop defense mode when hash clears');
});

test('triggerDefenseGameOver, triggerDefenseVictory, and stopArcadeDefenseMode cleanly clear all touch intervals and reset keys', () => {
    assert(docsCatJs.includes('clearInterval(defenseState.touchLeftInterval);') && docsCatJs.includes('defenseState.touchLeftInterval = null;'), 'Must clear touchLeftInterval');
    assert(docsCatJs.includes('clearInterval(defenseState.touchRightInterval);') && docsCatJs.includes('defenseState.touchRightInterval = null;'), 'Must clear touchRightInterval');
    assert(docsCatJs.includes('clearInterval(defenseState.touchFireInterval);') && docsCatJs.includes('defenseState.touchFireInterval = null;'), 'Must clear touchFireInterval');
    assert(docsCatJs.includes('defenseState.keys = {};'), 'Must reset active keys');
});

test('defense-touch-fire supports repeat pulse interval on hold with pointercancel cleanup', () => {
    assert(docsCatJs.includes('defenseState.touchFireInterval = setInterval'), 'touch-fire must initialize repeat firing interval on hold');
    assert(docsCatJs.includes('touchFire.addEventListener("pointerup", stopFire);'), 'touch-fire must stop on pointerup');
    assert(docsCatJs.includes('touchFire.addEventListener("pointercancel", stopFire);'), 'touch-fire must stop on pointercancel');
    assert(docsCatJs.includes('touchFire.addEventListener("pointerleave", stopFire);'), 'touch-fire must stop on pointerleave');
});

test('triggerDefenseVictory dynamically updates victory-bonus element based on wave damage', () => {
    assert(docsCatJs.includes('const cleanBonus = defenseState.threatsDefeated === defenseState.threatsTotal ? 500 : 250;'), 'Computes 500 for flawless vs 250 for damage survived');
    assert(docsCatJs.includes('bVal.textContent = `+${cleanBonus} PTS`;'), 'Dynamically updates victory-bonus element text');
    assert(docsShowcaseHtml.includes('id="victory-bonus"'), 'showcase.html contains victory-bonus element');
});

test('resizeDefenseCanvas adjusts threat coordinates, pulses, sparks, and trajectories on orientation change', () => {
    assert(docsCatJs.includes('const oldCx = defenseState.centerX;'), 'resizeDefenseCanvas must track oldCx');
    assert(docsCatJs.includes('const oldCy = defenseState.centerY;'), 'resizeDefenseCanvas must track oldCy');
    assert(docsCatJs.includes('t.x += dx;') && docsCatJs.includes('t.y += dy;'), 'resizeDefenseCanvas must translate threat coordinates on center shift');
    assert(docsCatJs.includes('p.x += dx;') && docsCatJs.includes('p.y += dy;'), 'resizeDefenseCanvas must translate in-flight pulses on center shift');
    assert(docsCatJs.includes('s.x += dx;') && docsCatJs.includes('s.y += dy;'), 'resizeDefenseCanvas must translate in-flight sparks on center shift');
    assert(docsCatJs.includes('fs.x += dx;') && docsCatJs.includes('fs.y += dy;'), 'resizeDefenseCanvas must translate in-flight floating scores on center shift');
    assert(docsCatJs.includes('const newAngle = Math.atan2(defenseState.centerY - t.y, defenseState.centerX - t.x);'), 'resizeDefenseCanvas must re-aim velocity vectors');
});

test('Web Audio gesture unlock cleanly removes window event listeners once running', () => {
    assert(docsCatJs.includes('window.removeEventListener("pointerdown", unlockAudio);'), 'Must remove pointerdown unlock listener');
    assert(docsCatJs.includes('window.removeEventListener("touchstart", unlockAudio);'), 'Must remove touchstart unlock listener');
    assert(docsCatJs.includes('window.removeEventListener("keydown", unlockAudio);'), 'Must remove keydown unlock listener');
});

test('toggleSound immediately triggers unlockAudio on audio enablement', () => {
    assert(docsCatJs.includes('function unlockAudio()'), 'unlockAudio must be declared as a hoisted function');
    assert(docsCatJs.includes('if (soundEnabled) {\n            unlockAudio();') || docsCatJs.includes('if (soundEnabled) {\r\n            unlockAudio();'), 'toggleSound must invoke unlockAudio when soundEnabled is true');
});

// 8. STRICT 100% BYTE-FOR-BYTE SHA-256 PARITY BETWEEN DOCS/ AND LANDING/
test('docs/index.html and landing/index.html have 100% SHA-256 parity and < 70 KB budget', () => {
    const hDocs = sha256(docsIndexPath);
    const hLanding = sha256(landingIndexPath);
    assert.strictEqual(hDocs, hLanding, `index.html drift: docs=${hDocs} landing=${hLanding}`);
    assert(fs.statSync(landingIndexPath).size < 70 * 1024, 'landing/index.html must stay under 70 KB');
    for (const sub of ['features.html', 'showcase.html', 'faq.html']) {
        const lSub = path.join(__dirname, '..', 'landing', sub);
        const dSub = path.join(__dirname, '..', 'docs', sub);
        assert.strictEqual(sha256(dSub), sha256(lSub), `${sub} drift between landing/ and docs/`);
        assert(fs.statSync(lSub).size < 60 * 1024, `landing/${sub} must stay under 60 KB`);
    }
});

test('docs/about.html and landing/about.html have 100% SHA-256 parity', () => {
    const hDocs = sha256(path.join(__dirname, '..', 'docs', 'about.html'));
    const hLanding = sha256(path.join(__dirname, '..', 'landing', 'about.html'));
    assert.strictEqual(hDocs, hLanding, `about.html drift: docs=${hDocs} landing=${hLanding}`);
});

test('docs/signup.html and landing/signup.html have 100% SHA-256 parity', () => {
    const hDocs = sha256(path.join(__dirname, '..', 'docs', 'signup.html'));
    const hLanding = sha256(path.join(__dirname, '..', 'landing', 'signup.html'));
    assert.strictEqual(hDocs, hLanding, `signup.html drift: docs=${hDocs} landing=${hLanding}`);
});

test('docs/portals/orbit-core.html and landing/portals/orbit-core.html have 100% SHA-256 parity', () => {
    const hDocs = sha256(path.join(__dirname, '..', 'docs', 'portals', 'orbit-core.html'));
    const hLanding = sha256(path.join(__dirname, '..', 'landing', 'portals', 'orbit-core.html'));
    assert.strictEqual(hDocs, hLanding, `portals/orbit-core.html drift: docs=${hDocs} landing=${hLanding}`);
});

test('docs/assets/simple_cat.js and landing/assets/simple_cat.js have 100% SHA-256 parity', () => {
    const hDocs = sha256(docsCatPath);
    const hLanding = sha256(landingCatPath);
    assert.strictEqual(hDocs, hLanding, `simple_cat.js drift: docs=${hDocs} landing=${hLanding}`);
});

test('docs/assets/simple_cat_data.js and landing/assets/simple_cat_data.js have 100% SHA-256 parity', () => {
    const hDocs = sha256(docsCatDataPath);
    const hLanding = sha256(landingCatDataPath);
    assert.strictEqual(hDocs, hLanding, `simple_cat_data.js drift: docs=${hDocs} landing=${hLanding}`);
});

test('docs/assets/orbit_radar.js and landing/assets/orbit_radar.js have 100% SHA-256 parity', () => {
    const hDocs = sha256(docsRadarPath);
    const hLanding = sha256(landingRadarPath);
    assert.strictEqual(hDocs, hLanding, `orbit_radar.js drift: docs=${hDocs} landing=${hLanding}`);
});

test('docs/assets/orbit_labs.js and landing/assets/orbit_labs.js have 100% SHA-256 parity', () => {
    const hDocs = sha256(path.join(__dirname, '..', 'docs', 'assets', 'orbit_labs.js'));
    const hLanding = sha256(path.join(__dirname, '..', 'landing', 'assets', 'orbit_labs.js'));
    assert.strictEqual(hDocs, hLanding, `orbit_labs.js drift: docs=${hDocs} landing=${hLanding}`);
});

test('docs/assets/landing_ui.js and landing/assets/landing_ui.js have 100% SHA-256 parity', () => {
    const hDocs = sha256(docsLandingUiPath);
    const hLanding = sha256(landingLandingUiPath);
    assert.strictEqual(hDocs, hLanding, `landing_ui.js drift: docs=${hDocs} landing=${hLanding}`);
});

test('docs/labs.html and landing/labs.html have 100% SHA-256 parity', () => {
    const hDocs = sha256(path.join(__dirname, '..', 'docs', 'labs.html'));
    const hLanding = sha256(path.join(__dirname, '..', 'landing', 'labs.html'));
    assert.strictEqual(hDocs, hLanding, `labs.html drift: docs=${hDocs} landing=${hLanding}`);
});

test('Expandable Command Deck drawer (#dock-deck-btn, CRT Scanlines, [?] Shortcuts) wired in simple_cat.js', () => {
    assert(docsCatJs.includes('id="dock-deck-btn"'), 'Missing #dock-deck-btn in desktop station deck');
    assert(docsCatJs.includes('id="command-deck-controls"'), 'Missing #command-deck-controls in drawer');
    assert(docsCatJs.includes('id="crt-arcade-shader-canvas"'), 'Missing #crt-arcade-shader-canvas in Command Deck');
    assert(docsCatJs.includes('id="crtShaderToggleBtn"'), 'Missing #crtShaderToggleBtn in Command Deck');
    assert(docsCatJs.includes('id="crtShaderStatusBadge"'), 'Missing #crtShaderStatusBadge in Command Deck');
    assert(docsCatJs.includes('id="cmd-shortcuts-btn"'), 'Missing #cmd-shortcuts-btn in Command Deck');
});

test('Live Scan Reactor, Visor Moods, and Page/Section-Aware Quips wired across simple_cat.js and orbit_radar.js', () => {
    assert(docsCatJs.includes('function reactToScan('), 'Missing reactToScan in simple_cat.js');
    assert(docsCatJs.includes('function setVisorMood('), 'Missing setVisorMood in simple_cat.js');
    assert(docsCatDataJs.includes('PAGE_QUIPS') && docsCatDataJs.includes('SECTION_QUIPS'), 'Missing contextual quip pools');
    assert(docsCatJs.includes('id="bubble-decode-finding-btn"'), 'Missing 1-click decode finding button');
    assert(docsCatJs.includes('prevTourStep: prevTourStep'), 'Missing prevTourStep public export');
    assert(docsCatJs.includes('reactToScan: reactToScan'), 'Missing reactToScan public export');
    assert(docsRadarJs.includes('SimpleCat.reactToScan(audit)'), 'orbit_radar.js must call SimpleCat.reactToScan(audit)');
    assert(docsRadarJs.includes("SimpleCat.setVisorMood('radar'"), 'orbit_radar.js must pulse visor radar mood');
});

test('Guided Tour polish & Explainer v4 integration verified in simple_cat.js and index.html', () => {
    assert(docsStylesCss.includes('body.astro-tour-active section'), 'Missing astro-tour-active content-visibility override in styles.min.css');
    assert(docsStylesCss.includes('content-visibility:visible!important'), 'Missing content-visibility: visible during tour in styles.min.css');
    assert(docsCatJs.includes('id="tour-progress-bar"'), 'Missing #tour-progress-bar in speech bubble');
    assert(docsCatDataJs.includes('product-walkthrough'), 'Tour must include product-walkthrough step');
    assert(docsCatJs.includes("if (copilot.state === 'tour') return;"), 'mouseleave must not auto-dismiss active tour');
    assert(docsCatJs.includes("if (copilot.state === 'tour') {\r\n                    exitSiteTour();\r\n                    return;\r\n                }") || docsCatJs.includes("if (copilot.state === 'tour') {\n                    exitSiteTour();\n                    return;\n                }"), 'bubbleClose must exit tour cleanly');
    assert(docsFeaturesHtml.includes('id="orbit-explainer-video"'), 'features.html missing #orbit-explainer-video');
    assert(docsFeaturesHtml.includes('orbit_security_explainer_v4.mp4'), 'features.html missing orbit_security_explainer_v4.mp4');
    assert(!docsIndexHtml.includes('orbit_security_ad_video'), 'Retired orbit_security_ad_video must be removed from index.html');
    assert(!docsIndexHtml.includes('orbit_astro_cat_gameplay_x'), 'Retired orbit_astro_cat_gameplay_x must be removed from index.html');
});

test('Top-of-page Tour beacons & relocated animated dynamic Live Threat Wire verified', () => {
    const docsLabsHtml = fs.readFileSync(path.join(__dirname, '..', 'docs', 'labs.html'), 'utf8');
    const docsStylesCss = fs.readFileSync(path.join(__dirname, '..', 'docs', 'assets', 'styles.min.css'), 'utf8');
    assert(docsIndexHtml.includes('id="header-tour-btn"'), 'index.html missing #header-tour-btn');
    assert(docsIndexHtml.includes('id="mobile-header-tour-btn"'), 'index.html missing #mobile-header-tour-btn');
    assert(docsLabsHtml.includes('id="header-tour-btn"'), 'labs.html missing #header-tour-btn');
    assert(docsLabsHtml.includes('id="mobile-header-tour-btn"'), 'labs.html missing #mobile-header-tour-btn');
    assert(docsStylesCss.includes('.tour-cta-beacon'), 'styles.min.css missing .tour-cta-beacon');
    assert(docsStylesCss.includes('.livewire-marquee-track'), 'styles.min.css missing .livewire-marquee-track');
    assert(docsStylesCss.includes('livewireScroll'), 'styles.min.css missing livewireScroll keyframes');

    const h1Idx = docsIndexHtml.indexOf('</h1>');
    const ribbonIdx = docsIndexHtml.indexOf('id="heroThreatRibbon"');
    assert(h1Idx > 0 && ribbonIdx > h1Idx, '#heroThreatRibbon must be relocated below Hero </h1>');
    assert(docsLandingUiJs.includes('mergeLiveThreatAdvisories'), 'Missing mergeLiveThreatAdvisories dynamic merger');
    assert(docsLandingUiJs.includes('api.github.com/advisories'), 'Missing live GitHub Security Advisories hydration');
    assert(docsLandingUiJs.includes('tabindex') && docsLandingUiJs.includes('livewireDupGroup'), 'Duplicate marquee group must disable tab stops');
});

test('5-feature upgrade: CVE drawer, unified Tour beacons across all 11 pages, margin model, explainer sync, WebP <picture>', () => {
    assert(docsIndexHtml.includes('id="threatWireDrawer"') && docsLandingUiJs.includes('openThreatWireDrawer'), 'Missing #threatWireDrawer or openThreatWireDrawer');
    assert(docsFeaturesHtml.includes('id="explainerActiveChapterBadge"') && docsFeaturesHtml.includes('id="explainerProgressBar"'), 'Missing explainer chapter badge or progress bar');
    assert(docsFeaturesHtml.includes('id="roiLaborMins"') && docsFeaturesHtml.includes('data-ui-action="applyRoiPreset"'), 'Missing ROI labor slider or preset buttons');
    assert(docsIndexHtml.includes('assets/orbit_cyber_command_deck.webp') && docsIndexHtml.includes('<picture'), 'Missing WebP <picture> delivery in index.html');

    const pages = [
        'index.html',
        'features.html',
        'showcase.html',
        'faq.html',
        'labs.html',
        'audit.html',
        'fleet.html',
        'signup.html',
        'about.html',
        path.join('benchmark', 'index.html'),
        path.join('portals', 'index.html'),
    ];
    for (const rel of pages) {
        for (const tree of ['landing', 'docs']) {
            const html = fs.readFileSync(path.join(__dirname, '..', tree, rel), 'utf8');
            assert(html.includes('id="header-tour-btn"'), `${tree}/${rel} missing #header-tour-btn`);
            assert(html.includes('id="mobile-header-tour-btn"'), `${tree}/${rel} missing #mobile-header-tour-btn`);
            assert(html.includes('lg:flex'), `${tree}/${rel} missing lg:flex responsive nav breakpoint`);
        }
    }
});

test('Astro-Cat reactToScan avoids false Dangling CNAME alerts on clean A+ scans and reads category/desc', () => {
    const vm = require('vm');
    assert(docsCatJs.includes("audit.cnameStatus === 'critical'"), 'reactToScan must check cnameStatus === critical');
    assert(docsCatJs.includes('f.category') && docsCatJs.includes('f.desc'), 'reactToScan must inspect finding category and desc');
    assert(docsCatJs.includes("f.status === 'FAIL' || f.status === 'WARN'"), 'reactToScan must only flag FAIL/WARN findings');

    const startIdx = docsCatJs.indexOf('function reactToScan(audit) {');
    const endIdx = docsCatJs.indexOf('\n    function toggleLaserChase()', startIdx);
    assert(startIdx > 0 && endIdx > startIdx, 'Could not locate reactToScan function body');
    const reactSrc = docsCatJs.slice(startIdx, endIdx);

    let lastBubble = null;
    const decodeBtn = { attrs: {}, textContent: '', setAttribute(k, v) { this.attrs[k] = v; } };
    const reactionControls = { classList: { remove() {} } };
    const sandbox = {
        copilot: { x: 0, y: 0, state: 'idle' },
        defenseState: { active: false },
        resetIdleSleepTimer: () => {},
        setVisorMood: () => {},
        spawnSparks: () => {},
        showSpeechBubble: (msg, _dur, _p, title) => { lastBubble = { msg, title }; },
        document: {
            getElementById: (id) => (id === 'bubble-decode-finding-btn' ? decodeBtn : (id === 'astro-reaction-controls' ? reactionControls : null))
        }
    };
    vm.runInNewContext(`${reactSrc}\nthis.reactToScan = reactToScan;`, sandbox);

    // 1. Clean A+ scan with non-empty takeoverWarning string & N/A finding
    sandbox.reactToScan({
        domain: 'cmfh009.github.io',
        grade: 'A+',
        score: 100,
        cnameStatus: 'pass',
        takeoverWarning: 'Perimeter verified: Protected Anycast Static Edge (github.io). Zero orphaned pointers.',
        findings: [
            { category: 'SUBDOMAIN TAKEOVER SENTINEL', desc: '16 perimeter SaaS routes audited.', status: 'PASS' },
            { category: 'SENSITIVE EXPOSURE SENTINEL', desc: 'Passive DoH reconnaissance only.', status: 'N/A' }
        ]
    });
    assert(lastBubble.msg.includes('cleared Grade A+ (100/100)'), `Clean A+ must show happy message (got: ${lastBubble.msg})`);
    assert(!lastBubble.msg.includes('Dangling CNAME'), 'Clean A+ must not mention Dangling CNAME');
    assert(decodeBtn.attrs['data-term'] === 'doh', `Clean A+ decode term should be doh (got: ${decodeBtn.attrs['data-term']})`);

    // 2. Missing DMARC FAIL with clean cnameStatus
    sandbox.reactToScan({
        domain: 'example.com',
        grade: 'C',
        score: 60,
        cnameStatus: 'pass',
        takeoverWarning: 'Perimeter clean: 16 subdomains probed.',
        findings: [
            { category: 'EMAIL SPOOFING PROTECTION (DMARC)', desc: 'No RFC 7489 DMARC policy found.', status: 'FAIL' }
        ]
    });
    assert(lastBubble.msg.includes('Top exposure: DMARC'), `Missing DMARC must report DMARC exposure (got: ${lastBubble.msg})`);
    assert(decodeBtn.attrs['data-term'] === 'dmarc', `Missing DMARC decode term should be dmarc (got: ${decodeBtn.attrs['data-term']})`);

    // 3. Confirmed Dangling CNAME critical
    sandbox.reactToScan({
        domain: 'vulnerable.com',
        grade: 'F',
        score: 75,
        cnameStatus: 'critical',
        takeoverWarning: 'Dangling pointer detected!',
        findings: [
            { category: 'SUBDOMAIN TAKEOVER SENTINEL', desc: 'Dangling pointer detected!', status: 'FAIL' }
        ]
    });
    assert(lastBubble.msg.includes('Top exposure: Dangling CNAME'), `Critical CNAME must report Dangling CNAME (got: ${lastBubble.msg})`);
    assert(decodeBtn.attrs['data-term'] === 'cname', `Critical CNAME decode term should be cname (got: ${decodeBtn.attrs['data-term']})`);
});

test('SimpleCat Jargon Decoder overhaul: 21 terms, fixed dns topic, inline stage, scan-aware copy, deep links, and button semantics', () => {
    const vm = require('vm');
    const dataCtx = { window: {} };
    vm.runInNewContext(docsCatDataJs, dataCtx);
    const { DICTIONARY, DICTIONARY_CATEGORIES, DICTIONARY_ALIASES } = dataCtx.window.OrbitSimpleCatData;
    const keys = Object.keys(DICTIONARY);
    assert(keys.length >= 21, `Expected >=21 dictionary terms, got ${keys.length}`);
    for (const reqKey of ['dns', 'dmarc', 'spf', 'dkim', 'dnssec', 'cname', 'subdomain', 'doh', 'mx', 'null_mx', 'spf_permerror', 'hsts', 'csp', 'headers', 'drift', 'bimi', 'mta_sts', 'kev', 'epss', 'sarif', 'audit']) {
        assert(DICTIONARY[reqKey], `Missing required dictionary key: ${reqKey}`);
        assert(DICTIONARY[reqKey].shortLabel, `${reqKey} missing shortLabel`);
        assert(DICTIONARY[reqKey].category, `${reqKey} missing category`);
        assert(Array.isArray(DICTIONARY[reqKey].keywords) && DICTIONARY[reqKey].keywords.length >= 3, `${reqKey} missing symptom keywords`);
        assert(DICTIONARY[reqKey].fixTemplate, `${reqKey} missing fixTemplate`);
        assert(DICTIONARY[reqKey].clientPitch, `${reqKey} missing clientPitch`);
    }
    assert(Array.isArray(DICTIONARY_CATEGORIES) && DICTIONARY_CATEGORIES.length === 5, 'Expected 5 DICTIONARY_CATEGORIES');
    assert.strictEqual(DICTIONARY_ALIASES['null-mx'], 'null_mx', 'Alias null-mx must map to null_mx');
    assert.strictEqual(DICTIONARY_ALIASES['permerror'], 'spf_permerror', 'Alias permerror must map to spf_permerror');
    assert.strictEqual(DICTIONARY_ALIASES['cisa'], 'kev', 'Alias cisa must map to kev');

    // Data-driven modal chips, scan-aware context, deep link, inline decoder, and external copy live regions
    assert(docsCatJs.includes('function resolveTermKey('), 'Missing resolveTermKey in simple_cat.js');
    assert(docsCatJs.includes('function filterDictionaryKeys('), 'Missing filterDictionaryKeys in simple_cat.js');
    assert(docsCatJs.includes('function buildScanStatusNote('), 'Missing buildScanStatusNote in simple_cat.js');
    assert(docsCatJs.includes('function initInlineDecoder('), 'Missing initInlineDecoder in simple_cat.js');
    assert(docsCatJs.includes('function setScanContext('), 'Missing setScanContext in simple_cat.js');
    assert(docsCatJs.includes('function checkDecodeDeepLink('), 'Missing checkDecodeDeepLink in simple_cat.js');
    assert(docsCatJs.includes('id="cat-copy-client-btn"') && docsCatJs.includes('id="cat-copy-status" role="status"'), 'Modal missing Copy for Client button or external role=status live region');
    assert(docsRadarJs.includes('SimpleCat.setScanContext(audit)'), 'orbit_radar.js must pass live scan context to SimpleCat');
    assert(!docsRadarJs.includes('<div class="text-[10px] text-emerald-400 cursor-pointer hover:underline" data-sc-action="explain"'), 'orbit_radar.js Simple Cat triggers must use semantic <button> elements');

    // Inline landing decoder on showcase.html & semantic patrol cards in index.html
    assert(docsShowcaseHtml.includes('id="simple-cat-inline-decoder"'), 'showcase.html missing #simple-cat-inline-decoder');
    assert(docsShowcaseHtml.includes('id="inline-cat-search"'), 'showcase.html missing #inline-cat-search');
    assert(docsShowcaseHtml.includes('id="inline-cat-copy-client-btn"'), 'showcase.html missing #inline-cat-copy-client-btn');
    assert(docsShowcaseHtml.includes('id="inline-cat-copy-status" role="status"'), 'showcase.html missing external role=status live region for inline copy');
    assert(docsIndexHtml.includes('<button type="button" class="sentinel-patrol-card'), 'Sentinel patrol bar cards must use semantic <button> elements');
    assert(!docsShowcaseHtml.includes('12 CORE CYBER TOPICS INDEXED'), 'Stale 12-topic count label must be removed');
    assert(docsFaqHtml.includes('<details name="faq"'), 'faq.html must use native exclusive details accordion');
});

test('Clip Studio & Share to X overhaul: native <dialog>, XSS escaping, honest telemetry, double-start guard', () => {
    assert(docsCatJs.includes('document.createElement("dialog")'), 'Clip modal must use native <dialog> element');
    assert(docsCatJs.includes('dialog.setAttribute("closedby", "any")'), 'Clip modal must enable declarative closedby="any" light-dismiss');
    assert(docsCatJs.includes('!("closedBy" in HTMLDialogElement.prototype)'), 'Clip modal must include Safari closedby light-dismiss fallback');
    assert(docsCatJs.includes('function escapeClipHtml('), 'Clip modal must escape dynamic HTML to prevent XSS');
    assert(docsCatJs.includes('function resolveClipTelemetry()'), 'Clip recorder must use unified resolveClipTelemetry()');
    assert(docsCatJs.includes('function openRecordStudioDialog()'), 'Desktop Clip Studio dialog must be defined');
    assert(docsCatJs.includes('function exportScorecardPng('), 'Instant PNG scorecard export must be defined');
    assert(docsCatJs.includes('let isStartingRecording = false;'), 'Recorder must guard against concurrent double-starts');
    assert(docsCatJs.includes('id="orbit-x-post-draft"') && docsCatJs.includes('id="orbit-clip-copy-status" role="status"'), 'Clip Studio must include editable X post composer and accessible copy live region');
    assert(!docsCatJs.includes('resolvedDomain = "smartmouseco.com"'), 'Clip recorder must not fabricate smartmouseco.com scores');
    assert(!docsCatJs.includes('const activeScore = (audit && typeof audit.score === "number") ? audit.score : 95;'), 'Clip recorder must not fabricate 95/100 score when unscanned');
    assert(!docsRadarJs.includes("const activeScore = (audit && typeof audit.score === 'number') ? audit.score : 95;"), 'orbit_radar.js must not fabricate 95/100 score in X share text when unscanned');
    assert(docsRadarJs.includes('?domain=${encodeURIComponent('), 'orbit_radar.js must include ?domain= deep link in X share URLs');
    assert(docsCatJs.includes('?domain=${encodeURIComponent('), 'simple_cat.js must include ?domain= deep link in Clip Studio X share URLs');
    assert(!/\b(alert|prompt)\s*\(/.test(docsRadarJs), 'orbit_radar.js must not use blocking alert() or prompt() dialogs');
});

test('Multi-page Guided Tour routes match real DOM targets across index, features, showcase, faq, and labs', () => {
    const vm = require('vm');
    const sandbox = { window: {} };
    vm.runInNewContext(docsCatDataJs, sandbox);
    const routes = sandbox.window.OrbitSimpleCatData.TOUR_ROUTES;
    const docsLabsHtml = fs.readFileSync(path.join(__dirname, '..', 'docs', 'labs.html'), 'utf8');
    const pageHtmlMap = {
        index: docsIndexHtml,
        features: docsFeaturesHtml,
        showcase: docsShowcaseHtml,
        faq: docsFaqHtml,
        labs: docsLabsHtml,
    };

    for (const [pageKey, html] of Object.entries(pageHtmlMap)) {
        assert(Array.isArray(routes[pageKey]) && routes[pageKey].length > 0, `Missing TOUR_ROUTES.${pageKey}`);
        for (const step of routes[pageKey]) {
            if (step.targetId) {
                assert(
                    html.includes(`id="${step.targetId}"`),
                    `TOUR_ROUTES.${pageKey} targetId="#${step.targetId}" is missing from docs/${pageKey}.html`
                );
            }
            if (step.focusSelector) {
                const idMatch = step.focusSelector.match(/^#([A-Za-z0-9_-]+)/);
                if (idMatch) {
                    assert(
                        html.includes(`id="${idMatch[1]}"`),
                        `TOUR_ROUTES.${pageKey} focusSelector="${step.focusSelector}" target #${idMatch[1]} is missing from docs/${pageKey}.html`
                    );
                }
            }
        }
    }

    assert(docsCatJs.includes("if (path.includes('features')) return 'features';"), 'detectOrbitPageKey must map features.html');
    assert(docsCatJs.includes("if (path.includes('showcase')) return 'showcase';"), 'detectOrbitPageKey must map showcase.html');
    assert(docsCatJs.includes("if (path.includes('faq')) return 'faq';"), 'detectOrbitPageKey must map faq.html');
    assert(docsFeaturesHtml.includes('preload="metadata"'), 'features.html explainer video should use preload="metadata" for instant chapter seeking');
});

console.log('========================================');
console.log(`ALL ${testCount}/${testCount} SIMPLECAT VISUAL & SCROLL TESTS PASSED!`);
console.log('========================================');
