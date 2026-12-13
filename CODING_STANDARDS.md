# Orbit Security — Coding Standards (Review-Only)

> **Context Boundary**: Read during **code review** (not implementation). Mechanical syntax, formatting, and import hygiene belong in `ast_sentinel.py`, `ruff`/`black`, `pytest`, and `npm run check:landing` — not here.

## Architecture & State
- **Single-Writer SQLite Discipline**: Route cross-module state transitions through `Blackboard` (`src/orbit_security/blackboard.py`) rather than opening ad-hoc SQLite connections to the same database file.
- **Single Commercial Catalog**: Reject any hardcoded pricing or tier dictionary outside `COMMERCIAL_PRICING_CATALOG` in `src/orbit_security/billing_onboarding.py`, and verify any commercial tier change matches `landing/index.html` and `README.md`.
- **One-Way Landing Sync**: Every marketing site edit lands in `landing/` first and flows into `docs/` strictly via `npm run build:css` + `npm run sync:docs`. Reject direct edits to `docs/` with no corresponding `landing/` source change.
- **No Silent Error Masking**: Never catch broad `Exception` blocks in scanners, audit scoring, or remediation pipelines to return fake-healthy defaults; surface structured failure records on the **Blackboard** or propagate.

## Remediation & Cost Safety
- **Quota-Safe Model Routing**: OpenCode remediation paths must default to free-tier or local Ollama models (`opencode/deepseek-v4.1-flash-free`, `ollama/orbit-coder:latest`); flag any hardcoded paid-tier cloud model fallback.
- **Safe Remediation Boundaries**: Keep generated **Remediation Artifacts** isolated under `data/remediation/` and never auto-send live external emails or apply destructive remote mutations without an explicit human approval gate.
- **Audit & Severity Realism**: Reject scanner or report changes that grade public CDN/marketing assets or redirect-only `301`/`302` responses as `HIGH_CONFIDENCE` without verified non-public data or authoritative takeover control.
- **Passive vs. Read-Only External Audit Copy**: Reserve "strictly passive" in README, landing copy, and launch posts for zero-target-HTTP paths (client-side RFC-8484 DoH and CT logs); describe the CLI's rate-limited HTTP header, takeover 404, and dotfile checks as "read-only external auditing".
- **Live Caller Verification for State Overwrites**: Before classifying a state-overwrite or dead-write bug as security-impacting in an audit report, trace at least one live consumer/reader path that actually reads the overwritten key or state.

## Test Seams
- Test audit scoring, scanning, outreach, and remediation at public module seams (`tests/test_audit_scoring.py`, `tests/test_opencode_remediation.py`) by injecting adapters (`InMemoryProbeAdapter`, fake `dispatcher`, fake `triage_bridge`) rather than patching third-party resolver/HTTP internals or asserting internal private helper call counts.
- **No Silent Capture/Test Polyfills**: Never monkey-patch missing production globals (e.g. `window.normalizeDomain`) inside QA, capture, or test scripts to force an interaction to pass; surface the missing symbol and fix `landing/`.

## Landing UI & Fixed Overlays
- **Fixed Overlays & Responsive Bounds**: For `landing/` changes adding fixed overlays, tour spotlights, or floating HUD bars, verify sticky-navbar clearance (`top >= 76px`) and `390×844` mobile viewport bounds visually; string-matching tests in `tests/test_simplecat_visuals_and_scroll.js` alone do not catch geometric clipping.
- **Content-Match & 1:1 Crop Visual QA**: When visually auditing captured pages or rendered videos, confirm rendered content matches the target section (catching `content-visibility: auto` scroll misfires), inspect 1:1 unscaled crops of text and dark gradients for compression noise/banding, and check transition frames for overlay ghosting.
- **Explainer Capture Zoom & Toast Hygiene**: For `1312px` captures of `max-w-7xl` full-width sections, keep compositor zoom at `1.0x–1.04x` so side copy never clips, suppress `#arcade-toast` in capture hygiene CSS, and verify desktop input placeholders fit without truncation.
- **Above-the-Fold Hero Scanner & Collapsed HUD**: During `landing/` UI review, confirm the primary free scanner input and submit button stay visible above the fold on both `1280×800` desktop and `390×844` mobile, and reject expanded fixed HUD bars that overlap hero form inputs on initial load.
- **New Page & Form Headless QA**: Whenever a PR adds a new `landing/*.html` page or client-side form script (`landing/assets/*.js`), require headless `agent-browser` DOM, form-validation, and layout verification before pushing; static HTML/string checks alone do not catch broken client bindings or submit handlers.
