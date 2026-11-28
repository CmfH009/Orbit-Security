# Orbit Security: Autonomous Engineering Sprint — Fleet Scoring, Bounty Scope, Outreach Hygiene & Social Grounding

## Layer 1: Core Autonomous Engineering Tracks
- [x] Track 1: Fleet Command Center Scoring Parity & Per-Client Score Deltas (Roadmap W4.1) (`src/orbit_security/fleet.py`, `landing/fleet.html`, `landing/assets/orbit_radar.js`, `tests/test_fleet_scoring_parity.py`, `tests/test_fleet_sentinel_adversarial.py`)
- [x] Track 2: Full-Scope 27-Program Bounty Radar Triage Engine (Roadmap W4.2) (`src/orbit_security/bounty_radar.py`, `scripts/run_bounty_radar.py`, `tests/test_bounty_radar_scope.py`, `tests/test_bounty_radar_persistence_cli_adversarial.py`, `tests/test_bounty_radar_stress.py`)
- [x] Track 3: Cohort 7–11 Disposition Reconciler & Social Governor Ledger Unification (Roadmap W2.3 & W4.6) (`scripts/reconcile_outreach_dispositions.py`, `src/orbit_security/social_swarm.py`, `tests/test_disposition_and_governor.py`, `tests/test_disposition_adversarial.py`, `tests/test_social_governor_adversarial.py`)
- [x] Track 4: Per-Page Social Preview Cards & Claim Methodology Footnotes (Roadmap W3.5 & W4.5) (`landing/*.html`, `docs/*.html`, `assets/social_card_*.png`, `tests/test_social_cards_and_footnotes.py`, `tests/test_adversarial_m8_social_cards.py`, `tests/test_challenger_m8_adversarial.py`)
- [x] Track 5: Roadmap & Task Status Baseline Synchronization (`ROADMAP.md`, `task.md`, test baseline ~1,668 automated tests)

## Layer 2: Shipped Baseline Deliverables
- [x] Cohort 11 Staging & Calibration (W2.2 & W2.4): 10 consultancies, 35/35/30 split, mean score 87.0, 100% ≥ C+, zero hygiene Fs (`scripts/stage_cohort_11.py`)
- [x] White-Label Client Remediation & Export Bundle Generator (W2.1): Atomic white-label ZIP packages, NTFS per-directory mutex locking, XML escaping, underscore preservation, DealDesk & Stripe webhook provisioning (`src/orbit_security/client_bundle_exporter.py`, `scripts/export_agency_bundle.py`)
- [x] Cockpit Swarm & Specialist Sentinel Sweep: Real-time telemetry streaming across 10 fleet roles and 4 specialist swarms (`tests/test_cockpit_swarm_integration.py`)

## Layer 3: Principal Security Systems Hardening & Zero-Trust Reliability Sprint
- [x] Track 1: Zero-Trust Rules of Engagement (RoE) Unified Engine (`src/orbit_security/bounty_radar.py`, `src/orbit_security/bounty_active_prober.py`, `src/orbit_security/bounty_rolling_daemon.py`, `tests/test_roe_zero_trust.py`)
- [x] Track 2: SQLite WAL Jittered Exponential Retry Discipline (`src/orbit_security/blackboard.py`, `tests/test_wal_concurrency_stress.py`)
- [x] Track 3: Empirical Report Critic & Anti-Hallucination Gate (`src/orbit_security/report_verifier.py`, `src/orbit_security/agency_teardown_publisher.py`, `tests/test_report_critic_verifier.py`)
- [x] Track 4: Daemon Offline Mode Propagation, Atomic Cache & Path Resilience (`src/orbit_security/cert_transparency.py`, `src/orbit_security/bounty_rolling_daemon.py`, `src/orbit_security/social_daemon.py`, `tests/test_daemon_resilience.py`)
- [x] Track 5: Full Regression Testing & Verification Suite (`pytest tests -q`)

## Layer 4: Multi-Agent Verification & Pre-Flight Quality Gates
- [x] Test Suite: 1,668/1,668 tests passing 100% green via `pytest tests -q`
- [x] Parity Gate: 95/95 byte-identical files between `landing/` and `docs/` (`sync_landing_to_docs.py --check`)
- [x] DOM & CSP Validation: 100% passed on `scripts/verify_landing_pages.py`
- [x] Radar Audit Parity: 316/316 checks passed on `node tests/test_radar_parity_suite.js`
- [x] AST Hygiene: 366/366 files scanned with 0 omissions (`ast_sentinel.py --check` across `src/orbit_security`, `scripts`, `tests`)
- [x] OpSec Gate: Runtime state files (`data/bounty_radar_state.json`, `data/quarantined_addresses.json`, `data/disposition_ledger.json`) untracked and strictly gitignored

## Layer 5: Deep-Defense Hardening Sprint (Commit accd597 Follow-up)
- [x] Track 1: Transport-Layer RoE Egress & Redirect Hook (`src/orbit_security/egress_guard.py`, `tests/test_egress_roe_guard.py`)
  - Intercepts 301/302/307/308 redirects before following `Location`
  - Validates outbound target hostnames against `RulesOfEngagementEngine.is_target_permitted()`
  - DNS resolution & Bogon/SSRF guard blocks loopback, link-local, RFC 1918, and RFC 6598 CGNAT (`100.64.0.0/10`)
  - Centralized client factories for `httpx.Client`, `httpx.AsyncClient`, and `requests.Session`
  - Publishes structured `ROE_REDIRECT_BLOCKED`, `ROE_BOGON_BLOCKED`, `ROE_SCOPE_BLOCKED` events to blackboard
- [x] Track 2: SQLite WAL Busy Timeout & Synchronous PRAGMA Alignment (`src/orbit_security/blackboard.py`)
  - Enforces `PRAGMA busy_timeout = 5000;` and `PRAGMA synchronous = NORMAL;` on all newly established SQLite connections
- [x] Track 3: Cryptographic Artifact-Hash Evidence Grounding (`src/orbit_security/report_verifier.py`, `src/orbit_security/agency_teardown_publisher.py`, `tests/test_critic_artifact_grounding.py`)
  - Deterministic SHA-256 evidence digests (`ev_<12-char-hex>`) over target, status code, flaw type, snippet, and provider
  - Critic gate verifies all cited endpoints and HTTP status codes match empirical blackboard artifacts
  - Fail-closed fallback to deterministic template copy in `AgencyTeardownPublisher` on ungrounded claims
- [x] Track 4: AST Sentinel Static Egress Compliance Gate (`src/orbit_security/ast_sentinel.py`, `tests/test_ast_sentinel_egress.py`)
  - Added `EgressGuardASTVisitor` flagging raw `requests`, `httpx`, `aiohttp`, `socket`, `urllib.request` primitives
  - Added CLI flag `--check-egress` and exempts `egress_guard.py` plus `# roe-exempt:` pragmas
  - 100% AST hygiene verified across all 105 source modules and 175 test files with 0 omissions

## Layer 6 — v1.2.0 Groundwork & Dual-Track Revenue Focus (2026-11-13)
- [x] Hermetic test persistence isolation (`_runtime_paths.py`, `fleet.py`, `agency_retainer.py`, `bounty_radar.py`) + purged synthetic test leaks from `data/clients.json`
- [x] Signal-over-noise bounty gate (`is_bounty_submittable`, `SUBMITTABLE_BOUNTY_FLAW_TYPES`, `ADVISORY_ONLY_FLAW_TYPES`) + archived `311` legacy passive `mail_spoofing` / `cors_wildcard_origin` artifacts to `data/archive/legacy_passive_disclosures/`
- [x] Restored `data/bounty_programs.json` to `45` unique verified programs (`0` duplicate IDs) + added duplicate-ID regression test
- [x] Added read-only `scripts/orbit_readiness_audit.py` + `tests/test_orbit_readiness_audit.py` tracking `PENDING_PHYSICAL_ID` KYC blocker, Stripe readiness, and disclosure signal counts
- [x] Re-baselined `ROADMAP.md` to `v1.2.0` (Option C: Dual-Track Minimal; cold email/podcasts/social/non-revenue bridges frozen until Gate 2 first `$`)
- [x] **Rounds 1–3 Verification & Option C Readiness Hardening:**
  - Track A disclosure audit & cleanup: `19` staged `.md`/`.zip` bundles in `data/disclosures/` upgraded with `19/19` `ev_<12-char-hex>` digests and SHA-256 manifests (`1` Tier-1 Spotify open bucket ready on KYC ID arrival + `18` Tier-2 `CONDITIONAL` CORS candidates), `7` Tier-3 false positives + duplicate `(1)` dir archived to `data/archive/false_positive_disclosures/` (`318` total archived items with `311` legacy passive artifacts), and `45/45` programs in `data/bounty_programs.json` populated with `excluded_vulnerabilities`
  - Track B hermetic E2E funnel readiness (`ready=True`): `audit.html` DOM XSS mitigation + client-side Fixpack download -> `signup.html` prefill -> `stripe_checkout.py` -> signed `stripe_webhook.py` -> isolated SLA PDF, Fixpack ZIP, and hyphen/underscore `/portal/<agency_id>` serving verified in `tests/test_stripe_trackb_e2e.py`; `96/96` `landing/` <-> `docs/` parity (`sync_landing_to_docs.py --check`, `verify_landing_pages.py`)
  - Zero-Trust egress & AST compliance: `107/107` source modules passing `ast_sentinel.py --check` (`0` issues) and `ast_sentinel.py --check-egress` (`0/107` `ROE-EGRESS-001` violations across Rounds 1–2)
  - Full-suite pytest daemon-thread isolation: `conftest.py` suppresses leaked `run_menu.background_telemetry_scanner` thread startup during pytest, eliminating the `test_cloud_sentinels.py` flake (`1,917 passed, 12 skipped, 0 failed`)
  - OpenRig Option C alignment: `C:\AgyHut\system\deepcoder\backlog_pump.py` & `deepcoder_orchestrator.py` updated with `COMMERCIAL_OUTREACH_FROZEN = True` fail-closed guards, 8 rotating Option C generators/handlers, step-9 pytest auto-commit guard, and `scripts/orbit_readiness_audit.py` `ev_` digest + archive parity checks (`1,922 passed, 12 skipped, 0 failed` verified at `a62def0`)
- [x] **Round 4 Pre-KYC Submission Vault Sync & Live Pre-Flight Mode:**
  - Synchronized `scripts/bounty_vault_generator.py`, `data/hackerone_staging/VAULT_LAUNCH_QUEUE.json`, `VAULT_READINESS_REPORT.md`, and `5` `consolidated_dossiers/*.md` directly with the `19` `ev_`-tagged bundles in `data/disclosures/` (`1` Tier-1 Spotify `cdn.byspotify.com` `ev_0bc4c77bfc5f` with `4` verified Podsights keys + `4` Tier-2 `CONDITIONAL` CORS dossiers covering `18` bundles across MercadoLibre `9`, Xiaomi `6`, Superbet `2`, Playtika `1`; `0` active Tier-3 false positives)
  - Updated `scripts/triage_hackerone_staging.py` with `REPO_ROOT`-relative paths, `metadata.json` (`flaw_type`, `bounty_viability`, `evidence_artifact_id`) routing, fix for `CWE-200` shadowing Tier-1 `open_cloud_bucket`, and `--dry-run` mode
  - Added read-only `--verify-live` CLI mode (offline/static when omitted) gated by `egress_guard.create_guarded_httpx_client` (`PublicHostOnlyRoE`, `0` `ROE-EGRESS-001` violations), verified via `10/10` passing tests in `tests/test_bounty_vault_generator.py`
- [x] **Round 4 Track B `.env` Webhook Parity & Cutover Readiness:**
  - Wired `PROJECT_ROOT / ".env"` loading & `_resolve_webhook_secret()` fallback in `src/orbit_security/stripe_webhook.py` (with `is_pytest_active()` live-`.env` isolation guard + hermetic test `test_stripe_webhook_env_fallback_is_hermetic_under_pytest` in `tests/test_stripe_trackb_e2e.py`) matching `stripe_checkout.py`
  - Confirmed `.env` holds `STRIPE_API_KEY` (`rk_live_`), `STRIPE_PUBLISHABLE_KEY` (`pk_live_`), `STRIPE_PAYMENT_LINK`, `STRIPE_PRICE_STARTER`/`SCALE`/`ENTERPRISE`, and `STRIPE_WEBHOOK_SECRET` (`whsec_`) (`Stripe Live Checkout Ready: True`), leaving `ORBIT_KYC_STATUS = PENDING_PHYSICAL_ID` as the sole external Gate 2 blocker
- [x] **Round 5 100% Cryptographic Evidence Digest Coverage & Technical Floor Cleanliness:**
  - Synchronized all 41 staged vulnerability disclosure bundles in `data/disclosures/` with deterministic `ev_<12-char-hex>` evidence digests across `.md` and `.zip` metadata (`41/41` staged, `0` missing)
  - Verified `orbit_readiness_audit.py` returns `Technical Floor Clean: True` with zero remaining technical or software blockers (`Active Blockers: [KYC_PAYOUT_PENDING_PHYSICAL_ID]`)
- [ ] **Gate 2 (`BLOCKED: PENDING_PHYSICAL_ID` in mail):** Complete physical ID KYC for Stripe + HackerOne/Bugcrowd (`Stripe Live Checkout Ready: True` already configured in `.env`; sole external blocker is `PENDING_PHYSICAL_ID`), submit verified high-signal bounty bundles, and close first real `$`
