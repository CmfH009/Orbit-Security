# Orbit Security Legacy Archive

Quarantined during Slice 3.1 (v1.3.0 preparation) so `src/orbit_security/` and PyPI wheel builds contain only the core open-source security product.

- `legacy_ops/orbit_security_legacy/`: Retired social automation, media/video/voice synthesis, desktop X bridge, and growth swarm modules.
- `legacy_scripts/`: Retired cold-email outreach, cohort prospecting, bounce triage, X roast/thread, and Facebook/LinkedIn posting scripts (`COMMERCIAL_OUTREACH_FROZEN = True`).
- `legacy_tests/`: Unit and adversarial tests corresponding exclusively to the archived modules and scripts above.

Active local workstation briefing modules were extracted outside the PyPI package into `ops/orbit_briefing/` so scheduled local briefings remain functional without polluting `src/orbit_security/`.
