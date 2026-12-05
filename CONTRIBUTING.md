# Contributing to Orbit Security

Thank you for helping strengthen Orbit Security! Please review these guidelines before opening a pull request.

---

## 1. Licensing & Contributor License Agreement (CLA)

Orbit Security (`v1.4.0+`) is dual-licensed under **`AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial`** (see `LICENSE`, `LICENSE-COMMERCIAL.md`, and `LICENSING.md`).

- Before any external pull request can be merged, you must confirm agreement with **`CLA.md`** by signing off your commits (`git commit -s`) and adding the CLA confirmation line from `CLA.md` to your PR description.
- You keep 100% copyright ownership of your contributions while allowing Orbit Security to ship them under both the open-source AGPLv3 license and the Commercial License.

---

## 2. Mandatory SPDX License Headers (CI-Enforced)

Every source file under `src/orbit_security/`, `functions/api/`, `infra/cloudflare_worker_edge_headers.js`, `integrations/mainwp-orbit-security/`, `action.yml`, `tools/orbit-recon.py`, and `scripts/github_action_entrypoint.py` **must** include the canonical SPDX header within its first 15 lines:

- **Python (`src/orbit_security/**/*.py`) & YAML (`action.yml`):**
  ```python
  # SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
  # SPDX-FileCopyrightText: 2026 Carson (CmfH009)
  ```
  *(If a Python file starts with `#!/usr/bin/env python3`, keep the shebang on line 1 and place the SPDX header immediately on line 2.)*

- **JavaScript (`functions/api/**/*.js`, `infra/cloudflare_worker_edge_headers.js`):**
  ```javascript
  // SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
  // SPDX-FileCopyrightText: 2026 Carson (CmfH009)
  ```

- **PHP (`integrations/mainwp-orbit-security/**/*.php`):**
  Place `// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial` immediately after `<?php` (or inside the top plugin docblock).

CI enforces this automatically via `tests/test_spdx_and_licensing_metadata.py`.

---

## 3. Local Development & Verification Gates

1. **Install dependencies:**
   ```bash
   uv sync
   ```
2. **Run the offline Python test suite:**
   ```bash
   python -m pytest -m "not live"
   ```
3. **Run the SPDX & licensing metadata lint test:**
   ```bash
   python -m pytest -q tests/test_spdx_and_licensing_metadata.py
   ```
4. **Run static hygiene & architecture ratchet checks:**
   ```bash
   python -m orbit_security.ast_sentinel --check src/orbit_security
   node scripts/check_architecture_ratchet.mjs
   ```
5. **Landing site edits (`landing/` -> `docs/` one-way sync):**
   - Edit files in `landing/` **only** (never edit `docs/` directly).
   - Rebuild and sync:
     ```bash
     npm run build:landing
     npm run check:landing
     ```

---

## 4. Pull Request & Commit Conventions

- Follow **Conventional Commits** (`feat(recon): ...`, `fix(security): ...`, `docs(licensing): ...`, `test(...): ...`).
- Keep changes focused and add regression tests for every bug fix or new behavior.
- Respect project scope boundaries in `ROADMAP.md` (strictly passive RFC-compliant perimeter reconnaissance; no cold-email automation or bug-bounty solicitation).

---

## 5. Security Vulnerabilities

Do **not** open a public GitHub issue for unpatched security vulnerabilities. Follow our Coordinated Vulnerability Disclosure process in **`SECURITY.md`**.
