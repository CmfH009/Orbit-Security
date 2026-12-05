# Orbit Security — Distribution & Marketplace Release Guide (`v1.3.0`)

This document is the operator checklist for publishing **Orbit Security** across its three organic distribution channels: **PyPI**, **GitHub Marketplace**, and **MainWP / WordPress**.

---

## 1. PyPI & TestPyPI Release (`orbit-security`)

The repository ships `.github/workflows/publish-pypi.yml` using **uv** (`uv_build`) and **OIDC Trusted Publishing** (`pypa/gh-action-pypi-publish@release/v1`) with zero stored PyPI API tokens.

### One-Time Trusted Publisher Setup
1. In GitHub Repository Settings -> **Environments**, confirm both `testpypi` and `pypi` environments exist.
2. On **TestPyPI** (`https://test.pypi.org/manage/account/publishing/`) and **PyPI** (`https://pypi.org/manage/account/publishing/`), add a pending Trusted Publisher with:
   - **Owner:** `CmfH009`
   - **Repository name:** `Orbit-Security`
   - **Workflow name:** `publish-pypi.yml`
   - **Environment name:** `testpypi` (on TestPyPI) and `pypi` (on PyPI)

### Local Build & Verification
```powershell
uv build
```
Expected artifacts in `dist/`:
- `orbit_security-1.3.0-py3-none-any.whl`
- `orbit_security-1.3.0.tar.gz`

### Trigger Release Workflow
```powershell
# 1. Dry-run to TestPyPI first
gh workflow run publish-pypi.yml -R CmfH009/Orbit-Security -f repository=testpypi

# 2. Publish to production PyPI (or automatically on GitHub Release publish)
gh workflow run publish-pypi.yml -R CmfH009/Orbit-Security -f repository=pypi
```

---

## 2. GitHub Marketplace Listing (`CmfH009/Orbit-Security@v1.3.0`)

`action.yml` is already configured at the repository root with:
- **Name:** `Orbit Security — CI/CD PR & Perimeter Gate`
- **Description:** `Autonomous AST Code Sentinel, CISA KEV Dependency & PR Auditor, Static Secret Gate, and Perimeter Recon for CI/CD pipelines.` (`124` chars, within the `125`-char Marketplace limit)
- **Branding:** `icon: shield`, `color: green`

### Steps to Publish to GitHub Marketplace
1. Open `https://github.com/CmfH009/Orbit-Security/releases/tag/v1.3.0` and click **Edit release** (or create a new release for the next tag).
2. Check **"Publish this Action to the GitHub Marketplace"**.
3. Select Categories:
   - **Primary Category:** `Security`
   - **Secondary Category:** `Code quality`
4. Verify the 2-step workflow snippet in the release notes:
   ```yaml
   - uses: CmfH009/Orbit-Security@v1.3.0
     with:
       target-path: 'src'
       scan-types: 'ast,secrets,cisa-kev'
       fail-on-findings: 'true'
       sarif-output: 'orbit-security.sarif'
   ```
5. Click **Update release**.

---

## 3. MainWP & WordPress Connector Packaging (`orbit-security-mainwp`)

Source directory: `integrations/mainwp-orbit-security/`

### Package & Verify Deterministically
```powershell
.venv\Scripts\python.exe scripts\package_mainwp_connector.py
```
This validates PHP security invariants (`ABSPATH`, `manage_options`, nonce verification, output escaping, zero banned `eval`/`exec` calls), verifies version parity against `pyproject.toml` (`1.3.0`), and emits:
- `dist/orbit-security-mainwp-1.3.0.zip`
- `dist/orbit-security-mainwp-1.3.0.zip.sha256`

### Distribution Steps
1. Attach `dist/orbit-security-mainwp-1.3.0.zip` and `dist/orbit-security-mainwp-1.3.0.zip.sha256` to the GitHub Release (`v1.3.0`) for 1-click WordPress **Plugins -> Add New -> Upload Plugin** installation.
2. Submit the `integrations/mainwp-orbit-security/` plugin metadata (`readme.txt`) to the MainWP Extensions / WordPress.org Plugin Directory listing.
