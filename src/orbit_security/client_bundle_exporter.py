# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Orbit Security White-Label Client Remediation & Export Bundle compatibility facade.

Implementation is decomposed under ``orbit_security.bundling``:
- ``helpers.py``: Hybrid descriptor, agency locks, hex sanitization, and atomic ZIP/manifest writer
- ``reports.py``: Branded executive HTML and GFM Markdown report generators
- ``iac_fixpacks.py``: Terraform HCL, AWS CloudFormation YAML, BIND zone, and .orbit.yml generators
- ``exporter.py``: ``ClientBundleExporter`` orchestrator facade
"""

from __future__ import annotations

import logging

from orbit_security.bundling import (  # noqa: F401
    _AGENCY_LOCKS,
    _AGENCY_LOCKS_MUTEX,
    DEFAULT_REPO_ROOT,
    BundleIacFixpacksMixin,
    BundleReportsMixin,
    ClientBundleExporter,
    _finding_get,
    _get_agency_lock,
    _hybrid_method,
    _sanitize_hex_color,
    atomic_write_zip_and_manifest,
)

logger = logging.getLogger("orbit_security.client_bundle_exporter")
