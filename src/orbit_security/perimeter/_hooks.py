# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
# SPDX-FileCopyrightText: 2026 Carson (CmfH009)
"""Live symbol lookup hooks preserving unittest.mock.patch('orbit_security.scanner.*') compatibility."""

from __future__ import annotations

import sys
from typing import Any


def resolve_scanner_attr(name: str, default: Any) -> Any:
    mod = sys.modules.get("orbit_security.scanner")
    return getattr(mod, name, default) if mod is not None else default
