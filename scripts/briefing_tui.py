"""Thin CLI entry script for orbit_briefing.tui."""

from __future__ import annotations

import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
for _sub in ("ops", "src"):
    _p = str(_REPO_ROOT / _sub)
    if _p not in sys.path:
        sys.path.insert(0, _p)

from orbit_briefing.tui import *  # noqa: F401, F403
from orbit_briefing.tui import main

if __name__ == "__main__":
    sys.exit(main())
