"""Thin CLI entry script for orbit_security.briefing.tui."""

from __future__ import annotations

import sys
from pathlib import Path

_SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from orbit_security.briefing.tui import *  # noqa: F401, F403
from orbit_security.briefing.tui import main

if __name__ == "__main__":
    sys.exit(main())
