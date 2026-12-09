"""Make the in-tree package importable without installing or setting PYTHONPATH."""
from __future__ import annotations

import sys
from pathlib import Path

PROTOTYPE = Path(__file__).resolve().parent.parent
TESTS = PROTOTYPE / "tests"
for directory in (PROTOTYPE, TESTS):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))
