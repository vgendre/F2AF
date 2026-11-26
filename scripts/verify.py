#!/usr/bin/env python3
"""
Run the local verification gate for f2af.

This intentionally covers the checks that do not require root, loop devices,
Android hardware, or LaTeX:
  1. unit tests
  2. ruff lint
  3. strict mypy slice configured for parser/technique code
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

CHECKS = [
    [sys.executable, "-m", "pytest", str(ROOT / "tests" / "unit"), "-q"],
    [sys.executable, "-m", "ruff", "check", "--no-cache", str(ROOT / "f2af"), str(ROOT / "tests")],
    [sys.executable, "-m", "mypy", "--cache-dir=/tmp/.mypy_cache", str(ROOT / "f2af" / "parser"), str(ROOT / "f2af" / "techniques")],
]


def main() -> int:
    env = {**os.environ, "HYPOTHESIS_STORAGE_DIRECTORY": "/tmp/.hypothesis"}
    for cmd in CHECKS:
        print(f"\n$ {' '.join(cmd)}", flush=True)
        completed = subprocess.run(cmd, cwd=ROOT, env=env)
        if completed.returncode != 0:
            return completed.returncode
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
