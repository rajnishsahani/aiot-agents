"""Kept for backwards compatibility: use `python main.py run|verify-audit ...` instead."""
import runpy
import sys
from pathlib import Path

if __name__ == "__main__":
    sys.argv = [sys.argv[0], *sys.argv[1:]]
    runpy.run_path(str(Path(__file__).resolve().parents[2] / "main.py"), run_name="__main__")
