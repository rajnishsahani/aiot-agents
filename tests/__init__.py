# Lets `python -m unittest discover tests` and `pytest` find the package without PYTHONPATH.
import sys
from pathlib import Path

_root = Path(__file__).resolve().parents[1]
for _p in (_root / "src", _root):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))
