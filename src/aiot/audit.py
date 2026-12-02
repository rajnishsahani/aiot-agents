"""Append-only, hash-chained audit log (JSON Lines).

Each record stores the SHA-256 of the previous record, so deleting or editing
any line breaks the chain and AuditLog.verify() reports where.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

GENESIS = "0" * 64


def _digest(prev: str, body: dict) -> str:
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((prev + canonical).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path | None = None):
        """path=None keeps records in memory only (used by fast unit tests)."""
        self.path = Path(path) if path else None
        self.memory: list[dict] = []
        self._seq, self._prev = 0, GENESIS
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if self.path.exists():
                last = None
                with self.path.open() as fh:
                    for line in fh:
                        if line.strip():
                            try:
                                last = json.loads(line)
                            except json.JSONDecodeError:
                                raise ValueError(f"{self.path} has a corrupt line; refusing to append "
                                                 f"to a broken chain (verify it with verify-audit)") from None
                if last:
                    self._seq, self._prev = last["seq"] + 1, last["hash"]

    def append(self, kind: str, payload: dict, **meta) -> dict:
        body = {"seq": self._seq, "ts": time.time(), "kind": kind, "payload": payload,
                "prev": self._prev, **meta}
        body = json.loads(json.dumps(body, default=str))  # normalise to pure JSON
        record = {**body, "hash": _digest(self._prev, body)}
        if self.path:
            with self.path.open("a") as fh:
                fh.write(json.dumps(record, sort_keys=True) + "\n")
        self.memory.append(record)
        self._seq, self._prev = self._seq + 1, record["hash"]
        return record

    def records(self, kind: str | None = None) -> list[dict]:
        return [r for r in self.memory if kind is None or r["kind"] == kind]

    @staticmethod
    def verify(path: str | Path) -> tuple[bool, int | None]:
        """Returns (ok, seq of first bad record or None)."""
        prev, expected_seq = GENESIS, 0
        with Path(path).open() as fh:
            for line in fh:
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:  # truncated or edited line
                    return False, expected_seq
                if not isinstance(record, dict):
                    return False, expected_seq
                stored = record.pop("hash", None)
                if (record.get("seq") != expected_seq or record.get("prev") != prev
                        or _digest(prev, record) != stored):
                    return False, expected_seq  # position where the chain first breaks
                prev, expected_seq = stored, expected_seq + 1
        return True, None
