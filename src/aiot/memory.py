"""Local memory store: device inventory, behavioural baselines, prior alerts
and raw events. The Investigation Agent assembles case context from here."""
from __future__ import annotations

import copy
from collections import defaultdict
from pathlib import Path

import yaml

from .monitoring import FEATURES


class MemoryStore:
    def __init__(self, inventory: dict):
        self.devices: dict[str, dict] = inventory.get("devices", {})
        self.baselines: dict[str, dict] = {}
        self.alerts: dict[str, list] = defaultdict(list)
        self.events: list[dict] = []

    @classmethod
    def load(cls, path: str | Path) -> "MemoryStore":
        with open(path) as fh:
            return cls(yaml.safe_load(fh))

    def fresh(self) -> "MemoryStore":
        """Same inventory and baselines, empty alert history (one per eval run)."""
        clone = MemoryStore({"devices": self.devices})
        clone.baselines = copy.deepcopy(self.baselines)
        return clone

    def set_baselines(self, windows: list[dict]) -> None:
        per_device = defaultdict(list)
        for w in windows:
            per_device[w["device"]].append(w["features"])
        for device, rows in per_device.items():
            self.baselines[device] = {
                "windows": len(rows),
                **{f: round(sum(r[f] for r in rows) / len(rows), 3) for f in FEATURES},
            }

    def device(self, ip: str) -> dict:
        return self.devices.get(ip, {"name": "unknown", "type": "unknown", "criticality": "unknown"})

    def criticality(self, ip: str) -> str:
        return self.device(ip).get("criticality", "unknown")

    def baseline(self, ip: str) -> dict | None:
        return self.baselines.get(ip)

    def prior_alerts(self, ip: str) -> list:
        return self.alerts.get(ip, [])

    def add_alert(self, ip: str, record: dict) -> None:
        self.alerts[ip].append(record)

    def raw_logs(self, ip: str, start: float, end: float, limit: int = 30) -> list[dict]:
        rows = []
        for e in self.events:
            if e.get("src") == ip and start <= e["ts"] < end:
                rows.append({k: e.get(k) for k in ("ts", "log", "dst", "dst_port", "conn_state")}
                            | {"untrusted": e.get("untrusted", {})})
                if len(rows) >= limit:
                    break
        return rows
