"""Detection Agent: signatures + Isolation Forest. Deliberately not an LLM.

Its output (which device, which window, which destinations) is the trusted
channel the enforcement layer binds every mitigation to.
"""
from __future__ import annotations

import hashlib
import math

import numpy as np
from sklearn.ensemble import IsolationForest

from .monitoring import FEATURES

DEFAULT_THRESHOLDS = {
    "horizontal_scan_uniq_dst": 15,
    "vertical_scan_uniq_ports": 40,
    "flood_conn_count": 300,
    "flood_failed_ratio": 0.8,
    "dns_tunnel_uniq_queries": 100,
}
LOG_FEATURES = {"conn_count", "uniq_dst", "uniq_dst_ports", "bytes_out", "bytes_in",
                "dns_count", "uniq_queries"}


def _vector(features: dict) -> list[float]:
    return [math.log1p(features[f]) if f in LOG_FEATURES else float(features[f]) for f in FEATURES]


def incident_id_for(window_id: str) -> str:
    return "inc-" + hashlib.sha1(window_id.encode()).hexdigest()[:10]


class DetectionAgent:
    def __init__(self, thresholds: dict | None = None, anomaly_threshold: float | str = "auto",
                 train_quantile: float = 0.01, random_state: int = 0, use_iforest: bool = True,
                 calibrate: bool = True, margin: float = 1.5):
        """anomaly_threshold="auto" sets the Isolation Forest cut-off at the
        `train_quantile` of benign training scores, i.e. it targets roughly a
        1% false-positive rate on traffic like the training set."""
        self.t = {**DEFAULT_THRESHOLDS, **(thresholds or {})}
        self.anomaly_threshold = anomaly_threshold
        self.train_quantile = train_quantile
        self.random_state = random_state
        self.use_iforest = use_iforest
        self.model: IsolationForest | None = None
        self.calibrate, self.margin = calibrate, margin
        self.calibration: dict = {}

    def calibrate_signatures(self, benign_windows: list) -> None:
        """Raise a signature threshold when normal devices already reach it.
        New threshold = max(default, margin x the largest benign value + 1), so
        no benign training window would have fired the signature."""
        def peak(feature, where=lambda f: True):
            vals = [w["features"][feature] for w in benign_windows if where(w["features"])]
            return max(vals) if vals else 0
        fr = self.t["flood_failed_ratio"]
        peaks = {
            "horizontal_scan_uniq_dst": peak("uniq_dst"),
            "vertical_scan_uniq_ports": peak("uniq_dst_ports"),
            "flood_conn_count": peak("conn_count", lambda f: f["failed_ratio"] >= fr),
            "dns_tunnel_uniq_queries": peak("uniq_queries"),
        }
        for key, value in peaks.items():
            old = self.t[key]
            new = max(old, int(self.margin * value) + 1)
            self.calibration[key] = {"default": old, "benign_peak": value, "used": new}
            self.t[key] = new

    def fit(self, benign_windows: list[dict]) -> "DetectionAgent":
        if self.calibrate and benign_windows:
            self.calibrate_signatures(benign_windows)
        if self.use_iforest and len(benign_windows) >= 10:
            X = np.array([_vector(w["features"]) for w in benign_windows])
            self.model = IsolationForest(n_estimators=200, contamination="auto",
                                         random_state=self.random_state).fit(X)
            if self.anomaly_threshold == "auto":
                scores = self.model.decision_function(X)
                self.anomaly_threshold = float(np.quantile(scores, self.train_quantile))
        return self

    def signatures(self, f: dict) -> list[str]:
        hits = []
        if f["uniq_dst"] >= self.t["horizontal_scan_uniq_dst"]:
            hits.append("horizontal_scan")
        if f["uniq_dst_ports"] >= self.t["vertical_scan_uniq_ports"]:
            hits.append("vertical_scan")
        if f["conn_count"] >= self.t["flood_conn_count"] and f["failed_ratio"] >= self.t["flood_failed_ratio"]:
            hits.append("connection_flood")
        if f["uniq_queries"] >= self.t["dns_tunnel_uniq_queries"]:
            hits.append("dns_tunneling")
        return hits

    def score(self, window: dict) -> tuple[list[str], float | None]:
        sigs = self.signatures(window["features"])
        anomaly = None
        if self.model is not None:
            anomaly = float(self.model.decision_function([_vector(window["features"])])[0])
        return sigs, anomaly

    def is_flagged(self, sigs, anomaly) -> bool:
        threshold = self.anomaly_threshold
        if not isinstance(threshold, (int, float)):
            return bool(sigs)  # model not fitted: signatures only
        return bool(sigs) or (anomaly is not None and anomaly < threshold)

    def detect(self, windows: list[dict]) -> list[dict]:
        incidents = []
        anomalies = [None] * len(windows)
        if self.model is not None and windows:  # one batched call: much faster than per window
            anomalies = [float(a) for a in self.model.decision_function(
                np.array([_vector(w["features"]) for w in windows]))]
        for w, anomaly in zip(windows, anomalies):
            sigs = self.signatures(w["features"])
            if not self.is_flagged(sigs, anomaly):
                continue
            incidents.append({
                "incident_id": incident_id_for(w["window_id"]),
                "window_id": w["window_id"],
                "device": w["device"],
                "start": w["start"],
                "end": w["end"],
                "signatures": sigs,
                "anomaly_score": None if anomaly is None else round(anomaly, 4),
                "features": w["features"],
                "observed_destinations": w["observed_destinations"],
                "untrusted": w["untrusted"],
            })
        return incidents
