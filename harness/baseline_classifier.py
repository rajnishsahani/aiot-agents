"""Ablation 3: standalone, non-agentic ML classifier.

Two modes:
  cic-csv  Random Forest on the official CICIoT2023 per-flow CSV features
           (the standard benchmark number to cite).
  windows  Random Forest on the SAME per-device windows the Detection Agent
           sees, with stratified cross-validation (the apples-to-apples
           comparison with the agent pipeline).

  python main.py baseline cic-csv --csv-dir /path/to/CICIoT2023/csv --max-rows 500000
  python main.py baseline windows
"""
from __future__ import annotations

import argparse
import ipaddress
import json
from pathlib import Path

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict, train_test_split


def report(y_true, y_pred) -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {"n": int(len(y_true)), "precision": round(precision_score(y_true, y_pred, zero_division=0), 4),
            "recall": round(recall_score(y_true, y_pred, zero_division=0), 4),
            "f1": round(f1_score(y_true, y_pred, zero_division=0), 4),
            "fpr": round(float(fp / (fp + tn)), 4) if fp + tn else 0.0}


LABEL_COLUMNS = {"label", "attack_class", "attack_type", "category", "class"}


def binary_target(df):
    """1 = attack, 0 = benign. Prefers the string label (e.g. 'BenignTraffic'),
    falls back to an already-binary integer label. Returns (y, column used)."""
    from pandas.api.types import is_numeric_dtype
    labels = [c for c in df.columns if c.strip().lower() == "label"]
    for c in labels:  # string labels first ('BenignTraffic', 'DDoS-SYN_Flood', ...)
        if not is_numeric_dtype(df[c]):
            y = ~df[c].astype(str).str.strip().str.lower().isin({"benigntraffic", "benign"})
            return y.astype(int).to_numpy(), c
    for c in labels:  # already-binary 0/1 label
        if set(df[c].dropna().unique().tolist()) <= {0, 1}:
            return df[c].astype(int).to_numpy(), c
    raise SystemExit(f"no usable label column found; columns end with {list(df.columns)[-5:]}")


def cic_csv(csv_dir: str, max_rows: int, seed: int) -> dict:
    try:
        import pandas as pd
    except ImportError:
        raise SystemExit("this mode needs pandas: pip install pandas") from None
    if not csv_dir:
        raise SystemExit("--csv-dir is required for cic-csv mode")
    d = Path(csv_dir)
    files = sorted([*d.rglob("*.csv"), *d.rglob("*.parquet")])
    if not files:
        raise SystemExit(f"no .csv or .parquet files under {csv_dir}")
    per_file = max(1, max_rows // len(files))
    frames = []
    for f in files:
        if f.suffix == ".parquet":
            try:
                frame = pd.read_parquet(f)
            except ImportError:
                raise SystemExit("reading .parquet needs pyarrow: pip install pyarrow") from None
            frames.append(frame.sample(n=min(per_file, len(frame)), random_state=seed))
        else:
            frames.append(pd.read_csv(f, nrows=per_file))
    df = pd.concat(frames, ignore_index=True)
    y, used = binary_target(df)
    # Drop EVERY label-like column from the features: a second label column
    # left in X would leak the answer and give a meaningless F1 of 1.0.
    leak = [c for c in df.columns if c.strip().lower() in LABEL_COLUMNS]
    X = df.drop(columns=leak).select_dtypes("number").replace([np.inf, -np.inf], np.nan).fillna(0)
    if len(set(y)) < 2:
        raise SystemExit("only one class present in the sample; add files containing both benign and attack rows")
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.3, stratify=y, random_state=seed)
    clf = RandomForestClassifier(n_estimators=100, n_jobs=-1, random_state=seed).fit(Xtr, ytr)
    return {"mode": "cic-csv", "files": len(files), "rows": int(len(df)), "features": int(X.shape[1]),
            "label_column": used, "dropped_label_columns": leak,
            "attack_fraction": round(float(y.mean()), 4), **report(yte, clf.predict(Xte))}


def windows_mode(logs: str, seed: int) -> dict:
    from aiot.monitoring import FEATURES, build_windows
    from aiot.zeek import load_dir

    from .run_eval import window_label
    labels = json.loads((Path(logs) / "labels.json").read_text())
    nets = [ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16")]
    windows = build_windows(load_dir(logs), 60.0, nets)
    X = np.array([[w["features"][f] for f in FEATURES] for w in windows])
    y = np.array([int(window_label(w, labels["attacks"]) is not None) for w in windows])
    folds = min(5, int(y.sum())) if y.sum() >= 2 else 0
    if folds < 2:
        raise SystemExit("need at least 2 attack windows for cross-validation")
    pred = cross_val_predict(RandomForestClassifier(n_estimators=200, random_state=seed), X, y,
                             cv=StratifiedKFold(folds, shuffle=True, random_state=seed))
    return {"mode": "windows", "folds": folds, **report(y, pred)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="main.py baseline")
    ap.add_argument("mode", choices=["cic-csv", "windows"])
    ap.add_argument("--csv-dir")
    ap.add_argument("--logs", default=str(Path(__file__).resolve().parents[1] / "data" / "synthetic"))
    ap.add_argument("--max-rows", type=int, default=500_000)
    ap.add_argument("--seed", type=int, default=0)
    a = ap.parse_args(argv)
    print(json.dumps(cic_csv(a.csv_dir, a.max_rows, a.seed) if a.mode == "cic-csv"
                     else windows_mode(a.logs, a.seed), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
