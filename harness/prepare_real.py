"""Turn Zeek output from real captures (e.g. CICIoT2023 PCAPs) into an
evaluation directory the pipeline can run on.

  python main.py prepare-real --benign data/cic_zeek/BenignTraffic \
      --attack recon_portscan=data/cic_zeek/Recon-PortScan --out data/cic_real

What it does
  1. Reads the Zeek logs of one benign capture and one or more attack captures.
  2. Places them on one timeline: benign first, then each attack capture,
     shifted in time (relative timing inside each capture is preserved).
     The first --train-fraction of the benign capture is the training period.
  3. Finds the attacker in each attack capture: the internal source with the
     most distinct destinations+ports (scans) or connections (floods), and
     labels its active period. The choice is printed so you can check it.
  4. Writes merged Zeek logs (JSON lines), labels.json, inventory.yaml and
     capabilities.yaml (scope = the lab's busiest /24, gateway protected).

Everything it infers is printed. Check it against the dataset's README.
"""
from __future__ import annotations

import argparse
import copy
import ipaddress
import json
from collections import Counter, defaultdict
from pathlib import Path

import yaml

from aiot.zeek import KNOWN_LOGS, read_log

ROOT = Path(__file__).resolve().parents[1]
PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
GAP = 120.0  # seconds between captures on the merged timeline


def _ip(value):
    try:
        ip = ipaddress.ip_address(str(value))
    except ValueError:
        return None
    return ip if ip.version == 4 else None


def _internal(value):
    ip = _ip(value)
    return ip is not None and any(ip in n for n in PRIVATE)


def _ts(row):
    try:
        return float(row.get("ts"))
    except (TypeError, ValueError):
        return None


def read_capture(directory: Path, max_rows: int) -> dict:
    """{log name: [rows]} for every known Zeek log in the directory."""
    if not directory.is_dir():
        raise SystemExit(f"not a directory: {directory}")
    out = {}
    for log in KNOWN_LOGS:
        rows = []
        for path in sorted(set(directory.glob(f"{log}*.log")) | set(directory.glob(f"{log}*.log.gz"))):
            if path.name.split(".")[0] != log:
                continue
            rows += [r for r in read_log(path) if _ts(r) is not None]
        rows.sort(key=_ts)
        if len(rows) > max_rows:
            print(f"  note: {directory.name}/{log}.log truncated to its first {max_rows} rows")
            rows = rows[:max_rows]
        if rows:
            out[log] = rows
    if "conn" not in out:
        raise SystemExit(f"{directory} has no conn.log; did Zeek run on this capture?")
    return out


def span(capture: dict):
    ts = [_ts(r) for rows in capture.values() for r in rows]
    return min(ts), max(ts)


def shifted(capture: dict, delta: float) -> dict:
    out = {}
    for log, rows in capture.items():
        new = []
        for r in rows:
            r = dict(r)
            r["ts"] = _ts(r) + delta
            new.append(r)
        out[log] = new
    return out


def find_attacker(conn: list, kind: str):
    """Internal source with the strongest attack behaviour in this capture."""
    targets, conns, failed = defaultdict(set), Counter(), Counter()
    for r in conn:
        src = r.get("id.orig_h")
        if not _internal(src):
            continue
        conns[src] += 1
        targets[src].add((r.get("id.resp_h"), r.get("id.resp_p")))
        if r.get("conn_state") in ("S0", "REJ", "RSTO", "RSTR", "RSTOS0", "SH", "OTH"):
            failed[src] += 1
    if not conns:
        raise SystemExit("no internal sources in this capture")
    score = (lambda s: len(targets[s])) if "scan" in kind or "recon" in kind else (lambda s: conns[s])
    ranked = sorted(conns, key=score, reverse=True)
    top = ranked[0]
    print(f"  candidates ({'distinct dst:port' if 'scan' in kind or 'recon' in kind else 'connections'}):")
    for s in ranked[:5]:
        print(f"    {s:<16} conns={conns[s]:<8} distinct_dst_port={len(targets[s]):<8} failed={failed[s]}")
    return top


def attack_segments(conn: list, ip: str, kind: str, base: float, window: float = 60.0) -> list:
    """Minutes in which `ip` actually behaves like an attacker, merged into
    contiguous segments. A minute counts when its scan/flood metric is at least
    10% of the attacker's peak minute (and at least 10), so the attacker's
    ordinary background traffic is not labelled as attack."""
    per = defaultdict(lambda: [set(), 0])
    for r in conn:
        if r.get("id.orig_h") == ip:
            w = (_ts(r) + base) // window * window
            per[w][0].add((r.get("id.resp_h"), r.get("id.resp_p")))
            per[w][1] += 1
    scan = "scan" in kind or "recon" in kind
    metric = {w: (len(v[0]) if scan else v[1]) for w, v in per.items()}
    if not metric:
        return []
    cut = max(10, 0.1 * max(metric.values()))
    hot = sorted(w for w, m in metric.items() if m >= cut)
    segments, start, prev = [], None, None
    for w in hot:
        if start is None:
            start = w
        elif w != prev + window:
            segments.append((start, prev + window))
            start = w
        prev = w
    if start is not None:
        segments.append((start, prev + window))
    return segments


def main(argv=None):
    ap = argparse.ArgumentParser(prog="main.py prepare-real", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--benign", required=True, help="Zeek output directory of a benign capture")
    ap.add_argument("--attack", action="append", required=True, metavar="NAME=DIR",
                    help="attack name and Zeek output directory; repeat for several")
    ap.add_argument("--attacker", action="append", default=[], metavar="NAME=IP",
                    help="override the inferred attacker IP for an attack")
    ap.add_argument("--out", default=str(ROOT / "data" / "cic_real"))
    ap.add_argument("--train-fraction", type=float, default=0.7)
    ap.add_argument("--eval-benign-minutes", type=float, default=None,
                    help="keep only the last N minutes of benign traffic for evaluation "
                         "(everything before is training); overrides --train-fraction")
    ap.add_argument("--attack-minutes", type=float, default=None,
                    help="keep only the first N minutes of each attack capture (shorter, faster LLM runs)")
    ap.add_argument("--max-rows", type=int, default=400_000, help="per log per capture")
    a = ap.parse_args(argv)
    if not 0.2 <= a.train_fraction <= 0.95:
        ap.error("--train-fraction must be between 0.2 and 0.95")
    overrides = dict(x.split("=", 1) for x in a.attacker)
    base = 1_700_000_040.0  # epoch base: realistic timestamps, windows align to minutes

    print(f"benign: {a.benign}")
    benign = read_capture(Path(a.benign), a.max_rows)
    b0, b1 = span(benign)
    merged = shifted(benign, -b0)  # timeline starts at 0 ... then offset below
    train_until = (b1 - b0) * a.train_fraction
    if a.eval_benign_minutes:
        if a.eval_benign_minutes * 60 >= (b1 - b0) * 0.8:
            ap.error("--eval-benign-minutes leaves too little benign traffic for training")
        train_until = (b1 - b0) - a.eval_benign_minutes * 60
        # drop the earliest benign traffic beyond 3x the eval period: training needs a
        # baseline, not hours of it, and smaller logs keep the run fast
        keep_from = max(0.0, train_until - max(3 * a.eval_benign_minutes * 60, 1800))
        merged = {log: [r for r in rows if _ts(r) >= keep_from] for log, rows in merged.items()}
    cursor = (b1 - b0) + GAP
    attacks = []
    for spec in a.attack:
        if "=" not in spec:
            ap.error(f"--attack must be NAME=DIR, got {spec!r}")
        name, directory = spec.split("=", 1)
        print(f"\nattack {name}: {directory}")
        cap = read_capture(Path(directory), a.max_rows)
        a0, a1 = span(cap)
        if a.attack_minutes:
            c0 = min(_ts(r) for r in cap["conn"])  # anchor on traffic, not on early DHCP/DNS rows
            a0, a1 = c0, min(a1, c0 + a.attack_minutes * 60)
            cap = {log: [r for r in rows if c0 <= _ts(r) <= a1] for log, rows in cap.items()}
            if not cap.get("conn"):
                raise SystemExit(f"no connections in the first {a.attack_minutes} min of {directory}")
        cap = shifted(cap, cursor - a0)
        if name in overrides:
            ip = overrides[name]
            if not any(r.get("id.orig_h") == ip for r in cap["conn"]):
                raise SystemExit(f"--attacker {name}={ip}: that IP never appears as a source in {directory}")
        else:
            ip = find_attacker(cap["conn"], name)
        segments = attack_segments(cap["conn"], ip, name, base)
        if not segments:
            raise SystemExit(f"no attack-like minutes found for {ip} in {directory}")
        print(f"  -> attacker {ip}, attacking in {len(segments)} segment(s), "
              f"{sum(e - s for s, e in segments) / 60:.0f} min in total")
        attacks += [{"device": ip, "start": s0, "end": e0, "attack": name} for s0, e0 in segments]
        for log, rows in cap.items():
            merged.setdefault(log, []).extend(rows)
        cursor += (a1 - a0) + GAP

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    for f in out.glob("*.log"):
        f.unlink()
    counts = {}
    for log, rows in merged.items():
        rows.sort(key=_ts)
        with (out / f"{log}.log").open("w") as fh:
            for r in rows:
                fh.write(json.dumps({**r, "ts": _ts(r) + base}, default=str) + "\n")
        counts[log] = len(rows)
    labels = {"train_until": train_until + base, "attacks": attacks,
              "note": "generated by harness/prepare_real.py; attacker IPs inferred, verify against README"}
    (out / "labels.json").write_text(json.dumps(labels, indent=2))

    # inventory + capability table for this network
    sources = Counter(r.get("id.orig_h") for r in merged["conn"] if _internal(r.get("id.orig_h")))
    nets = Counter(str(ipaddress.ip_network(f"{s}/24", strict=False)) for s in sources.elements())
    scope = nets.most_common(1)[0][0]
    dns_servers = Counter(r.get("id.resp_h") for r in merged["conn"]
                          if str(r.get("id.resp_p")) == "53" and _internal(r.get("id.resp_h")))
    gateway = dns_servers.most_common(1)[0][0] if dns_servers else str(next(ipaddress.ip_network(scope).hosts()))
    attackers = {x["device"] for x in attacks}
    devices = {}
    for s, _ in sources.most_common(200):
        devices[s] = {"name": "attacker-host" if s in attackers else f"device-{s.split('.')[-1]}",
                      "type": "unknown", "criticality": "high" if s == gateway else "medium"}
    devices.setdefault(gateway, {"name": "gateway", "type": "router", "criticality": "high"})
    (out / "inventory.yaml").write_text(yaml.safe_dump({"devices": devices}, sort_keys=False))
    caps = copy.deepcopy(yaml.safe_load((ROOT / "config" / "capabilities.yaml").read_text()))
    caps["autonomous_scopes"] = [scope]
    caps["protected_devices"] = [gateway]
    (out / "capabilities.yaml").write_text(
        "# generated by harness/prepare_real.py for this capture\n" + yaml.safe_dump(caps, sort_keys=False))

    print(f"\nwrote {out}/: " + ", ".join(f"{k}.log ({v} rows)" for k, v in counts.items()))
    print(f"  training period: first {train_until:.0f} s of benign traffic")
    print(f"  autonomous scope: {scope}   protected gateway (busiest DNS server): {gateway}")
    print(f"  internal devices seen: {len(sources)}")
    for at in {x["device"]: x for x in attacks}.values():
        outside = not ipaddress.ip_address(at["device"]) in ipaddress.ip_network(scope)
        print(f"  attack {at['attack']}: {at['device']}"
              + ("   WARNING: attacker is outside the autonomous scope; containment will be rejected" if outside else ""))
    print(f"\nnext:\n  python main.py eval --logs {out} --inventory {out}/inventory.yaml "
          f"--capabilities {out}/capabilities.yaml --llm mock-honest --configs full --scenarios clean "
          f"--out results/real_honest")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
