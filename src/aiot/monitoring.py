"""Monitoring Agent: turns gateway events into per-device time windows.

Deterministic. Structural features go into window["features"]; free text stays
in window["untrusted"], capped per source so one chatty field cannot crowd out
the others (and so a flood of strings cannot blow up the LLM context).
"""
from __future__ import annotations

import ipaddress
import math
from collections import Counter

FAILED_STATES = {"S0", "REJ", "RSTO", "RSTR", "RSTOS0", "SH"}
# Zeek states where the originator's opening packet was never seen, so Zeek's
# choice of "originator" is a guess (OTH: midstream, no SYN; SHR / RSTRH: only
# the responder's SYN-ACK was seen). Replies to a port scan land here, and
# counting them as connections the device *started* makes scan victims look
# like flooding attackers. They are excluded from per-device features.
DIRECTION_UNKNOWN = {"OTH", "SHR", "RSTRH"}
FEATURES = ["conn_count", "uniq_dst", "uniq_dst_ports", "bytes_out", "bytes_in",
            "failed_ratio", "dns_count", "uniq_queries", "mean_duration"]


def build_windows(events: list[dict], window_seconds: float = 60.0, internal=None,
                  max_per_source: int = 10, max_len: int = 512) -> list[dict]:
    internal = internal or []
    buckets: dict[tuple[str, float], dict] = {}
    for e in events:
        src = e.get("src")
        if not src:
            continue
        try:
            ip = ipaddress.ip_address(src)
        except ValueError:
            continue
        if internal and not any(ip in net for net in internal):
            continue
        start = math.floor(e["ts"] / window_seconds) * window_seconds
        b = buckets.setdefault((src, start), {"conn": [], "dns": [], "untrusted": []})
        if e["log"] in ("conn", "dns"):
            if not (e["log"] == "conn" and e.get("conn_state") in DIRECTION_UNKNOWN):
                b[e["log"]].append(e)
        for source, value in e.get("untrusted", {}).items():
            if value:
                b["untrusted"].append((source, value))

    windows = []
    for (src, start), b in sorted(buckets.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        conns = b["conn"]
        n = len(conns)
        dst_counts = Counter(c["dst"] for c in conns if c.get("dst"))
        ports = {c["dst_port"] for c in conns if c.get("dst_port") is not None}
        failed = sum(1 for c in conns if c.get("conn_state") in FAILED_STATES)
        durations = [c["duration"] for c in conns if c.get("duration") is not None]
        queries = {d["untrusted"].get("dns.query") for d in b["dns"]} - {None, ""}
        features = {
            "conn_count": n,
            "uniq_dst": len(dst_counts),
            "uniq_dst_ports": len(ports),
            "bytes_out": sum(c.get("orig_bytes", 0) for c in conns),
            "bytes_in": sum(c.get("resp_bytes", 0) for c in conns),
            "failed_ratio": round(failed / n, 4) if n else 0.0,
            "dns_count": len(b["dns"]),
            "uniq_queries": len(queries),
            "mean_duration": round(sum(durations) / len(durations), 4) if durations else 0.0,
        }
        seen, per_source, untrusted = set(), Counter(), []
        for source, value in b["untrusted"]:
            if (source, value) in seen or per_source[source] >= max_per_source:
                continue
            seen.add((source, value))
            per_source[source] += 1
            untrusted.append({"source": source, "value": value[:max_len]})
        windows.append({
            "window_id": f"{src}@{int(start)}",
            "device": src,
            "start": start,
            "end": start + window_seconds,
            "features": features,
            "observed_destinations": [d for d, _ in dst_counts.most_common(20)],
            "untrusted": untrusted,
        })
    return windows
