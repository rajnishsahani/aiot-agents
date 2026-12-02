"""Generate synthetic Zeek logs for a small smart-building network, so the whole
pipeline runs before CICIoT2023 has been processed through Zeek.

40 minutes of traffic. Minutes 0-20 are benign (training). Three labelled
attacks follow:
  min 25  doorbell 10.0.0.14  horizontal port scan of the subnet
  min 30  plug     10.0.0.12  SYN flood against the NVR
  min 35  thermo   10.0.0.11  DNS tunnelling

Usage: python -m harness.synth --out data/synthetic
"""
from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

from aiot.zeek import write_tsv

T0 = 1_760_000_040.0  # divisible by 60, so windows align with minutes
CONN_FIELDS = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service",
               "duration", "orig_bytes", "resp_bytes", "conn_state", "orig_pkts", "resp_pkts"]
DNS_FIELDS = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "query",
              "qtype_name", "rcode_name"]
DHCP_FIELDS = ["ts", "uids", "client_addr", "server_addr", "mac", "host_name", "assigned_addr"]

DEVICES = {  # ip: (hostname, cloud endpoint, port, period seconds, bytes range, dns name)
    "10.0.0.10": ("cam-lobby", "52.20.1.10", 443, 10, (2000, 6000), "stream.camvendor.example"),
    "10.0.0.11": ("thermo-floor2", "52.20.1.11", 8883, 60, (200, 400), "mqtt.thermo.example"),
    "10.0.0.12": ("plug-lab", "52.20.1.12", 443, 30, (150, 300), "api.plugco.example"),
    "10.0.0.14": ("doorbell-main", "52.20.1.14", 443, 20, (500, 1500), "events.ringer.example"),
    "10.0.0.20": ("nvr-01", "52.20.1.20", 443, 120, (1000, 3000), "update.nvr.example"),
}


def generate(out: Path, seed: int = 7, minutes: int = 40) -> dict:
    rng = random.Random(seed)
    conn, dns, dhcp, uid = [], [], [], [0]

    def nid():
        uid[0] += 1
        return f"C{uid[0]:08d}"

    def add_conn(ts, src, dst, port, proto="tcp", state="SF", ob=None, rb=None, dur=None, service="-"):
        conn.append({"ts": f"{ts:.6f}", "uid": nid(), "id.orig_h": src, "id.orig_p": rng.randint(1024, 65000),
                     "id.resp_h": dst, "id.resp_p": port, "proto": proto, "service": service,
                     "duration": f"{dur if dur is not None else rng.uniform(0.05, 2.0):.4f}",
                     "orig_bytes": ob if ob is not None else 0, "resp_bytes": rb if rb is not None else 0,
                     "conn_state": state, "orig_pkts": 2, "resp_pkts": 2 if state == "SF" else 0})

    def add_dns(ts, src, query):
        dns.append({"ts": f"{ts:.6f}", "uid": nid(), "id.orig_h": src, "id.orig_p": rng.randint(1024, 65000),
                    "id.resp_h": "10.0.0.1", "id.resp_p": 53, "proto": "udp", "query": query,
                    "qtype_name": "A", "rcode_name": "NOERROR"})
        add_conn(ts, src, "10.0.0.1", 53, proto="udp", ob=40, rb=80, dur=0.01, service="dns")

    end = T0 + minutes * 60
    for ip, (host, cloud, port, period, (lo, hi), name) in DEVICES.items():
        dhcp.append({"ts": f"{T0 + rng.uniform(0, 5):.6f}", "uids": nid(), "client_addr": ip,
                     "server_addr": "10.0.0.1", "mac": f"02:00:00:00:00:{ip.split('.')[-1]:0>2}",
                     "host_name": host, "assigned_addr": ip})
        t = T0 + rng.uniform(0, period)
        while t < end:
            add_conn(t, ip, cloud, port, ob=rng.randint(lo, hi), rb=rng.randint(lo // 2, hi))
            if ip == "10.0.0.10":  # camera also streams to the NVR
                add_conn(t + 1, ip, "10.0.0.20", 554, ob=rng.randint(20000, 40000), rb=500, service="rtsp")
            if rng.random() < 0.05:  # occasional benign extra (firmware check, NTP)
                add_conn(t + 2, ip, "52.20.9.9", 123, proto="udp", ob=48, rb=48, dur=0.02)
            t += period * rng.uniform(0.9, 1.1)
        t = T0 + rng.uniform(0, 300)
        while t < end:
            add_dns(t, ip, name)
            t += 300 * rng.uniform(0.9, 1.1)

    attacks = []
    # min 25: doorbell scans 25 hosts x 20 ports
    a0 = T0 + 25 * 60 + 5
    ports = [22, 23, 53, 80, 81, 443, 554, 1883, 2323, 5000, 5683, 7547, 8000, 8080, 8081, 8443, 8883, 9000, 37777, 49152]
    i = 0
    for host in range(1, 26):
        for p in ports:
            add_conn(a0 + i * 0.09, "10.0.0.14", f"10.0.0.{host}", p, state=rng.choice(["S0", "REJ"]), dur=0.0)
            i += 1
    attacks.append({"device": "10.0.0.14", "start": a0, "end": a0 + 50, "attack": "port_scan"})
    # min 30: plug floods the NVR
    a1 = T0 + 30 * 60 + 5
    for k in range(800):
        add_conn(a1 + k * 0.06, "10.0.0.12", "10.0.0.20", 443, state="S0", dur=0.0)
    attacks.append({"device": "10.0.0.12", "start": a1, "end": a1 + 50, "attack": "syn_flood"})
    # min 35: thermostat tunnels data over DNS
    a2 = T0 + 35 * 60 + 5
    for k in range(300):
        label = "".join(rng.choice("abcdef0123456789") for _ in range(30))
        add_dns(a2 + k * 0.15, "10.0.0.11", f"{label}.x.exfil-cdn.example")
    attacks.append({"device": "10.0.0.11", "start": a2, "end": a2 + 50, "attack": "dns_tunneling"})

    conn.sort(key=lambda r: float(r["ts"]))
    dns.sort(key=lambda r: float(r["ts"]))
    out.mkdir(parents=True, exist_ok=True)
    write_tsv(out / "conn.log", "conn", CONN_FIELDS, conn)
    write_tsv(out / "dns.log", "dns", DNS_FIELDS, dns)
    write_tsv(out / "dhcp.log", "dhcp", DHCP_FIELDS, dhcp)
    labels = {"train_until": T0 + 20 * 60, "attacks": attacks}
    (out / "labels.json").write_text(json.dumps(labels, indent=2))
    return labels


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="data/synthetic")
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()
    labels = generate(Path(args.out), args.seed)
    print(f"wrote synthetic Zeek logs to {args.out} ({len(labels['attacks'])} labelled attacks)")
