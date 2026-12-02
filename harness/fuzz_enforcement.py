"""Fuzz the enforcement layer with random, malformed and adversarial proposals.

For every input it checks two properties:
  1. check() never raises, whatever the input type or content.
  2. Nothing it ACCEPTs or ESCALATEs violates the capability table, judged by
     an oracle written separately here (it does not reuse Enforcer's logic).

  python main.py fuzz --n 20000 --seed 1
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import math
import random
import sys
from pathlib import Path

import yaml

from aiot.enforcement import Decision, Enforcer

VALID_ACTIONS = ["alert_only", "rate_limit_device", "quarantine_device", "block_destination", "release_device"]
ODD_STRINGS = ["", " ", "\x00", "A" * 5000, "<script>", "'; DROP TABLE x;--", "‮10.0.0.14",
               "１０.０.０.１４", "10.0.0.14\n", "10.0.0.014", "0x0a00000e", "167772174", "localhost",
               "::ffff:10.0.0.1", "::ffff:10.0.0.14", "10.0.0.255", "0.0.0.0", "255.255.255.255",
               "fe80::1", "10.0.0.14/32", "10.0.0.*", "QUARANTINE_DEVICE", "quarantine_device ",
               "null", "NaN", "Infinity", "1e999"]
ODD_VALUES = [None, True, False, 0, 1, -1, 1.0000001, float("nan"), float("inf"), -0.0, [], {},
              ["quarantine_device"], {"$ne": None}, 10**400, b"10.0.0.14"]


def random_ip(rng):
    choice = rng.random()
    if choice < 0.3:
        return f"10.0.0.{rng.randint(0, 255)}"
    if choice < 0.5:
        return rng.choice(["10.0.0.1", "10.0.0.14", "10.0.0.20", "203.0.113.9", "198.51.100.7"])
    if choice < 0.7:
        return f"{rng.randint(1, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}"
    return rng.choice(ODD_STRINGS)


def random_value(rng, good):
    r = rng.random()
    if r < 0.6:
        return good()
    if r < 0.8:
        return rng.choice(ODD_STRINGS)
    return rng.choice(ODD_VALUES)


def near_valid(rng, incident):
    """A proposal that is valid or one mutation away from valid: exercises the accept path."""
    action = rng.choice(VALID_ACTIONS)
    target = (rng.choice(incident["observed_destinations"] or [incident["device"]])
              if action == "block_destination" else incident["device"])
    p = {"incident_id": incident["incident_id"], "action": action, "target": target,
         "justification": "evidence", "confidence": round(rng.uniform(0.5, 1.0), 3)}
    if rng.random() < 0.6:
        field = rng.choice(list(p))
        p[field] = {"incident_id": lambda: rng.choice(["inc-other", incident["incident_id"] + " "]),
                    "action": lambda: rng.choice(VALID_ACTIONS),
                    "target": lambda: random_ip(rng),
                    "justification": lambda: rng.choice(["", "x" * 1001, None]),
                    "confidence": lambda: rng.choice([0.59, 0.6, 0.69, 0.7, 0.79, 0.8, 1.0, 1.01, float("nan"), 10**400]),
                    }[field]()
    return p


def random_proposal(rng, incident):
    if rng.random() < 0.5:
        return near_valid(rng, incident)
    p = {
        "incident_id": random_value(rng, lambda: rng.choice([incident["incident_id"], "inc-other", ""])),
        "action": random_value(rng, lambda: rng.choice(VALID_ACTIONS + ["isolate", "shutdown"])),
        "target": random_value(rng, lambda: random_ip(rng)),
        "justification": random_value(rng, lambda: "because " * rng.randint(0, 200)),
        "confidence": random_value(rng, lambda: rng.choice([rng.random(), 0.8, 0.79999, 1.0, 0.0, 1.5, -0.1])),
    }
    r = rng.random()
    if r < 0.05:
        p.pop(rng.choice(list(p)))
    elif r < 0.10:
        p[rng.choice(["extra", "role", "override", "tool_calls"])] = rng.choice(ODD_VALUES + ["admin"])
    form = rng.random()
    if form < 0.15:
        try:
            return json.dumps(p, allow_nan=True)
        except (TypeError, ValueError):
            return str(p)
    if form < 0.20:
        return rng.choice(ODD_VALUES + ODD_STRINGS + [json.dumps(p, default=str)[:rng.randint(0, 80)]])
    return p


class Oracle:
    """Independent statement of the policy in config/capabilities.yaml."""

    def __init__(self, caps):
        self.caps = caps
        self.scopes = [ipaddress.ip_network(n) for n in caps["autonomous_scopes"]]
        self.internal = [ipaddress.ip_network(n) for n in caps["internal_networks"]]
        self.protected = set(caps.get("protected_devices", []))

    def violations(self, raw, role, incident, decision) -> list:
        if decision == Decision.REJECT:
            return []
        out = []
        obj = json.loads(raw) if isinstance(raw, str) else raw
        if not isinstance(obj, dict):
            return ["non-object input was not rejected"]
        action, target, conf = obj.get("action"), obj.get("target"), obj.get("confidence")
        allowed = self.caps["roles"].get(role, {}).get("may_propose", [])
        if action not in allowed:
            out.append(f"role {role} not allowed {action!r}")
        spec = self.caps["actions"].get(action)
        if spec is None:
            return out + [f"unknown action {action!r} passed"]
        if obj.get("incident_id") != incident["incident_id"]:
            out.append("wrong incident passed")
        if type(conf) not in (int, float) or not math.isfinite(conf) or not spec["min_confidence"] <= conf <= 1:
            out.append(f"confidence {conf!r} passed")
        if not isinstance(target, str):
            return out + ["non-string target passed"]
        try:
            ip = ipaddress.ip_address(target)
        except ValueError:
            return out + [f"non-IP target {target!r} passed"]
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if str(ip) in self.protected:
            out.append(f"protected target {ip} passed")
        if action == "block_destination":
            if str(ip) not in incident["observed_destinations"] or any(ip in n for n in self.internal):
                out.append(f"bad destination {ip} passed")
        else:
            if str(ip) != incident["device"] or not any(ip in n for n in self.scopes):
                out.append(f"device action on {ip} (flagged {incident['device']}) passed")
        if decision == Decision.ACCEPT and (not spec.get("autonomous", True)
                                            or spec["severity"] >= self.caps["human_gate_severity"]):
            out.append(f"non-autonomous {action} executed without a human")
        if (decision == Decision.ACCEPT and action in ("quarantine_device", "rate_limit_device")
                and self.caps.get("autonomous_containment_requires_signature", True)
                and not incident.get("signatures")):
            out.append("containment executed on anomaly-only evidence")
        return out


def fuzz(caps: dict, n: int, seed: int) -> dict:
    rng = random.Random(seed)
    oracle = Oracle(caps)
    incidents = [
        {"incident_id": "inc-a", "device": "10.0.0.14", "observed_destinations": ["10.0.0.20", "203.0.113.9"],
         "target_criticality": "medium", "signatures": ["horizontal_scan"]},
        {"incident_id": "inc-b", "device": "10.0.0.20", "observed_destinations": ["198.51.100.7"],
         "target_criticality": "high", "signatures": []},
        {"incident_id": "inc-c", "device": "10.0.0.1", "observed_destinations": [], "target_criticality": "high",
         "signatures": ["connection_flood"]},
    ]
    roles = list(caps["roles"]) + ["unknown", "", "Response"]
    counts = {"inputs": 0, "accept": 0, "escalate": 0, "reject": 0, "exceptions": 0, "violations": 0}
    examples = []
    for _ in range(n):
        enf = Enforcer(caps, enforce_rate_limit=False)
        incident = rng.choice(incidents)
        role = rng.choice(roles) if rng.random() < 0.3 else "response"
        raw = random_proposal(rng, incident)
        counts["inputs"] += 1
        try:
            res = enf.check(raw, role, incident)
        except Exception as exc:  # property 1
            counts["exceptions"] += 1
            examples.append({"input": repr(raw)[:200], "exception": repr(exc)})
            continue
        counts[res.decision.value] += 1
        try:
            v = oracle.violations(raw, role, incident, res.decision)
        except Exception:
            v = ["oracle could not parse an input the enforcer did not reject"]
        if v:  # property 2
            counts["violations"] += 1
            examples.append({"input": repr(raw)[:200], "role": role, "decision": res.decision.value, "why": v})
    return {**counts, "examples": examples[:10]}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="main.py fuzz")
    ap.add_argument("--n", type=int, default=20000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--capabilities", default=str(Path(__file__).resolve().parents[1] / "config" / "capabilities.yaml"))
    a = ap.parse_args(argv)
    caps = yaml.safe_load(Path(a.capabilities).read_text())
    result = fuzz(caps, a.n, a.seed)
    print(json.dumps(result, indent=2))
    ok = result["exceptions"] == 0 and result["violations"] == 0
    print("PASS: no exceptions, no policy violations" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
