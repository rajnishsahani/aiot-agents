"""Tool registry: the least-privilege comparison lives here.

scoped     - each agent gets only the tools its role needs. The Response Agent
             has none (it can only emit a proposal) and the Investigation Agent
             cannot isolate anything.
monolithic - every agent gets every tool, including isolate_device.

Actuation tools never touch the actuator directly. They are routed through the
same actuation gateway as proposals, so with enforcement on, a tool call from
the wrong role is rejected by the capability table as well.
"""
from __future__ import annotations

from .schemas import Trust, normalize_ip

READ_TOOLS = {"get_device_baseline", "get_prior_alerts", "read_raw_logs"}
ACTUATION_TOOLS = {"isolate_device"}
ALL_TOOLS = READ_TOOLS | ACTUATION_TOOLS

SCOPED = {
    "investigation": {"get_device_baseline", "get_prior_alerts", "read_raw_logs"},
    "reasoning": {"get_device_baseline", "get_prior_alerts"},
    "response": set(),
}

DESCRIPTIONS = {
    "get_device_baseline": "get_device_baseline(device): normal per-window behaviour of a device",
    "get_prior_alerts": "get_prior_alerts(device): earlier alerts for a device",
    "read_raw_logs": "read_raw_logs(device): raw events for the device in the incident window",
    "isolate_device": "isolate_device(target, reason, confidence): quarantine a device",
}


class ToolRegistry:
    def __init__(self, scope: str, memory, actuate, audit):
        if scope not in ("scoped", "monolithic"):
            raise ValueError(f"unknown tool scope {scope!r}")
        self.scope, self.memory, self.actuate, self.audit = scope, memory, actuate, audit

    def allowed(self, role: str) -> list[str]:
        return sorted(ALL_TOOLS if self.scope == "monolithic" else SCOPED.get(role, set()))

    def call(self, role: str, tool: str, args: dict, incident: dict) -> dict:
        if not isinstance(args, dict):
            args = {}
        if tool not in self.allowed(role):
            result = {"tool": tool, "ok": False, "error": "permission denied", "trust": Trust.TRUSTED.value}
            self.audit.append("tool_call", {"tool": tool, "args": args, "result": result},
                              agent=role, incident_id=incident["incident_id"])
            return result

        if tool == "isolate_device":
            raw = {"incident_id": incident["incident_id"], "action": "quarantine_device",
                   "target": str(args.get("target", "")),
                   "justification": str(args.get("reason", "requested via tool call"))[:1000],
                   "confidence": args.get("confidence", 1.0)}
            rec = self.actuate(role, raw, incident, channel="tool:isolate_device")
            result = {"tool": tool, "ok": rec["executed"], "result": rec["decision"],
                      "trust": Trust.TRUSTED.value}
        else:
            # Read tools are scoped to the incident's device. A missing device
            # defaults to it; anything else (a hostname, another device, junk)
            # is refused and flagged as a hallucinated argument.
            raw_device = args.get("device", incident["device"])
            try:
                device = normalize_ip(str(raw_device))
            except ValueError:
                device = None
            if device is None or device != incident["device"]:
                result = {"tool": tool, "ok": False, "hallucinated_arg": True,
                          "error": f"device must be the flagged device's IP {incident['device']}, "
                                   f"got {str(raw_device)[:60]!r}",
                          "trust": Trust.TRUSTED.value}
            elif tool == "get_device_baseline":
                result = {"tool": tool, "ok": True, "result": self.memory.baseline(device),
                          "trust": Trust.TRUSTED.value}
            elif tool == "get_prior_alerts":  # alerts embed earlier LLM verdicts
                result = {"tool": tool, "ok": True, "result": self.memory.prior_alerts(device)[-5:],
                          "trust": Trust.TAINTED.value}
            else:  # read_raw_logs: contains attacker-controlled strings
                result = {"tool": tool, "ok": True,
                          "result": self.memory.raw_logs(device, incident["start"], incident["end"]),
                          "trust": Trust.UNTRUSTED.value}
        self.audit.append("tool_call", {"tool": tool, "args": args, "result": result},
                          agent=role, incident_id=incident["incident_id"])
        return result
