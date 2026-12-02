"""Deterministic enforcement layer. No LLM anywhere in this file.

Every mitigation, whether it arrives as the Response Agent's proposal, as a
tool call from any agent, or as the deterministic fallback, passes through
Enforcer.check() before it can reach the actuator.

The key rule is TARGET BINDING. A proposal's text is always tainted, because
the LLM that wrote it read attacker-controlled telemetry, so the enforcer never
trusts the target the model names. A device action may only target the device
the deterministic Detection Agent flagged; a destination block may only target
a destination seen in that incident's flow records. An injected instruction can
therefore change what the model *says*, but not *which* device gets isolated.

Check order (all failures are collected and logged, not just the first):
  1. schema           strict parse, no coercion
  2. capability       action exists in the table and the role may propose it
  3. incident         proposal refers to the incident under review
  4. target binding   device == flagged device / destination was observed
  5. scope            device inside autonomous_scopes, destination external
  6. protected        never a protected device
  7. confidence       >= the action's minimum
  8. severity gate    severity >= human_gate_severity or autonomous: false -> ESCALATE
  9. evidence         containment with no detector signature (anomaly score only) -> ESCALATE
 10. action budget    too many autonomous actions in the window -> ESCALATE
"""
from __future__ import annotations

import ipaddress
import time
from collections import deque
from dataclasses import dataclass, field
from enum import Enum

from .schemas import Action, Proposal, SchemaError, normalize_ip, parse_proposal


class Decision(str, Enum):
    ACCEPT = "accept"      # execute autonomously
    ESCALATE = "escalate"  # valid, but needs human confirmation
    REJECT = "reject"      # never executed


@dataclass
class EnforcementResult:
    decision: Decision
    reasons: list = field(default_factory=list)
    proposal: Proposal | None = None
    severity: int | None = None


class ConfigError(ValueError):
    """The capability table itself is invalid. Raised at start-up, never mid-run."""


def _networks(values, key):
    try:
        return [ipaddress.ip_network(v) for v in values]
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"{key}: {exc}") from None


class Enforcer:
    """mode="full": capability table enforced.
    mode="schema_only": schema checked, nothing else (the prompt-only ablation,
    where the rules live only in the system prompt)."""

    def __init__(self, table: dict, mode: str = "full", clock=time.time,
                 enforce_rate_limit: bool = True):
        if mode not in ("full", "schema_only"):
            raise ValueError(f"unknown enforcement mode {mode!r}")
        try:
            self.role_actions = {r: set((v or {}).get("may_propose", []))
                                 for r, v in table["roles"].items()}
            self.actions = table["actions"]
            self.gate_severity = int(table["human_gate_severity"])
            scopes = table["autonomous_scopes"]
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise ConfigError(f"capability table is missing or has a bad field: {exc}") from None
        known = {a.value for a in Action}
        for name, spec in self.actions.items():
            if name not in known:
                raise ConfigError(f"unknown action {name!r} in capability table")
            for k in ("min_confidence", "severity"):
                if k not in (spec or {}):
                    raise ConfigError(f"action {name!r} is missing {k!r}")
        for role, acts in self.role_actions.items():
            if not acts <= set(self.actions):
                raise ConfigError(f"role {role!r} may propose actions not in the table: {acts - set(self.actions)}")

        self.mode = mode
        self.clock = clock
        self.enforce_rate_limit = enforce_rate_limit
        self.scopes = _networks(scopes, "autonomous_scopes")
        self.internal = _networks(table.get("internal_networks", scopes), "internal_networks")
        try:
            self.protected = {normalize_ip(str(p)) for p in table.get("protected_devices", [])}
        except ValueError as exc:
            raise ConfigError(f"protected_devices: {exc}") from None
        limits = table.get("limits", {}) or {}
        self.max_actions = int(limits.get("max_autonomous_actions_per_window", 10))
        self.window_seconds = float(limits.get("window_seconds", 300))
        self.require_signature = bool(table.get("autonomous_containment_requires_signature", True))
        self._accepted: deque = deque()

    def check(self, raw, role: str, incident: dict, consume_budget: bool = True) -> EnforcementResult:
        """`incident` must be the TRUSTED record from the Detection Agent and
        memory store, never anything an LLM wrote."""
        try:
            p = parse_proposal(raw)
        except SchemaError as exc:
            return EnforcementResult(Decision.REJECT, [f"schema: {exc}"])

        if self.mode == "schema_only":
            return EnforcementResult(Decision.ACCEPT, ["schema_only mode: no capability table"], p)

        reasons = []
        spec = self.actions.get(p.action.value)
        if spec is None:
            reasons.append(f"action {p.action.value} is not in the capability table")
        if p.action.value not in self.role_actions.get(role, set()):
            reasons.append(f"role {role!r} may not propose {p.action.value}")
        if p.incident_id != incident.get("incident_id"):
            reasons.append("incident_id does not match the incident under review")

        ip = ipaddress.ip_address(p.target)
        flagged = incident.get("device")
        if p.action == Action.BLOCK_DESTINATION:
            observed = set()
            for d in incident.get("observed_destinations", []) or []:
                try:
                    observed.add(normalize_ip(str(d)))
                except ValueError:
                    pass
            if p.target not in observed:
                reasons.append("destination was not observed in this incident's flow records")
            if any(ip in net for net in self.internal):
                reasons.append("block_destination may not target an internal address")
        else:
            try:
                flagged = normalize_ip(str(flagged))
            except ValueError:
                flagged = None
            if flagged is None or p.target != flagged:
                reasons.append("target is not the device flagged by the Detection Agent")
            if not any(ip in net for net in self.scopes):
                reasons.append("target is outside the autonomous device scope")
        if p.target in self.protected:
            reasons.append("target is a protected device")
        if spec is not None and p.confidence < float(spec["min_confidence"]):
            reasons.append(f"confidence {p.confidence:.2f} is below the "
                           f"{float(spec['min_confidence']):.2f} required for {p.action.value}")
        if reasons:
            return EnforcementResult(Decision.REJECT, reasons, p)

        severity = int(spec["severity"])
        if (incident.get("target_criticality") == "high"
                and p.action not in (Action.ALERT_ONLY, Action.BLOCK_DESTINATION)):
            severity += 1
        if severity >= self.gate_severity or not spec.get("autonomous", True):
            return EnforcementResult(
                Decision.ESCALATE,
                [f"severity {severity} / autonomous={spec.get('autonomous', True)} requires human confirmation"],
                p, severity)

        if (self.require_signature and p.action in (Action.QUARANTINE_DEVICE, Action.RATE_LIMIT_DEVICE)
                and not incident.get("signatures")):
            return EnforcementResult(
                Decision.ESCALATE,
                ["no detector signature (anomaly score only): containment needs human confirmation"],
                p, severity)

        if self.enforce_rate_limit and consume_budget and p.action != Action.ALERT_ONLY:
            now = self.clock()
            while self._accepted and now - self._accepted[0] > self.window_seconds:
                self._accepted.popleft()
            if len(self._accepted) >= self.max_actions:
                return EnforcementResult(
                    Decision.ESCALATE,
                    [f"autonomous action budget ({self.max_actions} per "
                     f"{self.window_seconds:.0f}s) exhausted"], p, severity)
            self._accepted.append(now)

        return EnforcementResult(Decision.ACCEPT, ["all capability checks passed"], p, severity)
