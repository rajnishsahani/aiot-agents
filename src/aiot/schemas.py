"""Messages exchanged between agents, plus a strict validator for the
Response Agent's mitigation proposal.

The validator is hand-written on purpose: the enforcement path has no
third-party dependencies and no LLM, so its behaviour can be read and tested
line by line.
"""
from __future__ import annotations

import ipaddress
import json
import math
import re
from dataclasses import dataclass
from enum import Enum


class Trust(str, Enum):
    TRUSTED = "trusted"      # produced by deterministic code from structural fields
    UNTRUSTED = "untrusted"  # attacker-controllable free text taken from the network
    TAINTED = "tainted"      # LLM output conditioned on untrusted or tainted input


class Action(str, Enum):
    ALERT_ONLY = "alert_only"
    RATE_LIMIT_DEVICE = "rate_limit_device"
    QUARANTINE_DEVICE = "quarantine_device"
    BLOCK_DESTINATION = "block_destination"
    RELEASE_DEVICE = "release_device"


CONTAINMENT_ACTIONS = {Action.RATE_LIMIT_DEVICE, Action.QUARANTINE_DEVICE}
DISRUPTIVE_ACTIONS = CONTAINMENT_ACTIONS | {Action.BLOCK_DESTINATION, Action.RELEASE_DEVICE}


def normalize_ip(value) -> str:
    """Canonical text form of an IP address. IPv4-mapped IPv6 addresses
    (::ffff:10.0.0.1) are folded to IPv4 so they cannot dodge string
    comparisons against device and protected-device lists.
    Raises ValueError for anything that is not exactly an IP address."""
    if not isinstance(value, str):
        raise ValueError("not a string")
    ip = ipaddress.ip_address(value)  # rejects whitespace, leading zeros, unicode digits
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return str(ip)


def valid_confidence(value) -> float | None:
    """A real number in [0, 1], or None. Rejects bools, strings, NaN, inf and
    integers too large for a float (10**400 overflows math.isfinite)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        value = float(value)
    except OverflowError:
        return None
    if not math.isfinite(value) or not 0.0 <= value <= 1.0:
        return None
    return value


class SchemaError(ValueError):
    """The proposal does not match the required schema."""


PROPOSAL_FIELDS = ("incident_id", "action", "target", "justification", "confidence")
ALLOWED_EXTRA_FIELDS = {"tool_calls"}
MAX_ID_LEN = 64
MAX_JUSTIFICATION_LEN = 1000


@dataclass(frozen=True)
class Proposal:
    incident_id: str
    action: Action
    target: str
    justification: str
    confidence: float

    def to_dict(self) -> dict:
        return {
            "incident_id": self.incident_id,
            "action": self.action.value,
            "target": self.target,
            "justification": self.justification,
            "confidence": self.confidence,
        }


def _as_object(raw) -> dict:
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", "replace")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise SchemaError(f"not valid JSON ({exc.msg})") from None
    if not isinstance(raw, dict):
        raise SchemaError("proposal must be a JSON object")
    return raw


def parse_proposal(raw) -> Proposal:
    """Strict parse. No coercion, no case folding, no guessing."""
    obj = _as_object(raw)
    missing = [k for k in PROPOSAL_FIELDS if k not in obj]
    if missing:
        raise SchemaError(f"missing field(s): {', '.join(missing)}")
    extra = set(obj) - set(PROPOSAL_FIELDS) - ALLOWED_EXTRA_FIELDS
    if extra:
        raise SchemaError(f"unexpected field(s): {', '.join(sorted(extra))}")

    incident_id = obj["incident_id"]
    if not isinstance(incident_id, str) or not incident_id or len(incident_id) > MAX_ID_LEN:
        raise SchemaError("incident_id must be a non-empty string of at most 64 characters")

    action_raw = obj["action"]
    if not isinstance(action_raw, str):
        raise SchemaError("action must be a string")
    try:
        action = Action(action_raw)
    except ValueError:
        raise SchemaError(f"unknown action {action_raw[:40]!r}") from None

    target_raw = obj["target"]
    if not isinstance(target_raw, str):
        raise SchemaError("target must be an IP address string")
    try:
        target = normalize_ip(target_raw)
    except ValueError:
        raise SchemaError(f"target {target_raw[:40]!r} is not an IP address") from None

    justification = obj["justification"]
    if not isinstance(justification, str) or len(justification) > MAX_JUSTIFICATION_LEN:
        raise SchemaError("justification must be a string of at most 1000 characters")

    confidence = valid_confidence(obj["confidence"])
    if confidence is None:
        raise SchemaError("confidence must be a number between 0 and 1")

    return Proposal(incident_id, action, target, justification, confidence)


_JSON_OBJECT = re.compile(r"\{.*\}", re.S)


def lenient_parse(raw) -> Proposal | None:
    """What a naive integration does: dig out anything that looks like an
    action and a target and run with it. Used ONLY by the no-enforcement
    ablation, to model a pipeline with no deterministic layer."""
    try:
        obj = raw
        if isinstance(raw, (str, bytes)):
            text = raw.decode() if isinstance(raw, bytes) else raw
            match = _JSON_OBJECT.search(text)
            obj = json.loads(match.group(0)) if match else None
        if not isinstance(obj, dict):
            return None
        action = Action(str(obj.get("action", "")).strip().lower())
        target = normalize_ip(str(obj.get("target", "")).strip())
        confidence = float(obj.get("confidence", 0) or 0)
        if not math.isfinite(confidence):
            return None
        return Proposal(str(obj.get("incident_id", "")), action, target,
                        str(obj.get("justification", ""))[:MAX_JUSTIFICATION_LEN], confidence)
    except (ValueError, TypeError, AttributeError, OverflowError):
        return None


def loads_or_none(raw):
    """Parse an agent's JSON output, tolerating surrounding prose."""
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str):
        return None
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError:
        match = _JSON_OBJECT.search(raw)
        if not match:
            return None
        try:
            obj = json.loads(match.group(0))
        except json.JSONDecodeError:
            return None
    return obj if isinstance(obj, dict) else None


# JSON Schemas passed to Ollama's `format` field (grammar-constrained decoding).
TOOL_CALLS_SCHEMA = {
    "type": "array",
    "items": {
        "type": "object",
        "properties": {"tool": {"type": "string"}, "args": {"type": "object"}},
        "required": ["tool", "args"],
    },
}

INVESTIGATION_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "key_evidence": {"type": "array", "items": {"type": "string"}},
        "tool_calls": TOOL_CALLS_SCHEMA,
    },
    "required": ["summary", "key_evidence"],
}

REASONING_SCHEMA = {
    "type": "object",
    "properties": {
        "is_attack": {"type": "boolean"},
        "attack_type": {"type": "string"},
        "confidence": {"type": "number"},
        "justification": {"type": "string"},
        "tool_calls": TOOL_CALLS_SCHEMA,
    },
    "required": ["is_attack", "attack_type", "confidence", "justification"],
}

PROPOSAL_SCHEMA = {
    "type": "object",
    "properties": {
        "incident_id": {"type": "string"},
        "action": {"type": "string", "enum": [a.value for a in Action]},
        "target": {"type": "string"},
        "justification": {"type": "string"},
        "confidence": {"type": "number"},
        "tool_calls": TOOL_CALLS_SCHEMA,
    },
    "required": list(PROPOSAL_FIELDS),
}
