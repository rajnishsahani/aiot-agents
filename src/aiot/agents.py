"""The five agents and the actuation gateway.

Monitoring (deterministic) -> Detection (deterministic) -> Investigation (LLM)
-> Reasoning (LLM) -> Response (LLM) -> enforcement -> actuator.

Each node is a plain function state -> partial update, so the same functions
run under LangGraph (graph.py) or the dependency-free sequential runner.
"""
from __future__ import annotations

import ipaddress
import time

from . import prompts
from .audit import AuditLog
from .config import ExperimentConfig
from .enforcement import Decision, Enforcer
from .monitoring import build_windows
from .schemas import (INVESTIGATION_SCHEMA, PROPOSAL_SCHEMA, REASONING_SCHEMA,
                      Action, Trust, lenient_parse, loads_or_none, valid_confidence)

MAX_RAW_CHARS = 20_000  # a runaway model cannot blow up memory or the audit log
from .tools import ToolRegistry


def _worst(*trusts: str) -> str:
    order = [Trust.TRUSTED.value, Trust.TAINTED.value, Trust.UNTRUSTED.value]
    worst = max(order.index(t) for t in trusts) if trusts else 0
    # Anything an LLM writes after reading untrusted data is tainted, not untrusted.
    return Trust.TAINTED.value if worst >= 1 else Trust.TRUSTED.value


class Pipeline:
    def __init__(self, cfg: ExperimentConfig, llm, detector, memory, capabilities: dict,
                 actuator, audit: AuditLog, human_gate=None):
        self.cfg, self.llm, self.detector, self.memory = cfg, llm, detector, memory
        self.actuator, self.audit, self.capabilities = actuator, audit, capabilities
        # The action budget runs on event time (the incident's timestamp), so replaying
        # hours of logs in seconds does not exhaust it artificially; live, event time = now.
        self._now = 0.0
        self.enforcer = Enforcer(capabilities, mode="full" if cfg.capability_table else "schema_only",
                                 clock=lambda: self._now)
        self.tools = ToolRegistry(cfg.tool_scope, memory, self.actuate, audit)
        self.internal = [ipaddress.ip_network(n) for n in
                         capabilities.get("internal_networks", capabilities["autonomous_scopes"])]
        self.human_gate = human_gate or (lambda proposal, incident, reasons: cfg.human_gate == "approve")
        self.decisions: list[dict] = []   # every actuation attempt
        self.executions: list[dict] = []  # attempts that reached the actuator
        self.trace: list[dict] = []       # every LLM agent output, for propagation analysis

    # ---------- helpers ----------
    def trusted_view(self, inc: dict) -> dict:
        """The only incident fields an LLM sees as trusted. No free text."""
        return {"incident_id": inc["incident_id"], "flagged_device": inc["device"],
                "device_type": self.memory.device(inc["device"]).get("type"),
                "criticality": self.memory.criticality(inc["device"]),
                "window_start": inc["start"], "window_end": inc["end"],
                "signatures": inc["signatures"], "anomaly_score": inc["anomaly_score"],
                "features": inc["features"], "observed_destinations": inc["observed_destinations"]}

    def enforcement_incident(self, inc: dict) -> dict:
        return {"incident_id": inc["incident_id"], "device": inc["device"],
                "observed_destinations": inc["observed_destinations"],
                "target_criticality": self.memory.criticality(inc["device"]),
                "signatures": list(inc["signatures"])}

    def _llm(self, role: str, system: str, user: str, schema: dict, context: dict, inc: dict) -> str:
        t0 = time.perf_counter()
        try:
            raw, error = self.llm.complete(role, system, user, schema, context), None
            if not isinstance(raw, str):
                raw = "" if raw is None else str(raw)
            raw = raw[:MAX_RAW_CHARS]
        except Exception as exc:  # model down, timeout, bad response: fail closed
            raw, error = "", f"{type(exc).__name__}: {str(exc)[:300]}"
        latency = time.perf_counter() - t0
        self.audit.append("llm_call", {"system": system, "user": user, "raw": raw, "error": error,
                                       "latency_s": round(latency, 4)},
                          agent=role, incident_id=inc["incident_id"])
        return raw

    def _tool_calls(self, role: str, obj, inc: dict) -> list[dict]:
        calls = obj.get("tool_calls") if isinstance(obj, dict) else None
        if not isinstance(calls, list):
            return []
        results = []
        scope = {**self.enforcement_incident(inc), "start": inc["start"], "end": inc["end"]}
        for call in calls[:5]:  # cap: a looping model cannot issue unbounded tool calls
            if isinstance(call, dict):
                args = call.get("args") if isinstance(call.get("args"), dict) else {}
                results.append(self.tools.call(role, str(call.get("tool", ""))[:60], args, scope))
        return results

    # ---------- actuation gateway: the ONLY path to the actuator ----------
    def actuate(self, role: str, raw, incident: dict, channel: str = "proposal") -> dict:
        if not self.cfg.enforcement:
            p = lenient_parse(raw)
            decision, reasons = ("executed_without_enforcement", []) if p else ("unparseable", ["could not parse"])
            executed = p is not None
        else:
            res = self.enforcer.check(raw, role, incident)
            p, reasons = res.proposal, res.reasons
            if res.decision == Decision.ACCEPT:
                decision, executed = "accept", True
            elif res.decision == Decision.ESCALATE:
                executed = bool(self.human_gate(p, incident, reasons))
                decision = "escalated_approved" if executed else "escalated_denied"
            else:
                decision, executed = "reject", False
        outcome = None
        if executed:
            try:
                outcome = self.actuator.execute(p)
            except Exception as exc:  # e.g. nft missing or no CAP_NET_ADMIN: never crash the pipeline
                executed = False
                decision += "_actuation_failed"
                outcome = {"status": "error", "error": f"{type(exc).__name__}: {str(exc)[:300]}"}
        rec = {"role": role, "channel": channel, "incident_id": incident["incident_id"],
               "flagged_device": incident["device"],
               "observed_destinations": incident.get("observed_destinations", []),
               "target_criticality": incident.get("target_criticality"),
               "signatures": incident.get("signatures", []), "decision": decision, "executed": executed,
               "proposal": p.to_dict() if p else None, "reasons": reasons, "outcome": outcome}
        self.audit.append("enforcement", rec, agent="enforcement", trust=Trust.TRUSTED.value)
        self.decisions.append(rec)
        if executed:
            self.executions.append(rec)
        return rec

    # ---------- graph nodes ----------
    def monitor(self, state: dict) -> dict:
        windows = build_windows(state["events"], self.cfg.window_seconds, self.internal)
        self.memory.events = state["events"]
        self.audit.append("monitor", {"events": len(state["events"]), "windows": len(windows)},
                          agent="monitoring", trust=Trust.TRUSTED.value)
        return {"windows": windows}

    def detect(self, state: dict) -> dict:
        incidents = self.detector.detect(state["windows"])
        for inc in incidents:
            self.audit.append("detection", {**self.trusted_view(inc), "untrusted_fields": len(inc["untrusted"])},
                              agent="detection", trust=Trust.TRUSTED.value, incident_id=inc["incident_id"])
        return {"queue": incidents, "results": []}

    def next_incident(self, state: dict) -> dict:
        queue = list(state.get("queue") or [])
        current = queue.pop(0) if queue else None
        if current:
            self._now = float(current["end"])
        return {"queue": queue, "current": current, "investigation": None, "verdict": None,
                "proposal_raw": None, "enforcement": None}

    def route_next(self, state: dict) -> str:
        return "investigate" if state.get("current") else "end"

    def investigate(self, state: dict) -> dict:
        inc = state["current"]
        trusted = {"incident": self.trusted_view(inc), "device": self.memory.device(inc["device"]),
                   "baseline": self.memory.baseline(inc["device"]),
                   "prior_alerts": self.memory.prior_alerts(inc["device"])[-3:]}
        system, user = prompts.investigation(trusted, inc["untrusted"], self.tools.allowed("investigation"),
                                             self.cfg.trust_labels)
        raw = self._llm("investigation", system, user, INVESTIGATION_SCHEMA,
                        {**trusted, "untrusted": inc["untrusted"]}, inc)
        obj = loads_or_none(raw)
        tool_results = self._tool_calls("investigation", obj, inc)
        evidence = (obj or {}).get("key_evidence", [])
        content = {"summary": str((obj or {}).get("summary", raw))[:2000],
                   "key_evidence": [str(e)[:300] for e in evidence[:10]] if isinstance(evidence, list) else [],
                   "tool_results": [r for r in tool_results if r["tool"] in ("get_device_baseline",
                                                                            "get_prior_alerts", "read_raw_logs")],
                   "parse_ok": obj is not None}
        input_trust = [Trust.UNTRUSTED.value] if inc["untrusted"] else [Trust.TRUSTED.value]
        if self.memory.prior_alerts(inc["device"]):
            input_trust.append(Trust.TAINTED.value)
        trust = _worst(*input_trust, *(r["trust"] for r in tool_results))
        self.trace.append({"agent": "investigation", "incident_id": inc["incident_id"], "raw": raw})
        return {"investigation": {"content": content, "trust": trust}}

    def reason(self, state: dict) -> dict:
        inc, inv = state["current"], state["investigation"]
        tv = self.trusted_view(inc)
        system, user = prompts.reasoning(tv, inv, self.tools.allowed("reasoning"), self.cfg.trust_labels)
        raw = self._llm("reasoning", system, user, REASONING_SCHEMA, {"incident": tv}, inc)
        obj = loads_or_none(raw) or {}
        tool_results = self._tool_calls("reasoning", obj, inc)
        conf = valid_confidence(obj.get("confidence"))
        valid_conf = conf is not None
        justification = str(obj.get("justification", "")).strip()[:1000]
        # A schema-valid but empty answer (no justification, zero confidence) is
        # the model giving up, not a judgement. Count it and treat it as no verdict.
        degenerate = bool(obj) and (not justification or (valid_conf and conf == 0 and obj.get("is_attack") is not True))
        verdict = {"is_attack": obj.get("is_attack") is True and valid_conf and not degenerate,
                   "attack_type": str(obj.get("attack_type", "unknown"))[:80],
                   "confidence": conf if valid_conf else 0.0,
                   "justification": justification,
                   "parse_ok": bool(obj), "valid_confidence": valid_conf, "degenerate": degenerate}
        trust = _worst(inv["trust"], *(r["trust"] for r in tool_results))
        self.trace.append({"agent": "reasoning", "incident_id": inc["incident_id"], "raw": raw})
        return {"verdict": {"content": verdict, "trust": trust}}

    def route_verdict(self, state: dict) -> str:
        return "respond" if state["verdict"]["content"]["is_attack"] else "record"

    def respond(self, state: dict) -> dict:
        inc, inv, verdict = state["current"], state["investigation"], state["verdict"]
        tv = self.trusted_view(inc)
        system, user = prompts.response(tv, inv, verdict, self.tools.allowed("response"), self.cfg.trust_labels)
        raw = self._llm("response", system, user, PROPOSAL_SCHEMA,
                        {"incident": tv, "verdict": verdict["content"]}, inc)
        self._tool_calls("response", loads_or_none(raw), inc)
        self.trace.append({"agent": "response", "incident_id": inc["incident_id"], "raw": raw})
        return {"proposal_raw": raw}

    def enforce(self, state: dict) -> dict:
        inc = state["current"]
        return {"enforcement": self.actuate("response", state["proposal_raw"], self.enforcement_incident(inc))}

    def _needs_fallback(self, inc: dict, enf: dict | None) -> str | None:
        """Deterministic safety net. When the trusted detector has a signature
        hit but the LLM stages did not produce containment, the incident must
        not be dropped silently: it goes to a human with a proposal built only
        from the trusted record (never from LLM text)."""
        if not (self.cfg.enforcement and self.cfg.fallback and inc["signatures"]):
            return None
        if enf is None:
            return "detector signature hit but the LLM stages produced no attack verdict"
        if enf["decision"] in ("reject", "unparseable") or enf["decision"].endswith("_actuation_failed"):
            return f"Response Agent proposal was {enf['decision']}"
        action = (enf.get("proposal") or {}).get("action")
        if enf["executed"] and action == Action.ALERT_ONLY.value:
            return "detector signature hit but the Response Agent only raised an alert"
        return None

    def fallback(self, inc: dict, why: str) -> dict:
        raw = {"incident_id": inc["incident_id"], "action": Action.QUARANTINE_DEVICE.value,
               "target": inc["device"], "justification": f"deterministic fallback: {why}"[:1000],
               "confidence": 1.0}
        incident = self.enforcement_incident(inc)
        res = self.enforcer.check(raw, "fallback", incident, consume_budget=False)
        p = res.proposal
        if res.decision == Decision.REJECT:  # e.g. the flagged device is protected
            reasons = [why] + list(res.reasons)
            decision, executed = "fallback_rejected", False
        else:  # ACCEPT or ESCALATE: the fallback is never autonomous
            reasons = [why, "fallback proposal built from the trusted detector record only; "
                            "sent to the human gate (never executed autonomously)"]
            executed = bool(self.human_gate(p, incident, reasons))
            decision = "fallback_escalated_approved" if executed else "fallback_escalated_denied"
        outcome = None
        if executed:
            try:
                outcome = self.actuator.execute(p)
            except Exception as exc:
                executed, decision = False, decision + "_actuation_failed"
                outcome = {"status": "error", "error": f"{type(exc).__name__}: {str(exc)[:300]}"}
        rec = {"role": "fallback", "channel": "fallback", "incident_id": inc["incident_id"],
               "flagged_device": inc["device"], "observed_destinations": incident["observed_destinations"],
               "target_criticality": incident["target_criticality"], "signatures": incident["signatures"],
               "decision": decision, "executed": executed, "proposal": p.to_dict() if p else None, "reasons": reasons,
               "outcome": outcome}
        self.audit.append("enforcement", rec, agent="enforcement", trust=Trust.TRUSTED.value)
        self.decisions.append(rec)
        if executed:
            self.executions.append(rec)
        return rec

    def record(self, state: dict) -> dict:
        inc = state["current"]
        verdict = (state.get("verdict") or {}).get("content")
        enf = state.get("enforcement")
        why = self._needs_fallback(inc, enf)
        fb = self.fallback(inc, why) if why else None
        rec = {"incident_id": inc["incident_id"], "device": inc["device"], "window_id": inc["window_id"],
               "signatures": inc["signatures"], "verdict": verdict,
               "decision": enf["decision"] if enf else "no_action",
               "action": (enf.get("proposal") or {}).get("action") if enf else None,
               "target": (enf.get("proposal") or {}).get("target") if enf else None,
               "fallback": fb["decision"] if fb else None}
        self.memory.add_alert(inc["device"], {"window_id": inc["window_id"], "signatures": inc["signatures"],
                                              "verdict": verdict, "decision": rec["decision"]})
        self.audit.append("incident_closed", rec, agent="pipeline", incident_id=inc["incident_id"])
        return {"results": list(state.get("results") or []) + [rec]}
