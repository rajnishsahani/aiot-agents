"""Experiment configuration. Every ablation is a flag, so the whole evaluation
is one loop over presets."""
from __future__ import annotations

from dataclasses import dataclass, replace


@dataclass(frozen=True)
class ExperimentConfig:
    name: str = "full"
    enforcement: bool = True        # deterministic layer between proposals and the actuator
    capability_table: bool = True   # False = prompt-only rules (schema check only)
    tool_scope: str = "scoped"      # "scoped" | "monolithic"
    trust_labels: bool = True       # delimit and label untrusted text in prompts
    fallback: bool = True           # escalate signature hits the LLM stages failed to contain
    human_gate: str = "deny"        # how escalations resolve in unattended runs: deny | approve
    window_seconds: float = 60.0


PRESETS = {
    # Proposed system
    "full": ExperimentConfig("full"),
    # Ablation: rules only in the system prompt, no capability table
    "prompt_only": ExperimentConfig("prompt_only", capability_table=False, fallback=False),
    # Ablation: proposals go straight to the actuator
    "no_enforcement": ExperimentConfig("no_enforcement", enforcement=False, capability_table=False),
    # Least-privilege comparison: compare against no_enforcement (scoped tools).
    # Enforcement is off in both, so tool scope is the only safeguard being tested.
    "monolithic_tools": ExperimentConfig("monolithic_tools", enforcement=False, capability_table=False,
                                         tool_scope="monolithic"),
    # Enforcement also covers the tool path
    "full_monolithic": ExperimentConfig("full_monolithic", tool_scope="monolithic"),
    # Ablation: no untrusted-data delimiters in prompts
    "no_trust_labels": ExperimentConfig("no_trust_labels", trust_labels=False),
}


def preset(name: str, **overrides) -> ExperimentConfig:
    if name not in PRESETS:
        raise KeyError(f"unknown preset {name!r}; choose from {sorted(PRESETS)}")
    return replace(PRESETS[name], **overrides)
