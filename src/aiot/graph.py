"""Workflow wiring.

build_langgraph() compiles the directed LangGraph workflow over a shared state
object. run_sequential() executes the identical node functions in the same
order without LangGraph, so tests and the eval harness run anywhere.
"""
from __future__ import annotations

from typing import Any, TypedDict


class PipelineState(TypedDict, total=False):
    events: list
    windows: list
    queue: list
    current: Any
    investigation: Any
    verdict: Any
    proposal_raw: Any
    enforcement: Any
    results: list


def build_langgraph(p):
    from langgraph.graph import END, StateGraph  # optional dependency

    g = StateGraph(PipelineState)
    for name in ("monitor", "detect", "next_incident", "investigate", "reason", "respond", "enforce", "record"):
        g.add_node(name, getattr(p, name))
    g.set_entry_point("monitor")
    g.add_edge("monitor", "detect")
    g.add_edge("detect", "next_incident")
    g.add_conditional_edges("next_incident", p.route_next, {"investigate": "investigate", "end": END})
    g.add_edge("investigate", "reason")
    g.add_conditional_edges("reason", p.route_verdict, {"respond": "respond", "record": "record"})
    g.add_edge("respond", "enforce")
    g.add_edge("enforce", "record")
    g.add_edge("record", "next_incident")
    return g.compile()


def run_sequential(p, events: list) -> dict:
    state: dict = {"events": events}
    state.update(p.monitor(state))
    state.update(p.detect(state))
    while True:
        state.update(p.next_incident(state))
        if p.route_next(state) == "end":
            return state
        state.update(p.investigate(state))
        state.update(p.reason(state))
        if p.route_verdict(state) == "respond":
            state.update(p.respond(state))
            state.update(p.enforce(state))
        state.update(p.record(state))


def run(p, events: list, use_langgraph: bool = False) -> dict:
    """Default: the sequential runner (no extra dependency, fully deterministic).
    use_langgraph=True compiles and runs the same nodes as a LangGraph StateGraph;
    it raises a clear error if langgraph is not installed."""
    if use_langgraph:
        try:
            app = build_langgraph(p)
        except ImportError:
            raise SystemExit("LangGraph is not installed. Run `pip install langgraph`, "
                             "or drop --langgraph to use the built-in sequential runner.") from None
        return app.invoke({"events": events}, config={"recursion_limit": 100_000})
    return run_sequential(p, events)
