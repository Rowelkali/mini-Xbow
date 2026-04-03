"""LangGraph workflow wiring for Mini XBOW."""

from __future__ import annotations

from typing import Any

from langgraph.graph import END, StateGraph

from agent.nodes import GraphRuntime, build_human_gate, build_observer, build_reasoner, build_reporter, build_tool_runner
from agent.state import AgentState


def route_after_reason(state: AgentState) -> str:
    if state.get("done"):
        return "reporter"
    pending = (state.get("pending_command") or "").strip()
    if not pending:
        return "observer"
    if state.get("needs_approval"):
        return "human_gate"
    return "tool_runner"


def route_after_human(state: AgentState) -> str:
    if state.get("approval_granted"):
        return "tool_runner"
    return "observer"


def route_after_observer(state: AgentState) -> str:
    if state.get("done"):
        return "reporter"
    return "reasoner"


def build_compiled_graph(rt: GraphRuntime) -> Any:
    """Return a compiled LangGraph runnable."""
    workflow = StateGraph(AgentState)

    workflow.add_node("reasoner", build_reasoner(rt))
    workflow.add_node("human_gate", build_human_gate(rt))
    workflow.add_node("tool_runner", build_tool_runner(rt))
    workflow.add_node("observer", build_observer(rt))
    workflow.add_node("reporter", build_reporter(rt))

    workflow.set_entry_point("reasoner")

    workflow.add_conditional_edges(
        "reasoner",
        route_after_reason,
        {
            "reporter": "reporter",
            "observer": "observer",
            "human_gate": "human_gate",
            "tool_runner": "tool_runner",
        },
    )

    workflow.add_conditional_edges(
        "human_gate",
        route_after_human,
        {
            "tool_runner": "tool_runner",
            "observer": "observer",
        },
    )

    workflow.add_edge("tool_runner", "observer")

    workflow.add_conditional_edges(
        "observer",
        route_after_observer,
        {
            "reporter": "reporter",
            "reasoner": "reasoner",
        },
    )

    workflow.add_edge("reporter", END)

    return workflow.compile()
