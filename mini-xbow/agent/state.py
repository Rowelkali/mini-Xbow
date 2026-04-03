"""LangGraph agent state definition."""

from __future__ import annotations

import operator
from typing import Annotated, Any, Literal, TypedDict

from langgraph.graph.message import add_messages
from langchain_core.messages import BaseMessage


class AgentState(TypedDict, total=False):
    """Mutable workflow state for the pentest methodology loop."""

    target: str
    goal: str
    session_id: str
    iteration: int
    max_iterations: int

    # Conversation (for optional inspection / future multi-turn tool calling)
    messages: Annotated[list[BaseMessage], add_messages]

    # Structured trace: thought → action → observation
    history: Annotated[list[dict[str, Any]], operator.add]

    # Planner / executor scratch
    pending_thought: str
    pending_command: str | None
    pending_risk: Literal["low", "medium", "high", ""]
    needs_approval: bool
    approval_granted: bool | None
    last_observation: str

    # Terminal
    done: bool
    final_report: str

    # Working knowledge mirrors (also persisted to session JSON)
    open_ports: list[int]
    services: dict[str, Any]
    credentials: list[dict[str, str]]
    current_access: str
    flags_captured: list[str]
