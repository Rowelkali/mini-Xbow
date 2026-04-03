"""LangGraph nodes: reasoning, approvals, tool execution, observation, reporting."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Literal, Optional, cast

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage
from pydantic import BaseModel, Field, ValidationError
from rich.console import Console
from rich.markup import escape

from agent.prompt import USER_TASK_TEMPLATE, format_system_prompt
from agent.state import AgentState
from tools.base import execute_command
from utils.llm_connect import is_connection_refused, ollama_help_rich
from utils.safety import RiskLevel, assess_and_validate_command, risk_at_least
from utils.storage import SessionData, SessionStore


class AgentDecision(BaseModel):
    """Structured planner output."""

    thought: str = Field(..., description="Why this step; methodology phase; hypothesis.")
    action: Literal["tool", "finish"] = Field(
        ...,
        description="tool = run one whitelisted command; finish = stop and report.",
    )
    command: Optional[str] = Field(
        None,
        description="Single-line command when action=tool; else null.",
    )


@dataclass
class GraphRuntime:
    """Closed-over dependencies for graph nodes."""

    cfg: dict[str, Any]
    llm: BaseChatModel
    console: Console
    session_store: SessionStore
    session: SessionData
    human_loop: bool
    dry_run: bool = False


def _approval_threshold(cfg: dict[str, Any]) -> RiskLevel:
    raw = (
        cfg.get("safety", {}).get("require_approval_for_risk", "high")
        if isinstance(cfg.get("safety", {}), dict)
        else "high"
    )
    try:
        return RiskLevel(str(raw).lower())
    except ValueError:
        return RiskLevel.HIGH


def _timeouts(cfg: dict[str, Any]) -> tuple[int, int]:
    ex = cfg.get("execution", {}) if isinstance(cfg.get("execution", {}), dict) else {}
    default_t = int(ex.get("default_timeout_seconds", 120))
    max_t = int(ex.get("max_scan_timeout_seconds", 300))
    return default_t, max_t


def _rate_limit(cfg: dict[str, Any]) -> float:
    s = cfg.get("safety", {}) if isinstance(cfg.get("safety", {}), dict) else {}
    return float(s.get("rate_limit_seconds_between_commands", 0.0))


def _log_dir(cfg: dict[str, Any]) -> str:
    st = cfg.get("storage", {}) if isinstance(cfg.get("storage", {}), dict) else {}
    return str(st.get("command_log_dir", "./logs/commands"))


def _extract_ports(text: str) -> list[int]:
    found: set[int] = set()
    for m in re.finditer(r"\b(\d{1,5})/(?:tcp|udp)\s+open\b", text, flags=re.I):
        try:
            found.add(int(m.group(1)))
        except ValueError:
            continue
    for m in re.finditer(r"^(\d{1,5})/tcp\s+open", text, flags=re.I | re.M):
        try:
            found.add(int(m.group(1)))
        except ValueError:
            continue
    return sorted(found)


def _message_content_to_str(message: Any) -> str:
    content = getattr(message, "content", message)
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for block in content:
            if isinstance(block, dict) and block.get("type") == "text":
                parts.append(str(block.get("text", "")))
            elif isinstance(block, dict) and "text" in block:
                parts.append(str(block["text"]))
            else:
                parts.append(str(block))
        return "".join(parts)
    return str(content)


def _parse_agent_decision_from_text(text: str) -> AgentDecision:
    raw = text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", raw, flags=re.DOTALL | re.I)
    if fence:
        raw = fence.group(1).strip()
    else:
        start = raw.find("{")
        end = raw.rfind("}")
        if start >= 0 and end > start:
            raw = raw[start : end + 1]
    try:
        return AgentDecision.model_validate_json(raw)
    except (ValidationError, json.JSONDecodeError, ValueError):
        data = json.loads(raw)
        return AgentDecision.model_validate(data)


def _ollama_base_url(cfg: dict[str, Any]) -> str:
    llm_cfg = cfg.get("llm", {}) if isinstance(cfg.get("llm", {}), dict) else {}
    return str(llm_cfg.get("ollama_base_url", "http://localhost:11434"))


_JSON_ONLY_HINT = (
    "Respond with ONLY one JSON object (no markdown fences, no prose). Keys: "
    '"thought" (string), "action" ("tool" or "finish"), "command" (string or null). '
    'If action is "finish", command must be null.'
)


def _extract_flags(text: str) -> list[str]:
    out: list[str] = []
    for pat in (r"\b([a-f0-9]{32})\b", r"\bHTB\{[^}]+\}", r"\bTHM\{[^}]+\}"):
        out.extend(re.findall(pat, text, flags=re.I))
    # de-duplicate preserving order
    seen: set[str] = set()
    uniq: list[str] = []
    for f in out:
        if f not in seen:
            seen.add(f)
            uniq.append(f)
    return uniq


def build_reasoner(rt: GraphRuntime):
    """Plan next step via structured output when supported, else plain JSON from the model."""

    planner: dict[str, Any] = {"structured_chain": None, "use_json": False}

    def _structured_chain():
        if planner["use_json"]:
            return None
        if planner["structured_chain"] is None:
            try:
                planner["structured_chain"] = rt.llm.with_structured_output(AgentDecision)
            except NotImplementedError:
                planner["use_json"] = True
                planner["structured_chain"] = None
                rt.console.print(
                    "[dim]Planner: structured output unsupported; using JSON-only prompts.[/dim]"
                )
        return planner["structured_chain"]

    def _invoke_planner(messages: list[Any]) -> AgentDecision:
        chain = _structured_chain()
        if chain is not None:
            out = chain.invoke(messages)
            if isinstance(out, AgentDecision):
                return out
            if isinstance(out, dict):
                return AgentDecision.model_validate(out)
            raise TypeError(f"Unexpected planner output type: {type(out)!r}")

        full = list(messages) + [HumanMessage(content=_JSON_ONLY_HINT)]
        resp = rt.llm.invoke(full)
        return _parse_agent_decision_from_text(_message_content_to_str(resp))

    def reasoner(state: AgentState) -> dict[str, Any]:
        target = state.get("target", "")
        goal = state.get("goal", "")
        sys = format_system_prompt(target=target, goal=goal)

        snap = USER_TASK_TEMPLATE.format(
            target=target,
            goal=goal,
            iteration=state.get("iteration", 0),
            max_iterations=state.get("max_iterations", 1),
            open_ports=state.get("open_ports", []),
            services=state.get("services", {}),
            credentials=state.get("credentials", []),
            current_access=state.get("current_access", ""),
            flags_captured=state.get("flags_captured", []),
            last_observation=state.get("last_observation", "(none yet)"),
        )

        messages = [
            SystemMessage(content=sys),
            HumanMessage(content=snap),
        ]

        if rt.cfg.get("logging", {}).get("verbose_llm") if isinstance(rt.cfg.get("logging", {}), dict) else False:
            rt.console.print("[dim]LLM: reasoning…[/dim]")

        try:
            decision = _invoke_planner(messages)
        except Exception as exc:  # noqa: BLE001 — model variance
            llm_cfg = rt.cfg.get("llm", {}) if isinstance(rt.cfg.get("llm", {}), dict) else {}
            prov = str(llm_cfg.get("provider", "ollama")).lower()

            if prov == "ollama" and is_connection_refused(exc):
                rt.console.print(ollama_help_rich(_ollama_base_url(rt.cfg)))
                decision = AgentDecision(
                    thought="Cannot reach Ollama (LLM). Start Ollama or change llm.ollama_base_url / --provider.",
                    action="finish",
                    command=None,
                )
            else:
                rt.console.print(
                    f"[yellow]Planner failed ({exc}); retrying with stricter JSON hint.[/yellow]"
                )
                try:
                    decision = _invoke_planner(
                        messages
                        + [
                            HumanMessage(
                                content=f"Previous response was invalid ({exc}). {_JSON_ONLY_HINT} "
                                "If unsure, action finish and explain in thought."
                            )
                        ]
                    )
                except Exception as exc2:  # noqa: BLE001
                    if prov == "ollama" and is_connection_refused(exc2):
                        rt.console.print(ollama_help_rich(_ollama_base_url(rt.cfg)))
                    decision = AgentDecision(
                        thought=f"Planner error after retry: {exc2}",
                        action="finish",
                        command=None,
                    )

        thought_panel = escape(decision.thought)
        rt.console.print(f"\n[bold cyan]Thought[/bold cyan]\n{thought_panel}\n")

        if decision.action == "finish":
            return {
                "done": True,
                "pending_thought": decision.thought,
                "pending_command": None,
                "needs_approval": False,
                "approval_granted": None,
                "history": [
                    {
                        "role": "reasoner",
                        "thought": decision.thought,
                        "action": "finish",
                    }
                ],
                "messages": [AIMessage(content=f"Finish: {decision.thought}")],
            }

        cmd = (decision.command or "").strip()
        if not cmd:
            msg = "Model returned tool action without a command."
            rt.console.print(f"[red]{msg}[/red]")
            return {
                "last_observation": msg,
                "history": [{"role": "error", "message": msg}],
            }

        safety = assess_and_validate_command(cmd)
        if not safety.allowed:
            obs = f"Command rejected by safety: {safety.reason}"
            rt.console.print(f"[red]{escape(obs)}[/red]")
            return {
                "last_observation": obs,
                "pending_command": None,
                "needs_approval": False,
                "history": [
                    {
                        "role": "reasoner",
                        "thought": decision.thought,
                        "action": "tool",
                        "command": cmd,
                        "blocked": True,
                        "reason": safety.reason,
                    }
                ],
            }

        threshold = _approval_threshold(rt.cfg)
        needs = risk_at_least(safety.risk, threshold)

        rt.console.print(f"[bold]Action[/bold] [green]tool[/green] risk=[yellow]{safety.risk.value}[/yellow]")
        rt.console.print(f"[dim]$ {escape(cmd)}[/dim]")

        return {
            "done": False,
            "pending_thought": decision.thought,
            "pending_command": cmd,
            "pending_risk": cast(Any, safety.risk.value),
            "needs_approval": bool(needs and rt.human_loop),
            "approval_granted": None if needs and rt.human_loop else True,
            "history": [
                {
                    "role": "reasoner",
                    "thought": decision.thought,
                    "action": "tool",
                    "command": cmd,
                    "risk": safety.risk.value,
                }
            ],
        }

    return reasoner


def build_human_gate(rt: GraphRuntime):
    def human_gate(state: AgentState) -> dict[str, Any]:
        cmd = state.get("pending_command") or ""
        risk = state.get("pending_risk", "")
        rt.console.print(
            f"\n[bold yellow]Approval required[/bold yellow] "
            f"(risk={escape(str(risk))})\n[dim]{escape(cmd)}[/dim]\n"
        )
        if not rt.human_loop:
            return {"approval_granted": True}

        from rich.prompt import Confirm

        ok = Confirm.ask("Execute this command?", default=False)
        if ok:
            return {"approval_granted": True}

        msg = "Operator denied execution of pending command."
        rt.console.print(f"[red]{msg}[/red]")
        return {
            "approval_granted": False,
            "last_observation": msg,
            "pending_command": None,
            "history": [
                {
                    "role": "human_gate",
                    "approved": False,
                    "command": cmd,
                }
            ],
        }

    return human_gate


def build_tool_runner(rt: GraphRuntime):
    def tool_runner(state: AgentState) -> dict[str, Any]:
        cmd = (state.get("pending_command") or "").strip()
        if not cmd:
            return {"last_observation": "No pending command.", "pending_command": None}

        if rt.dry_run:
            obs = "Dry-run: command not executed."
            rt.console.print(f"[magenta]{obs}[/magenta] {escape(cmd)}")
            return {
                "last_observation": obs,
                "history": [{"role": "tool", "command": cmd, "dry_run": True}],
            }

        default_t, max_t = _timeouts(rt.cfg)
        safety = assess_and_validate_command(cmd)
        timeout = max_t if safety.argv0 in {"nmap", "rustscan", "nikto", "nuclei"} else default_t

        result = execute_command(
            cmd,
            timeout_seconds=timeout,
            command_log_dir=_log_dir(rt.cfg),
            rate_limit_seconds=_rate_limit(rt.cfg),
        )

        merged_out = (result.stdout or "") + ("\n" + result.stderr if result.stderr else "")
        preview = merged_out.strip()
        if len(preview) > 12000:
            preview = preview[:12000] + "\n… [truncated]"

        rt.console.print("[bold]Observation[/bold]")
        rt.console.print(escape(preview) if preview else "(no output)")

        exit_note = "" if result.exit_code is None else f"exit={result.exit_code}"
        if result.timed_out:
            exit_note += " TIMEOUT"

        return {
            "last_observation": preview or exit_note or "completed",
            "history": [
                {
                    "role": "tool",
                    "command": cmd,
                    "ok": result.ok,
                    "exit_code": result.exit_code,
                    "timed_out": result.timed_out,
                    "log_path": result.log_path,
                }
            ],
        }

    return tool_runner


def build_observer(rt: GraphRuntime):
    def observer(state: AgentState) -> dict[str, Any]:
        obs = state.get("last_observation", "")
        iteration = int(state.get("iteration", 0)) + 1
        max_iter = int(state.get("max_iterations", 1))

        ports = list(state.get("open_ports", []))
        for p in _extract_ports(obs):
            if p not in ports:
                ports.append(p)

        flags = list(state.get("flags_captured", []))
        for f in _extract_flags(obs):
            if f not in flags:
                flags.append(f)

        # Persist session incrementally
        rt.session.open_ports = sorted(set(ports))
        rt.session.flags_captured = flags
        full_hist = state.get("history", [])
        if full_hist:
            rt.session.history = full_hist[-500:]
        if state.get("pending_thought"):
            rt.session.notes.append(cast(str, state.get("pending_thought")))
        rt.session_store.save(rt.session)

        done = bool(state.get("done")) or iteration >= max_iter
        return {
            "iteration": iteration,
            "open_ports": rt.session.open_ports,
            "flags_captured": flags,
            "done": done,
            "pending_command": None,
            "needs_approval": False,
            "approval_granted": None,
        }

    return observer


def build_reporter(rt: GraphRuntime):
    def reporter(state: AgentState) -> dict[str, Any]:
        history = state.get("history", [])
        target = state.get("target", "")
        goal = state.get("goal", "")

        history_blob = json.dumps(history, indent=2, default=str)
        if len(history_blob) > 20000:
            history_blob = history_blob[:20000] + "\n…"

        sys = (
            "You are Mini XBOW's reporting module. Write a concise penetration test style report "
            "for an AUTHORIZED lab machine.\n"
            "Sections: Executive summary, Scope, Recon & enumeration, Exploitation (if any), "
            "Post-exploitation notes, Findings table, Remediation, Lessons learned.\n"
            "Do not invent beyond provided traces; mark unknowns clearly.\n"
        )
        user = (
            f"Target: {target}\nGoal: {goal}\nOpen ports: {state.get('open_ports', [])}\n"
            f"Flags: {state.get('flags_captured', [])}\n"
            f"Trace (JSON):\n```json\n{history_blob}\n```"
        )

        msg = [SystemMessage(content=sys), HumanMessage(content=user)]
        try:
            out = rt.llm.invoke(msg)
            text = getattr(out, "content", str(out))
        except Exception as exc:  # noqa: BLE001
            llm_cfg = rt.cfg.get("llm", {}) if isinstance(rt.cfg.get("llm", {}), dict) else {}
            prov = str(llm_cfg.get("provider", "ollama")).lower()
            if prov == "ollama" and is_connection_refused(exc):
                rt.console.print(ollama_help_rich(_ollama_base_url(rt.cfg)))
            text = f"Report generation failed: {exc}\nRaw history available in session JSON."

        rt.console.print("\n[bold green]Report[/bold green]\n")
        rt.console.print(escape(str(text)))

        rt.session.report_markdown = str(text)
        rt.session_store.save(rt.session)

        return {
            "final_report": str(text),
            "messages": [AIMessage(content="Report complete.")],
        }

    return reporter
