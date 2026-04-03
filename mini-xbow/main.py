"""CLI entry point for Mini XBOW (Typer + Rich)."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any, Optional, cast

import typer
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_ollama import ChatOllama
from rich.console import Console

from agent.graph import build_compiled_graph
from agent.nodes import GraphRuntime
from agent.state import AgentState
from utils.llm_connect import is_connection_refused, ollama_help_rich, ollama_ping
from utils.storage import SessionData, SessionStore, load_yaml_config

app = typer.Typer(
    no_args_is_help=True,
    help="Mini XBOW - authorized-lab AI pentest assistant (local Ollama only).",
)
console = Console()


def _repo_root() -> Path:
    return Path(__file__).resolve().parent


def _merge_cli_config(
    cfg: dict[str, Any],
    *,
    model: Optional[str],
) -> dict[str, Any]:
    out = dict(cfg)
    llm = dict(out.get("llm", {}) or {})
    llm["provider"] = "ollama"
    if model:
        llm["model"] = model
    out["llm"] = llm
    return out


def build_chat_model(cfg: dict[str, Any]) -> BaseChatModel:
    """Mini XBOW uses only local [Ollama](https://ollama.com/) — no cloud API keys."""
    llm_cfg = cfg.get("llm", {}) if isinstance(cfg.get("llm", {}), dict) else {}
    model = str(llm_cfg.get("model", "llama3.1"))
    temperature = float(llm_cfg.get("temperature", 0.2))
    max_tokens = int(llm_cfg.get("max_tokens", 4096))
    base = str(llm_cfg.get("ollama_base_url", "http://localhost:11434"))
    return ChatOllama(
        model=model,
        base_url=base,
        temperature=temperature,
        num_predict=max_tokens,
    )


def _preflight_llm(cfg: dict[str, Any], *, skip_check: bool) -> None:
    """Fail fast with a clear message if Ollama is not accepting connections."""
    if skip_check:
        return
    llm_cfg = cfg.get("llm", {}) if isinstance(cfg.get("llm", {}), dict) else {}
    base = str(llm_cfg.get("ollama_base_url", "http://localhost:11434"))
    try:
        ollama_ping(base)
    except Exception as exc:  # noqa: BLE001 — any network/HTTP failure
        console.print(ollama_help_rich(base))
        if not is_connection_refused(exc):
            console.print(f"[yellow]Detail:[/yellow] {exc}")
        raise typer.Exit(code=1) from exc


def _initial_state(
    *,
    target: str,
    goal: str,
    session_id: str,
    cfg: dict[str, Any],
) -> AgentState:
    ag = cfg.get("agent", {}) if isinstance(cfg.get("agent", {}), dict) else {}
    max_iter = int(ag.get("max_iterations", 25))
    return cast(
        AgentState,
        {
            "target": target,
            "goal": goal,
            "session_id": session_id,
            "iteration": 0,
            "max_iterations": max_iter,
            "messages": [],
            "history": [],
            "pending_thought": "",
            "pending_command": None,
            "pending_risk": "",
            "needs_approval": False,
            "approval_granted": None,
            "last_observation": "",
            "done": False,
            "final_report": "",
            "open_ports": [],
            "services": {},
            "credentials": [],
            "current_access": "",
            "flags_captured": [],
        },
    )


@app.command("start")
def start(
    target: str = typer.Option(..., "--target", "-t", help="Lab IP or hostname."),
    goal: str = typer.Option(..., "--goal", "-g", help="Engagement goal (e.g. user/root flags)."),
    session_id: Optional[str] = typer.Option(
        None,
        "--session-id",
        help="Stable session name for JSON persistence.",
    ),
    config: Path = typer.Option(_repo_root() / "config" / "config.yaml", "--config", "-c"),
    model: Optional[str] = typer.Option(None, "--model", "-m", help="Override Ollama model name (see config)."),
    no_approval: bool = typer.Option(False, "--no-approval", help="Disable human approval gates."),
    dry_run: bool = typer.Option(False, "--dry-run", help="Log commands without executing."),
    skip_llm_check: bool = typer.Option(
        False,
        "--skip-llm-check",
        help="Skip Ollama /api/tags preflight (for scripting only).",
    ),
) -> None:
    """Start a new Mini XBOW session."""
    cfg = load_yaml_config(config)
    if not cfg:
        console.print(f"[yellow]Warning: empty or missing config at {config}; using defaults.[/yellow]")
        cfg = load_yaml_config(_repo_root() / "config" / "config.yaml")

    cfg = _merge_cli_config(cfg, model=model)
    _preflight_llm(cfg, skip_check=skip_llm_check)

    sid = session_id or uuid.uuid4().hex[:12]
    sessions_dir = cfg.get("storage", {}).get("sessions_dir", "./sessions") if isinstance(cfg.get("storage", {}), dict) else "./sessions"
    store = SessionStore(sessions_dir)
    session = SessionData(session_id=sid, target=target, goal=goal)
    store.save(session)

    llm = build_chat_model(cfg)
    ag = cfg.get("agent", {}) if isinstance(cfg.get("agent", {}), dict) else {}
    human_default = bool(ag.get("human_in_the_loop", True))
    human_loop = human_default and (not no_approval)

    rt = GraphRuntime(
        cfg=cfg,
        llm=llm,
        console=console,
        session_store=store,
        session=session,
        human_loop=human_loop,
        dry_run=dry_run,
    )

    graph = build_compiled_graph(rt)
    state = _initial_state(target=target, goal=goal, session_id=sid, cfg=cfg)

    console.print(f"[bold]Mini XBOW[/bold] session=[cyan]{sid}[/cyan] target=[green]{target}[/green]")
    graph.invoke(state)


@app.command("resume")
def resume(
    session_id: str = typer.Option(..., "--session-id", help="Existing session id."),
    config: Path = typer.Option(_repo_root() / "config" / "config.yaml", "--config", "-c"),
    model: Optional[str] = typer.Option(None, "--model", "-m"),
    no_approval: bool = typer.Option(False, "--no-approval"),
    dry_run: bool = typer.Option(False, "--dry-run"),
    skip_llm_check: bool = typer.Option(False, "--skip-llm-check"),
) -> None:
    """Resume from JSON session (state re-initialized from session file; history preserved in file)."""
    cfg = load_yaml_config(config)
    cfg = _merge_cli_config(cfg, model=model)
    _preflight_llm(cfg, skip_check=skip_llm_check)

    sessions_dir = cfg.get("storage", {}).get("sessions_dir", "./sessions") if isinstance(cfg.get("storage", {}), dict) else "./sessions"
    store = SessionStore(sessions_dir)
    session = store.load(session_id)

    llm = build_chat_model(cfg)
    ag = cfg.get("agent", {}) if isinstance(cfg.get("agent", {}), dict) else {}
    human_loop = bool(ag.get("human_in_the_loop", True)) and (not no_approval)

    rt = GraphRuntime(
        cfg=cfg,
        llm=llm,
        console=console,
        session_store=store,
        session=session,
        human_loop=human_loop,
        dry_run=dry_run,
    )
    graph = build_compiled_graph(rt)
    state = _initial_state(
        target=session.target,
        goal=session.goal,
        session_id=session.session_id,
        cfg=cfg,
    )
    state["open_ports"] = list(session.open_ports)
    state["flags_captured"] = list(session.flags_captured)
    state["credentials"] = list(session.credentials)
    state["current_access"] = session.current_access
    state["services"] = dict(session.services)
    state["last_observation"] = "Resumed session — continue methodology from stored context."
    console.print(f"[bold]Resuming[/bold] session=[cyan]{session.session_id}[/cyan]")
    graph.invoke(state)


if __name__ == "__main__":
    app()
