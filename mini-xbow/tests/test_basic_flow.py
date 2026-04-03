"""Basic unit tests for safety, execution, storage, and graph wiring."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent.graph import build_compiled_graph, route_after_reason
from agent.nodes import GraphRuntime
from agent.state import AgentState
from tools.base import execute_command
from utils.safety import RiskLevel, assess_and_validate_command, risk_at_least
from utils.llm_connect import is_connection_refused
from utils.storage import SessionData, SessionStore, load_yaml_config


def test_assess_whitelisted_nmap() -> None:
    r = assess_and_validate_command("nmap -Pn -sT -sV -p 22,80 10.10.10.1")
    assert r.allowed is True
    assert r.risk == RiskLevel.MEDIUM


def test_reject_shell_injection() -> None:
    r = assess_and_validate_command("nmap 10.10.10.1; rm -rf /")
    assert r.allowed is False


def test_reject_unknown_binary() -> None:
    r = assess_and_validate_command("powershell -c 'Get-Process'")
    assert r.allowed is False


def test_sqlmap_requires_batch() -> None:
    r = assess_and_validate_command(
        "sqlmap -u http://10.10.10.1/a.php?id=1 --level=1 --risk=1"
    )
    assert r.allowed is False
    r2 = assess_and_validate_command(
        "sqlmap -u http://10.10.10.1/a.php?id=1 --batch --level=1 --risk=1"
    )
    assert r2.allowed is True


def test_risk_ordering() -> None:
    assert risk_at_least(RiskLevel.HIGH, RiskLevel.MEDIUM) is True
    assert risk_at_least(RiskLevel.LOW, RiskLevel.HIGH) is False


def test_execute_rejected_command() -> None:
    res = execute_command("notallowed --foo", timeout_seconds=5)
    assert res.ok is False
    assert "not whitelisted" in res.stderr.lower()


def test_session_store_roundtrip(tmp_path: Path) -> None:
    store = SessionStore(tmp_path)
    s = SessionData(session_id="abc", target="10.10.10.5", goal="flags")
    store.save(s)
    loaded = store.load("abc")
    assert loaded.target == "10.10.10.5"
    assert loaded.session_id == "abc"


def test_route_after_reason_routes_to_reporter_when_done() -> None:
    s = cast_agent_state({"done": True, "pending_command": ""})
    assert route_after_reason(s) == "reporter"


def test_route_after_reason_no_pending_goes_observer() -> None:
    s = cast_agent_state({"done": False, "pending_command": ""})
    assert route_after_reason(s) == "observer"


def cast_agent_state(d: dict) -> AgentState:
    return d  # type: ignore[return-value]


def test_build_graph_smoke(tmp_path: Path) -> None:
    pytest.importorskip("langgraph")
    from agent.nodes import AgentDecision

    class MiniLLM:
        def with_structured_output(self, schema):  # noqa: ANN001
            return self

        def invoke(self, messages):  # noqa: ANN001
            return AgentDecision(thought="wrap-up", action="finish", command=None)

    llm = MiniLLM()
    cfg = {
        "llm": {"provider": "ollama", "model": "stub"},
        "agent": {"max_iterations": 1},
        "safety": {"require_approval_for_risk": "high", "rate_limit_seconds_between_commands": 0.0},
        "execution": {"default_timeout_seconds": 5, "max_scan_timeout_seconds": 5},
        "storage": {"sessions_dir": str(tmp_path / "sessions"), "command_log_dir": str(tmp_path / "logs")},
        "logging": {"verbose_llm": False},
    }
    session = SessionData(session_id="t1", target="127.0.0.1", goal="test")
    store = SessionStore(tmp_path / "sessions")
    store.save(session)

    from rich.console import Console

    rt = GraphRuntime(
        cfg=cfg,
        llm=llm,  # type: ignore[arg-type]
        console=Console(force_terminal=True, width=120, no_color=True),
        session_store=store,
        session=session,
        human_loop=False,
        dry_run=True,
    )
    g = build_compiled_graph(rt)
    assert g is not None


def test_load_yaml_config_missing(tmp_path: Path) -> None:
    assert load_yaml_config(tmp_path / "nope.yaml") == {}


def test_is_connection_refused_winerror() -> None:
    err = OSError("nope")
    err.winerror = 10061  # type: ignore[attr-defined]
    assert is_connection_refused(err) is True


def test_is_connection_refused_message() -> None:
    assert is_connection_refused(ConnectionError("10061")) is True


