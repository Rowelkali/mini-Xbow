"""Detect unreachable LLM backends (e.g. Ollama not running on localhost)."""

from __future__ import annotations

import urllib.error
import urllib.request


def ollama_ping(base_url: str, *, timeout: float = 3.0) -> None:
    """GET /api/tags; raises on network/HTTP failure."""
    url = base_url.rstrip("/") + "/api/tags"
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        if resp.status != 200:
            raise urllib.error.URLError(f"unexpected HTTP status {resp.status}")


def is_connection_refused(exc: BaseException, _seen: set[int] | None = None) -> bool:
    """True if the exception chain indicates the remote refused the TCP connection."""
    if _seen is None:
        _seen = set()
    if id(exc) in _seen:
        return False
    _seen.add(id(exc))

    if isinstance(exc, ConnectionRefusedError):
        return True
    if isinstance(exc, OSError) and getattr(exc, "winerror", None) == 10061:
        return True
    if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, BaseException):
        if is_connection_refused(exc.reason, _seen):
            return True
    cause = exc.__cause__
    if cause is not None and is_connection_refused(cause, _seen):
        return True
    if exc.__context__ is not None and cause is None:
        if is_connection_refused(exc.__context__, _seen):
            return True

    text = str(exc).lower()
    return (
        "10061" in text
        or "actively refused" in text
        or "connection refused" in text
        or "errno 111" in text
    )


def ollama_help_rich(base_url: str) -> str:
    """Rich markup for console when Ollama cannot be reached."""
    return (
        f"\n[bold red]LLM server unreachable[/bold red] at [cyan]{base_url}[/cyan]\n"
        "That URL is your [bold]Ollama / local model[/bold] endpoint — [italic]not[/italic] the lab target "
        f"you passed to [bold]--target[/bold].\n\n"
        "[bold]What to do[/bold]\n"
        " • Start Ollama so it listens on this host/port (default [cyan]11434[/cyan]).\n"
        " • In a terminal: [dim]ollama serve[/dim] (or use the Ollama desktop app).\n"
        " • Pull a model: [dim]ollama pull llama3.1[/dim]\n"
        " • Set [dim]llm.ollama_base_url[/dim] in [dim]config/config.yaml[/dim] if Ollama runs on another "
        "machine (e.g. [cyan]http://192.168.1.10:11434[/cyan]).\n"
    )
