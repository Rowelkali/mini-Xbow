"""Post-exploitation helpers (read-only bias; no destructive actions)."""

from __future__ import annotations

from tools.base import CommandResult, execute_command


def run_linpeas_download_hint(target_url: str) -> str:
    """Return an informational hint — actual transfer depends on victim access."""
    return (
        "If you have shell access, prefer fetching LinPEAS to /tmp from the official "
        "repository in a controlled lab, then audit output. Mini XBOW does not auto-upload to targets."
    )


def run_curl_download(url: str, **kwargs: object) -> CommandResult:
    cmd = f"curl -fsSL {url}"
    return execute_command(cmd, **kwargs)  # type: ignore[arg-type]


POST_CHEATSHEET: str = """
Post-exploitation (labs only):
- Prefer manual review of enumeration scripts; avoid destructive cleanup.
- curl/wget may be used to pull references from *attacker* side only in this design.
"""
