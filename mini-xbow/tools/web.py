"""Web-focused scanners (templates, SQLi checks)."""

from __future__ import annotations

from tools.base import CommandResult, execute_command


def run_nuclei(
    url: str,
    *,
    templates: str | None = None,
    **kwargs: object,
) -> CommandResult:
    if templates:
        cmd = f"nuclei -u {url} -t {templates}"
    else:
        cmd = f"nuclei -u {url} -severity info,low,medium"
    return execute_command(cmd, **kwargs)  # type: ignore[arg-type]


def run_sqlmap_get(
    url: str,
    **kwargs: object,
) -> CommandResult:
    cmd = f"sqlmap -u {url} --batch --level=1 --risk=1 --random-agent"
    return execute_command(cmd, **kwargs)  # type: ignore[arg-type]


WEB_CHEATSHEET: str = """
Web tools:
- nuclei: `nuclei -u http://<target>/ -severity info,low,medium`
- sqlmap: `sqlmap -u 'http://<target>/page?id=1' --batch --level=1 --risk=1 --random-agent`
"""
