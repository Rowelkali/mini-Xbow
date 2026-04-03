"""Safe subprocess execution with logging and timeouts."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from utils.safety import SafetyResult, assess_and_validate_command, parse_command_line, rate_limit_wait


@dataclass
class CommandResult:
    command: str
    ok: bool
    exit_code: int | None
    stdout: str
    stderr: str
    safety: SafetyResult
    timed_out: bool
    log_path: str | None


def _append_command_log(
    log_dir: Path,
    command: str,
    meta: dict[str, Any],
    stdout: str,
    stderr: str,
) -> Path:
    log_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = log_dir / f"cmd_{ts}.log"
    lines = [
        f"timestamp_utc: {datetime.now(timezone.utc).isoformat()}",
        f"command: {command}",
        *(f"{k}: {v}" for k, v in meta.items()),
        "",
        "=== stdout ===",
        stdout,
        "",
        "=== stderr ===",
        stderr,
        "",
    ]
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def execute_command(
    command: str,
    *,
    cwd: str | Path | None = None,
    timeout_seconds: int = 120,
    command_log_dir: str | Path | None = None,
    rate_limit_seconds: float = 0.0,
) -> CommandResult:
    """Run a whitelisted command under a timeout and log stdout/stderr."""
    safety = assess_and_validate_command(command)
    if not safety.allowed:
        return CommandResult(
            command=command,
            ok=False,
            exit_code=None,
            stdout="",
            stderr=safety.reason,
            safety=safety,
            timed_out=False,
            log_path=None,
        )

    argv = parse_command_line(command)
    if rate_limit_seconds > 0:
        rate_limit_wait(rate_limit_seconds)

    log_file: Path | None = Path(command_log_dir) if command_log_dir else None

    try:
        completed = subprocess.run(
            argv,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            shell=False,
        )
        stdout = completed.stdout or ""
        stderr = completed.stderr or ""
        exit_code = int(completed.returncode)
        timed_out = False
        ok = exit_code == 0
    except subprocess.TimeoutExpired as exc:
        stdout = (exc.stdout or b"").decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = ((exc.stderr or b"").decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")) + "\n[timeout]"
        exit_code = None
        timed_out = True
        ok = False
    except Exception as exc:  # pragma: no cover - defensive
        stdout = ""
        stderr = f"execution error: {exc}"
        exit_code = None
        timed_out = False
        ok = False

    log_path_str: str | None = None
    if log_file is not None:
        path = _append_command_log(
            log_file,
            command,
            {"exit_code": exit_code, "timed_out": timed_out, "risk": safety.risk.value},
            stdout,
            stderr,
        )
        log_path_str = str(path)

    return CommandResult(
        command=command,
        ok=ok,
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        safety=safety,
        timed_out=timed_out,
        log_path=log_path_str,
    )
