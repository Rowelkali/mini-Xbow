"""
Command safety: whitelisting, tokenization, and coarse risk tiers.

Risk is conservative: anything touching exploitation frameworks, password attacks,
or SQL injection tooling trends higher.
"""

from __future__ import annotations

import re
import shlex
import time
from dataclasses import dataclass
from enum import Enum
from typing import Final, Iterable

# ---------------------------------------------------------------------------
# Public types
# ---------------------------------------------------------------------------


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass(frozen=True)
class SafetyResult:
    allowed: bool
    reason: str
    risk: RiskLevel
    argv0: str


# ---------------------------------------------------------------------------
# Tool policies: executable base name -> (risk, validator)
# Validators return (ok, reason) for the full argv list.
# ---------------------------------------------------------------------------


def _no_shell_meta(argv: list[str]) -> tuple[bool, str]:
    joined = " ".join(argv)
    if re.search(r"[;&|`$()<>]", joined):
        return False, "shell metacharacters are not allowed"
    return True, ""


def _ban_tokens(argv: list[str], banned: Iterable[str]) -> tuple[bool, str]:
    lowered = {a.lower() for a in argv}
    for b in banned:
        if b.lower() in lowered:
            return False, f"banned token: {b}"
    return True, ""


def _nmap_validator(argv: list[str]) -> tuple[bool, str]:
    ok, why = _no_shell_meta(argv)
    if not ok:
        return False, why
    # Brute / NSE brute patterns (explicit tokens only)
    ok2, why2 = _ban_tokens(
        argv,
        {
            "dos",
            "broadcast",
            "ftp-brute",
            "http-brute",
            "smtp-brute",
            "oracle-brute",
            "unauth",
        },
    )
    if not ok2:
        return False, why2
    joined = " ".join(a.lower() for a in argv)
    if "--script" in joined:
        return False, "nmap --script is disabled for safety; use simpler scans"
    if "-a" in {a.lower() for a in argv} or " -a" in joined:
        return False, "nmap aggressive (-A) is disabled; use -sV -sC sparingly without bundled NSE firehose"
    return True, ""


def _simple_scan_validator(argv: list[str]) -> tuple[bool, str]:
    ok, why = _no_shell_meta(argv)
    if not ok:
        return False, why
    return _ban_tokens(
        argv,
        {
            "--pasv",
            "rm ",
            "--user",
            "delete",
        },
    )


def _gobuster_ffuf_validator(argv: list[str]) -> tuple[bool, str]:
    ok, why = _no_shell_meta(argv)
    if not ok:
        return False, why
    ok2, why2 = _ban_tokens(argv, {"--username", "--password", "userpass"})
    if not ok2:
        return False, why2
    return True, ""


def _sqlmap_validator(argv: list[str]) -> tuple[bool, str]:
    ok, why = _no_shell_meta(argv)
    if not ok:
        return False, why
    # require non-destructive batch mode for automation
    if "--batch" not in {a.lower() for a in argv}:
        return False, "sqlmap must include --batch for autonomous use"
    ok2, why2 = _ban_tokens(
        argv,
        {
            "--os-shell",
            "--os-cmd",
            "--file-write",
            "--file-dest",
            "--udf-inject",
        },
    )
    if not ok2:
        return False, why2
    return True, ""


def _msf_validator(argv: list[str]) -> tuple[bool, str]:
    ok, why = _no_shell_meta(argv)
    if not ok:
        return False, why
    # Only allow non-interactive msfconsole -x or msfvenom list-style
    if argv[0].lower() in {"msfconsole"}:
        if "-x" not in argv:
            return False, "msfconsole must use -x with a single quoted command string"
    return True, ""


def _python_validator(argv: list[str]) -> tuple[bool, str]:
    ok, why = _no_shell_meta(argv)
    if not ok:
        return False, why
    if len(argv) < 2:
        return False, "python requires a script path"
    script = argv[1].lower()
    if not script.endswith(".py"):
        return False, "only explicit .py scripts allowed"
    return True, ""


# (risk, validator)
TOOL_POLICIES: Final[dict[str, tuple[RiskLevel, callable]]] = {
    "nmap": (RiskLevel.MEDIUM, _nmap_validator),
    "rustscan": (RiskLevel.MEDIUM, _simple_scan_validator),
    "gobuster": (RiskLevel.MEDIUM, _gobuster_ffuf_validator),
    "ffuf": (RiskLevel.MEDIUM, _gobuster_ffuf_validator),
    "feroxbuster": (RiskLevel.MEDIUM, _gobuster_ffuf_validator),
    "whatweb": (RiskLevel.LOW, _simple_scan_validator),
    "nikto": (RiskLevel.MEDIUM, _simple_scan_validator),
    "curl": (RiskLevel.LOW, _simple_scan_validator),
    "dig": (RiskLevel.LOW, _simple_scan_validator),
    "whois": (RiskLevel.LOW, _simple_scan_validator),
    "enum4linux": (RiskLevel.MEDIUM, _simple_scan_validator),
    "enum4linux-ng": (RiskLevel.MEDIUM, _simple_scan_validator),
    "crackmapexec": (RiskLevel.HIGH, _simple_scan_validator),
    "netexec": (RiskLevel.HIGH, _simple_scan_validator),
    "smbclient": (RiskLevel.MEDIUM, _simple_scan_validator),
    "rpcclient": (RiskLevel.MEDIUM, _simple_scan_validator),
    "nuclei": (RiskLevel.MEDIUM, _simple_scan_validator),
    "sqlmap": (RiskLevel.HIGH, _sqlmap_validator),
    "searchsploit": (RiskLevel.MEDIUM, _simple_scan_validator),
    "msfconsole": (RiskLevel.HIGH, _msf_validator),
    "msfvenom": (RiskLevel.HIGH, _msf_validator),
    # Post / helper scripts (read-only preference)
    "python": (RiskLevel.MEDIUM, _python_validator),
    "python3": (RiskLevel.MEDIUM, _python_validator),
}


_WHITELIST_EXECUTION_ALIASES: Final[dict[str, str]] = {
    # Normalize common invocations
}


def normalize_argv0(raw: str) -> str:
    base = raw.lower().strip()
    if base.endswith(".exe"):
        base = base[:-4]
    # strip path
    base = base.split("/")[-1].split("\\")[-1]
    return _WHITELIST_EXECUTION_ALIASES.get(base, base)


def parse_command_line(command: str) -> list[str]:
    command = command.strip()
    if not command:
        return []
    return shlex.split(command, posix=True)


def assess_and_validate_command(command: str) -> SafetyResult:
    argv = parse_command_line(command)
    if not argv:
        return SafetyResult(False, "empty command", RiskLevel.LOW, "")

    argv0 = normalize_argv0(argv[0])
    if argv0 not in TOOL_POLICIES:
        return SafetyResult(
            False,
            f"binary not whitelisted: {argv0}",
            RiskLevel.LOW,
            argv0,
        )

    risk, validator = TOOL_POLICIES[argv0]
    ok, reason = validator(argv)
    if not ok:
        return SafetyResult(False, reason, risk, argv0)
    return SafetyResult(True, "ok", risk, argv0)


def risk_at_least(a: RiskLevel, b: RiskLevel) -> bool:
    order = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2}
    return order[a] >= order[b]


# Simple process-wide rate limiting (best-effort)
_last_run_ts: float = 0.0


def rate_limit_wait(seconds: float) -> None:
    global _last_run_ts
    now = time.monotonic()
    elapsed = now - _last_run_ts
    if elapsed < seconds:
        time.sleep(seconds - elapsed)
    _last_run_ts = time.monotonic()
