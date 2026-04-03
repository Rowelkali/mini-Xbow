"""Reconnaissance helpers: port scan, web discovery, tech fingerprinting."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from tools.base import CommandResult, execute_command


def run_nmap_top_ports(
    target: str,
    *,
    timeout_seconds: int = 300,
    log_dir: Path | None = None,
    rate_limit: float = 0.0,
) -> CommandResult:
    cmd = f"nmap -Pn -sT -sV --top-ports 1000 -T4 {target}"
    return execute_command(
        cmd,
        timeout_seconds=timeout_seconds,
        command_log_dir=log_dir,
        rate_limit_seconds=rate_limit,
    )


def run_rustscan_then_nmap(
    target: str,
    *,
    timeout_seconds: int = 300,
    log_dir: Path | None = None,
    rate_limit: float = 0.0,
) -> CommandResult:
    # rustscan outputs ports; follow with light nmap — single policy-friendly nmap only here
    cmd = f"rustscan -a {target} -- -sV -Pn -T4"
    return execute_command(
        cmd,
        timeout_seconds=timeout_seconds,
        command_log_dir=log_dir,
        rate_limit_seconds=rate_limit,
    )


def run_whatweb(url: str, **kwargs: Any) -> CommandResult:
    cmd = f"whatweb -a 1 {url}"
    return execute_command(cmd, **kwargs)


def run_gobuster_dir(
    url: str,
    wordlist: str,
    **kwargs: Any,
) -> CommandResult:
    cmd = f"gobuster dir -u {url} -w {wordlist} -t 20 -q"
    return execute_command(cmd, **kwargs)


def run_ffuf(
    url: str,
    wordlist: str,
    **kwargs: Any,
) -> CommandResult:
    cmd = f"ffuf -u {url}/FUZZ -w {wordlist} -t 20 -of json -o -"
    return execute_command(cmd, **kwargs)


def run_nikto(url: str, **kwargs: Any) -> CommandResult:
    cmd = f"nikto -h {url} -maxtime 120s"
    return execute_command(cmd, timeout_seconds=kwargs.pop("timeout_seconds", 180), **kwargs)


RECON_CHEATSHEET: str = """
Recon tools (examples — always scope to TARGET):
- nmap: `nmap -Pn -sS -sV --top-ports 1000 -T4 <target>` (no --script, no -A)
- rustscan: `rustscan -a <target> -- -sV -Pn -T4`
- gobuster dir: `gobuster dir -u http://<target>/ -w /path/to/wordlist -t 20 -q`
- ffuf: `ffuf -u http://<target>/FUZZ -w /path/to/wordlist -t 20 -of json -o -`
- whatweb: `whatweb -a 1 http://<target>/`
- nikto: `nikto -h http://<target>/ -maxtime 120s`
"""
