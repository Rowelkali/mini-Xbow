"""Service enumeration helpers (SMB, RPC, etc.)."""

from __future__ import annotations

from tools.base import CommandResult, execute_command


def run_enum4linux(target: str, **kwargs: object) -> CommandResult:
    cmd = f"enum4linux -a {target}"
    return execute_command(cmd, **kwargs)  # type: ignore[arg-type]


def run_smbclient_list(target: str, **kwargs: object) -> CommandResult:
    cmd = f"smbclient -L //{target} -N"
    return execute_command(cmd, **kwargs)  # type: ignore[arg-type]


def run_rpcclient_null_session(target: str, **kwargs: object) -> CommandResult:
    cmd = f"rpcclient -U \"\" -N {target} -c srvinfo"
    return execute_command(cmd, **kwargs)  # type: ignore[arg-type]


def run_crackmapexec_smb(target: str, **kwargs: object) -> CommandResult:
    cmd = f"crackmapexec smb {target}"
    return execute_command(cmd, **kwargs)  # type: ignore[arg-type]


ENUM_CHEATSHEET: str = """
Enumeration tools:
- enum4linux: `enum4linux -a <target>`
- smbclient: `smbclient -L //<target> -N`
- rpcclient: `rpcclient -U "" -N <target> -c srvinfo`
- crackmapexec / netexec: `crackmapexec smb <target>` (HIGH risk — may require approval)
"""
