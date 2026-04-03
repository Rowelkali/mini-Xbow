"""Session persistence (JSON) and lightweight YAML config loading."""

from __future__ import annotations

import json
import os
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml


def load_yaml_config(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    if not p.is_file():
        return {}
    with p.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    if not isinstance(data, dict):
        raise ValueError(f"Config must be a mapping: {p}")
    return data


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


@dataclass
class SessionData:
    """Serializable lab session: findings, loot, notes, flags."""

    session_id: str
    target: str
    goal: str
    created_at: str = field(default_factory=_now_iso)
    updated_at: str = field(default_factory=_now_iso)
    open_ports: list[int] = field(default_factory=list)
    services: dict[str, Any] = field(default_factory=dict)
    credentials: list[dict[str, str]] = field(default_factory=list)
    current_access: str = ""
    flags_captured: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    history: list[dict[str, Any]] = field(default_factory=list)
    report_markdown: str = ""

    def touch(self) -> None:
        self.updated_at = _now_iso()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> SessionData:
        return cls(
            session_id=str(d.get("session_id", uuid.uuid4().hex)),
            target=str(d.get("target", "")),
            goal=str(d.get("goal", "")),
            created_at=str(d.get("created_at", _now_iso())),
            updated_at=str(d.get("updated_at", _now_iso())),
            open_ports=list(d.get("open_ports", [])),
            services=dict(d.get("services", {})),
            credentials=list(d.get("credentials", [])),
            current_access=str(d.get("current_access", "")),
            flags_captured=list(d.get("flags_captured", [])),
            notes=list(d.get("notes", [])),
            history=list(d.get("history", [])),
            report_markdown=str(d.get("report_markdown", "")),
        )


class SessionStore:
    def __init__(self, sessions_dir: str | Path) -> None:
        self.sessions_dir = Path(sessions_dir)
        self.sessions_dir.mkdir(parents=True, exist_ok=True)

    def path_for(self, session_id: str) -> Path:
        safe = "".join(c for c in session_id if c.isalnum() or c in ("-", "_"))
        if not safe:
            safe = uuid.uuid4().hex
        return self.sessions_dir / f"{safe}.json"

    def load(self, session_id: str) -> SessionData:
        path = self.path_for(session_id)
        if not path.is_file():
            raise FileNotFoundError(path)
        with path.open("r", encoding="utf-8") as f:
            raw = json.load(f)
        return SessionData.from_dict(raw)

    def save(self, session: SessionData) -> Path:
        session.touch()
        path = self.path_for(session.session_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as f:
            json.dump(session.to_dict(), f, indent=2)
        return path


def sessions_dir_from_config(cfg: dict[str, Any]) -> Path:
    base = cfg.get("storage", {}) if isinstance(cfg.get("storage", {}), dict) else {}
    raw = base.get("sessions_dir", "./sessions")
    env_override = os.environ.get("MINI_XBOW_SESSIONS_DIR")
    return Path(env_override or raw)
