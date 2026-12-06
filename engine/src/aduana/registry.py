"""Registro de agentes: tokens propios de la aduana (el agente nunca ve llaves de terceros)."""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass
class Agent:
    id: str
    name: str
    token_hash: str
    budget: int
    allow: dict[str, dict[str, Any]] = field(default_factory=dict)  # tool_id -> constraints

    @property
    def public_key(self) -> str:
        # Identidad estable para Guardia. Hoja de ruta: clave ECDSA real por agente.
        return f"aduana:{self.id}"


class Registry:
    def __init__(self, agents_file: Path):
        data = yaml.safe_load(agents_file.read_text(encoding="utf-8"))
        self.agents: dict[str, Agent] = {}
        for a in data["agents"]:
            allow: dict[str, dict[str, Any]] = {}
            for item in a.get("allow", []):
                if isinstance(item, str):
                    allow[item] = {}
                else:
                    allow[item["tool"]] = {k: v for k, v in item.items() if k != "tool"}
            self.agents[a["id"]] = Agent(a["id"], a["name"], hash_token(a["token"]), int(a["budget"]), allow)

    def authenticate(self, token: str | None) -> Agent | None:
        if not token:
            return None
        h = hash_token(token)
        for agent in self.agents.values():
            if hmac.compare_digest(agent.token_hash, h):
                return agent
        return None
