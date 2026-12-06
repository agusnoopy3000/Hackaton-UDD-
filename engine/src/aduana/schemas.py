"""Contrato del evento de traza: lo comparten gateway, auditoria y panel.

Campos del contrato (CONTEXTO_AGENTE.md, seccion 9):
hora, agente, herramienta, args, decision (allow|ask|block), motivo, costo,
cache_hit, authorization_id, trace_id.
`id`, `capa` y `aprobacion_id` son extras utiles para el panel.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

Decision = Literal["allow", "ask", "block"]


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class TraceEvent(BaseModel):
    id: str
    hora: str = Field(default_factory=now_iso)
    agente: str
    herramienta: str
    args: dict[str, Any] = Field(default_factory=dict)
    decision: Decision
    motivo: str
    costo: int = 0
    cache_hit: bool = False
    authorization_id: str = ""
    trace_id: str = ""
    capa: str = ""  # que capa decidio: default_deny | arg_bound | politica | budget | cache | injection_filter | approval
    aprobacion_id: str | None = None


class ExecuteRequest(BaseModel):
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    wait: bool = True  # True: pausa hasta que el panel resuelva una aprobacion


class DecideRequest(BaseModel):
    decision: Literal["approve", "reject"]
    approver: str = "panel"  # solo para la credencial de servicio; con sesion se ignora
    code: str | None = None  # codigo TOTP fresco (step-up) al aprobar con sesion


class StartRequest(BaseModel):
    email: str


class LoginRequest(BaseModel):
    email: str
    code: str


class EnrollConfirmRequest(BaseModel):
    token: str
    code: str
