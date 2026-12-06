"""Proxy MCP hacia Croma (datos oficiales de Chile). La llave vive en la boveda, nunca en el agente.

Usa el cliente MCP oficial (initialize + tools/call) contra https://api.croma.run/mcp.
Los nombres/esquemas de las tools se VERIFICAN con `scripts/probe_real_apis.py` (tools/list):
los de abajo son los esperados segun la documentacion del evento, aun sin confirmar.
"""
from __future__ import annotations

import json
import os
from typing import Any

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

from .base import ToolSpec

_Q = {"type": "object", "properties": {"query": {"type": "string"}, "year": {"type": "number"}}}

TOOLS = [
    ToolSpec("croma.cmf_sanctions_search", "Busca resoluciones de sancion de la CMF (Chile).", _Q, cost=10, ttl=86400, free_text=("query",)),
    ToolSpec("croma.leychile_norms_search", "Busca leyes y normas vigentes en Ley Chile.", _Q, cost=10, ttl=86400, free_text=("query",)),
    ToolSpec("croma.pjud_supreme_court_rulings_search", "Busca sentencias de la Corte Suprema.", _Q, cost=10, ttl=86400, free_text=("query",)),
]

_MOCK = {
    "croma.cmf_sanctions_search": {"as_of": "2026-12-05", "results": [
        {"sanction_id": "CMF-2024-0123", "entity": "Entidad Demo S.A.", "summary": "Multa por incumplimiento de deber de informacion."}]},
    "croma.leychile_norms_search": {"as_of": "2026-12-05", "results": [
        {"norm_id": "1187323", "title": "Ley 21.521 - Ley Fintec", "status": "vigente"}]},
    "croma.pjud_supreme_court_rulings_search": {"as_of": "2026-12-05", "results": [
        {"rol": "12345-2024", "caratula": "Demo con Demo", "year": 2024}]},
}


def croma_url() -> str:
    return os.getenv("CROMA_MCP_URL", "https://api.croma.run/mcp")


def _root_cause(exc: BaseException) -> str:
    """El SDK envuelve errores HTTP en ExceptionGroup: se muestra la causa real."""
    while isinstance(exc, BaseExceptionGroup) and exc.exceptions:
        exc = exc.exceptions[0]
    return f"{type(exc).__name__}: {exc}"


def explain_http_error(msg: str) -> str:
    for code, text in (("402", "plan_limit_reached: se agotaron los creditos de Croma"),
                       ("429", "rate limit de Croma (revisar Retry-After)"),
                       ("401", "Croma rechazo la llave (401): revisar CROMA_API_KEY"),
                       ("403", "Croma nego el acceso (403): endpoint no habilitado para esta llave")):
        if code in msg:
            return f"Croma: {text}"
    return f"Croma: {msg}"


async def open_session(secret: str):
    """Context manager de sesion MCP autenticada contra Croma."""
    import contextlib

    @contextlib.asynccontextmanager
    async def _cm():
        async with streamablehttp_client(croma_url(), headers={"Authorization": f"Bearer {secret}"}) as (r, w, _):
            async with ClientSession(r, w) as session:
                await session.initialize()
                yield session

    return _cm()


def result_text(res: Any) -> str:
    parts = [getattr(c, "text", None) or json.dumps(getattr(c, "model_dump", lambda: str(c))(), ensure_ascii=False)
             for c in res.content]
    return "\n".join(parts)


class CromaConnector:
    name = "croma"
    tools = TOOLS

    def __init__(self, offline: bool):
        self.offline = offline

    async def call(self, tool: str, args: dict[str, Any], secret: str | None) -> str:
        if self.offline or not secret:
            return json.dumps(_MOCK[f"croma.{tool}"], ensure_ascii=False)
        try:
            async with await open_session(secret) as session:
                res = await session.call_tool(tool, args)
        except BaseException as exc:  # noqa: BLE001
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            raise RuntimeError(explain_http_error(_root_cause(exc))) from None
        text = result_text(res)
        if res.isError:
            raise RuntimeError(f"Croma devolvio error: {text[:300]}")
        return text
