from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol


@dataclass
class ToolSpec:
    id: str  # "<conector>.<tool>"
    description: str
    schema: dict[str, Any] = field(default_factory=lambda: {"type": "object", "properties": {}})
    cost: int = 0  # creditos por llamada real
    ttl: int = 0  # segundos de cache (0 = no cachea)
    untrusted: bool = False  # bloquea si la salida contiene prompt injection
    free_text: tuple[str, ...] = ()  # args de texto libre: Guardia recibe su hash, no el texto
    max_output: int = 20000  # caracteres maximos devueltos al agente
    simulated: bool = False  # conector de demostracion: no llama a un servicio real ni cuesta creditos
    defaults: dict[str, Any] = field(default_factory=dict)  # argumentos por defecto (p. ej. per_page) para respuestas cortas

    @property
    def connector(self) -> str:
        return self.id.split(".", 1)[0]

    @property
    def mcp_name(self) -> str:
        return self.id.replace(".", "__")


class Connector(Protocol):
    name: str
    tools: list[ToolSpec]

    async def call(self, tool: str, args: dict[str, Any], secret: str | None) -> str: ...


def build_catalog(offline: bool, config: Path | None = None) -> tuple[dict[str, ToolSpec], dict[str, Connector], dict[str, str]]:
    """Conectores nativos (Croma, web, pagos) + los declarados en connectors.yaml del perfil activo.

    Sin connectors.yaml se cargan los tres nativos (demo bancaria). Con el, `builtin:` elige cuales.
    Devuelve ademas {conector: variable de entorno con su llave} para la boveda.
    """
    from .croma import CromaConnector
    from .generic import build_from_config
    from .payments import PaymentsConnector
    from .web import WebConnector

    native = {"croma": lambda: CromaConnector(offline), "web": lambda: WebConnector(offline), "payments": PaymentsConnector}
    extra, secrets_env, wanted = [], {}, list(native)
    if config is not None and config.exists():
        extra, secrets_env, wanted = build_from_config(config, os.getenv("ADUANA_OFFLINE") == "1")
        wanted = [w for w in wanted if w in native]
    conns: dict[str, Connector] = {n: native[n]() for n in wanted}
    for c in extra:
        if c.name in conns:
            raise ValueError(f"Conector duplicado: {c.name}")
        conns[c.name] = c
    catalog = {t.id: t for c in conns.values() for t in c.tools}
    return catalog, conns, secrets_env
