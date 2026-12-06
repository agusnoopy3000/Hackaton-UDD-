"""Politica por herramienta declarada en agents.yaml (sin codigo): restricciones y cuando exigir aprobacion.

allow:
  - tool: datos.run_query
    max: {field: limit, value: 100}             # tope numerico (campo obligatorio y positivo)
    forbid:                                      # texto prohibido (regex sobre el valor completo, normalizado NFKC)
      - {field: sql, regex: '(?i)\\b(drop|update)\\b', reason: Solo lectura}
    one_of: {field: env, values: [staging]}      # lista permitida
    domains: [github.com]                        # solo para argumentos `url`
    approval: always                             # o una lista de condiciones (cualquiera exige aprobacion):
    approval:
      - {field: monto, op: gt, value: 50000}     # gt gte lt lte eq ne matches not_suffix exists
Un campo ausente o de otro tipo en una condicion de aprobacion CUENTA como cumplida (falla cerrado).
"""
from __future__ import annotations

import re
import unicodedata
from pathlib import Path
from typing import Any

import yaml

OPS = ("gt", "gte", "lt", "lte", "eq", "ne", "matches", "not_suffix", "exists")
_INVISIBLE = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"))


class PolicyError(ValueError):
    pass


def norm(text: str) -> str:
    return unicodedata.normalize("NFKC", text).translate(_INVISIBLE)


def validate_constraints(agent: str, tool: str, cons: dict[str, Any]) -> None:
    where = f"{agent}/{tool}"
    known = {"max", "domains", "forbid", "one_of", "approval"}
    if set(cons) - known:
        raise PolicyError(f"{where}: claves desconocidas {sorted(set(cons) - known)}")
    for f in cons.get("forbid", []):
        if "field" not in f or "regex" not in f:
            raise PolicyError(f"{where}: forbid requiere field y regex")
        try:
            re.compile(f["regex"])
        except re.error as exc:
            raise PolicyError(f"{where}: regex invalida ({exc})") from exc
    if "one_of" in cons and not (cons["one_of"].get("field") and cons["one_of"].get("values")):
        raise PolicyError(f"{where}: one_of requiere field y values")
    appr = cons.get("approval")
    if appr not in (None, "always") and not isinstance(appr, list):
        raise PolicyError(f"{where}: approval debe ser 'always' o una lista de condiciones")
    for c in appr if isinstance(appr, list) else []:
        if c.get("op") not in OPS or "field" not in c:
            raise PolicyError(f"{where}: condicion de aprobacion invalida {c} (ops: {', '.join(OPS)})")
        if c["op"] == "matches":
            try:
                re.compile(c["value"])
            except (re.error, KeyError, TypeError) as exc:
                raise PolicyError(f"{where}: regex invalida en approval ({exc})") from exc


def violation(cons: dict[str, Any], args: dict[str, Any]) -> str | None:
    """Motivo de bloqueo por `forbid` / `one_of`, o None."""
    for f in cons.get("forbid", []):
        v = args.get(f["field"])
        if v is not None and not isinstance(v, str):  # un valor que no es texto no se puede inspeccionar: se niega
            return f"'{f['field']}' debe ser texto para poder revisarse."
        if isinstance(v, str) and re.search(f["regex"], norm(v)):
            return f"Valor prohibido en '{f['field']}': {f.get('reason', 'viola la politica del agente')}."
    oo = cons.get("one_of")
    if oo and args.get(oo["field"]) not in oo["values"]:
        return f"'{oo['field']}'={args.get(oo['field'])!r} fuera de lo permitido ({', '.join(map(str, oo['values']))})."
    return None


def _cond(c: dict[str, Any], args: dict[str, Any]) -> bool:
    op, field = c["op"], c["field"]
    if op == "exists":
        return field in args and args[field] not in (None, "", [])
    v = args.get(field)
    try:
        if op == "matches":
            return not isinstance(v, str) or bool(re.search(c["value"], norm(v)))
        if op == "not_suffix":
            return not isinstance(v, str) or not any(norm(v).lower().endswith(s.lower()) for s in c["value"])
        if isinstance(v, bool) or v is None:
            return True
        return {"gt": v > c["value"], "gte": v >= c["value"], "lt": v < c["value"], "lte": v <= c["value"],
                "eq": v == c["value"], "ne": v != c["value"]}[op]
    except TypeError:
        return True


def needs_approval(cons: dict[str, Any], args: dict[str, Any]) -> bool:
    appr = cons.get("approval")
    if appr == "always":
        return True
    return any(_cond(c, args) for c in appr or [])


def guardia_policy_text(approval_tools: set[str]) -> str:
    """Politica de Guardia generada: acciones sinteticas de la aduana (siempre deny) + aprobacion por herramienta.
    Guardia usa un parser YAML minimo: se mantiene el formato exacto de las reglas originales (comillas, sangria)."""
    out = ["# Generado por la aduana desde agents.yaml. No editar a mano.", "rules:"]
    for t in sorted(approval_tools):
        out += [f'  - action_type: "{t}"', "    require_approval_if:", '      - "aduana_requires_approval"']
    for syn in ("default_deny", "arg_bound", "budget_exceeded", "agent_revoked", "injection_blocked", "invalid_args", "secret_in_args"):
        out += [f'  - action_type: "aduana.{syn}"', "    deny_regex:", "      - '(?s).*'"]
    return "\n".join(out) + "\n"


def write_guardia_policy(path: Path, approval_tools: set[str]) -> Path:
    path.write_text(guardia_policy_text(approval_tools), encoding="utf-8")
    return path
