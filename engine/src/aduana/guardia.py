"""Guardia: motor de decisiones y cadena de evidencia de la aduana.

Es el UNICO modulo que toca la libreria base de politicas y de cadena de hashes (dependencia declarada en
pyproject.toml). El resto de la aduana habla solo con Guardia: cambiar de motor es cambiar este archivo.
"""
from __future__ import annotations

from canopy import authorize_action, constitution_hash, generate_avid  # noqa: F401
from canopy.audit import _GENESIS_HASH, HashChainAuditLog, _canonical_json, _hash_result, _sha256_hex  # noqa: F401,PLC2701

GENESIS_HASH = _GENESIS_HASH
canonical_json = _canonical_json
sha256_hex = _sha256_hex
hash_result = _hash_result
