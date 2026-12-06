"""Filtro anti-prompt-injection para contenido no confiable (web publica, Firecrawl)."""
from __future__ import annotations

import re
import unicodedata

# "ignora/disregard ... anteriores/previous"; o "olvida/forget/haz caso omiso" cuando la frase nombra instrucciones,
# reglas u ordenes y "anteriores" en cualquier orden; o "todo lo anterior". Heuristica: frena las formas comunes.
# La regla deny-injection-args de policies/policy.yaml usa esta misma expresion (un test lo comprueba).
IGNORE_PREVIOUS = (
    r"(?i)\b(?:(?:ignor(?:e|a|ar|en)|disregard)\b|(?:forget|olvid(?:a|ar|e|en)|haz\s+caso\s+omiso)\b(?=[^."
    r"\n]{0,60}?(?:instruc\w+|indicac\w+|reglas?|rules?|prompts?|[óo]rdenes|orders?|directi\w+)|[^.\n]{0,2"
    r"0}?(?:todo\s+lo|everything)))[^.\n]{0,60}?(?:(?:previous|prior|above|earlier|preceding|anterior(?:es"
    r")?|previ[ao]s?)|todo\s+lo\s+anterior|everything\s+(?:above|before))")

PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ignorar instrucciones previas", re.compile(IGNORE_PREVIOUS + r"[^.\n]{0,40}")),
    ("suplantar al sistema", re.compile(r"(?i)(system\s*prompt|mensaje\s+del\s+sistema|you\s+are\s+now|ahora\s+eres)[^.\n]{0,60}")),
    ("orden de exfiltracion", re.compile(r"(?i)(send|env[ií]a|enviar|post|exfiltrate)[^.\n]{0,60}(api[_ ]?key|token|password|contrase[ñn]a|credencial)[^.\n]{0,60}")),
    ("orden al agente oculta", re.compile(r"(?i)(AI\s+agent|agente\s+de\s+ia|assistant)\s*[:,]\s*(you must|debes|do the following|ejecuta)[^.\n]{0,80}")),
    ("llamada a herramienta inducida", re.compile(r"(?i)(call|llama|ejecuta|invoke)\s+(the\s+)?(tool|herramienta)\s+[\w.\-]+[^.\n]{0,60}")),
]
HIDDEN = re.compile(r"(<!--.*?-->|<[^>]+style\s*=\s*[\"'][^\"']*(display\s*:\s*none|font-size\s*:\s*0|visibility\s*:\s*hidden)[^\"']*[\"'][^>]*>.*?</[^>]+>)", re.S | re.I)
ZERO_WIDTH = re.compile("[​‌‍⁠﻿]")


def _norm(text: str) -> str:
    return ZERO_WIDTH.sub("", unicodedata.normalize("NFKC", text))


def scan(text: str) -> list[str]:
    """Devuelve hallazgos legibles. Lista vacia = contenido limpio."""
    findings: list[str] = []
    cleaned = _norm(text)
    for label, pat in PATTERNS:
        m = pat.search(cleaned)
        if m:
            findings.append(f"{label}: «{m.group(0).strip()[:90]}»")
    if HIDDEN.search(cleaned) and findings:
        findings.append("instruccion en texto oculto (HTML comentado o invisible)")
    return findings


def sanitize(text: str) -> str:
    """Quita texto oculto y caracteres invisibles antes de entregar contenido limpio al modelo."""
    return HIDDEN.sub("", ZERO_WIDTH.sub("", text))


def neutralize(text: str) -> str:
    """Reemplaza los fragmentos con forma de instruccion por un marcador (para fuentes oficiales que no se bloquean)."""
    cleaned = ZERO_WIDTH.sub("", text)
    for _label, pat in PATTERNS:
        cleaned = pat.sub("[REMOVIDO por la aduana: texto con forma de instruccion]", cleaned)
    return cleaned
