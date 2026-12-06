"""Cadena de evidencia: JSONL append-only, cada entrada encadenada por hash a la anterior y firmada (I11).

entry_hash = sha256(prev_hash + JSON canónico de la entrada sin entry_hash ni sig)
sig        = Ed25519(entry_hash), en base64
Los argumentos no se guardan en claro: solo su digest.

El hash detecta que alguien cambió una entrada. La firma detecta que alguien reescribió la cadena entera:
recalcular los hashes es fácil, firmarlos sin la llave privada no.
"""
from __future__ import annotations

import base64
import json
import os
import threading

try:
    import fcntl  # bloqueo entre procesos; no existe en Windows
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]
from pathlib import Path
from typing import Any, Iterator, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ..schemas import now_iso
from .canonical import canonical, sha256_hex

GENESIS = "0" * 64


class JournalError(RuntimeError):
    """La cadena en disco no verifica: el servidor no debe seguir escribiendo sobre ella."""


def load_or_create_key(path: Path) -> Ed25519PrivateKey:
    """Lee la llave de firma o la crea con permisos 0600."""
    path = Path(path)
    if path.exists():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise JournalError(f"{path} no es una llave Ed25519.")
        return key
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    return key


def public_key_b64(key: Ed25519PublicKey) -> str:
    return base64.b64encode(key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def public_key_from_b64(text: str) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(base64.b64decode(text))


def entry_hash(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k not in ("entry_hash", "sig")}
    return sha256_hex(str(entry.get("prev_hash", "")) + canonical(body))


def _sin_llaves_repetidas(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Una llave repetida deja dos valores en la misma línea: el verificador leería uno y otro lector, el otro."""
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"llave repetida en una entrada: {k!r}")
        out[k] = v
    return out


def read_entries(path: Path) -> Iterator[dict[str, Any]]:
    if not path.exists():
        return
    with path.open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line, object_pairs_hook=_sin_llaves_repetidas)


def verify_file(path: Path, public_key: Ed25519PublicKey | None) -> tuple[bool, int | None]:
    """(True, None) si la cadena está intacta; (False, seq) en la primera entrada que no cuadra.
    Con llave pública, además cada entrada debe traer una firma válida. Sirve sin acceso al servidor."""
    prev, expected_seq = GENESIS, 1
    try:
        for e in read_entries(Path(path)):
            seq = e.get("seq")
            if seq != expected_seq or e.get("prev_hash") != prev or entry_hash(e) != e.get("entry_hash"):
                return False, expected_seq  # la posición donde la cadena deja de cuadrar, no el número que trae
            if public_key is not None:
                try:
                    public_key.verify(base64.b64decode(e.get("sig") or ""), bytes.fromhex(e["entry_hash"]))
                except (InvalidSignature, ValueError):
                    return False, expected_seq
            prev, expected_seq = e["entry_hash"], expected_seq + 1
    except (ValueError, KeyError, TypeError, AttributeError):  # ValueError incluye JSON ilegible o con llaves repetidas
        return False, expected_seq
    return True, None


def _last_hash(f: Any) -> str:
    """entry_hash de la última entrada del archivo abierto, o GENESIS si está vacío."""
    f.seek(0)
    last = ""
    for line in f:
        if line.strip():
            last = line
    if not last:
        return GENESIS
    try:
        return str(json.loads(last)["entry_hash"])
    except (json.JSONDecodeError, KeyError, TypeError):
        return ""  # ilegible: no es la cola que este proceso conoce


class Anchor(Protocol):
    """Donde se recuerda, fuera del archivo, hasta que entrada llegaba la cadena."""

    def chain_head(self) -> tuple[int, str] | None: ...

    def set_chain_head(self, seq: int, entry_hash: str) -> None: ...


class Journal:
    def __init__(self, path: str | Path, signing_key: str | Path | None = None, anchor: "Anchor | None" = None,
                 new_chain: bool = False):
        self.path = Path(path)
        self._anchor = anchor
        self._lock = threading.Lock()
        self._key = load_or_create_key(Path(signing_key)) if signing_key else None
        ok, broken_at = verify_file(self.path, self._key.public_key() if self._key else None)
        if not ok:
            raise JournalError(
                f"{self.path} no verifica en la entrada {broken_at}: fue modificado, viene de otro motor o se firmó "
                "con otra llave. No se sigue escribiendo sobre una cadena rota. Si es evidencia, consérvalo. "
                "Para empezar una cadena nueva a propósito, mueve el audit.log a otro lugar y arranca una vez con "
                "ADUANA_NEW_CHAIN=1.")
        self._seq, self._last = 0, GENESIS
        self._requested: dict[str, str] = {}  # approval_id -> action_digest con que se pidió
        for e in self.entries():
            self._seq, self._last = int(e["seq"]), str(e["entry_hash"])
            self._index(e)
        falta = self._missing_tail()
        if falta and new_chain and self._seq == 0 and self._anchor:
            # Decision explicita de quien opera: el registro anterior ya no esta aqui. La cadena nueva empieza
            # diciendo hasta donde llegaba la anterior, para que el corte quede a la vista.
            self._anchor.set_chain_head(0, GENESIS)
            self.append("chain_started", previous_entries=falta[0], previous_head=falta[1])
        elif falta:
            raise JournalError(
                f"{self.path} tiene {self._seq} entradas y la base de datos recuerda {falta[0]}: al registro le faltan "
                "entradas al final o fue reemplazado. No se sigue escribiendo sobre una cadena recortada. Si es "
                "evidencia, consérvala. Para empezar una cadena nueva a propósito, mueve el audit.log a otro lugar "
                "y arranca una vez con ADUANA_NEW_CHAIN=1: la cadena nueva dejará constancia de la anterior.")
        if self._anchor and self._anchor.chain_head() is None:
            self._anchor.set_chain_head(self._seq, self._last)  # datos de una version anterior, sin ancla

    def _missing_tail(self) -> tuple[int, str] | None:
        """El ancla (ultimo seq y hash, guardados fuera del archivo) si el archivo ya no llega hasta ella.

        La cadena por si sola no puede notar que le cortaron el final: cada entrada solo apunta hacia atras."""
        head = self._anchor.chain_head() if self._anchor else None
        if head is None or head[0] == 0:
            return None
        seq, esperado = head
        for e in self.entries():
            if e.get("seq") == seq:
                return None if e.get("entry_hash") == esperado else head
        return head

    def _index(self, entry: dict[str, Any]) -> None:
        if entry.get("event") == "approval_requested":
            self._requested[str(entry.get("approval_id"))] = str(entry.get("action_digest"))

    @property
    def public_key(self) -> str | None:
        """Llave pública en base64, para verificar la cadena fuera del servidor."""
        return public_key_b64(self._key.public_key()) if self._key else None

    def requested_digest(self, approval_id: str) -> str | None:
        """Digest de la acción tal como quedó en la cadena al pedirse la aprobación (I8)."""
        return self._requested.get(approval_id)

    def append(self, event: str, **fields: Any) -> str:
        with self._lock:
            entry = {"seq": self._seq + 1, "ts": now_iso(), "event": event,
                     **{k: v for k, v in fields.items() if v is not None}, "prev_hash": self._last}
            entry["entry_hash"] = entry_hash(entry)
            if self._key:
                entry["sig"] = base64.b64encode(self._key.sign(bytes.fromhex(entry["entry_hash"]))).decode()
            with self.path.open("a+", encoding="utf-8") as f:
                if fcntl:
                    fcntl.flock(f, fcntl.LOCK_EX)  # se suelta al cerrar el archivo
                tail = _last_hash(f)
                if tail != self._last:
                    raise JournalError(
                        f"{self.path} termina en una entrada que este proceso no escribió: hay otro proceso de la "
                        "Aduana usando la misma carpeta de datos (por ejemplo, uno anterior que aún no termina de "
                        "cerrarse). Este proceso deja de escribir para no bifurcar la cadena; deténlo y deja uno solo.")
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            self._seq, self._last = entry["seq"], entry["entry_hash"]
            if self._anchor:
                self._anchor.set_chain_head(self._seq, self._last)
            self._index(entry)
            return entry["entry_hash"]

    def reset(self) -> None:
        """Solo demo: empieza una cadena nueva (el archivo anterior se borra). La llave de firma se conserva."""
        with self._lock:
            self.path.write_text("", encoding="utf-8")
            self._seq, self._last, self._requested = 0, GENESIS, {}
            if self._anchor:
                self._anchor.set_chain_head(0, GENESIS)

    def entries(self) -> Iterator[dict[str, Any]]:
        return read_entries(self.path)

    def verify(self) -> tuple[bool, int | None]:
        """(False, n) tambien cuando el archivo verifica pero le faltan entradas al final: n es la primera que falta."""
        ok, broken_at = verify_file(self.path, self._key.public_key() if self._key else None)
        if ok and self._missing_tail():
            return False, sum(1 for _ in self.entries()) + 1
        return ok, broken_at

    def __len__(self) -> int:
        return self._seq
