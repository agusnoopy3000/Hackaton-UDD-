"""aduana-verify: comprueba una cadena de evidencia sin acceso al servidor.

Uso:  aduana-verify data/audit.log --pubkey <base64 de /v1/admin/evidence>
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .motor.journal import public_key_from_b64, read_entries, verify_file


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="aduana-verify", description="Verifica hashes y firmas de audit.log.")
    ap.add_argument("log", type=Path)
    ap.add_argument("--pubkey", help="llave pública Ed25519 en base64; sin ella solo se revisan los hashes")
    ap.add_argument("--head", help="hash de la última entrada según /v1/admin/integrity o el paquete de evidencia; "
                                   "sin él no se detecta que al archivo le falten entradas al final")
    a = ap.parse_args(argv)
    if not a.log.exists():
        print(f"No existe {a.log}", file=sys.stderr)
        return 2
    ok, broken_at = verify_file(a.log, public_key_from_b64(a.pubkey) if a.pubkey else None)
    alcance = "hashes y firmas" if a.pubkey else "solo hashes (sin --pubkey no se detecta una cadena reescrita entera)"
    if ok:
        entradas = list(read_entries(a.log))
        if a.head and (not entradas or entradas[-1].get("entry_hash") != a.head):
            print(f"ROTA: la cadena tiene {len(entradas)} entradas y no termina en el head indicado: "
                  "le faltan o le sobran entradas al final.")
            return 1
        cola = "" if a.head else " Sin --head no se detecta un archivo al que le falten entradas al final."
        print(f"VALIDA: {len(entradas)} entradas, {alcance}.{cola}")
        return 0
    print(f"ROTA en la entrada {broken_at} ({alcance}).")
    return 1


if __name__ == "__main__":
    sys.exit(main())
