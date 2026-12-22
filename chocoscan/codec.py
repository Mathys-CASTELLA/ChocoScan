"""
Décodeur / Encodeur rapide (mini-CyberChef) intégré à ChocoScan.

Évite de quitter l'interface à chaque cookie, jeton JWT, __VIEWSTATE, commande
PowerShell -EncodedCommand, chaîne hexadécimale, hash ou timestamp Unix.
"""

from __future__ import annotations

import base64
import binascii
import datetime
import json
import re
import urllib.parse

from chocoscan import hashes

MAX_INPUT = 256 * 1024
PRINTABLE_RUN_RE = re.compile(rb"[\x20-\x7e]{4,}")


def _b64_decode_bytes(text: str) -> bytes:
    cleaned = re.sub(r"\s+", "", text or "")
    cleaned = cleaned.replace("-", "+").replace("_", "/")
    pad = (-len(cleaned)) % 4
    cleaned += "=" * pad
    try:
        return base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError) as e:
        raise ValueError(f"Base64 invalide : {e}") from None


def decode_jwt(token: str) -> dict:
    """Décode header et payload d'un JWT sans vérifier la signature."""
    parts = (token or "").strip().split(".")
    if len(parts) < 2 or len(parts) > 3:
        raise ValueError("Format JWT attendu : header.payload[.signature]")
    try:
        header = json.loads(_b64_decode_bytes(parts[0]).decode("utf-8"))
        payload = json.loads(_b64_decode_bytes(parts[1]).decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as e:
        raise ValueError(f"JWT illisible : {e}") from None
    notes: list[str] = []
    if isinstance(header, dict):
        alg = str(header.get("alg", ""))
        if alg.lower() == "none":
            notes.append("alg=none détecté !")
        elif alg.upper().startswith("HS"):
            notes.append(f"Signature symétrique {alg} (clé secrète potentiellement testable hors ligne)")
        elif alg.upper().startswith("RS"):
            notes.append(f"Signature asymétrique {alg} (vérifier jku/kid/confusion RS256→HS256)")
        if "kid" in header:
            notes.append(f"kid présent : {header['kid']!r} (vérifier injection SQL / path traversal)")
    if isinstance(payload, dict):
        for k in ("exp", "iat", "nbf"):
            v = payload.get(k)
            if isinstance(v, (int, float)) and v > 0:
                try:
                    dt = datetime.datetime.fromtimestamp(v, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                    notes.append(f"{k} = {dt}")
                except (OSError, OverflowError, ValueError):
                    pass
    return {
        "header": header,
        "payload": payload,
        "has_signature": len(parts) == 3 and bool(parts[2]),
        "notes": notes,
        "output": json.dumps({"header": header, "payload": payload}, indent=2, ensure_ascii=False),
    }


def inspect_viewstate(raw: str) -> dict:
    """Décode un __VIEWSTATE ASP.NET en Base64, signale la présence probable d'un HMAC et extrait les chaînes."""
    cleaned = urllib.parse.unquote((raw or "").strip())
    data = _b64_decode_bytes(cleaned)
    header_hex = data[:4].hex()
    is_v2 = data[:2] == b"\xff\x01"
    strings = [m.group(0).decode("ascii", "replace") for m in PRINTABLE_RUN_RE.finditer(data)][:60]
    notes: list[str] = []
    if is_v2:
        notes.append("En-tête LosFormatter ASP.NET v2 détecté (0xff01).")
    else:
        notes.append(f"En-tête binaire : 0x{header_hex} (peut être chiffré ou non standard).")
    if len(data) >= 24:
        notes.append(f"Taille décodée : {len(data)} octets (si signé HMAC-SHA1/SHA256, les 20–32 derniers octets sont le MAC ; teste avec badsecrets).")
    return {
        "size": len(data),
        "is_losformatter": is_v2,
        "strings": strings,
        "notes": notes,
        "output": "\n".join(strings) if strings else data.hex(),
    }


def transform(op: str, text: str) -> dict:
    """Applique une opération d'encodage/décodage/inspection sur `text`."""
    raw = str(text or "")
    if len(raw) > MAX_INPUT:
        raise ValueError(f"Entrée trop longue ({MAX_INPUT // 1024} Ko max)")
    op = (op or "").strip().lower()

    if op == "b64_encode":
        return {"op": op, "output": base64.b64encode(raw.encode("utf-8")).decode("ascii"), "notes": []}
    if op == "b64_decode":
        data = _b64_decode_bytes(raw)
        return {"op": op, "output": data.decode("utf-8", "replace"), "notes": [f"{len(data)} octet(s)"]}
    if op == "ps_b64_encode":
        out = base64.b64encode(raw.encode("utf-16le")).decode("ascii")
        return {"op": op, "output": out, "notes": ["UTF-16LE (pour powershell -EncodedCommand)"]}
    if op == "ps_b64_decode":
        data = _b64_decode_bytes(raw)
        return {"op": op, "output": data.decode("utf-16le", "replace"), "notes": ["Décodé depuis UTF-16LE"]}
    if op == "url_encode":
        return {"op": op, "output": urllib.parse.quote(raw, safe=""), "notes": []}
    if op == "url_decode":
        return {"op": op, "output": urllib.parse.unquote(raw), "notes": []}
    if op == "hex_encode":
        return {"op": op, "output": raw.encode("utf-8").hex(), "notes": []}
    if op == "hex_decode":
        cleaned = re.sub(r"[^0-9a-fA-F]", "", re.sub(r"(?i)(?:0x|\\x)", "", raw))
        if len(cleaned) % 2:
            raise ValueError("Chaîne hexadécimale de longueur impaire")
        data = bytes.fromhex(cleaned)
        return {"op": op, "output": data.decode("utf-8", "replace"), "notes": [f"{len(data)} octet(s)"]}
    if op == "jwt":
        res = decode_jwt(raw)
        return {"op": op, **res}
    if op == "viewstate":
        res = inspect_viewstate(raw)
        return {"op": op, **res}
    if op == "hash":
        mode, label = hashes.detect(raw.strip())
        note = f"Mode hashcat : -m {mode}" if mode is not None else "Aucun mode hashcat identifié"
        return {"op": op, "output": f"{label} ({note})", "mode": mode, "label": label, "notes": [note]}
    if op == "timestamp":
        s = raw.strip()
        if re.fullmatch(r"-?\d{9,13}", s):
            try:
                ts = int(s) / (1000.0 if len(s.lstrip("-")) >= 12 else 1.0)
                dt = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc)
            except (OSError, OverflowError, ValueError):
                raise ValueError("Timestamp hors plage valide") from None
            return {"op": op, "output": dt.strftime("%Y-%m-%d %H:%M:%S UTC"), "notes": [f"Unix : {int(ts)}"]}
        try:
            dt = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=datetime.timezone.utc)
            ts_int = int(dt.timestamp())
            return {"op": op, "output": str(ts_int), "notes": [dt.isoformat()]}
        except (OSError, OverflowError, ValueError):
            raise ValueError("Donne un timestamp Unix (ex : 1735000000) ou une date ISO (ex : 2026-12-21T12:00:00Z)") from None
    raise ValueError(f"Opération inconnue : {op}")
