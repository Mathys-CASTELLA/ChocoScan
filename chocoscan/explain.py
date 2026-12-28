"""« Que fait cette commande ? » : chaque morceau d'une commande, en clair (textes dans explain.yaml)."""
from __future__ import annotations

import shlex
from functools import lru_cache
from pathlib import Path

from chocoscan import ratelimit
from chocoscan.filecache import parse_yaml
from chocoscan.registry import MODE_LABEL, PLACEHOLDER, Tool, account_values, mode_args, selected_options

# Ce que représente une variable de tools.yaml quand elle est seule dans la commande
VALUES = {
    "target": "la cible", "domain": "le domaine", "url": "l'adresse visée", "query": "ce qu'on cherche",
    "user": "l'identifiant", "password": "le mot de passe", "hash": "le hash NTLM", "email": "l'adresse e-mail",
    "company": "le nom de l'entreprise", "pseudo": "le pseudo cherché", "osint_domain": "le domaine du client",
    "wordlist_users": "la liste d'utilisateurs", "wordlist_passwords": "la liste de mots de passe",
    "pivot_subnet": "le réseau interne à atteindre", "relay_to": "l'adresse de destination",
    "hashfile": "le fichier de hashes", "shadow_file": "le fichier shadow rapatrié",
    "systeminfo_file": "la sortie de systeminfo rapatriée", "jwt": "le jeton JWT à casser",
    "capture": "le fichier de capture", "wifi_iface": "ta carte Wi-Fi", "mon_iface": "ta carte en mode moniteur",
    "essid": "le nom du réseau", "bssid": "le point d'accès", "module": "le module rsync", "ad_group": "le groupe",
    "ad_member": "le compte ajouté", "bucket": "le bucket",
}


@lru_cache(maxsize=1)
def table() -> dict[str, dict[str, str]]:
    return parse_yaml(Path(__file__).with_name("explain.yaml").read_text(encoding="utf-8"))


def _fill(token: str, values: dict[str, str]) -> str:
    return PLACEHOLDER.sub(lambda m: str(values.get(m.group(1), m.group(0))), token)


def _walk(tokens: list[str], texts: dict[str, str], values: dict[str, str]) -> list[dict]:
    """Découpe une suite de jetons en morceaux expliqués (un drapeau et sa valeur restent ensemble)."""
    out, i = [], 0
    while i < len(tokens):
        take, text = 1, ""
        tok = tokens[i]
        nxt = tokens[i + 1] if i + 1 < len(tokens) else None
        # Du plus précis au plus général : suite de mots, drapeau et sa valeur exacte, drapeau seul
        for size in (3, 2):
            key = " ".join(tokens[i:i + size])
            if i + size <= len(tokens) and key in texts:
                take, text = size, texts[key]
                break
        else:
            name = tok.partition("=")[0]
            if tok in texts:
                text = texts[tok]
            elif "=" in tok and f"{name} =" in texts:
                text = texts[f"{name} ="]
            elif nxt is not None and f"{tok} =" in texts:
                take, text = 2, texts[f"{tok} ="]
            else:
                text = ", ".join(VALUES[v] for v in PLACEHOLDER.findall(tok) if v in VALUES)
        out.append({"part": shlex.join(_fill(t, values) for t in tokens[i:i + take]), "text": text})
        i += take
    return out


def explain(tool: Tool, values: dict[str, str], options: list[str] | None = None, mode: str = "ctf",
            header: str = "", rate: float = 0) -> list[dict]:
    """La commande de l'outil, morceau par morceau : [{"part", "text"}]. `rate` : débit à tenir (0 = aucun)."""
    template = shlex.split(tool.cmd)
    if not template:
        return []
    values = account_values(tool, values)
    program = Path(template[0]).name
    texts = table().get(program) or {}
    out = [{"part": program, "text": texts.get("", "")}]
    plain: list[str] = []

    def flush() -> None:
        out.extend(_walk(plain, texts, values))
        plain.clear()

    for token in template[1:]:
        if token == "{options}":
            flush()
            # Le texte détaillé s'il existe, sinon le libellé de la case (sans le drapeau répété)
            out += [{"part": o["args"], "text": texts.get(o["args"]) or o["label"].replace(f" ({o['args']})", "")}
                    for o in selected_options(tool, options)]
        elif token == "{mode}":
            flush()
            extra = ratelimit.limit(tool, shlex.split(mode_args(tool, mode)), rate)
            out += [{**e, "text": f"Mode {MODE_LABEL[mode]} : {e['text']}" if e["text"] else f"Mode {MODE_LABEL[mode]}"}
                    for e in _walk(extra, texts, values)]
        elif token == "{header}":
            flush()
            if header and tool.header_flag:
                out.append({"part": shlex.join([tool.header_flag, header]), "text": "l'en-tête imposé par le programme"})
        else:
            plain.append(token)
    flush()
    return out
