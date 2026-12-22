"""
Preuves liées : ce qui démontre un résultat, attaché au résultat lui-même.

Une preuve est une **copie figée** (requête et réponse du Repeater, commande et extrait de la
sortie d'un job) : l'historique du Repeater est limité et s'efface, le rapport doit rester
soumissible. `ref` garde l'origine (« repeater:<id> » ou « job:<id> ») pour y revenir.

Les rapports passent par `render()`, qui masque les cookies et jetons de session : un rapport
bug bounty ne doit pas donner accès au compte qui a servi au test.
"""

from __future__ import annotations

import re
import time
import uuid

from chocoscan.workspace import Finding, State

MANUAL = "manuel"                # source d'un résultat noté à la main, depuis le Repeater ou la console
MAX_PROOFS = 10                  # par résultat
MAX_TEXT = 6000                  # par bloc (requête, réponse ou sortie)
CONTEXT = 2                      # lignes gardées autour de celle qui parle du résultat

_SESSION = r"(?:set-cookie|cookie|authorization|proxy-authorization|x-api-key|x-auth-token|x-access-token|x-csrf-token)"
_SESSION_LINE = re.compile(rf"(?im)^([ \t]*{_SESSION}[ \t]*:)[ \t]*\S.*$")
_SESSION_INLINE = re.compile(rf"(?i)(['\"]{_SESSION}[ \t]*:)[^'\"\r\n]*")
_COOKIE_OPT = re.compile(r"""(--cookies?(?:=|[ \t]+)|(?<!\S)-b[ \t]+)('[^']*'|"[^"]*"|[^\s'"]*=\S*)""")


def redact(text: str) -> str:
    """Cookies et jetons de session masqués, en-tête par en-tête ou dans une commande curl."""
    return _SESSION_INLINE.sub(r"\1 [masqué]", _SESSION_LINE.sub(r"\1 [masqué]", text or ""))


def redact_command(cmd: str) -> str:
    """Pareil pour une commande, options --cookie et -b comprises."""
    return _COOKIE_OPT.sub(r"\1'[masqué]'", redact(cmd))


def _cut(text: str) -> str:
    text = (text or "").replace("\r\n", "\n").strip("\n")
    return text if len(text) <= MAX_TEXT else text[:MAX_TEXT] + "\n[… coupé]"


def make(ref: str, title: str, *, command: str = "", text: str = "", request: str = "", response: str = "",
         url: str = "", ts: float | None = None) -> dict:
    return {"id": uuid.uuid4().hex[:8], "ref": ref, "title": title[:200], "ts": ts or time.time(), "url": url[:2000],
            "command": command[:2000], "text": _cut(text), "request": _cut(request), "response": _cut(response)}


def from_repeater(entry: dict) -> dict:
    from chocoscan.repeater import as_parts
    q, r = entry["request"], entry["response"]
    request, response = as_parts(entry)
    return make(f"repeater:{entry['id']}", f"{q['method']} {q['url']} → {r['status'] or 'pas de réponse'}",
                request=request, response=response, url=q["url"], ts=entry.get("ts"))


def from_job(job: dict, text: str) -> dict:
    return make(f"job:{job['id']}", job.get("tool_name") or job.get("tool") or "Commande",
                command=job.get("command", ""), text=text, ts=job.get("ended") or job.get("started"))


def excerpt(console: str, f: Finding) -> str:
    """Les lignes de la sortie qui parlent du résultat ; à défaut, la fin de la sortie."""
    lines = [ln.rstrip() for ln in console.replace("\r\n", "\n").replace("\r", "\n").splitlines() if ln.strip()]
    lines = [ln for ln in lines if not ln.startswith("$ ")]                 # la commande a déjà sa place
    words = [w.lower() for w in (f.cve, f.url, f.title) if w and len(w) > 3]
    hits = [i for i, ln in enumerate(lines) if any(w in ln.lower() for w in words)][:8]
    if not hits:
        return "\n".join(lines[-20:])
    keep = sorted({j for i in hits for j in range(max(0, i - CONTEXT), min(len(lines), i + CONTEXT + 1))})
    return "\n".join(lines[i] for i in keep)


# ── Rattacher ─────────────────────────────────────────────────────────────────

def find(state: State, source: str, title: str, url: str = "", host: str | None = None,
         port: int | None = None) -> Finding | None:
    """Le résultat désigné par l'interface. Une même CVE peut toucher deux hôtes : host et port départagent."""
    return next((f for f in state.findings if (f.source, f.title, f.url) == (source, title, url)
                 and (host is None or f.host == host) and (port is None or f.port == port)), None)


def attach(f: Finding, proof: dict) -> None:
    """Ajoute la preuve ; la même origine remplace sa copie précédente."""
    key = lambda p: (p.get("ref"), bool(p.get("request")))
    others = [p for p in f.proofs if key(p) != key(proof)]
    if len(others) >= MAX_PROOFS:
        raise ValueError(f"{MAX_PROOFS} preuves au plus par résultat : retires-en une")
    f.proofs = [*others, proof]


def masked(proof: dict) -> bool:
    """Vrai si le rapport cache quelque chose de cette preuve (à signaler au lecteur)."""
    return (redact_command(proof.get("command", "")) != proof.get("command", "")
            or any(redact(proof.get(k, "")) != proof.get(k, "") for k in ("request", "response", "text")))


def brief(proof: dict) -> dict:
    """Sans les textes : l'état du workspace part à chaque rafraîchissement de l'interface."""
    return {k: proof.get(k, "") for k in ("id", "ref", "title", "ts")}


def remove(state: State, proof_id: str) -> bool:
    for f in state.findings:
        keep = [p for p in f.proofs if p.get("id") != proof_id]
        if len(keep) != len(f.proofs):
            f.proofs = keep
            return True
    return False


# ── Rapports ──────────────────────────────────────────────────────────────────

def fence(text: str, lang: str = "") -> list[str]:
    ticks = "```"
    while ticks in text:                     # une réponse qui contient ``` ne referme pas le bloc
        ticks += "`"
    return [f"{ticks}{lang}", text.rstrip("\n"), ticks]


def render(proof: dict, clean=lambda cmd: cmd) -> list[str]:
    """Une preuve en Markdown, sans jeton de session."""
    out = [f"**{redact(proof.get('title', ''))}** ({time.strftime('%d/%m/%Y %H:%M', time.localtime(proof.get('ts') or 0))})", ""]
    if proof.get("command"):
        out += fence(redact_command(clean(proof["command"])), "bash") + [""]
    if proof.get("request"):
        out += ["Requête :", ""] + fence(redact(proof["request"]), "http") + [""]
    if proof.get("response"):
        out += ["Réponse :", ""] + fence(redact(proof["response"]), "http") + [""]
    if proof.get("text"):
        out += fence(redact(proof["text"]), "text") + [""]
    return out
