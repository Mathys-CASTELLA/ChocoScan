"""
Débit maximum d'un programme de bug bounty (requêtes par seconde).

Chaque outil a sa façon de ralentir : un nombre par seconde, une pause en secondes ou en
millisecondes, un seul thread… LIMITERS traduit le débit du programme dans les options de
l'outil, reconnu par son binaire. On ne fait que ralentir : un réglage déjà plus lent reste.

Un outil qui ne sait pas tenir le débit est signalé (problem) : confirmation pour un
lancement à la main, étape sautée dans un playbook. Les options viennent de la doc ou du code
de chaque outil ; les pièges sont notés à côté.
"""

from __future__ import annotations

import math
import shlex

# Champ `rate` de tools.yaml :
#   free  rien d'automatique vers la cible (une seule requête, client interactif, outil local)
#   none  l'outil dépasse le débit même avec ses options (ex : navigateur qui charge toute la page)
RATE_KINDS = ("free", "none")

# Phases qui n'envoient pas de rafales aux sites du programme
FREE_PHASES = {"osint", "pivot", "post", "wifi", "cloud"}
# Variables qui désignent la cible : un outil sans aucune d'elles ne la touche pas
TARGET_VARS = {"target", "url", "domain", "host", "page", "form_url", "subdomains_file", "urls_file"}


def _fmt(x: float) -> str:
    return f"{x:.3f}".rstrip("0").rstrip(".")


def _number(text: str) -> float | None:
    for unit in ("ms", "s"):
        text = text.removesuffix(unit)
    try:
        return float(text)
    except ValueError:
        return None


def drop(args: list[str], *flags: str, value: bool = True) -> list[str]:
    """Retire ces options, avec leur valeur (« -t 5 » comme « --delay=1 »)."""
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
        elif a in flags:
            skip = value
        elif a.split("=", 1)[0] not in flags:
            out.append(a)
    return out


def current(args: list[str], *flags: str) -> float | None:
    """Valeur numérique déjà réglée pour cette option, sinon None."""
    for i, a in enumerate(args):
        flag, eq, val = a.partition("=")
        if flag in flags:
            return _number(val if eq else (args[i + 1] if i + 1 < len(args) else ""))
    return None


def put(args: list[str], flag: str, value: str, *aliases: str) -> list[str]:
    return [*drop(args, flag, *aliases), flag, value]


def per_second(args: list[str], rate: float, flag: str, *aliases: str) -> list[str]:
    """Option « N requêtes par seconde », entière : arrondie vers le bas, 1 au minimum."""
    cur = current(args, flag, *aliases)
    n = rate if cur is None or cur <= 0 else min(cur, rate)      # 0 ou -1 : « sans limite »
    return put(args, flag, str(max(1, int(n))), *aliases)


def pause(args: list[str], rate: float, flag: str, *aliases: str, per: int = 1,
          whole: bool = False, unit: str = "") -> list[str]:
    """Option « pause entre deux requêtes » : arrondie vers le haut. per=1000 : en millisecondes."""
    gap = per / rate
    gap = math.ceil(round(gap, 6)) if whole else math.ceil(round(gap * 100, 6)) / 100
    return put(args, flag, _fmt(max(gap, current(args, flag, *aliases) or 0)) + unit, *aliases)


# ── Une fonction par outil ────────────────────────────────────────────────────

def _nmap(a, r):          # paquets/s, décimales acceptées ; ne couvre pas les scripts (voir problem)
    cur = current(a, "--max-rate")
    return put(drop(a, "--min-rate"), "--max-rate", _fmt(min(cur or r, r)))


def _ffuf(a, r):          # -rate est entier ; en dessous de 1/s, -p (secondes) avec un seul thread
    if r >= 1:
        return per_second(a, r, "-rate")
    return pause(put(put(a, "-t", "1"), "-rate", "1"), r, "-p")


def _gobuster(a, r):      # --delay est une pause PAR thread
    return pause(put(a, "-t", "1", "--threads"), r, "--delay", "-d", per=1000, whole=True, unit="ms")


def _feroxbuster(a, r):   # --rate-limit vaut PAR dossier, et les liens extraits y échappent
    a = put(per_second(a, r, "--rate-limit"), "--scan-limit", "1", "-L")
    return [*drop(a, "--dont-extract-links", value=False), "--dont-extract-links"]


def _nikto(a, r):         # secondes ; entières, car la doc varie selon la version
    return pause(a, r, "-Pause", whole=True)


def _whatweb(a, r):       # --wait sépare les connexions d'UN thread (25 par défaut)
    return pause(put(a, "--max-threads", "1", "-t"), r, "--wait", whole=True)


def _wpscan(a, r):        # --throttle : millisecondes entières
    return pause(put(a, "--max-threads", "1", "-t"), r, "--throttle", per=1000, whole=True)


def _httpx(a, r):         # -rlm seul laisserait partir la minute entière d'un coup : -delay espace
    if r >= 1:
        return per_second(a, r, "-rl", "-rate-limit")
    a = put(put(drop(a, "-rl", "-rate-limit"), "-t", "1"), "-rlm", str(max(1, int(r * 60))))
    return pause(a, r, "-delay", unit="s")


def _katana(a, r):        # -rlm est ignoré tant que -rl vaut 150 par défaut : -rd (secondes entières)
    a = per_second(a, r, "-rl", "-rate-limit")
    return a if r >= 1 else pause(put(put(a, "-c", "1"), "-p", "1"), r, "-rd", whole=True)


def _nuclei(a, r):        # -rlm est déprécié : 1 requête par -rld
    a = per_second(a, r, "-rl", "-rate-limit")
    return a if r >= 1 else pause(a, r, "-rld", unit="s")


def _dnsx(a, r):          # pas de -rlm ni de pause : 1/s au minimum
    return per_second(a, r, "-rl", "-rate-limit")


def _arjun(a, r):         # --stable remplace -d par 3 à 9 s au hasard : trop court sous 1/3 req/s
    a = per_second(a, r, "--rate-limit")
    return a if r >= 1 else pause(drop(a, "--stable", value=False), r, "-d")


def _sqlmap(a, r):
    return pause(put(a, "--threads", "1"), r, "--delay")


def _hydra(a, r):         # -c : secondes par essai, tous threads confondus (impose -t 1)
    return pause(put(a, "-t", "1"), r, "-c", whole=True)


def _kerbrute(a, r):      # millisecondes ; passe seul en un thread
    return pause(a, r, "--delay", per=1000, whole=True)


def _builtin(a, r):       # outils intégrés : webtools.opener espace toutes les requêtes
    return pause(a, r, "--delay")


LIMITERS = {
    "nmap": _nmap, "ffuf": _ffuf, "gobuster": _gobuster, "feroxbuster": _feroxbuster, "nikto": _nikto,
    "whatweb": _whatweb, "wpscan": _wpscan, "httpx": _httpx, "katana": _katana, "nuclei": _nuclei,
    "dnsx": _dnsx, "arjun": _arjun, "sqlmap": _sqlmap, "hydra": _hydra, "kerbrute": _kerbrute,
}
BUILTINS = {"webver", "js", "burp", "ab", "leads", "webprobe", "upload-probe", "graphql-probe",
            "default-creds-http", "site-words"}
MIN_RATE = {"feroxbuster": 1, "dnsx": 1}       # pas plus lent qu'une requête par seconde
# Outil perso au binaire inconnu : options usuelles, si elles sont dans ses réglages de vitesse
KNOWN_FLAGS = {"-rl", "-rate", "--rate-limit", "--max-rate", "--delay"}
# nmap : --max-rate ne règle que la découverte et le scan de ports
NMAP_UNCAPPED = {"-sV", "-sC", "-A", "-O", "--script"}
FOLLOW = {"httpx": "-fr", "ffuf": "-r", "gobuster": "-r", "feroxbuster": "-r"}


def _limiter(tool):
    argv = shlex.split(tool.cmd)
    if argv[0] == "chocoscan":
        return _builtin if len(argv) > 1 and argv[1] in BUILTINS else None
    return LIMITERS.get(argv[0])


def _generic(args: list[str], rate: float) -> list[str]:
    for flag in KNOWN_FLAGS & {a.split("=", 1)[0] for a in args}:
        if flag == "--delay":
            raw = next(a.partition("=")[2] or args[i + 1] for i, a in enumerate(args)
                       if a.split("=", 1)[0] == flag and ("=" in a or i + 1 < len(args)))
            ms = raw.endswith("ms")
            args = pause(put(args, "-t", "1") if "-t" in args else args, rate, flag,
                         per=1000 if ms else 1, unit="ms" if ms else "")
        else:
            args = per_second(args, rate, flag)
    return args


def limit(tool, args: list[str], rate: float) -> list[str]:
    """Arguments de vitesse ({mode}) ralentis au débit du programme (0 = pas de limite)."""
    if not rate or rate <= 0:
        return args
    return (_limiter(tool) or _generic)(list(args), rate)


def counts(tool) -> bool:
    """L'outil envoie-t-il des requêtes en série à la cible ? Si oui, il prend tout le débit."""
    if tool.rate:
        return tool.rate != "free"
    return tool.phase not in FREE_PHASES and (
        _limiter(tool) is not None or bool(TARGET_VARS & set(tool.variables)))


def _tokens(tool, options: list[dict]) -> set[str]:
    words = shlex.split(tool.cmd) + [w for o in options for w in shlex.split(o["args"])]
    return {w.split("=", 1)[0] for w in words}


def problem(tool, options: list[dict], mode_args: list[str], rate: float) -> str:
    """Pourquoi cet outil ne tiendra pas le débit du programme ("" s'il le tient)."""
    if not rate or not counts(tool):
        return ""
    head = f"{tool.name} ne peut pas respecter le débit max du programme ({_fmt(rate)} req/s) : "
    binary, limiter = shlex.split(tool.cmd)[0], _limiter(tool)
    if tool.rate == "none":
        return head + "une partie de ses requêtes échappe à toute limite."
    flags = {a.split("=", 1)[0] for a in mode_args}
    if limiter is None and not KNOWN_FLAGS & flags:
        return head + "aucune option de débit connue."
    if "{mode}" not in shlex.split(tool.cmd):
        return head + "sa commande n'a pas de {mode} où placer l'option de débit."
    if rate < (MIN_RATE.get(binary, 0) if limiter else 0 if "--delay" in flags else 1):
        return head + "il ne descend pas sous 1 req/s."
    if binary == "nmap" and (hit := NMAP_UNCAPPED & _tokens(tool, options)):
        return head + (f"--max-rate ne ralentit que le scan de ports, pas {', '.join(sorted(hit))}.")
    return ""


def notes(tool, options: list[dict], rate: float) -> list[str]:
    """Petits dépassements possibles, à connaître avant de lancer."""
    if not rate or not counts(tool):
        return []
    binary, words, out = shlex.split(tool.cmd)[0], _tokens(tool, options), []
    if binary == "ffuf" and "-ac" in words:
        out.append("Débit : les quelques requêtes de calibrage de ffuf (-ac) partent sans pause au démarrage.")
    if FOLLOW.get(binary) in words:
        out.append(f"Débit : les redirections suivies ({FOLLOW[binary]}) s'ajoutent à la limite ; décoche l'option "
                   "pour la respecter strictement.")
    return out


def strict_options(tool, options: list[dict]) -> tuple[list[dict], list[dict]]:
    """Playbooks : (options gardées, options retirées car elles feraient dépasser le débit)."""
    binary = shlex.split(tool.cmd)[0]
    bad = NMAP_UNCAPPED if binary == "nmap" else {FOLLOW.get(binary)}
    kept, removed = [], []
    for o in options:
        (removed if bad & {w.split("=", 1)[0] for w in shlex.split(o["args"])} else kept).append(o)
    return kept, removed
