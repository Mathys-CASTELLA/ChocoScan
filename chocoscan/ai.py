"""
Mode IA : brancher l'IA de son choix (Claude, Gemini, DeepSeek ou un modèle local).

- La clé API reste sur ta machine : ~/.chocoscan/ai.json (lisible par toi seul, droits 600).
  L'interface ne la revoit jamais en entier (seulement « …abcd »). Sans clé enregistrée, on lit
  ANTHROPIC_API_KEY, GEMINI_API_KEY (ou GOOGLE_API_KEY) ou DEEPSEEK_API_KEY.
- Avant chaque envoi, les secrets sont masqués : identifiants du workspace, sessions du
  comparateur A/B, en-tête du programme, cookies, jetons, clés d'API, JWT, hashes, clés privées.
- Rien ne part sans que tu l'aies demandé, et l'interface montre d'abord ce qui sera envoyé.
- L'IA propose des pistes et des vérifications. Elle ne lance rien toute seule.
"""

from __future__ import annotations

import http.client
import importlib.util
import json
import os
import re
import shlex
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from chocoscan import postexploit
from chocoscan.jobs import clean_log
from chocoscan.workspace import home_dir

PROVIDERS = {
    "claude": {
        "label": "Claude (Anthropic)", "env": ["ANTHROPIC_API_KEY"],
        "models": ["claude-opus-5-5", "claude-opus-5-6", "claude-sonnet-5-6", "claude-haiku-5-5"],
        "default": "claude-opus-5-5", "key_url": "https://platform.claude.com/settings/keys",
    },
    "gemini": {
        "label": "Gemini (Google)", "env": ["GEMINI_API_KEY", "GOOGLE_API_KEY"],
        "models": ["gemini-3.8-flash", "gemini-4-argon", "gemini-3.5-flash-lite"],
        "default": "gemini-3.8-flash", "key_url": "https://aistudio.google.com/apikey",
    },
    "deepseek": {
        "label": "DeepSeek", "env": ["DEEPSEEK_API_KEY"],
        "models": ["deepseek-flash", "deepseek-v4-pro"],
        "default": "deepseek-flash", "key_url": "https://platform.deepseek.com/api_keys",
    },
    "local": {
        "label": "Modèle local (Ollama, LM Studio…)", "env": [],
        "models": [], "default": "llama3.2", "key_url": "",
    },
}
LOCAL_URL = "http://127.0.0.1:11434/v1"
DEEPSEEK_URL = "https://api.deepseek.com"
GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta"
# Modèles Claude qui acceptent fallbacks="default" (repli côté serveur si la demande est refusée)
CLAUDE_FALLBACK = {"claude-opus-5-6", "claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-6", "claude-sonnet-5-5",
                   "claude-fable-5-2", "claude-fable-5-1"}
TIMEOUT = 300
MAX_PROMPT = 40_000          # caractères envoyés au plus (le reste est coupé)
MODEL_RE = re.compile(r"^[\w.:/-]{1,80}$")
KEY_RE = re.compile(r"^[\x21-\x7e]{8,300}$")


class AIError(Exception):
    """Erreur lisible, affichée telle quelle dans l'interface."""


# ── Réglages ──────────────────────────────────────────────────────────────────

def config_file() -> Path:
    return home_dir() / "ai.json"


def load_config() -> dict:
    cfg = {"provider": "", "model": "", "base_url": "", "keys": {}, "skip_preview": False}
    try:
        loaded = json.loads(config_file().read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            cfg.update(loaded)
    except (OSError, ValueError):
        pass
    if not isinstance(cfg.get("keys"), dict):
        cfg["keys"] = {}
    return cfg


def _write(cfg: dict) -> None:
    path = config_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2)
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def env_key(provider: str) -> str:
    for name in PROVIDERS.get(provider, {}).get("env", []):
        if os.environ.get(name):
            return os.environ[name]
    return ""


def api_key(cfg: dict, provider: str | None = None) -> str:
    provider = provider or cfg["provider"]
    return cfg["keys"].get(provider) or env_key(provider)


def missing_package(provider: str) -> str:
    """Commande qui installe le paquet dont ce fournisseur a besoin, vide s'il ne manque rien."""
    if provider != "claude" or importlib.util.find_spec("anthropic") is not None:
        return ""
    if "pipx" in Path(sys.prefix).parts:             # ~/.local/share/pipx/venvs/chocoscan
        return ("py -m " if os.name == "nt" else "") + "pipx inject chocoscan anthropic"
    argv = [sys.executable, "-m", "pip", "install", "anthropic"]
    return f'& "{argv[0]}" {" ".join(argv[1:])}' if os.name == "nt" else shlex.join(argv)


def _hint(key: str) -> str:
    return f"…{key[-4:]}" if len(key) >= 12 else "…"


def public_config(cfg: dict | None = None) -> dict:
    """Réglages pour l'interface : jamais la clé en entier."""
    cfg = cfg or load_config()
    out = {"provider": cfg["provider"], "model": cfg["model"] or (PROVIDERS[cfg["provider"]]["default"] if cfg["provider"] in PROVIDERS else ""),
           "base_url": cfg["base_url"], "skip_preview": bool(cfg.get("skip_preview")), "providers": {}}
    for pid, p in PROVIDERS.items():
        saved, env = cfg["keys"].get(pid, ""), env_key(pid)
        out["providers"][pid] = {
            "label": p["label"], "models": p["models"], "default": p["default"], "key_url": p["key_url"],
            "key_set": bool(saved or env), "key_hint": _hint(saved or env) if (saved or env) else "",
            "key_from_env": bool(env and not saved), "env": p["env"], "install": missing_package(pid),
        }
    out["ready"] = ready(cfg)
    return out


def not_ready(cfg: dict) -> str:
    """Ce qu'il faut faire quand ready() est faux."""
    install = missing_package(cfg["provider"])
    return (f"Claude a besoin du paquet « anthropic ». Dans ton terminal : {install}" if install
            else "Choisis une IA et sa clé API dans les réglages du mode IA")


def ready(cfg: dict) -> bool:
    p = cfg["provider"]
    if p not in PROVIDERS or missing_package(p):
        return False
    return p == "local" or p == "claude" or bool(api_key(cfg))


def _url_ok(url: str) -> bool:
    """urllib doit pouvoir la lire : « http://[::1 » ou un port non numérique passent la regex mais pas urllib."""
    try:
        u = urllib.parse.urlsplit(url)
        _ = u.port               # lève ValueError si le port est faux
    except ValueError:
        return False
    return bool(u.hostname)


def save_config(provider: str, model: str = "", base_url: str = "", key: str | None = None,
                clear_key: bool = False, skip_preview: bool | None = None) -> dict:
    if provider not in PROVIDERS:
        raise ValueError("Fournisseur : " + ", ".join(PROVIDERS))
    model = model.strip()
    if model and not MODEL_RE.match(model):
        raise ValueError("Nom de modèle invalide")
    base_url = base_url.strip().rstrip("/")
    if base_url and not (re.match(r"^https?://[\w.\-\[\]:]+(/[\w.\-/]*)?$", base_url) and _url_ok(base_url)):
        raise ValueError("Adresse invalide (ex : http://127.0.0.1:11434/v1)")
    cfg = load_config()
    cfg.update(provider=provider, model=model, base_url=base_url if provider == "local" else "")
    if skip_preview is not None:
        cfg["skip_preview"] = bool(skip_preview)
    if clear_key:
        cfg["keys"].pop(provider, None)
    elif key:
        key = key.strip()
        if not KEY_RE.match(key):
            raise ValueError("Clé API invalide (8 à 300 caractères, sans espace)")
        cfg["keys"][provider] = key
    _write(cfg)
    return public_config(cfg)


# ── Masquage des secrets ──────────────────────────────────────────────────────

MASK = "[MASQUÉ]"
SECRET_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
    re.compile(r"\beyJ[\w-]{6,}\.[\w-]{6,}\.[\w-]{6,}"),                     # JWT
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),                              # AWS
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),                                  # Google
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),                             # GitHub
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),                           # Slack
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),                                  # OpenAI, Anthropic, DeepSeek…
    re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"),                                    # Hugging Face
    re.compile(r"\b[a-fA-F0-9]{32}:[a-fA-F0-9]{32}\b"),                        # LM:NT
    re.compile(r"\$(?:krb5\w*|[0-9a-z]{1,2}|2[aby])\$[^\s'\"]{8,}"),           # hashes crypt / Kerberos
]
# En-tête Cookie / Set-Cookie complet : évite de laisser fuiter les cookies suivants après le premier `;`
COOKIE_HEADER_RE = re.compile(r"(?im)^((?:cookie|set-cookie)\s*:\s*)([^\r\n]+)$")
# « postgres://app:motdepasse@10.0.0.2 » : on garde le compte et la machine, utiles à la réponse
URI_PASSWORD_RE = re.compile(r"(://[^\s:/@\"']*:)([^\s/@]+)(?=@)")
# « nom: valeur » ou « nom=valeur » : on garde le nom, on masque la valeur
NAMED_SECRET = re.compile(
    r"(?i)\b((?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|api[_-]?key|access[_-]?token|"
    r"refresh[_-]?token|auth[_-]?token|token|secret|client[_-]?secret|password|passwd|pwd|session(?:id)?)"
    r"[\"']?\s*[:=]\s*[\"']?)((?:bearer|basic)\s+)?([^\s\"'&,;<>]{4,})")


def redact(text: str, secrets: list[str] | None = None) -> tuple[str, int]:
    """Masque les secrets connus et ceux qui en ont l'air. Renvoie (texte, nombre de masquages)."""
    n = 0
    for s in sorted({s for s in (secrets or []) if s and len(s) >= 4}, key=len, reverse=True):
        c = text.count(s)
        if c:
            text, n = text.replace(s, MASK), n + c
    for rx in SECRET_PATTERNS:
        text, c = rx.subn(MASK, text)
        n += c

    def cookie_hdr(m):
        nonlocal n
        val = m.group(2).strip()
        if not val or val == MASK or val.startswith("[MASQU"):
            return m.group(0)
        n += 1
        return m.group(1) + MASK
    text = COOKIE_HEADER_RE.sub(cookie_hdr, text)

    def named(m):
        nonlocal n
        if m.group(3) == MASK or m.group(3).startswith("[MASQU"):
            return m.group(0)
        n += 1
        return m.group(1) + (m.group(2) or "") + MASK
    text = NAMED_SECRET.sub(named, text)
    text, c = URI_PASSWORD_RE.subn(lambda m: m.group(1) + MASK, text)
    n += c
    # Le reste : DB_PASSWORD=…, define('…'), jetons GitLab, Stripe, npm… que ChocoScan reconnaît dans un fichier
    # de la cible. La recherche s'arrête à un nombre maximal : on recommence sur ce qui reste.
    while found := {v for f in postexploit.scan_secrets(text) if len(v := f["value"]) >= 4 and "[MASQU" not in v}:
        before = text
        for v in sorted(found, key=len, reverse=True):
            text, c = re.subn(rf"(?<!\w){re.escape(v)}(?!\w)", lambda _: MASK, text)
            n += c
        if text == before:
            break
    return text, n


def _header_values(block: str) -> list[str]:
    out = []
    for line in (block or "").splitlines():
        if ":" in line:
            v = line.split(":", 1)[1].strip()
            out.append(v)
            out += [p.split("=", 1)[1] for p in v.split(";") if "=" in p]   # chaque cookie
    return [v.strip() for v in out if v.strip()]


def workspace_secrets(st) -> list[str]:
    """Ce qu'il ne faut jamais envoyer : mots de passe, hashes, sessions A/B, en-tête du programme."""
    out = [c.secret for c in st.creds if c.secret]
    out += [c.user + ":" + c.secret for c in st.creds if c.user and c.secret]
    acc = st.accounts or {}
    out += _header_values(acc.get("a_headers", "")) + _header_values(acc.get("b_headers", ""))
    out += [v for v in (acc.get("a_marker", ""), acc.get("b_marker", "")) if v]
    out += _header_values(st.header)
    return out


# ── Ce qu'on demande à l'IA ───────────────────────────────────────────────────

SYSTEM = (
    "Tu es l'assistant de ChocoScan, une boîte à outils de pentest utilisée par un étudiant en cybersécurité "
    "sur des cibles autorisées : box de CTF (HackTheBox, Root-Me), labs perso et programmes de bug bounty "
    "dont il respecte le scope. Réponds en français, de façon concise et concrète, en Markdown simple. "
    "N'invente jamais de résultat : distingue ce que montrent les données de ce qui reste à vérifier à la main, "
    "et donne les commandes de vérification exactes quand c'est utile. Les valeurs [MASQUÉ] ont été retirées "
    "volontairement : ne demande pas à les voir. Reste dans le scope indiqué."
)
MODE_TXT = {"ctf": "CTF (box d'entraînement, on peut être rapide et bruyant)",
            "reel": "test réel autorisé (lent et discret, pas d'outil destructeur)",
            "bounty": "bug bounty (règles du programme, débit limité, pas de déni de service, "
                      "seules les failles prouvées et à impact réel sont payées)"}
KINDS = ("finding", "report", "next", "question", "job", "step", "triage", "image")
# Capture d'écran (mode vision) : types acceptés par Claude, Gemini et le format OpenAI
IMAGE_TYPES = ("image/png", "image/jpeg", "image/webp", "image/gif")
MAX_IMAGE_BYTES = 5 * 1024 * 1024


def _cut(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit] + f"\n[… {len(text) - limit} caractères coupés]"


def context(st, dash: dict | None = None) -> str:
    """Résumé de la cible : mode, scope, services, résultats, outils déjà lancés."""
    L = [f"Cible : {st.target}" + (f" (domaine {st.domain})" if st.domain else ""),
         f"Mode : {MODE_TXT.get(st.mode, st.mode)}",
         *([f"Objectif fixé : {st.ai_objective}"] if getattr(st, "ai_objective", "") else []),
         f"Scope : {', '.join(st.scope)}" + (f" ; exclus : {', '.join(st.exclude)}" if st.exclude else "")]
    if st.mode == "bounty" and st.rate_limit:
        L.append(f"Débit maximum du programme : {st.rate_limit} requêtes/s")
    if st.services:
        L.append("Services :")
        L += [f"- {s.host}:{s.port}/{s.protocol} {s.name} {s.product} {s.version}".rstrip() for s in st.services[:60]]
    if st.subdomains:
        L.append(f"Sous-domaines ({len(st.subdomains)}) : {', '.join(st.subdomains[:40])}")
    if st.urls:
        L.append(f"URLs web ({len(st.urls)}) : {', '.join(st.urls[:20])}")
    if st.findings:
        L.append(f"Résultats ({len(st.findings)}" + (", les 40 plus importants) :" if len(st.findings) > 40 else ") :"))
        for f in sorted(st.findings, key=importance)[:40]:
            extra = " ".join(x for x in (f.severity, f.confidence, f.cve) if x)
            L.append(f"- [{f.source}] {f.title}" + (f" ({extra})" if extra else "")
                     + (f" : {f.detail[:160]}" if f.detail else "") + (f" {f.url}" if f.url else ""))
    if st.creds:
        L.append(f"Identifiants trouvés : {len(st.creds)} (valeurs non transmises), "
                 + ", ".join(f"{c.kind}{' valide' if c.valid else ''} {c.service}".strip() for c in st.creds[:10]))
    if st.users:
        L.append(f"Comptes connus : {len(st.users)}")
    if dash:
        ph = ", ".join(f"{p['label']} : {p['status']}" for p in dash.get("phases", []))
        if ph:
            L.append(f"Avancement : {ph}")
        acts = [a.get("label", "") for a in dash.get("actions", [])][:8]
        if acts:
            L.append("Actions déjà suggérées par ChocoScan : " + " ; ".join(acts))
    notes = [e for e in st.journal if e.kind in ("note", "foothold", "privesc", "vuln", "flag")][-10:]
    if notes:
        L.append("Journal (dernières notes) :")
        L += [f"- {e.kind} : {e.text}" for e in notes]
    return "\n".join(L)


SOURCE_RANK = {"manuel": 0, "ab": 0, "verif": 0, "takeover": 1, "cve": 1, "js": 2, "nuclei": 2, "dalfox": 1, "arjun": 3,
               "searchsploit": 3, "urls": 4, "nmap": 5, "nikto": 5,
               "ffuf": 6, "gobuster": 6, "feroxbuster": 6, "httpx": 7}
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
CONF_RANK = {"confirmé": 0, "probable": 1, "à vérifier": 2, "écarté": 9}


def importance(f) -> tuple:
    """Les résultats à fort impact d'abord (IDOR, takeover, CVE confirmées…), le bruit (httpx, ffuf) à la fin."""
    return (f.confidence == "écarté", SEV_RANK.get(f.severity, 5), CONF_RANK.get(f.confidence, 3),
            SOURCE_RANK.get(f.source, 4))


def finding_text(f) -> str:
    fields = [("Source", f.source), ("Titre", f.title), ("Détail", f.detail), ("URL", f.url),
              ("Hôte", f"{f.host}:{f.port}" if f.host and f.port else f.host), ("Statut HTTP", f.status),
              ("Taille", f.size), ("CVE", f.cve), ("Confiance", f.confidence), ("CVSS", f.score),
              ("Sévérité", f.severity), ("Exploitée (CISA KEV)", "oui" if f.kev else ""), ("Exploit public", f.exploit),
              ("Touché", f.target), ("Description (NVD)", f.description[:1500]), ("Vecteur CVSS", f.cvss_vector),
              ("CWE", ", ".join(f.cwes)),
              ("Références", " ; ".join(f"{r['url']} [{', '.join(r.get('tags', []))}]" for r in f.refs[:8]))]
    return "\n".join(f"{k} : {v}" for k, v in fields if v not in ("", None))


def steps_text(steps: list[dict]) -> str:
    """Étapes du pas à pas déjà proposées, avec ce que l'utilisateur en a dit."""
    L = []
    for s in steps[-8:]:
        first = next((l.strip("# ").strip() for l in s.get("text", "").splitlines() if l.strip()), "")
        L.append(f"{s.get('n', '?')}. {first[:160]}")
        if s.get("outcome"):
            L.append(f"   Résultat noté : {_cut(s['outcome'].strip(), 1500)}")
        else:
            L.append("   Résultat : pas encore noté")
    return "\n".join(L)


def build_prompt(kind: str, st, *, finding=None, draft: str = "", question: str = "", job: dict | None = None,
                 log: str = "", dash: dict | None = None, text: str = "", steps: list[dict] | None = None) -> str:
    ctx = context(st, dash)
    bounty = st.mode == "bounty"
    if kind == "finding":
        ask = ("Analyse ce résultat :\n1. Ce que c'est, en deux phrases.\n2. Probabilité de faux positif et pourquoi.\n"
               "3. Comment le vérifier à la main, étape par étape (commandes ou requêtes exactes).\n"
               "4. Impact réaliste si c'est confirmé.\n5. Prochaine étape.")
        if bounty:
            ask += ("\n6. Chances qu'un programme de bug bounty l'accepte (catégories souvent refusées, "
                    "risque de doublon) et ce qu'il faut prouver pour qu'il soit payé.")
        body = f"{ask}\n\n## Résultat\n{finding_text(finding)}"
    elif kind == "report":
        body = ("Améliore ce brouillon de rapport de bug bounty. Garde la structure (titre, sévérité, asset, résumé, "
                "étapes, preuve, impact, remédiation). Écris un résumé clair et un impact précis. N'invente aucune preuve, "
                "requête ou réponse : là où il manque une information, écris [À COMPLÉTER : …] avec ce qu'il faut fournir. "
                "Propose un vecteur CVSS 3.1 justifié. Renvoie uniquement le rapport en Markdown.\n\n"
                f"## Résultat\n{finding_text(finding)}\n\n## Brouillon\n{draft}")
    elif kind == "job":
        body = (f"Explique la sortie de cet outil : ce qu'elle montre d'important, ce qui est du bruit, "
                f"et les 3 prochaines actions concrètes (avec les commandes).\n\n"
                f"Outil : {job.get('tool_name', job.get('tool', ''))}\nCommande : {job.get('command', '')}\n"
                f"Statut : {job.get('status', '')}\n\n## Sortie (fin du log)\n```\n{log}\n```")
    elif kind == "question":
        body = f"Question : {question.strip()}"
    elif kind == "triage":
        goal = st.ai_objective or ("trouver une piste exploitable" if bounty else "passer root / administrateur")
        src = (f"Outil : {job.get('tool_name', job.get('tool', ''))}\nCommande : {job.get('command', '')}\n\n"
               if job else "")
        body = (f"Trie cette sortie (linpeas, winPEAS, pspy, sudo -l, enum4linux, scan…) pour l'objectif : {goal}.\n"
                "Donne les pistes classées de la plus prometteuse à la moins prometteuse (5 au plus). Pour chacune : "
                "la ligne exacte de la sortie qui la montre, pourquoi c'est intéressant, la commande pour la vérifier "
                "ou l'exploiter (référence GTFOBins / LOLBAS si c'est le cas), et le niveau de confiance. "
                "Termine par ce qui ressemble à une piste mais n'en est pas une (faux positifs classiques), en une ligne chacun.\n\n"
                f"{src}## Sortie\n```\n{text or log}\n```")
    elif kind == "image":
        q = question.strip() or "Que vois-tu d'intéressant pour la sécurité sur cette capture ?"
        body = (f"{q}\n\nTu reçois une capture d'écran prise pendant le test (page web, formulaire, appli, "
                "message d'erreur, configuration, sortie d'outil…). Dis ce qu'elle révèle d'utile pour la sécurité "
                "(technologies et versions, paramètres, fonctions sensibles, messages d'erreur bavards), puis les tests "
                "à tenter, classés, avec les requêtes ou commandes exactes. Distingue ce que l'image montre vraiment de "
                "ce que tu supposes. Si un secret (jeton, mot de passe, cookie) apparaît en clair sur l'image, signale-le "
                "sans le recopier.")
    elif kind == "step":
        goal = st.ai_objective or "avancer sur la cible"
        n = len(steps or []) + 1
        done = steps_text(steps or [])
        last = (f"\n\n## Dernier job lancé\nOutil : {job.get('tool_name', job.get('tool', ''))}\n"
                f"Commande : {job.get('command', '')}\nStatut : {job.get('status', '')}\n```\n{log}\n```") if job else ""
        body = (f"Mode pas à pas guidé. Objectif : {goal}.\n"
                "L'utilisateur apprend : il lance lui-même chaque étape et te dit ce qu'il a obtenu. "
                "Donne UNE seule prochaine étape, la plus prometteuse au vu des données, des étapes déjà faites et du dernier job. "
                "Ne répète pas une étape déjà faite, sauf pour la corriger. Si un résultat noté montre un échec, explique "
                "brièvement pourquoi et propose une autre voie.\n"
                "Format exact :\n"
                f"## Étape {n} : <titre court>\n"
                "**Pourquoi** : une ou deux phrases, appuyées sur les données.\n"
                "**À lancer** : la commande exacte dans un bloc de code, ou l'outil ChocoScan à utiliser et ses options.\n"
                "**À regarder** : ce qui montre que ça a marché, et quoi noter comme résultat.\n"
                "**Ce que tu apprends** : la notion à retenir, en une phrase.\n"
                "Si l'objectif semble atteint, dis-le et donne seulement la vérification finale. "
                "Reste dans le scope, et rien de destructeur."
                + (f"\n\n## Étapes déjà faites\n{done}" if done else "") + last)
    else:
        body = ((f"Objectif : {st.ai_objective}. " if getattr(st, "ai_objective", "") else "")
                + "Que faire ensuite sur cette cible ? Donne 3 à 5 actions classées par priorité. Pour chacune : "
                "pourquoi (en t'appuyant sur les données ci-dessus), la commande ou l'outil ChocoScan à lancer, "
                "et ce qu'il faut regarder dans le résultat." + ("" if not bounty else
                " Privilégie les tests manuels à forte valeur (IDOR, contrôle d'accès, logique métier) plutôt "
                "que les scanners automatiques que tout le monde lance déjà."))
    return _cut(f"# Contexte\n{ctx}\n\n# Demande\n{body}", MAX_PROMPT)


def log_tail(text: str, limit: int = 12_000) -> str:
    text = clean_log(text)
    return text if len(text) <= limit else "[… début coupé]\n" + text[-limit:]


# ── Appels aux fournisseurs ───────────────────────────────────────────────────

def ask(cfg: dict, prompt: str, system: str = SYSTEM, max_tokens: int = 16000,
        image: tuple[str, str] | None = None) -> dict:
    """Envoie la demande au fournisseur choisi. Renvoie {text, provider, model, note}."""
    provider = cfg["provider"]
    if provider not in PROVIDERS:
        raise AIError("Choisis d'abord une IA dans les réglages du mode IA")
    model = cfg["model"] or PROVIDERS[provider]["default"]
    fn = {"claude": _claude, "gemini": _gemini, "deepseek": _openai_like, "local": _openai_like}[provider]
    try:
        text, note = fn(cfg, model, system, prompt, max_tokens, image)
        text = str(text or "")
    except (AttributeError, TypeError, KeyError, IndexError):   # JSON valide mais pas au format attendu
        raise AIError(f"Réponse de {PROVIDERS[provider]['label']} illisible : vérifie le modèle et l'adresse")
    if not text.strip():
        raise AIError("Réponse vide : réessaie, ou choisis un autre modèle")
    return {"text": text.strip(), "provider": provider, "model": model, "note": note}


def _claude(cfg, model, system, prompt, max_tokens, image=None):
    try:
        import anthropic
    except ImportError:
        raise AIError(not_ready({**cfg, "provider": "claude"}))
    key = api_key(cfg, "claude")
    try:
        client = anthropic.Anthropic(api_key=key, timeout=TIMEOUT, max_retries=2) if key else \
            anthropic.Anthropic(timeout=TIMEOUT, max_retries=2)
        content = [{"type": "text", "text": prompt}]
        if image:      # l'image avant le texte, comme le recommande la doc Claude
            content.insert(0, {"type": "image", "source": {"type": "base64", "media_type": image[0], "data": image[1]}})
        params = dict(model=model, max_tokens=max_tokens, system=system,
                      messages=[{"role": "user", "content": content}])
        if model in CLAUDE_FALLBACK:
            # Si Claude refuse (sujet sécurité jugé sensible), l'API repasse la demande à un autre
            # modèle Claude dans le même appel.
            resp = client.beta.messages.create(**params, betas=["server-side-fallback-2026-07-01"],
                                               fallbacks="default")
        else:
            resp = client.messages.create(**params)
    except anthropic.AuthenticationError:
        raise AIError("Clé API Claude refusée : vérifie-la dans les réglages du mode IA")
    except anthropic.PermissionDeniedError as e:
        raise AIError(f"Claude : accès refusé ({_api_msg(e)})")
    except anthropic.NotFoundError:
        raise AIError(f"Modèle Claude inconnu : {model}")
    except anthropic.RateLimitError:
        raise AIError("Claude : limite de requêtes atteinte, réessaie dans une minute")
    except anthropic.APIConnectionError:
        raise AIError("Impossible de joindre l'API Claude (réseau ou proxy)")
    except anthropic.APIStatusError as e:
        raise AIError(f"Claude : erreur {e.status_code} ({_api_msg(e)})")
    except TypeError:               # aucune clé ni connexion « ant auth login »
        raise AIError("Aucune clé Claude : ajoute-la dans les réglages du mode IA (ou lance « ant auth login »)")
    if resp.stop_reason == "refusal":
        raise AIError("Claude a refusé de répondre à cette demande. Reformule-la ou essaie un autre modèle.")
    text = "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")
    note = ""
    if any(getattr(b, "type", "") == "fallback" for b in resp.content):
        note = f"Réponse donnée par {resp.model} (repli automatique)"
    if resp.stop_reason == "max_tokens":
        text += "\n\n[Réponse coupée : trop longue]"
    return text, note


def _api_msg(e) -> str:
    try:
        return e.body["error"]["message"][:200]
    except Exception:
        return str(e)[:200]


def _post(url: str, headers: dict, body: dict, who: str) -> dict:
    if not _url_ok(url):
        raise AIError(f"{who} : adresse invalide, corrige-la dans les réglages du mode IA")
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", **headers})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")[:2000]
        try:
            j = json.loads(raw)
            err = j.get("error") if isinstance(j, dict) else None
            msg = err.get("message") if isinstance(err, dict) else err
        except ValueError:
            msg = raw
        msg = str(msg or raw or e.reason)[:200]
        if e.code in (401, 403):
            raise AIError(f"{who} : clé API refusée ({msg})")
        if e.code == 404:
            raise AIError(f"{who} : modèle ou adresse introuvable ({msg})")
        if e.code == 429:
            raise AIError(f"{who} : limite de requêtes ou crédit épuisé ({msg})")
        if e.code == 402:
            raise AIError(f"{who} : crédit insuffisant ({msg})")
        raise AIError(f"{who} : erreur {e.code} ({msg})")
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as e:
        raise AIError(f"Impossible de joindre {who} ({getattr(e, 'reason', e)})")
    except ValueError:
        raise AIError(f"{who} : réponse illisible")
    if not isinstance(data, dict):       # un serveur local mal configuré peut renvoyer une liste ou une chaîne
        raise AIError(f"{who} : réponse illisible")
    return data


def _gemini(cfg, model, system, prompt, max_tokens, image=None):
    key = api_key(cfg, "gemini")
    if not key:
        raise AIError("Aucune clé Gemini : ajoute-la dans les réglages du mode IA")
    data = _post(f"{GEMINI_URL}/models/{model}:generateContent", {"x-goog-api-key": key}, {
        "systemInstruction": {"parts": [{"text": system}]},
        "contents": [{"role": "user", "parts": ([{"inline_data": {"mime_type": image[0], "data": image[1]}}]
                                                 if image else []) + [{"text": prompt}]}],
        "generationConfig": {"maxOutputTokens": max_tokens},
    }, "Gemini")
    block = (data.get("promptFeedback") or {}).get("blockReason")
    if block:
        raise AIError(f"Gemini a bloqué la demande ({block})")
    cands = data.get("candidates") or []
    if not cands:
        raise AIError("Gemini n'a renvoyé aucune réponse")
    c = cands[0]
    text = "".join(p.get("text", "") for p in (c.get("content") or {}).get("parts", []) if not p.get("thought"))
    if c.get("finishReason") in ("SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST") and not text:
        raise AIError(f"Gemini a refusé de répondre ({c['finishReason']})")
    if c.get("finishReason") == "MAX_TOKENS":
        text += "\n\n[Réponse coupée : trop longue]"
    return text, ""


def _openai_like(cfg, model, system, prompt, max_tokens, image=None):
    local = cfg["provider"] == "local"
    who = "le modèle local" if local else "DeepSeek"
    base = (cfg["base_url"] or LOCAL_URL) if local else DEEPSEEK_URL
    key = api_key(cfg)
    if not key and not local:
        raise AIError("Aucune clé DeepSeek : ajoute-la dans les réglages du mode IA")
    data = _post(f"{base}/chat/completions", {"Authorization": f"Bearer {key}"} if key else {}, {
        "model": model, "max_tokens": min(max_tokens, 8192), "stream": False,
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": (
            [{"type": "text", "text": prompt},
             {"type": "image_url", "image_url": {"url": f"data:{image[0]};base64,{image[1]}"}}]
            if image else prompt)}],
    }, who)
    choices = data.get("choices") or []
    if not choices:
        raise AIError(f"{who} n'a renvoyé aucune réponse")
    msg = choices[0].get("message") or {}
    text = msg.get("content") or ""
    if isinstance(text, list):           # certains serveurs renvoient des « parts » comme en entrée
        text = "".join(p.get("text") or "" for p in text if isinstance(p, dict))
    if choices[0].get("finish_reason") == "length":
        text += "\n\n[Réponse coupée : trop longue]"
    if choices[0].get("finish_reason") == "content_filter" and not text:
        raise AIError(f"{who} a refusé de répondre")
    return text, ""
