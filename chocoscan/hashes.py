"""
Hashes : reconnaître le type, choisir le mode hashcat, fusionner dans les
identifiants. Utilisé par les parseurs (AS-REP, Kerberoasting, secretsdump,
hashcat) et par le bouton « Casser » de l'onglet Identifiants.
"""

from __future__ import annotations

import re
import uuid

from chocoscan.workspace import Cred

HEX32 = re.compile(r"^[0-9a-fA-F]{32}$")
EMPTY_NT = "31d6cfe0d16ae931b73c59d7e0c089c0"   # mot de passe vide

# (motif, mode hashcat, nom lisible) ; l'ordre compte
PATTERNS = [
    (re.compile(r"^WPA\*0[12]\*"), 22000, "WPA PMKID / handshake"),
    (re.compile(r"^\$krb5asrep\$23\$"), 18200, "Kerberos AS-REP (RC4)"),
    (re.compile(r"^\$krb5asrep\$18\$"), 32200, "Kerberos AS-REP (AES256)"),
    (re.compile(r"^\$krb5asrep\$17\$"), 32100, "Kerberos AS-REP (AES128)"),
    (re.compile(r"^\$krb5tgs\$23\$"), 13100, "Kerberos TGS (RC4)"),
    (re.compile(r"^\$krb5tgs\$18\$"), 19700, "Kerberos TGS (AES256)"),
    (re.compile(r"^\$krb5tgs\$17\$"), 19600, "Kerberos TGS (AES128)"),
    (re.compile(r"^[^:]+::[^:]*:[0-9a-fA-F]{16}:[0-9a-fA-F]{32}:[0-9a-fA-F]+$"), 5600, "NetNTLMv2"),
    (re.compile(r"^[^:]+::[^:]*:[0-9a-fA-F]{48}:[0-9a-fA-F]{48}:[0-9a-fA-F]{16}$"), 5500, "NetNTLMv1"),
    # Gitea/Forgejo (algo par défaut) : "sha256:<itérations>:<sel b64>:<hash b64>", format que
    # produit l'outil gitea2hashcat à partir des colonnes passwd/salt/passwd_hash_algo en base.
    (re.compile(r"^sha256:\d+:[A-Za-z0-9+/]+=*:[A-Za-z0-9+/]+=*$"), 10900, "PBKDF2-HMAC-SHA256 (Gitea/Forgejo)"),
    (re.compile(r"^\$2[abxy]\$\d\d\$"), 3200, "bcrypt"),
    (re.compile(r"^\$6\$"), 1800, "sha512crypt (Linux)"),
    (re.compile(r"^\$5\$"), 7400, "sha256crypt (Linux)"),
    (re.compile(r"^\$1\$"), 500, "md5crypt"),
    (re.compile(r"^\$y\$"), None, "yescrypt (john seulement)"),
    (re.compile(r"^\$apr1\$"), 1600, "Apache apr1"),
    (re.compile(r"^\$[PH]\$"), 400, "phpass (WordPress, phpBB)"),
    (re.compile(r"^\$argon2(?:id|i|d)\$"), None, "argon2 (john)"),
    (re.compile(r"^[0-9a-fA-F]{40}$"), 100, "SHA1"),
    (re.compile(r"^[0-9a-fA-F]{64}$"), 1400, "SHA256"),
]


def normalize(secret: str, kind: str = "") -> str:
    """La partie à donner à hashcat (NT seul pour un LM:NT de secretsdump)."""
    s = secret.strip()
    if kind == "hash NTLM" and ":" in s:
        parts = [p for p in s.split(":") if HEX32.match(p)]
        if parts:
            s = parts[-1]
    return s


def detect(secret: str, kind: str = "") -> tuple[int | None, str]:
    """(mode hashcat, description). Le type déclaré départage les 32 hex (NTLM ou MD5)."""
    s = normalize(secret, kind)
    for pat, mode, label in PATTERNS:
        if pat.match(s):
            return mode, label
    if HEX32.match(s):
        return (1000, "NTLM") if kind == "hash NTLM" else (0, "MD5 (ou NTLM si c'est un hash Windows)")
    return None, "type inconnu"


def _wpa_prefix(h: str) -> str:
    """Hashcat -m 22000 écrit `<mic_or_pmkid>:<ap>:<sta>:<essid>:<pass>` plutôt que `WPA*01*...`."""
    parts = h.split("*")
    if len(parts) >= 6 and parts[0].lower() == "wpa" and parts[1] in ("01", "02"):
        mic, ap, sta, essid_hex = parts[2], parts[3], parts[4], parts[5]
        try:
            essid = bytes.fromhex(essid_hex).decode("utf-8", errors="replace")
        except ValueError:
            essid = essid_hex
        return f"{mic}:{ap}:{sta}:{essid}".lower()
    return ""


def match_cracked(lines: list[str], creds: list[Cred]) -> list[tuple[str, str]]:
    """
    Lignes « <hash>:<mot de passe> » -> [(hash, mot de passe)]. Le hash et le mot de passe peuvent
    tous deux contenir des « : » : on cherche les hashes connus en début de ligne.
    """
    prefixes: dict[str, str] = {}
    for c in creds:
        h = normalize(c.secret, c.kind).lower() if "hash" in c.kind else ""
        if not h:
            continue
        prefixes[h] = h
        wpa = _wpa_prefix(h)
        if wpa:
            prefixes[wpa] = h
    lengths = sorted({len(p) for p in prefixes}, reverse=True)       # peu de longueurs, même pour 20 000 hashes
    out = []
    for line in lines:
        low = line.lower()
        for n in lengths:
            if low[n:n + 1] == ":" and low[:n] in prefixes:
                out.append((prefixes[low[:n]], line[n + 1:]))
                break
    return out


def new_cred(**kw) -> Cred:
    return Cred(id=uuid.uuid4().hex[:8], **kw)


def _cred_key(c: Cred) -> tuple[str, str, str]:
    """Deux identifiants de même clé sont le même. La casse compte dans un mot de passe, pas dans un hash."""
    secret = normalize(c.secret, c.kind).strip()
    return c.kind, c.user.lower(), secret.lower() if "hash" in c.kind else secret


def merge_creds(state, creds: list[Cred], known: set | None = None) -> int:
    """Ajoute les identifiants absents (même type, compte et secret = doublon). Renvoie le nombre ajouté.
    Un doublon testé avec succès le note sur l'identifiant déjà là.
    `known` : clés déjà calculées des identifiants de la fiche, pour des ajouts en série."""
    known = {_cred_key(x) for x in state.creds} if known is None else known
    added = 0
    for c in creds:
        key = _cred_key(c)
        if key not in known:
            known.add(key)
            state.creds.append(c)
            added += 1
        elif c.valid:
            for old in state.creds:
                if _cred_key(old) == key:
                    old.valid = True
                    old.access.update(c.access)
    return added


def apply_cracked(state, cracked: list[tuple[str, str]]) -> int:
    """hash -> mot de passe : ajoute un identifiant « mot de passe » pour chaque hash cassé."""
    owners: dict[str, list[Cred]] = {}
    for c in state.creds:
        if "hash" in c.kind:
            owners.setdefault(_cred_key(c)[2], []).append(c)
    known = {_cred_key(c) for c in state.creds}
    found = 0
    for h, plain in cracked:
        for c in owners.get(h.strip().lower(), []):
            if "cassé" not in c.note:
                c.note = (c.note + " · " if c.note else "") + "cassé"
            found += merge_creds(state, [new_cred(user=c.user, secret=plain, kind="mot de passe",
                                                  service=c.service, source=f"cassé ({c.kind})")], known)
    return found
