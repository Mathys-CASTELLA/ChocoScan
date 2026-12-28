"""
Outil intégré « chocoscan site-words » : les mots propres au site de la cible (nom de projet, produit, équipe),
pour le panneau OSINT « Mots-clés → mots de passe ».

Quelques pages par site, en GET, dans le scope et avec l'en-tête du programme. Les mots sont rangés dans
`mots-du-site.txt` ; c'est toi qui choisis ceux à garder dans le panneau.
"""

from __future__ import annotations

import html
import re
from collections import Counter
from pathlib import Path
from urllib.parse import urldefrag, urljoin, urlsplit

FILE = "mots-du-site.txt"
MAX_WORDS = 60
MAX_PAGES = 15
MAX_SITES = 10
MAX_TEXT = 400_000

_OPENING = re.compile(r"(?i)<(?:(!--)|(script|style|noscript|svg|template|title|h1|h2|h3|meta)\b([^<>]*)>)")
_CLOSING = {tag: re.compile(rf"(?i)</{tag}\s*>") for tag in ("script", "style", "noscript", "svg", "template", "title", "h1", "h2", "h3")}
_CLOSING["!--"] = re.compile("-->")
_TITLES = ("title", "h1", "h2", "h3")
_META = re.compile(r"""(?is)\bname\s*=\s*["']?(?:author|description|keywords|application-name)\b""")
_CONTENT = re.compile(r"""(?is)\bcontent\s*=\s*(["'])(.*?)\1""")
_HREF = re.compile(r"""(?is)<a\b[^<>]*\bhref\s*=\s*["']?([^"'\s<>]+)""")
_TAG = re.compile(r"<[^<>]*>")
_WORD = re.compile(r"[^\W\d_][^\W_]{3,23}")
_FILES = re.compile(r"(?i)\.(?:png|jpe?g|gif|svg|ico|webp|css|js|pdf|zip|gz|tar|exe|mp[34]|woff2?|docx?|xlsx?)$")
_LEAVE = re.compile(r"(?i)log-?out|sign-?out|deconnexion|delete|remove|supprimer")       # un GET peut agir

# Mots de tous les sites, en anglais et en français
COMMON = frozenset("""
about above access account across active added address after again against agree also always amet another answer anyone
apache apply around article articles available back based because been before being below best better between black blog
blue book both browse build built business button call came cannot care change changes check choose class clear click
client clients close code comment comments company complete contact content continue cookie cookies copyright could
create created creating current customer customers dashboard data date default delete demo description design details
different direct discover does doing dolor done down download each easily easy edit elit email enter error even event
events every everything example experience explore false fast features file files find first follow following footer form
forgot found free from full further general getting give good great group guide have header health hello help here high
home hours html http https icon image images important improve include including index info information inside install
ipsum into issue item items just keep know language large last latest learn less level library like line link links list
little live load login logo logout long look lorem made mail main make making manage many media meet member members menu
message mobile more most much name navigation need needs never news next nginx note number offer office online only open
option options order other our over overview page pages part password people phone photo place please plus popular post
posted posts powered press previous price pricing privacy private process product products profile program project
projects provide public quality question questions quick read ready recent register related release remember required
reserved reset results return review rights running safe sales same save search section secure security select send
server service services session setup share should show sign simple since site size skip small social solution
solutions some something source space start started status step still store story submit subscribe success such support
sure system take team teams technology terms test text than thank thanks that theme their them then there these they
thing things this those through time title today together tools track true trust turn twitter type under unique until
update updated upload used user username users using value version very video view visit want website week welcome well
were what when where which while will with within without word work working works world would write year years your
youtube facebook instagram linkedin github google
accueil ainsi ajouter alors apres article articles aucun aussi autre autres avant avec avez avoir besoin bienvenue
bonjour cela celle celui ces cette ceux chaque chez choisir comme comment compte connexion connecter contactez contre
conditions confidentialite dans depuis derniere dernier dernieres derniers deux dont donnees droits elle elles encore
ensemble entre entreprise envoyer equipe etre etait faire fait fichier gestion gratuit ici inscription jour jours leur
leurs ligne lire liste mais mentions meme merci mieux mise monde motdepasse nom notre nous nouveau nouveaux nouvelle
nouvelles offre page par parce partenaires partir pas passe peut plus politique pour pourquoi prenom produit produits
propos propose quand quel quelle quelques recherche rechercher reserves retour sans savoir selon sera service si site
sommes sont sous suivant suivre sur tous tout toute toutes tres trouver une utilisateur utilisateurs utiliser vers
voici voir vos votre vous
""".split())


def _read(page: str) -> tuple[str, str]:
    """Le texte affiché par une page, et ce qu'elle met en avant (titres, auteur, description).

    Une balise à la fois, sans jamais revenir en arrière : une page piégée ne fige pas l'outil."""
    shown, strong = [], []
    at = title_end = 0
    never_closed: set[str] = set()

    def keep(start: int, end: int) -> None:
        shown.append(page[start:end])
        strong.append(page[start:min(end, title_end)])          # vide hors d'un titre

    while m := _OPENING.search(page, at):
        tag = (m.group(1) or m.group(2)).lower()
        keep(at, m.start())
        at = m.end()
        if tag == "meta":
            if _META.search(m.group(3)) and (content := _CONTENT.search(m.group(3))):
                strong.append(content.group(2))
        elif tag not in never_closed and not (tag in _TITLES and at < title_end):
            end = _CLOSING[tag].search(page, at)
            if end and tag in _TITLES:
                title_end = end.start()
            elif end:
                at = end.end()
            elif tag in ("!--", "script", "style"):             # jamais fermé : le navigateur cache tout le reste
                at = len(page)
            else:
                never_closed.add(tag)
    keep(at, len(page))
    return tuple(html.unescape(_TAG.sub(" ", " ".join(parts))) for parts in (shown, strong))


def count_words(page: str) -> Counter:
    """Poids de chaque mot d'une page, en minuscules et sans accent : les titres comptent davantage."""
    from chocoscan.osint import _ascii

    weights: Counter = Counter()

    def add(text: str, weight: int) -> None:
        for m in _WORD.finditer(text):
            word = _ascii(m.group(0))
            if len(word) >= 4 and word not in COMMON:
                weights[word] += weight * (2 if m.group(0)[0].isupper() else 1)      # un nom propre, souvent

    shown, strong = _read(page[:MAX_TEXT])
    add(strong, 4)
    add(shown, 1)
    return weights


def links(page: str, base: str) -> list[str]:
    """Pages du même site liées par une page, sans les fichiers ni les liens qui déconnectent ou suppriment."""
    host, out = urlsplit(base).netloc, {}
    for m in _HREF.finditer(page[:MAX_TEXT]):
        try:
            url = urldefrag(urljoin(base, html.unescape(m.group(1))))[0]
            parts = urlsplit(url)
        except ValueError:
            continue
        if parts.scheme in ("http", "https") and parts.netloc == host and not _FILES.search(parts.path) \
                and not _LEAVE.search(url):
            out[url] = None
    return list(out)


def read_words(ws) -> list[str]:
    path = ws.dir / FILE
    return path.read_text(encoding="utf-8").split() if path.exists() else []


def cmd_site_words(args) -> None:
    from chocoscan.webapps import _fetcher, targets
    from chocoscan.webtools import in_scope, load_workspace, opener, say

    ws, state = load_workspace(args.dir)
    fetch = _fetcher(opener(args.header, insecure=args.insecure, state=state, delay=args.delay))
    sites = targets(state, MAX_SITES)
    if not sites:
        raise SystemExit("Aucun site web dans la cible : lance d'abord un scan nmap, ou ajoute une URL.")
    total: Counter = Counter()
    for site in sites:
        todo, seen, before = [site.rstrip("/") + "/"], set(), len(total)
        while todo and len(seen) < args.pages:
            url = todo.pop(0)
            if url in seen or (state.scope and not in_scope(url, state)):
                continue
            seen.add(url)
            try:
                _, headers, body = fetch(url)
            except ConnectionError as e:
                say(f"✗ {url} : {e}")
                continue
            kind = next((v for k, v in headers.items() if k.lower() == "content-type"), "text/html")
            if "html" not in kind.lower():
                continue
            page = body.decode("utf-8", errors="replace")
            total.update(count_words(page))
            todo += [u for u in links(page, url)[:500] if u not in seen and u not in todo]
        say(f"{site} : {len(seen)} page(s) lue(s), {len(total) - before} mot(s) nouveau(x)")
    best = [w for w, _ in total.most_common(MAX_WORDS)]
    if not best:
        say("Aucun mot propre à ce site : la page est peut-être vide, ou construite en JavaScript.")
        return
    Path(ws.dir / FILE).write_text("\n".join(best) + "\n", encoding="utf-8")
    say(f"[+] {len(best)} mot(s) gardé(s) : " + ", ".join(best[:20]) + ("…" if len(best) > 20 else ""))
    say("Ils t'attendent dans OSINT, « Mots-clés → mots de passe ».")


def add_parsers(sub) -> None:
    p = sub.add_parser("site-words", help="Relève les mots propres aux sites de la cible (projet, produit, équipe)")
    p.add_argument("--dir", required=True, help="dossier du workspace")
    p.add_argument("--pages", type=int, default=MAX_PAGES, help="pages lues par site")
    p.add_argument("-H", "--header", default="")
    p.add_argument("--delay", type=float, default=0.2)
    p.add_argument("-k", "--insecure", action="store_true")
    p.set_defaults(func=cmd_site_words)
