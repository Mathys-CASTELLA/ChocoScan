"""Export Markdown du workspace (prêt pour Obsidian / un write-up)."""

from __future__ import annotations

import os
import time
from dataclasses import replace
from pathlib import Path
from urllib.parse import urlsplit

from chocoscan import logins, proofs
from chocoscan.registry import MODE_LABEL
from chocoscan.workspace import FUZZ_SOURCES, State


def _cell(value) -> str:
    """Texte dans un tableau Markdown : une barre ou un saut de ligne casserait la colonne."""
    return " ".join(str(value).splitlines()).replace("|", "\\|")


def _code_cell(value) -> str:
    """Pareil en `code` : un accent grave dans la valeur demande un délimiteur plus long."""
    text = _cell(value)
    return f"`` {text} ``" if "`" in text else f"`{text}`"


def to_markdown(state: State, jobs: list[dict]) -> str:
    lines = [f"# {state.name}", "",
             f"- **Cible** : `{state.target}`"]
    if state.domain:
        lines.append(f"- **Domaine** : `{state.domain}`")
    lines += [f"- **Scope** : {', '.join(f'`{s}`' for s in state.scope)}",
              f"- **Exporté le** : {time.strftime('%Y-%m-%d %H:%M')}", ""]

    lines += ["## Services", "", "| Hôte | Port | Service | Version |", "|---|---|---|---|"]
    for s in state.services:
        lines.append(f"| {s.host} | {s.port}/{s.protocol} | {_cell(s.name)} | {_cell(f'{s.product} {s.version}')} |")
    if state.urls:
        lines += ["", "## URLs", ""] + [f"- {u}" for u in state.urls]

    if state.findings:
        lines += ["", "## Résultats", ""]
        by_source: dict[str, list] = {}
        for f in state.findings:
            by_source.setdefault(f.source, []).append(f)
        for source, items in by_source.items():
            lines += [f"### {source}", ""]
            for f in items:
                if f.confidence == "écarté":
                    continue
                prefix = f"[{f.confidence}] " if f.confidence else ""
                lines.append(f"- {prefix}**{f.title}**" + (f" — {f.detail}" if f.detail else "")
                             + (f" ({f.url})" if f.url else ""))
            lines.append("")

    if state.creds:
        lines += ["## Identifiants", "", "| Utilisateur | Secret | Type | Service | Trouvé où | Valide |",
                  "|---|---|---|---|---|---|"]
        for c in state.creds:
            valid = {True: "oui", False: "non", None: "?"}[c.valid]
            lines.append(f"| {_cell(c.user)} | {_code_cell(c.secret)} | {_cell(c.kind)} | {_cell(c.service)} "
                         f"| {_cell(c.source)} | {valid} |")
        lines.append("")

    if state.notes.strip():
        lines += ["## Notes", "", state.notes.strip(), ""]

    lines += ["## Commandes lancées", ""]
    for j in reversed(jobs):
        when = time.strftime("%H:%M", time.localtime(j.get("started") or 0))
        lines.append(f"- `{when}` [{j.get('status')}] `{j.get('command')}`")
    return "\n".join(lines) + "\n"


# ── Writeup / rapport à partir du journal de bord ─────────────────────────────

KIND_LABEL = {"start": "Début", "job": "Commande", "port": "Ports", "cred": "Identifiant",
              "cracked": "Mot de passe cassé", "user": "Utilisateur", "vuln": "Vulnérabilité",
              "pin": "Extrait", "note": "Note", "foothold": "Accès obtenu", "privesc": "Élévation",
              "flag": "Flag"}
WRITEUP_PHASES = {"recon": "Reconnaissance", "enum": "Énumération",
                  "ad": "Active Directory", "exploits": "Recherche d'exploits",
                  "access": "Accès initial", "pivot": "Pivot / Mouvement latéral",
                  "post": "Élévation de privilèges", "wifi": "Wi-Fi", "cloud": "Cloud", "osint": "OSINT"}


def _duration(seconds: float) -> str:
    m = int(seconds // 60)
    return f"{m // 60} h {m % 60:02d}" if m >= 60 else f"{m} min"


def _clean_command(cmd: str, job_id: str, tool: str, jobs_dir) -> str:
    """Commande lisible dans un writeup : chemins internes raccourcis, jetons de session masqués."""
    seps = ("/", os.sep) if os.sep != "/" else ("/",)
    if jobs_dir is not None:
        jdir = str(jobs_dir)
        for sep in seps:
            cmd = cmd.replace(f"{jdir}{sep}{job_id}", tool or "out").replace(f"{jdir}{sep}", "")
        cmd = cmd.replace(str(jobs_dir.parent), ".")
    home = str(Path.home())
    if home not in ("/", ""):
        for sep in seps:
            cmd = cmd.replace(home + sep, "~/")
    return proofs.redact_command(cmd)


def _fence(text: str, lang: str = "") -> list[str]:
    fence = "~~~~" if "```" in text else "```"
    return [f"{fence}{lang}", text.rstrip("\n"), fence]


def _mask(flag: str) -> str:
    flag = flag.strip()
    return flag[:4] + "…" + ("*" * 6) if len(flag) > 6 else "******"


def writeup(state: State, jobs: list[dict], phases: dict[str, str] | None = None, style: str = "htb",
            show_flags: bool = False, jobs_dir=None) -> str:
    entries = sorted(state.journal, key=lambda e: e.ts)
    job_tool = {j["id"]: j.get("tool", "") for j in jobs}
    times = [e.ts for e in entries] or [time.time()]
    fmt_day = lambda ts: time.strftime("%Y-%m-%d", time.localtime(ts))
    fmt_t = lambda ts: time.strftime("%H:%M", time.localtime(ts))
    multi_day = fmt_day(times[0]) != fmt_day(times[-1])
    when = (lambda ts: time.strftime("%d/%m %H:%M", time.localtime(ts))) if multi_day else fmt_t
    flags = [e for e in entries if e.kind == "flag"]
    footholds = [e for e in entries if e.kind == "foothold"]
    privescs = [e for e in entries if e.kind == "privesc"]
    confirmed = [f for f in state.findings if f.source == "cve" and f.confidence in ("confirmé", "probable")]
    valid_creds = [c for c in state.creds if c.valid or (c.kind == "mot de passe" and c.source.startswith("cassé"))]
    from chocoscan.workspace import SUSPICIOUS_DESC
    sus_users = [u for u in state.users if u.desc and SUSPICIOUS_DESC.search(u.desc)]

    def proof_lines(f, skip=frozenset()) -> list[str]:
        clean = lambda ref: (lambda cmd: _clean_command(cmd, ref.partition(":")[2], job_tool.get(ref.partition(":")[2], ""), jobs_dir))
        return [line for p in f.proofs if p.get("ref") not in skip
                for line in proofs.render(p, clean(p.get("ref", "")))]

    in_journal = {e.ref for e in entries if e.ref}
    # Résultats prouvés à la main ou par un outil, et pas déjà racontés dans le journal
    proven = [f for f in state.findings if f.proofs and f.confidence != "écarté"]
    proven_refs = {p.get("ref") for f in proven for p in f.proofs}

    def render_entry(e) -> list[str]:
        out = []
        if e.ref:                              # requête du Repeater : jamais la session dans un rapport
            told = style == "pentest" and e.ref in proven_refs       # preuve déjà dans les constats
            e = replace(e, detail="" if told else proofs.redact(e.detail))
        if e.kind == "job":
            if e.status in ("failed", "cancelled"):
                return []
            cmd = _clean_command(e.command, e.job, job_tool.get(e.job, ""), jobs_dir)
            out += [f"**{when(e.ts)} · {e.text}**" + (f" : {e.detail}" if e.detail else ""), ""]
            out += _fence(cmd, "bash") + [""]
        elif e.kind in ("pin",):
            out += [f"**{when(e.ts)} · {e.text}**", ""]
            if e.detail:
                out += _fence(e.detail, "text") + [""]
        elif e.kind == "flag":
            return []
        elif e.kind == "start":
            return []
        else:
            label = KIND_LABEL.get(e.kind, e.kind)
            out += [f"**{when(e.ts)} · {label}** : {e.text}", ""]
            if e.detail and e.kind != "port":          # les ports sont déjà dans le tableau
                out += _fence(e.detail, "bash" if e.kind in ("foothold", "privesc") else "text") + [""]
            elif e.kind == "foothold" and e.command:   # shell noté tout seul : la commande qui l'a ouvert
                out += _fence(_clean_command(e.command, e.job, job_tool.get(e.job, ""), jobs_dir), "bash") + [""]
        return out

    def phase_sections(level: str) -> list[str]:
        out = []
        for pid, title in WRITEUP_PHASES.items():
            body = []
            if pid == "recon" and state.services:
                body += ["| Port | Service | Version |", "|---|---|---|"]
                body += [f"| {s.port}/{s.protocol} | {_cell(s.name)} | {_cell((s.product + ' ' + s.version).strip())} |"
                         for s in state.services] + [""]
                if state.urls:
                    body += ["URLs : " + ", ".join(state.urls), ""]
            phase_entries = [e for e in entries if e.phase == pid]
            # Même commande relancée : seule la dernière exécution réussie apparaît dans le déroulé
            clean = lambda e: _clean_command(e.command, e.job, job_tool.get(e.job, ""), jobs_dir)
            last_run = {}
            for e in phase_entries:
                if e.kind == "job" and e.status not in ("failed", "cancelled"):
                    last_run[clean(e)] = e.id
            for e in phase_entries:
                if e.kind == "job" and last_run.get(clean(e)) != e.id:
                    continue
                body += render_entry(e)
            if pid == "enum" and state.users:
                body += [f"Utilisateurs trouvés ({len(state.users)}) : "
                         + ", ".join(f"`{u.name}`" for u in state.users[:60])
                         + (" …" if len(state.users) > 60 else ""), ""]
            if pid == "exploits" and confirmed:
                body += [f"- **{f.cve}** ({f.confidence}) sur {f.host}:{f.port} : {f.title}" for f in confirmed] + [""]
            if pid == "exploits" and style != "pentest":        # rapport de pentest : déjà dans les constats
                for f in proven:
                    if shown := proof_lines(f, skip=in_journal):
                        body += [f"**Preuve : {f.title}**" + (f" sur `{f.url}`" if f.url and not f.cve else ""), "", *shown]
            if pid == "access" and valid_creds:
                body += ["| Utilisateur | Secret | Type | Service | Source |", "|---|---|---|---|---|"]
                body += [f"| {_cell(c.user)} | {_code_cell(c.secret)} | {_cell(c.kind)} | {_cell(c.service)} "
                         f"| {_cell(c.source)} |" for c in valid_creds] + [""]
            if body:
                out += [f"{level} {title}", ""] + body
        loose = [e for e in entries if not e.phase and e.kind in ("note", "pin", "vuln", "cred", "cracked", "user", "foothold", "privesc")]
        if loose:
            out += [f"{level} Autres notes", ""]
            for e in loose:
                out += render_entry(e)
        return out

    def flag_lines() -> list[str]:
        if not flags:
            return ["_Aucun flag noté._", ""]
        lines = [f"- **{e.text}** ({when(e.ts)}) : `{e.detail if show_flags else _mask(e.detail)}`" for e in flags]
        if not show_flags:
            lines += ["", "_Flags masqués (ne publie pas les flags d'une box active)._"]
        return lines + [""]

    def timeline() -> list[str]:
        rows = ["| Heure | Type | Entrée |", "|---|---|---|"]
        for e in entries:
            text = e.text.replace("|", "\\|")
            if e.kind == "flag" and not show_flags:
                text += " (masqué)"
            elif e.kind == "job" and e.detail:
                text += f" : {e.detail}".replace("|", "\\|")
            rows.append(f"| {when(e.ts)} | {KIND_LABEL.get(e.kind, e.kind)} | {text} |")
        return rows + [""]

    span = f"{fmt_day(times[0])}, {fmt_t(times[0])} → {fmt_t(times[-1])} ({_duration(times[-1] - times[0])})"
    mode = {"ctf": "CTF", "reel": "réel (discret)", "bounty": "bug bounty"}.get(state.mode, state.mode)

    if style == "htb":
        lines = [f"# {state.name} : writeup", "",
                 f"> Cible `{state.target}`" + (f" · domaine `{state.domain}`" if state.domain else "")
                 + f" · {span}", "", "## Résumé", ""]
        lines += ["- **Accès initial** : " + ("; ".join(e.text for e in footholds) or "_à compléter_"),
                  "- **Élévation de privilèges** : " + ("; ".join(e.text for e in privescs) or "_à compléter_"),
                  "- **Flags** : " + (", ".join(e.text for e in flags) or "aucun"), ""]
        if state.notes.strip():
            lines += ["## Notes", "", state.notes.strip(), ""]
        lines += phase_sections("##")
        lines += ["## Flags", ""] + flag_lines()
        if state.lesson.strip():
            lines += ["## À retenir", "", state.lesson.strip(), ""]
        lines += ["## Chronologie", ""] + timeline()
        return "\n".join(lines) + "\n"

    # Trame de rapport de test d'intrusion
    issues = []   # (titre, détail, lignes de preuve, recommandation, gravité)
    text_proof = lambda t: _fence(t, "text") + [""] if t else []
    grade = lambda f: (f"CVSS {f.score:g}" if f.score is not None else SEVERITY_FR.get(f.severity, "à évaluer"))
    for f in confirmed:
        detail = f"{f.description or f.title} (confiance : {f.confidence})"
        if f.cvss_vector or f.cwes:
            detail += "\n\n" + " · ".join(x for x in (f.cvss_vector and f"`{f.cvss_vector}`", ", ".join(f.cwes)) if x)
        fix = "Appliquer le correctif de l'éditeur ou mettre à jour le service."
        patches = [r["url"] for r in f.refs if "Patch" in r.get("tags", []) or "Vendor Advisory" in r.get("tags", [])][:3]
        if patches:
            fix += " Références : " + ", ".join(patches)
        issues.append((f"{f.cve} sur {f.target or f'{f.host}:{f.port}'}", detail, text_proof(f.detail) + proof_lines(f), fix, grade(f)))
    done = {id(f) for f in confirmed}
    for f in proven:
        if id(f) not in done:
            where = f.url or f.target or f.host
            issues.append((f.title + (f" sur {where}" if where else ""), f.detail, proof_lines(f), "_À compléter._", grade(f)))
    told = {f"nuclei [{f.severity}] {f.title} sur {f.url}" for f in proven}
    for e in entries:
        if e.kind == "vuln" and not e.text.startswith("CVE-") and e.text not in told and not (e.ref and e.ref in proven_refs):
            issues.append((e.text, "", text_proof(proofs.redact(e.detail) if e.ref else e.detail), "_À compléter._", "à évaluer"))
    cracked = [c for c in state.creds if c.source.startswith("cassé")]
    if cracked:
        issues.append(("Mots de passe faibles (cassés hors ligne)",
                       ", ".join(sorted({c.user for c in cracked})), [],
                       "Imposer une politique de mots de passe longs et non triviaux ; surveiller les comptes exposés au roasting.", "à évaluer"))
    if sus_users:
        issues.append(("Mot de passe dans la description d'un compte",
                       ", ".join(u.name for u in sus_users), text_proof("\n".join(f"{u.name} : {u.desc}" for u in sus_users)),
                       "Retirer les secrets des attributs de l'annuaire et changer les mots de passe concernés.", "à évaluer"))
    reused = [c for c in state.creds if c.valid and c.kind == "mot de passe"]
    if reused:
        issues.append(("Identifiants valides obtenus", ", ".join(sorted({c.user + (f' ({c.service})' if c.service else '') for c in reused})),
                       [], "Changer les mots de passe concernés et vérifier leur réutilisation.", "à évaluer"))

    lines = [f"# Rapport de test d'intrusion : {state.name}", "",
             "## 1. Informations générales", "",
             f"- **Cible** : `{state.target}`" + (f" (domaine `{state.domain}`)" if state.domain else ""),
             "- **Périmètre** : " + ", ".join(f"`{s}`" for s in state.scope),
             f"- **Période** : {span}", f"- **Mode** : {mode}",
             "- **Outils** : " + (", ".join(sorted({e.text for e in entries if e.kind == 'job'})) or "-"), "",
             "## 2. Synthèse", "",
             f"{len(state.services)} service(s) exposé(s), {len(issues)} constat(s), "
             f"{len(valid_creds)} identifiant(s) exploitable(s)."
             + (" Un accès à la machine a été obtenu." if footholds else "")
             + (" Les privilèges ont été élevés." if privescs else ""), "",
             "_Synthèse à compléter pour le client._", "",
             "## 3. Constats", ""]
    if issues:
        lines += ["| # | Constat | Gravité |", "|---|---|---|"]
        lines += [f"| V{i} | {_cell(t)} | {g} |" for i, (t, *_rest, g) in enumerate(issues, 1)] + [""]
        for i, (title, detail, proof, reco, _grade) in enumerate(issues, 1):
            lines += [f"### V{i}. {title}", ""]
            if detail:
                lines += [f"**Description** : {detail}", ""]
            if proof:
                lines += ["**Preuve** :", ""] + proof
            lines += [f"**Recommandation** : {reco}", ""]
    else:
        lines += ["_Aucun constat enregistré._", ""]
    lines += ["## 4. Déroulé technique", ""] + phase_sections("###")
    if flags:
        lines += ["### Preuves d'accès", ""] + flag_lines()
    lines += ["## Annexe A. Commandes lancées", "", "| Heure | Statut | Commande |", "|---|---|---|"]
    for j in sorted(jobs, key=lambda j: j.get("started") or 0):
        cmd = _clean_command(j.get("command", ""), j["id"], j.get("tool", ""), jobs_dir).replace("|", "\\|")
        lines.append(f"| {when(j.get('started') or 0)} | {j.get('status')} | `{cmd}` |")
    lines += ["", "## Annexe B. Chronologie", ""] + timeline()
    return "\n".join(lines) + "\n"


# ── Rapport du pilote automatique ─────────────────────────────────────────────

AUTO_STATUS = {"done": "terminé", "cancelled": "arrêté avant la fin", "failed": "interrompu par une erreur",
               "running": "en cours"}
WEB_STATUS = {200, 204, 301, 302, 307, 308, 401, 403}


def _mask_secret(secret: str) -> str:
    return (secret[:2] + "…" + "*" * 4) if len(secret) > 4 else "****"


def autopilot_report(state: State, run, jobs: list[dict], dash: dict, hosts: dict | None,
                     jobs_dir=None) -> str:
    """Petit rapport Markdown : ce que le pilote a lancé, ce qu'il a trouvé, et la suite."""
    started = time.strftime("%Y-%m-%d %H:%M", time.localtime(run.started))
    c = dash["counts"]
    cves = [f for f in state.findings if f.source == "cve" and f.confidence in ("confirmé", "probable")]
    cves.sort(key=lambda f: (f.confidence != "confirmé", not f.kev, -(f.score or 0)))
    hidden = len([f for f in state.findings if f.source == "cve" and f.confidence == "à vérifier"])
    L = [f"# Pilote automatique : {state.name}", "",
         f"- **Cible** : `{state.target}`" + (f" · domaine `{state.domain}`" if state.domain else ""),
         f"- **Lancé le** : {started} · durée {_duration((run.ended or time.time()) - run.started)}",
         f"- **Statut** : {AUTO_STATUS.get(run.status, run.status)} · mode {MODE_LABEL.get(state.mode, state.mode)}",
         "", "## En bref", "",
         f"- **{c['ports']}** port(s) ouvert(s), **{c['urls']}** URL(s) web",
         f"- **{len(cves)}** CVE fiable(s)" + (f", dont **{c['confirmed']}** confirmée(s)" if c["confirmed"] else "")
         + (f" ({hidden} autre(s) à vérifier)" if hidden else ""),
         f"- **{c['creds']}** identifiant(s), **{c['users']}** utilisateur(s) du domaine",
         f"- **{len(state.hostnames)}** nom(s) d'hôte trouvé(s)", ""]

    L += ["## Services", "", "| Port | Service | Version | CVE |", "|---|---|---|---|"]
    for s in state.services:
        n = len([f for f in cves if f.host == s.host and f.port == s.port])
        L.append(f"| {s.port}/{s.protocol} | {_cell(s.name)} | {_cell(f'{s.product} {s.version}')}".rstrip() + f" | {n or ''} |")
    if not state.services:
        L.append("| | aucun service trouvé | | |")
    L.append("")

    if state.hostnames:
        L += ["## Noms d'hôte", ""]
        L += [f"- `{h.name}` → {h.ip} ({h.source})" for h in state.hostnames]
        if hosts and hosts.get("missing"):
            L += ["", f"À ajouter dans `{hosts['path']}` :", ""] + _fence(hosts["command"], "bash")
        L.append("")

    web = [f for f in state.findings if f.source in FUZZ_SOURCES and (f.status in WEB_STATUS or f.title.startswith("vhost"))]
    if state.urls or web:
        L += ["## Web", ""] + [f"- {u}" for u in state.urls]
        if state.webapps:
            L += ["", "Applis reconnues (CVE cherchées sur le NVD) :", ""]
            L += [f"- {a.name} {a.version} sur {a.url} ({a.source})" for a in state.webapps]
        if web:
            L += ["", "Résultats du fuzzing intéressants :", ""] + [f"- {f.title}" for f in web[:15]]
            if len(web) > 15:
                L.append(f"- … et {len(web) - 15} autre(s)")
        L.append("")

    if cves:
        L += ["## CVE", ""]
        for f in cves[:15]:
            extra = " · 🔥 exploitée (CISA KEV)" if f.kev else ""
            link = f" · exploit : {f.exploit}" if f.exploit else ""
            score = f" · CVSS {f.score:.1f}" if f.score is not None else ""
            where = f.target or f"port {f.port}"
            cwe = f" · {', '.join(f.cwes)}" if f.cwes else ""
            L.append(f"- **{f.cve}** [{f.confidence}] {where}{score}{cwe}{extra} : {f.title}{link}")
        L.append("")

    kev_recent = [f for f in state.findings if f.source == "cve" and f.kev_recent and f.confidence == "à vérifier"]
    if kev_recent:
        L += ["## CVE exploitées récemment (CISA KEV) à vérifier", "",
              "_Techno détectée, mais la version visible ne dit pas si le correctif est appliqué : vérifie le build._", ""]
        for f in sorted(kev_recent, key=lambda f: f.kev_recent, reverse=True)[:10]:
            score = f" · CVSS {f.score:.1f}" if f.score is not None else ""
            L.append(f"- **{f.cve}** {f.target or f'port {f.port}'}{score} · KEV du {f.kev_recent} : {f.title}")
        L.append("")

    if state.creds or state.users:
        L += ["## Identifiants et utilisateurs", ""]
        for cr in state.creds:
            valid = {True: "valide", False: "invalide", None: "pas testé"}[cr.valid]
            L.append(f"- `{cr.user or '?'}` : {cr.kind} `{_mask_secret(cr.secret)}` ({valid}"
                     + (f", {cr.service}" if cr.service else "")
                     + (f", marche sur : {', '.join(ok)}" if (ok := logins.works_on(cr)) else "") + ")")
        if state.users:
            names = ", ".join(u.name for u in state.users[:20])
            L.append(f"- {len(state.users)} utilisateur(s) : {names}" + ("…" if len(state.users) > 20 else ""))
        L += ["", "_Secrets masqués : ils sont en clair dans l'onglet Identifiants._", ""]

    L += ["## À faire ensuite", ""]
    L += [f"- **{a['label']}** : {a['why']}" for a in dash["actions"]] or ["- Rien d'évident : relis les résultats."]
    L.append("")

    L += ["## Ce que le pilote a fait", ""] + [f"- {line}" for line in run.log] + [""]
    mine = [j for j in jobs if j.get("id") in set(run.jobs)]
    if mine:
        L += ["## Commandes lancées", ""]
        for j in sorted(mine, key=lambda j: j.get("started") or 0):
            cmd = _clean_command(j.get("command", ""), j["id"], j.get("tool", ""), jobs_dir)
            L.append(f"- [{j.get('status')}] `{cmd}`")
        L.append("")
    return "\n".join(L)


# ── Rapport bug bounty d'un résultat ──────────────────────────────────────────

SEVERITY_FR = {"critical": "Critique", "high": "Haute", "medium": "Moyenne", "low": "Basse", "info": "Information"}
IMPACT_HINTS = [
    (("prise de contrôle", "cname orphelin", "cname vers"), "Prise de contrôle d'un sous-domaine : en réclamant la "
     "ressource abandonnée chez le fournisseur, un attaquant sert le contenu de son choix sous le domaine de "
     "l'entreprise (phishing crédible, vol de cookies posés sur le domaine parent, contournement de CSP/CORS)."),
    (("route d'api",), "Route d'API trouvée dans le JavaScript et absente de l'interface : à tester sans "
     "authentification ou avec un autre compte (contrôle d'accès manquant, IDOR, fonctions d'administration)."),
    (("source map",), "Le code source d'origine du front (commentaires, routes internes, logique métier, parfois des "
     "secrets) est récupérable : il facilite la recherche d'autres vulnérabilités."),
    (("possible dans",), "Secret présent dans un fichier JavaScript public : selon ses droits, accès à un service tiers "
     "(cloud, paiement, messagerie) au nom de l'entreprise. Vérifier sa validité sans l'utiliser au-delà du nécessaire."),
    (("redirection ouverte", "redirect"), "Un attaquant peut envoyer un lien légitime du site qui redirige la victime vers "
     "un site malveillant (phishing, vol de jeton OAuth si le paramètre est utilisé dans un flux de connexion)."),
    (("ssrf",), "Le serveur peut être forcé à faire des requêtes vers des adresses internes (métadonnées cloud, "
     "services d'administration) inaccessibles depuis Internet."),
    (("lfi", "traversal"), "Lecture de fichiers du serveur (configuration, secrets, code source), parfois exécution de code."),
    (("idor",), "Accès ou modification des données d'autres utilisateurs en changeant un identifiant."),
    (("xss",), "Exécution de JavaScript dans le navigateur d'une victime : vol de session, actions en son nom."),
    (("injection de commande", "rce"), "Exécution de commandes sur le serveur : compromission complète."),
    (("secret", "token", "api key", "exposure", "exposed", "fichier sensible"), "Fuite d'informations sensibles "
     "(secrets, configuration, sauvegardes) réutilisables pour aller plus loin."),
    (("takeover",), "Prise de contrôle d'un sous-domaine : contenu arbitraire servi sous le domaine de l'entreprise."),
    (("cors",), "Un site tiers peut lire des réponses authentifiées de l'API au nom de la victime."),
]


def _impact_hint(text: str) -> str:
    low = text.lower()
    for keys, hint in IMPACT_HINTS:
        if any(k in low for k in keys):
            return hint
    return "À décrire : ce qu'un attaquant obtient concrètement (données, comptes, actions), et pour qui."


def _path(url: str) -> str:
    if "://" not in url:
        return "/"
    p = urlsplit(url)
    return (p.path or "/") + (f"?{p.query}" if p.query else "")


def _origin_of(url: str) -> str:
    u = urlsplit(url)
    return f"{u.scheme}://{u.netloc}"


def bounty_report(state: State, f, origin: dict | None = None) -> str:
    """Brouillon de rapport au format attendu par HackerOne, YesWeHack ou Intigriti.

    Les preuves liées au résultat remplissent les étapes et la section Preuve ; sans preuve liée,
    `origin` (le job qui a trouvé le résultat, vu comme une preuve) en tient lieu.
    """
    asset = f.url or f.host or state.target
    sev = (f"{SEVERITY_FR[f.severity]} d'après {f.source}, à recalculer avec CVSS 3.1 "
           "(https://www.first.org/cvss/calculator/3.1)" if f.severity in SEVERITY_FR
           else "À évaluer avec CVSS 3.1 (https://www.first.org/cvss/calculator/3.1)")
    title = f.title
    for prefix in ("[critical] ", "[high] ", "[medium] ", "[low] ", "[info] "):
        title = title.replace(prefix, "")
    shown = f.proofs or ([origin] if origin else [])
    if shown:
        steps = []
        for n, p in enumerate(shown, 1):
            nth = f" {n}" if len(shown) > 1 else ""
            what = "Envoyer la requête" if p.get("request") else "Lancer la commande" if p.get("command") else "Reprendre l'extrait"
            steps += [f"{n}. {what} de la preuve{nth} ci-dessous" + (f" vers `{_origin_of(p['url'])}`" if p.get("url") else "") + "."]
        steps += [f"{len(shown) + 1}. Constater que … (à compléter : ce que la réponse montre, et pourquoi c'est un problème)", ""]
        proof = (["_Cookies et jetons de session masqués par ChocoScan._", ""]
                 if any(proofs.masked(p) for p in shown) else [])
        for n, p in enumerate(shown, 1):
            proof += ([f"### Preuve {n}", ""] if len(shown) > 1 else []) + proofs.render(p, lambda c: _clean_command(c, "", "", None))
    else:
        steps = [f"1. Ouvrir `{asset}`" + (f" avec l'en-tête `{state.header}`" if state.header else "") + ".",
                 "2. …", "3. Constater que …", "",
                 "Requête HTTP complète (copiée depuis Burp) :", "", "```http", f"GET {_path(asset)} HTTP/1.1",
                 f"Host: {urlsplit(asset).netloc if '://' in asset else asset}",
                 *([state.header] if state.header else []), "```", ""]
        proof = ["Capture d'écran, réponse du serveur ou vidéo courte. Montre l'impact, pas seulement le symptôme.", ""]
    L = [f"# {title} sur {asset}", "",
         "> Brouillon généré par ChocoScan. Reproduis le problème à la main, retire ce qui n'est pas prouvé "
         "et vérifie que l'asset est bien dans le scope du programme avant d'envoyer.", "",
         "## Sévérité estimée", "", sev, "",
         "## Asset", "", f"`{asset}`", "",
         "## Résumé", "",
         "À réécrire en deux ou trois phrases : quoi, où, et ce que ça permet.", "",
         f"- Piste : {title}", f"- Trouvé par : {f.source}" + (f" ({f.detail})" if f.detail else ""), "",
         "## Étapes pour reproduire", "",
         *steps,
         "## Preuve (PoC)", "", *proof,
         "## Impact", "", _impact_hint(f"{f.title} {f.detail}"), "",
         "## Remédiation proposée", "", "…", "",
         "## Références", ""]
    refs = [r for r in (f.url, f.exploit) if r]
    if f.cve:
        refs.append(f"https://nvd.nist.gov/vuln/detail/{f.cve}")
    L += [f"- {r}" for r in refs] or ["- …"]
    return "\n".join(L) + "\n"
