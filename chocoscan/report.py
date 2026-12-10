"""Export Markdown du workspace (prêt pour Obsidian / un write-up)."""

from __future__ import annotations

import time

from chocoscan.workspace import State


def to_markdown(state: State, jobs: list[dict]) -> str:
    lines = [f"# {state.name}", "",
             f"- **Cible** : `{state.target}`"]
    if state.domain:
        lines.append(f"- **Domaine** : `{state.domain}`")
    lines += [f"- **Scope** : {', '.join(f'`{s}`' for s in state.scope)}",
              f"- **Exporté le** : {time.strftime('%Y-%m-%d %H:%M')}", ""]

    lines += ["## Services", "", "| Hôte | Port | Service | Version |", "|---|---|---|---|"]
    for s in state.services:
        lines.append(f"| {s.host} | {s.port}/{s.protocol} | {s.name} | {s.product} {s.version} |")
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
            lines.append(f"| {c.user} | `{c.secret}` | {c.kind} | {c.service} | {c.source} | {valid} |")
        lines.append("")

    if state.notes.strip():
        lines += ["## Notes", "", state.notes.strip(), ""]

    lines += ["## Commandes lancées", ""]
    for j in reversed(jobs):
        when = time.strftime("%H:%M", time.localtime(j.get("started", 0)))
        lines.append(f"- `{when}` [{j.get('status')}] `{j.get('command')}`")
    return "\n".join(lines) + "\n"
