<div align="center">

<img src="chocoscan/static/logo.png" width="96" alt="ChocoScan">

# ChocoScan v2

**Boîte à outils de pentest légère : une interface web, un bouton par outil, chaque phase d'un pentest.**

*Par [Mathys-CASTELLA](https://github.com/Mathys-CASTELLA) — pour les CTF (HackTheBox, Root-Me…) et les labs autorisés.*

![Aperçu](docs/screenshot.png)

</div>

## Pourquoi une v2 ?

La v1 faisait 27 000 lignes, 43 modules et 64 options CLI, et la plupart des modules
*affichaient* des commandes à copier-coller. La v2 fait l'inverse : environ 1 500 lignes,
4 dépendances, et **les outils se lancent vraiment depuis l'interface**, avec leur sortie
en direct.

## Installation

```bash
git clone https://github.com/Mathys-CASTELLA/ChocoScan && cd ChocoScan
pipx install .            # ou : pip install .
chocoscan                 # ouvre l'interface dans le navigateur
```

`chocoscan tools` liste les outils et indique lesquels sont installés sur ta machine
(nmap, ffuf, gobuster, nxc, searchsploit… tous présents par défaut sur Kali).

## Utilisation

1. **+ Nouvelle cible** : nom, IP, domaine éventuel (`box.htb`).
2. Onglet **Recon** puis **Nmap rapide**. Les ports trouvés remplissent le workspace, et les
   URL HTTP deviennent les valeurs proposées pour ffuf, gobuster, whatweb…
3. **Recherche d'exploits** : « Searchsploit sur tous les services » lance une recherche par
   version détectée. Les résultats s'affichent avec la commande `searchsploit -m`.
4. **Accès initial** : générateur de reverse shells (IP tun0 détectée automatiquement) et
   listener netcat. Tu peux taper dans le shell reçu depuis la console du job.
5. **Post-exploitation** : sers linpeas/winpeas en HTTP, puis analyse leur sortie avec
   ChocoPrivesc.
6. **Workspace & rapport** : services, URLs, résultats, notes, et export Markdown.

| Phase | Outils |
|---|---|
| Recon | nmap (rapide, complet, UDP), whatweb, ffuf (dirs, vhosts), gobuster, feroxbuster, nikto |
| Énumération | smbclient, nxc (partages, utilisateurs), enum4linux-ng, ldapsearch, showmount, snmpwalk |
| Exploits | searchsploit (auto sur tous les services), nmap `--script vuln` |
| Accès | reverse shells, listener nc, hydra SSH |
| Post-exploitation | serveur HTTP pour PEAS, ChocoPrivesc |

## Ajouter un outil

Tout est dans [`chocoscan/tools.yaml`](chocoscan/tools.yaml). Pas de code à écrire :

```yaml
- id: wpscan
  name: WPScan
  phase: recon
  needs: wpscan
  cmd: wpscan --url {url} -e vp,u
  help: Énumère plugins vulnérables et utilisateurs WordPress.
```

Chaque `{variable}` devient un champ dans l'interface (pré-rempli depuis le workspace).
La commande est découpée *avant* d'être remplie, donc une valeur reste toujours un seul
argument : pas de shell, pas d'injection.

## Sécurité

Le serveur lance des commandes sur ta machine, donc :

- il écoute sur `127.0.0.1` uniquement, et exige un **jeton aléatoire** donné dans l'URL
  affichée au lancement (un autre site ouvert dans ton navigateur ne peut pas l'utiliser) ;
- chaque workspace a un **scope** (IP, CIDR, domaine) et tout outil visant une cible hors
  scope est refusé ;
- aucune commande ne passe par un shell, et la sortie des outils n'est jamais interprétée
  comme du HTML.

À n'utiliser que sur des machines que tu as le droit de tester.

## Architecture

```
chocoscan/
├── cli.py          chocoscan gui | tools
├── server.py       API FastAPI + WebSocket + page unique
├── tools.yaml      le registre des outils
├── registry.py     chargement du YAML, construction des commandes
├── jobs.py         lancement, sortie en direct, stdin, arrêt
├── workspace.py    ~/.chocoscan/workspaces/<cible>/ (state.json + jobs/), scope
├── parsers/        nmap, ffuf, searchsploit -> alimentent le workspace
├── revshells.py    reverse shells + détection de l'IP tun0
├── report.py       export Markdown
└── static/         index.html, app.js, style.css (JS natif, sans build)
```

## Tests

```bash
pip install -e '.[dev]' && pytest
```

La v1 reste disponible sur la branche `main` (historique Git).
