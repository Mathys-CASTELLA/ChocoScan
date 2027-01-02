<div align="center">

<img src="chocoscan/static/logo.webp" width="300" alt="ChocoScan">

# ChocoScan v2

[![Tests](https://github.com/Mathys-CASTELLA/ChocoScan/actions/workflows/tests.yml/badge.svg)](https://github.com/Mathys-CASTELLA/ChocoScan/actions/workflows/tests.yml)

**Ta boîte à outils de pentest dans le navigateur : un bouton par outil, pour chaque phase.**

De l'OSINT à la post-exploitation, en passant par l'Active Directory, le Wi-Fi et le cloud :
les outils se lancent depuis l'interface, leur sortie s'affiche en direct, et ce qu'ils trouvent
remplit la fiche de la cible.

*Par [Mathys-CASTELLA](https://github.com/Mathys-CASTELLA), pour les CTF (HackTheBox, Root-Me…),
les labs, le bug bounty et les missions autorisées.*

![Tableau de bord de ChocoScan](docs/screenshot.png)

</div>

---

## Sommaire

- [En bref](#en-bref)
- [Installation](#installation) · [Wordlists](#les-wordlists) · [Sous Windows](#sous-windows)
- [Prise en main](#prise-en-main)
- [L'interface](#linterface)
- [Les phases, onglet par onglet](#les-phases-onglet-par-onglet)
  - [OSINT](#osint--lorganisation-avant-la-première-requête) · [Recon](#recon) · [Énumération](#énumération) · [Repeater](#repeater-http) · [Active Directory](#active-directory) · [Recherche d'exploits et CVE](#recherche-dexploits-et-cve) · [Tests web guidés et quêtes](#tests-web-guidés-et-mode-quête) · [Accès initial et shells](#accès-initial-et-shells) · [Pivot](#pivot) · [Post-exploitation](#post-exploitation) · [Wi-Fi](#wi-fi--du-scan-à-la-nouvelle-cible) · [Cloud](#cloud--aws-azure-et-microsoft-365)
- [Automatiser : playbooks et pilote automatique](#automatiser--playbooks-et-pilote-automatique)
- [Modes CTF, réel et bug bounty](#modes-ctf-réel-et-bug-bounty)
- [Bug bounty](#bug-bounty--recon-pistes-méthodo-et-rapports)
- [Mode IA](#mode-ia--lia-de-ton-choix)
- [Ce que ChocoScan garde pour toi](#ce-que-chocoscan-garde-pour-toi)
- [Personnaliser ChocoScan](#personnaliser-chocoscan)
- [Où sont tes données](#où-sont-tes-données)
- [Sécurité et garde-fous](#sécurité-et-garde-fous)
- [Architecture](#architecture)
- [Développement](#développement)

---

## En bref

| | |
|---|---|
| 🖱️ **Un clic par outil** | **Plus de 160 outils** prêts à l'emploi sur **10 phases**, avec leurs options en cases à cocher et l'aperçu de la commande exacte avant le lancement. |
| 🔎 **OSINT** | Adresses et format des identifiants, géolocalisation et fournisseurs de l'infrastructure, ports déjà vus par Shodan, SPF/DMARC, secrets GitHub, métadonnées des documents, employés LinkedIn, puis génération de la liste d'utilisateurs. |
| 🏰 **Active Directory** | Un onglet rangé dans l'ordre d'une attaque : sans compte, avec un compte, puis domaine compromis (kerbrute, AS-REP, spraying, BloodHound, Kerberoasting, ADCS, délégations, ACL, secretsdump). |
| 📶 **Wi-Fi** et ☁️ **Cloud** | Du mode moniteur au cassage de la clé ; de la recon Microsoft 365 et des buckets publics à Prowler, Pacu, AzureHound et ROADrecon. |
| 🐳 **Conteneurs** | API Docker, kubelet, API Kubernetes, etcd et registre Docker (API v2) exposés en Énumération ; boutons d'évasion de conteneur dans le shell (CAP_SYS_ADMIN, CAP_SYS_MODULE, shocker, linux-exploit-suggester). |
| ▶️ **Playbooks et pilote automatique** | 12 playbooks enchaînent les outils, et **Tout lancer** enchaîne les playbooks selon les ports trouvés, casse les hashes, tente un accès et une élévation (CTF), puis écrit un rapport. |
| 🎯 **CVE sans faux positifs** | Recherchées en ligne sur le NVD pour la version exacte, triées par exploit public et exploitation connue (CISA KEV), avec un bouton **Vérifier**. |
| 🔑 **Identifiants, hashes, utilisateurs** | Récoltés automatiquement (sortie des outils, fichiers d'un partage, profil Firefox), cassés en un clic avec le bon mode hashcat, réutilisés partout. |
| 🐞 **Bug bounty** | Scope importé depuis la page du programme, débit et en-tête respectés, recon surveillée, pistes, comparateur deux comptes pour les IDOR, brouillons de rapport. |
| 🤖 **Mode IA** | Claude, Gemini, DeepSeek ou un modèle local : prochaines actions, analyse d'un résultat, tri d'un linpeas, et un **pas à pas guidé** pour apprendre. Rien ne part sans ton clic. |
| 🛡️ **Des garde-fous partout** | Un scope par cible, et un scope Wi-Fi, cloud et OSINT. Aucune commande ne passe par un shell. |
| 📝 **Journal et writeup** | Chaque commande horodatée ; export d'un **writeup HTB** ou d'une **trame de rapport de pentest** en Markdown. |
| 📓 **Carnet entre les boxes** | Une techno déjà croisée sur une ancienne box : ChocoScan te ressort ce qui y avait marché, commande adaptée à ta nouvelle cible. |
| 🪟 **Linux et Windows** | Sur Kali comme sous Windows : les outils qui existent pour Windows tournent en natif, les autres sont lancés dans **Kali (WSL2)**, sans rien changer dans l'interface. |
| 🧩 **Extensible** | Ajoute un outil depuis l'interface, un fichier YAML ou un simple lien GitHub. |

> La v1 de ChocoScan affichait surtout des commandes à copier-coller. La v2 les **lance pour
> toi** et exploite leurs résultats. La v1 reste dans l'historique Git du dépôt.

---

## Installation

**Prérequis :** Python 3.10 ou plus récent, et les outils de pentest habituels. Sur Kali
Linux, la plupart sont déjà là. Sous Windows, voir [Sous Windows](#sous-windows).

```bash
git clone https://github.com/Mathys-CASTELLA/ChocoScan && cd ChocoScan
pipx install .            # ou : pip install .
chocoscan                 # ouvre l'interface dans le navigateur
```

Pour utiliser **Claude** dans le [mode IA](#mode-ia--lia-de-ton-choix), ajoute son paquet (environ 50 Mo, facultatif) :
`pipx inject chocoscan anthropic`, ou `pip install ".[claude]"`. Gemini, DeepSeek et les modèles locaux n'en ont pas besoin.

### Depuis un ZIP

Sans `git` : sur GitHub, **Code → Download ZIP**, puis ouvre un terminal là où se trouve le fichier.
Sur Kali / Linux :

```bash
unzip ChocoScan-main.zip && cd ChocoScan-main
pipx install .            # la première fois ; ensuite, « chocoscan update » suffit
pipx ensurepath           # la première fois : ajoute ~/.local/bin au PATH
exec $SHELL               # recharge le terminal
chocoscan                 # ensuite, cette seule commande suffit, depuis n'importe quel dossier
```

Si `chocoscan` te fait seulement entrer dans le dossier `chocoscan/` sans rien lancer, c'est que la
commande n'est pas dans le PATH (zsh traite alors le nom comme un `cd`) : refais les deux lignes
`pipx ensurepath` et `exec $SHELL`.

Si `pipx` manque : `sudo apt install pipx && pipx ensurepath`, puis ouvre un nouveau terminal.
Sous Windows, après avoir extrait le ZIP, lance [`install-windows.ps1`](install-windows.ps1) depuis le
dossier extrait (il installe la dernière version depuis GitHub, voir [Sous Windows](#sous-windows)), puis
tape `chocoscan` dans un nouveau terminal.

### Mettre à jour

```bash
chocoscan update
chocoscan                 # propose de fermer celui qui est encore ouvert, resté à l'ancienne version
```

- **Installé avec `git clone`** : la commande fait `git pull` dans ton clone, puis réinstalle avec les nouvelles
  dépendances s'il y en a, que tu aies utilisé `pipx`, `pip` ou `pip install -e .`. Elle n'écrase jamais tes propres
  changements (`--ff-only`). Si le `git pull` échoue, `chocoscan update --github` s'en passe.
- **Installé avec un ZIP, sous Windows, ou clone effacé depuis** : la version de GitHub est réinstallée directement.
  Windows ne remplace pas un programme ouvert : la commande à lancer après avoir fermé ChocoScan s'affiche.

Pas de sudo, et tes cibles restent dans `~/.chocoscan`. La date de ta version est à côté du logo, dans le terminal au
lancement et avec `chocoscan --version`.

**Toujours l'ancienne version après avoir retéléchargé le dépôt ?** `pipx install .` ne remplace pas un ChocoScan déjà
installé. Une seule commande suffit, même si ta version ne connaît pas encore `chocoscan update` :

```bash
pipx install --force https://github.com/Mathys-CASTELLA/ChocoScan/archive/refs/heads/main.zip
```

### Lancer

Le terminal affiche une URL du type `http://127.0.0.1:8000/#t=…`. Le jeton après `#t=` protège
l'interface (voir [Sécurité](#sécurité-et-garde-fous)) : garde l'URL complète.

**Port 8000 déjà utilisé ?** Si c'est un ChocoScan resté ouvert, il te propose de le fermer et prend sa place (ses shells
et scans en cours s'arrêtent). Si c'est un autre programme, il te dit lequel et donne la commande pour le fermer.

| Commande | Effet |
|---|---|
| `chocoscan` | Lance l'interface (comme `chocoscan gui`) |
| `chocoscan gui --port 8080` | Change de port |
| `chocoscan gui --no-browser` | N'ouvre pas le navigateur (sans écran, en SSH par exemple, il ne s'ouvre jamais) |
| `chocoscan update` | Installe la dernière version (voir [Mettre à jour](#mettre-à-jour)) |
| `chocoscan --version` | Date et commit de la version installée |
| `chocoscan tools` | Liste les outils, ceux qui sont installés, et comment installer les autres |
| `chocoscan shell <job> --ws <cible>` | Utilise un shell reçu depuis ton terminal ou un script (voir [Accès initial et shells](#accès-initial-et-shells)) |
| `chocoscan session sauver <cible> -m "nom"` | Sauvegarde une session (voir [💾 Sessions](#linterface)) ; aussi `liste`, `restaurer <cible> <id> [--vers nouvelle-cible]`, `importer fichier.zip` |

Variables d'environnement utiles (toutes facultatives) :

| Variable | À quoi elle sert |
|---|---|
| `CHOCOSCAN_HOME=/chemin` | Dossier des données (par défaut `~/.chocoscan`) |
| `CHOCOSCAN_TOKEN=…`, `CHOCOSCAN_URL=…` | Jeton et adresse du ChocoScan ouvert, pour `chocoscan shell` (par défaut `http://127.0.0.1:8000`) |
| `CHOCOSCAN_WSL_DISTRO=…` | Windows : distribution WSL où lancer les outils sans version Windows (par défaut `kali-linux`) |
| `CHOCOSCAN_KEV_DAYS=92` | Fenêtre des CVE KEV récentes reliées aux technos Microsoft courantes (IIS, Exchange…), en jours |
| `NVD_API_KEY=…` | Clé gratuite du NVD ([demande ici](https://nvd.nist.gov/developers/request-an-api-key)) : recherche de CVE environ 10 fois plus rapide |
| `GITHUB_TOKEN=ghp_…` | Lève la limite de l'API GitHub (installation d'outils, recherche de PoC, trufflehog) |
| `IPINFO_TOKEN=…` | Plus de requêtes pour la géolocalisation de l'infrastructure (OSINT) |
| `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `DEEPSEEK_API_KEY` | Clé du mode IA, si tu ne la colles pas dans l'interface |

### Les outils de pentest

ChocoScan **pilote** les outils installés sur ta machine : il ne les contient pas. S'il en manque :

- `chocoscan tools` liste ce qui est installé et donne la commande `sudo apt update && sudo apt install -y …` pour le reste ;
- la carte d'un outil absent a un bouton **Installer** :
  - **pipx**, **go**, **gem**, **dépôt git** ou **binaire d'une release GitHub** : l'installation se lance
    depuis l'interface, sans sudo, dans ton dossier personnel (`~/.chocoscan/bin`, `~/.local/bin`, `~/go/bin`) ;
  - **apt** : ChocoScan ne lance jamais `sudo` et ne voit jamais ton mot de passe. **Installer** ouvre la
    fenêtre d'autorisation de ton système (`pkexec`) ; sans bureau (SSH…), copie la commande dans un
    terminal, puis « J'ai installé, revérifier » ;
- sous les outils de chaque phase, la ligne **N outil(s) absent(s) de ta machine** les liste, et
  **Installer ce qui manque** regroupe tout en une commande.

**« Unable to locate package »** : beaucoup d'outils n'ont un paquet que sur Kali, et un seul nom inconnu
fait échouer toute la commande. ChocoScan demande donc à `apt` ce que ta machine connaît, laisse les autres de
côté et propose une autre méthode : sous Ubuntu ou Debian, impacket, Certipy ou NetExec passent par pipx,
evil-winrm et wpscan par gem, searchsploit par son dépôt git.

<p align="center"><img src="docs/img/installer-outils.png" width="640" alt="Outil absent : ChocoScan donne la commande d'installation, puis « J'ai installé, revérifier »"><br><sub><i>Outil absent : ChocoScan donne la commande d'installation, puis « J'ai installé, revérifier »</i></sub></p>

Les méthodes connues sont dans [`install.yaml`](chocoscan/install.yaml). Les outils Windows/AD
utilisent les noms des paquets Kali (`impacket-GetNPUsers`, `bloodhound-ce-python`,
`certipy-ad`…) ; les noms de pipx (`GetNPUsers.py`, `certipy`) sont reconnus aussi.
Sur Kali, `/usr/bin/httpx` est le client HTTP de Python : ChocoScan utilise `httpx-toolkit` ou le
httpx installé avec Go. De même, gau s'appelle `getallurls` dans le paquet Kali.

### Les wordlists

ffuf, gobuster, feroxbuster, kerbrute, AS-REP roasting, hydra, hashcat et aircrack-ng ont besoin
d'une wordlist. Kali les a dans `/usr/share/seclists` et `/usr/share/wordlists` ; une autre
distribution ou Windows n'en a souvent aucune. ChocoScan connaît 18 listes et télécharge celles qui
manquent dans `~/.chocoscan/wordlists`, **sans sudo** :

| Type | Listes |
|---|---|
| Répertoires web | **raft-medium-directories** (par défaut), common.txt, raft-small-words, raft-large-directories, directory-list-2.3-medium |
| Sous-domaines et vhosts | **subdomains-top1million-5000** (par défaut), 20000, 110000, **noms composés** (`dev-portal`, `api-staging`… fabriqués par ChocoScan, toujours là), n0kovo_subdomains (3 millions de noms) |
| Utilisateurs | **xato-net-10-million-usernames** (par défaut), jsmith (format AD le plus courant, idéal pour kerbrute), names.txt, top-usernames-shortlist |
| Mots de passe | **rockyou.txt** (par défaut), rockyou-75, 10k-most-common, top-passwords-shortlist |

- Dans la fenêtre **Lancer**, le champ Wordlist a une liste déroulante : les listes déjà sur ta
  machine, puis celles à télécharger (taille indiquée). Si la liste choisie manque,
  **⬇ Télécharger** la récupère et la commande se met à jour. Un chemin à toi reste possible
  (`~/listes/perso.txt` compris).
- En haut d'un onglet, un bandeau signale une wordlist par défaut absente et les outils qui
  l'utilisent. **📚** ouvre la fenêtre de toutes les listes.
- Une liste téléchargée remplace toute seule celle par défaut quand celle-ci n'existe pas : rien à
  régler. Sur Kali, `rockyou.txt.gz` est décompressé au lieu d'être retéléchargé.
- Pendant un téléchargement, le bouton **Lancer** attend que la liste soit là ; en cas d'échec, la
  sortie reste affichée sous le champ avec un bouton **Réessayer**. **Arrêter** le job ne laisse
  pas de fichier à moitié téléchargé.
- En terminal : `chocoscan wordlists` (où sont les listes), `chocoscan wordlists --download defaut`
  (les 4 listes par défaut, environ 190 Mo), `--download jsmith common`, ou les deux à la fois
  (`--download defaut jsmith`).

Sources : [SecLists](https://github.com/danielmiessler/SecLists) et
[statistically-likely-usernames](https://github.com/insidetrust/statistically-likely-usernames).

<table><tr>
<td width="50%"><img src="docs/img/wordlist-lancer.png" alt="Fenêtre Lancer : la wordlist manque, bouton Télécharger et liste des wordlists connues"><br><sub><i>Fenêtre Lancer : la wordlist manque, bouton ⬇ Télécharger et liste déroulante</i></sub></td>
<td width="50%"><img src="docs/img/wordlists.png" alt="Fenêtre des wordlists : listes par défaut absentes et listes connues par type"><br><sub><i>📚 Wordlists : celles qui manquent, et toutes les listes par type</i></sub></td>
</tr></table>

### Sous Windows

ChocoScan tourne en natif sous Windows 10 et 11. Dans PowerShell :

```powershell
# Python, pipx, ChocoScan et nmap
powershell -ExecutionPolicy Bypass -File .\install-windows.ps1
# Plus Kali Linux dans WSL2, pour les outils sans version Windows (PowerShell en administrateur)
powershell -ExecutionPolicy Bypass -File .\install-windows.ps1 -Kali
# Plus les wordlists par défaut (rockyou, raft-medium, subdomains-5000, xato), environ 190 Mo
powershell -ExecutionPolicy Bypass -File .\install-windows.ps1 -Wordlists
```

Le script est à la racine du dépôt ([`install-windows.ps1`](install-windows.ps1)). Sans lui :
installe Python (python.org ou `winget install Python.Python.3.12`), puis
`py -m pip install --user pipx`, `py -m pipx ensurepath` et
`pipx install https://github.com/Mathys-CASTELLA/ChocoScan/archive/refs/heads/main.zip`.

**Deux façons de lancer un outil.** Pour chaque outil, ChocoScan cherche d'abord un `.exe` Windows.
S'il n'y en a pas mais que Kali (WSL2) l'a, il le lance dans Kali
(`wsl -d kali-linux --exec outil …`, sans shell) : la carte de l'outil affiche **via Kali**, et
les chemins Windows deviennent `/mnt/c/…` pour que les résultats arrivent dans le même dossier.

| Où | Outils |
|---|---|
| **Windows (natif)** | nmap (et ncat), ffuf, gobuster, feroxbuster, kerbrute, subfinder, httpx, katana, nuclei, gau, dnsx, chisel, trufflehog, kubeletctl (releases GitHub ou `go install`) ; NetExec, BloodHound.py, bloodyAD, ldapdomaindump, adidnsdump, arjun, holehe, CrossLinked, Prowler, Pacu, ROADrecon, AWS CLI (pipx) ; Azure CLI, kubectl, Docker, ExifTool (winget) ; ssh (intégré à Windows) |
| **Kali (WSL2)** | smbclient, rpcclient, enum4linux-ng, ldapsearch, snmpwalk, showmount, impacket, Certipy, evil-winrm, hydra, hashcat, searchsploit, nikto, whatweb, sshuttle, ligolo-ng, theHarvester, SpiderFoot, cloud_enum, dig, etcdctl |
| **Pas sous Windows** | Wi-Fi (aircrack-ng, hcxdumptool, reaver…) : WSL2 ne voit pas la carte Wi-Fi en mode moniteur. Utilise Kali en clé USB live ou en dual boot. |

Le bouton **Installer** s'adapte : `winget`, `pipx`, `go` et les `.exe` des releases GitHub
s'installent depuis l'interface. Pour un outil Kali, ChocoScan donne la commande à coller dans
PowerShell (`wsl -d kali-linux -u root -- sh -c "apt update && apt install -y …"`), et propose
d'installer Kali si elle manque.

À savoir sous Windows :

- **Antivirus.** Windows Defender met en quarantaine une partie des outils (chisel, NetExec,
  les PEAS, mimikatz…). Crée une exclusion pour un dossier de travail dédié
  (`%USERPROFILE%\.chocoscan` et `%USERPROFILE%\tools`) plutôt que de désactiver la protection.
- **Listes de mots.** Le plus simple : `chocoscan wordlists --download defaut`, ou le bouton
  ⬇ Télécharger de la fenêtre Lancer (voir [Les wordlists](#les-wordlists)). Les listes vont dans
  `%USERPROFILE%\.chocoscan\wordlists`. Un clone de SecLists dans `%USERPROFILE%\tools\SecLists`
  (et `rockyou.txt` dans `%USERPROFILE%\tools\wordlists`) est aussi reconnu. Les outils lancés
  dans Kali gardent les listes de Kali.
- **Fichier hosts.** C'est `C:\Windows\System32\drivers\etc\hosts` : ChocoScan donne la commande
  `Add-Content` à lancer dans un PowerShell administrateur.
- **Shells inversés et VPN.** Avec le VPN HTB/THM lancé sous Windows, les outils natifs passent par
  le VPN. Pour qu'un outil lancé dans Kali (listener, Responder) soit joignable, active le réseau
  en miroir de WSL2 (`networkingMode=mirrored` dans `%USERPROFILE%\.wslconfig`).
- **Autre distribution.** `CHOCOSCAN_WSL_DISTRO=Ubuntu` utilise une autre distribution WSL que Kali.

---

## Prise en main

> Le même parcours existe dans l'application : onglet **Pense-bête**, puis « Guide
> d'utilisation de ChocoScan ». Ses cases se cochent au fur et à mesure.

**Une box HTB, du début à la fin :**

1. **Créer la cible.** « + Nouvelle cible » : un nom, l'IP, le domaine s'il y en a un (`box.htb`),
   et le mode (CTF). Le **scope** limite les outils à cette cible.
2. **Lancer la recon.** Le tableau de bord propose « Recon complète » : nmap, puis WhatWeb et ffuf
   sur chaque URL trouvée, les vhosts si un domaine est défini, puis searchsploit. Ou **Tout lancer**.
3. **Suivre les prochaines actions.** Le tableau de bord se met à jour : énumérer SMB si le 445 est
   ouvert, ajouter le domaine détecté à `/etc/hosts`, vérifier une CVE probable, passer à l'onglet
   Active Directory sur un DC…
4. **Énumérer.** Onglets Énumération et Active Directory. Les utilisateurs trouvés arrivent dans
   Identifiants et dans `users.txt`.
5. **Chercher des exploits.** Les CVE probables et confirmées s'affichent avec leur score et leur
   exploit public ; **Vérifier** lance la preuve.
6. **Obtenir un accès.** Reverse shell (IP `tun0` détectée), listener intégré, réutilisation des
   identifiants avec NetExec, Evil-WinRM. Stabilise le shell avec les boutons sous la console.
7. **Élever ses privilèges.** Sers linpeas ou winPEAS, lance-le depuis le shell, puis filtre sur
   « Importants » : les vecteurs à 95 % remontent en tête.
8. **Rédiger.** Dans « Journal & writeup », note l'accès et les flags, puis exporte le writeup.

<p align="center"><img src="docs/img/pilote-automatique.png" width="820" alt="Tableau de bord d'une box : pilote automatique, chiffres clés, avancement des phases et prochaines actions lançables"><br><sub><i>Tableau de bord d'une box : pilote automatique, chiffres clés, avancement des phases et prochaines actions lançables</i></sub></p>

**Une mission réelle :** crée la cible en mode **Réel**, remplis le scope OSINT et commence par
l'onglet **OSINT** (adresses, format des identifiants, infrastructure, employés). La liste
d'utilisateurs est prête quand tu arrives à l'Active Directory.

**Un programme de bug bounty :** crée la cible en mode **Bug bounty**, colle la section Scope de la
page du programme dans **📥 Importer le scope**, puis lance « Recon bug bounty ». Voir
[Bug bounty](#bug-bounty--recon-pistes-méthodo-et-rapports).

---

## L'interface

À gauche, les **onglets** ; à droite, la liste des **jobs** et la **console** du job sélectionné.
Trop de jobs ? **✕** en masque un (même en cours : il continue), **Masquer les terminés** vide la liste
d'un coup, et **Voir les masqués** les retrouve. Rien n'est supprimé.

**📥 Importer un résultat.** Une commande lancée dans ton propre terminal, ou un fichier reçu d'un coéquipier ? Le bouton
**📥 Importer**, au-dessus des jobs, lit une sortie collée ou un fichier déposé (10 Mo au plus). ChocoScan reconnaît nmap
(`-oX`, `-oN`, `-oG` ou le terminal), ffuf, gobuster, feroxbuster, nikto, WhatWeb, NetExec, hydra, kerbrute, enum4linux-ng,
secretsdump, Responder, les hashes Kerberos, dig, SNMP et showmount, ainsi que WPScan, nuclei et httpx, en JSON ou recopiés du
terminal. Plusieurs outils à la suite dans le même texte ne le gênent pas. Il montre d'abord ce qu'il a trouvé ; **Ranger dans la
fiche** en fait un job comme les autres : ports, pages, utilisateurs et mots de passe (ceux que WPScan a devinés compris) vont dans
la fiche, et la recherche de CVE part toute seule. Une machine hors du scope de la cible est laissée de côté.

Chaque onglet a sa pose de Noctali shiny.

Pour rester lisible, un onglet montre d'abord ce qui sert tout de suite. Le reste est replié et s'ouvre
d'un clic : outils absents, étapes d'un playbook, aide « Dans quel ordre… », placard, atelier de scripts,
secrets, hub de fichiers. ChocoScan retient les panneaux que tu laisses ouverts.

| Onglet | Contenu |
|---|---|
| **Tableau de bord** | Carte de la cible (ports par type, CVE), avancement des phases, prochaines actions lançables |
| **OSINT** | theHarvester, SPF/DMARC, trufflehog, géolocalisation de l'infrastructure, métadonnées, CrossLinked, noms lus sur une page du client, SpiderFoot, holehe, whois, dnsrecon, Sherlock, dorks et sites OSINT |
| **Recon** | nmap (rapide, tous les ports, UDP), WhatWeb, WPScan, versions des applis web, ffuf, gobuster, feroxbuster, nikto, subfinder, httpx, gau, katana, dnsx, captures d'écran |
| **Énumération** | SMB (partages, et téléchargement de leur contenu dans loot/), NetExec, enum4linux-ng, NFS, SNMP, rsync, Docker, kubelet, Kubernetes, etcd, nmap Windows, DNS (transfert de zone, noms inverses), FTP, MySQL, PostgreSQL, MSSQL, MongoDB, Redis, git-dumper, serveur mail (swaks) ; pour le web : tests guidés, filtre d'upload, GraphQL, écoute SSRF, arjun, analyse JavaScript, Burp, comparateur A/B, pistes |
| **Active Directory** | LDAP, rpcclient, kerbrute, AS-REP roasting, spraying, Responder, ntlmrelayx, BloodHound CE, Kerberoasting, Certipy, délégations, bloodyAD, adidnsdump, ldapdomaindump, secretsdump, horloge et tickets Kerberos (getTGT), psexec / wmiexec / smbexec |
| **Recherche d'exploits** | CVE du NVD, « 🎯 Par où commencer » (module Metasploit prêt à coller, Exploit-DB en un clic, PoC adapté à la cible), searchsploit, nmap `--script vuln`, nuclei, sqlmap, commix, dalfox, secret de JWT (hashcat), badsecrets, placard à CVE (PoC GitHub), exploits copiés, atelier de scripts |
| **Accès initial** | Reverse shells (⚡ Tout préparer), listener nc, client SSH (mot de passe ou clé), envoi d'un e-mail à une adresse de la cible (swaks), hydra SSH, NetExec, mots de passe par défaut, hashcat, john, fichiers protégés, Evil-WinRM, bureau à distance, déploiement sur Tomcat, secrets de l'environnement, fichiers rapatriés, profil Firefox |
| **Pivot** | chisel, ligolo-ng, sshuttle, proxy SOCKS SSH, tunnels SSH `-L` et `-R`, relais socat |
| **Post-exploitation** | Journal de quêtes (missions à valider après l'accès), triage PrivEsc, hub de transfert, fichiers rapatriés et profil Firefox, serveur pour linpeas/winPEAS/deepce/CDK, ChocoPrivesc, lecture de SAM/SYSTEM, cassage de `/etc/shadow`, WES-NG |
| **Wi-Fi** | airmon-ng, airodump-ng, wash, aireplay-ng, hcxdumptool, hcxpcapngtool, aircrack-ng, reaver, bully, nmcli |
| **Cloud** | cloud-recon, cloud_enum, aws s3, Qui suis-je, Prowler, Pacu, AzureHound, ROADrecon |
| **Identifiants** | Identifiants et hashes, utilisateurs récoltés, commandes de réutilisation |
| **Pense-bête** | Checklist de machine, méthodo bug bounty et guide d'utilisation |
| **Journal & writeup** | Chronologie de la cible et export Markdown |
| **Workspace & rapport** | Domaine, scope, services, URLs, résultats et notes libres |

Les onglets Active Directory et Wi-Fi sont masqués en bug bounty ; OSINT et Cloud n'apparaissent
dans le tableau de bord qu'une fois utilisés. Chaque carte d'outil indique s'il est **bruyant**
et son badge de matériel (📡 💻 🎮 ✅) ou d'accès (🌐 🔑). Sa description complète s'affiche au survol et
dans la fenêtre de lancement.

<p align="center"><img src="docs/img/lancer-outil.png" width="720" alt="Fenêtre de lancement : cible préremplie, options en cases à cocher, mode, et la commande exacte avant de lancer"><br><sub><i>Fenêtre de lancement : cible préremplie, options en cases à cocher, mode, et la commande exacte avant de lancer</i></sub></p>

**🎨 Apparence.** Trois thèmes, **Classique**, **Cyberpunk** et **Frutiger Aero**, puis tout se
règle : couleur d'accent (curseurs RGB, pipette, `#ff0`, `rgb(…)`), police (Système, Inter, Space
Grotesk, JetBrains Mono, Fira Code), taille du texte et arrondi des bordures. Les préférences sont
gardées dans le navigateur et appliquées avant le premier rendu. La console reste sombre pour que
les couleurs ANSI restent lisibles.

<p align="center"><img src="docs/img/apparence.png" width="720" alt="🎨 Apparence : thème, couleur d'accent, police, taille et arrondis"><br><sub><i>🎨 Apparence : thème, couleur d'accent, police, taille et arrondis</i></sub></p>

<table><tr>
<td width="50%"><img src="docs/img/theme-cyberpunk.png" alt="Thème Cyberpunk"><br><sub><i>Thème Cyberpunk</i></sub></td>
<td width="50%"><img src="docs/img/theme-frutiger-aero.png" alt="Thème Frutiger Aero"><br><sub><i>Thème Frutiger Aero</i></sub></td>
</tr></table>

**📱 Suivre ailleurs.** Ouvre un accès temporaire sur le réseau local (URL et **QR code** pour un
téléphone ou une tablette), avec un mode **lecture seule**. **Couper l'accès distant** ferme le
port et révoque le jeton. Seulement sur un réseau de confiance (Wi-Fi maison, Tailscale).
Une session déjà suivie sur un PC donne à son tour un **QR code** pour le téléphone, qui ouvre la même
cible avec les mêmes droits.

*VM en NAT.* Seul le PC qui héberge la VM peut la joindre, pas ton téléphone. Suis la session sur ce PC, clique sur
**📱 QR code**, puis colle dans PowerShell la commande proposée : Windows relaie alors le port (`netsh portproxy`), ouvre
ce port dans son pare-feu pour le réseau local seulement, et rouvre la session à une adresse que le téléphone peut
scanner. Une deuxième commande retire le relais et la règle de pare-feu.

**📡 Ton IP.** Le bouton 📡 de la barre du haut montre le LHOST utilisé. Choisis-le une fois (ou laisse
« Automatique », qui suit tun0) : reverse shells, transferts, outils et pense-bête le reprennent, sans rien à
remplacer. Un bandeau prévient si le VPN est coupé ou si l'IP enregistrée n'est plus la tienne.

**✎ La box a redémarré avec une autre IP ?** « ✎ IP cible » passe services, résultats, URLs et scope à la
nouvelle adresse ; journal, identifiants et notes restent, et une sauvegarde est faite avant.

**🔔 Alertes.** Un son et le titre de l'onglet quand un shell arrive, qu'un flag est lu ou qu'un job de plus
d'une minute finit (notification du navigateur en plus sur `localhost`). Le bouton 🔔 les coupe.

**🔍 Rechercher.** Chaque onglet a son bouton : il lance la recherche de l'onglet, et ce qu'elle apporte de nouveau s'affiche en haut. Sur **Pivot**, il faut un shell : ChocoScan y lit les réseaux, voisins et ports vus par la machine (lecture seule), puis conseille un tunnel. Sur **Post-exploitation**, il sonde le shell et liste les pistes d'élévation.

**💡 Petit guide de l'outil.** Le bouton **?** de chaque carte dit à quoi sert l'outil, quand l'utiliser, quoi lire dans sa sortie
et quoi faire ensuite. Le même guide est replié dans la fenêtre « Lancer ».

**📖 Que fait cette commande ?** Dans la fenêtre « Lancer », déplie ce bloc sous la commande : chaque drapeau et chaque valeur est expliqué (`-sV`, `-oX`, `-H "Host: FUZZ.box.htb"`…).

**🔎 Ctrl+K.** Tape le nom d'un outil, d'un drapeau ou d'un onglet, puis Entrée. La fenêtre de lancement s'ouvre : rien ne part sans ton clic.

**🗺 Chemin d'attaque.** En haut à droite, sur tous les onglets : le dessin du chemin de la Vue d'ensemble, en petit (toi, la machine avec 🐚 quand un shell est ouvert, puis les cibles atteintes en passant par elle et les hôtes trouvés par « Rechercher un pivot »). Il se met à jour tout seul : compte du shell (👑 quand tu passes root), tunnel actif en vert. Un clic l'affiche, un autre le masque.

**⬆ Mise à jour.** À côté du logo, le jour de la version installée. `chocoscan update` installe la dernière (voir [Mettre à jour](#mettre-à-jour)).

**🗺 Vue d'ensemble.** Toutes les cibles de la session : totaux (jobs en cours, user / root,
résultats critiques, primes), avancement, cibles rangées par mode puis **par réseau** (un même
/24 HTB, les machines internes atteintes par pivot, les programmes par domaine). Chaque carte
montre phases, ports, identifiants, flags 🏁, objectif IA et prochaine action. Filtre par mode ou
recherche.

<p align="center"><img src="docs/img/vue-ensemble.png" width="820" alt="🗺 Vue d'ensemble : toutes les cibles de la session, rangées par mode puis par réseau"><br><sub><i>🗺 Vue d'ensemble : toutes les cibles de la session, rangées par mode puis par réseau</i></sub></p>

**🔗 Mission : plusieurs cibles d'un même engagement.** Donne le même nom de mission à plusieurs
cibles (fenêtre « + Nouvelle cible » ou onglet Workspace & rapport), ou indique par quelle cible on
atteint une machine interne. « + Cible » dans l'onglet Pivot remplit les deux.

- **Coffre de la mission** (onglet Identifiants) : tous les identifiants de la mission, où ils ont été trouvés
  et où ils sont valides. **Utiliser ici** en copie un dans la cible ouverte, « pas testé ».
- **Chemin d'attaque** (Vue d'ensemble) : qui mène à qui, par un pivot (trait plein) ou par un
  identifiant trouvé sur une machine et marqué valide sur une autre (pointillés). Un clic ouvre la cible.

Rien n'est partagé entre deux missions, et le scope de chaque cible reste le sien.

**🖥 Une cible par machine.** Pour un réseau entier (Pro Lab, mission interne), crée une cible sur le réseau,
`10.10.110.0/24`, et scanne-la. Le tableau de bord propose alors **Créer une cible par machine** : coche celles que
tu veux. Chacune reçoit ses ports, ses URLs, ses résultats et ses noms d'hôte, avec les règles du réseau (mode,
exclusions, débit), dans la même mission et par le même tunnel. Une machine qui a déjà sa cible n'est pas recréée,
et la cible du réseau garde tout. Dans l'onglet Pivot, **Tout ajouter** fait pareil avec les hôtes trouvés par
« Rechercher un pivot ».

<p align="center"><img src="docs/img/mission.png" width="820" alt="Chemin d'attaque d'une mission : du serveur web au contrôleur de domaine, par pivot et par identifiants réutilisés"><br><sub><i>Chemin d'attaque d'une mission : du serveur web au contrôleur de domaine, par pivot et par identifiants réutilisés</i></sub></p>

**💾 Sessions : sauvegarder et reprendre.** Facultatif : la cible s'enregistre déjà toute seule, et
l'export Markdown reste la voie simple pour un compte rendu. Une **sauvegarde** est un point de
reprise complet et daté (scope, services, résultats, identifiants, utilisateurs, notes, journal,
jobs et leurs sorties, hashes, exploits copiés), avec un nom si tu veux (« avant le privesc »,
« fin de soirée »). Depuis le bouton **💾 Sessions** (ou l'onglet Workspace & rapport) :

- **Historique** des sauvegardes de la cible, ou de toutes les cibles, même supprimées depuis ;
- **↺ Restaurer** ramène la cible à ce point (double clic). L'état actuel est d'abord sauvegardé
  (« Avant restauration de … », marqué *auto*) : rien ne se perd, et on peut revenir en avant.
  Refusé tant qu'un job ou un playbook tourne sur la cible ;
- **⧉ Copier** crée une nouvelle cible à partir de la sauvegarde, sans toucher à l'originale ;
- **⬇ .zip** et **📥 Importer** pour reprendre la session sur un autre PC. L'import refuse les
  archives piégées (chemins `../`, liens symboliques, bombe zip) et ne remplace jamais une cible
  existante.

<p align="center"><img src="docs/img/sessions.png" width="620" alt="💾 Sessions : sauvegarder maintenant, historique avec Restaurer, Copier, .zip, et import d'une sauvegarde d'un autre PC"><br><sub><i>💾 Sessions : sauvegarder maintenant, historique avec Restaurer, Copier, .zip, et import d'une sauvegarde d'un autre PC</i></sub></p>

<details>
<summary><b>Les poses de Noctali shiny, une par onglet</b></summary>

<p align="center"><img src="docs/img/noctali.png" width="720" alt="Galerie des poses de Noctali shiny"><br><sub><i>Galerie des poses de Noctali shiny</i></sub></p>

</details>

---

## Les phases, onglet par onglet

### OSINT : l'organisation avant la première requête

Le premier onglet cherche ce qui est public sur l'**organisation** cliente, sans rien envoyer à ses
serveurs. Déclare son *scope OSINT* (domaines et `github.com/organisation`) ; le domaine de la
cible compte aussi.

| Outil | Ce qu'il donne |
|---|---|
| **theHarvester** (sources sans clé) | Adresses e-mail et noms d'hôtes ; le **format des identifiants** (prenom.nom, p.nom…) est déduit des adresses |
| **Usurpation d'e-mail** (`chocoscan osint-mail`) | MX (Microsoft 365, Google), SPF, DMARC et un verdict « usurpation possible » |
| **trufflehog** | Secrets dans l'historique des dépôts publics de l'organisation GitHub, vérifiés ; un secret valide va dans Identifiants |
| **Infrastructure et géolocalisation** (`chocoscan osint-ip`) | Pour chaque IP et nom du client : pays, ville, ASN, fournisseur classé **CDN / cloud / réseau du client / hébergeur**, bloc RDAP, ports et CVE déjà vus par Shodan (InternetDB, sans clé) |
| **Métadonnées** (`chocoscan osint-meta`, exiftool) | Sur les documents publiés que tu déposes dans le dossier affiché : auteurs (noms et logins), logiciels et versions, chemins internes, GPS |
| **CrossLinked** | Noms et postes des employés d'après les profils LinkedIn indexés par Google et Bing |
| **SpiderFoot** | Son interface web (http://127.0.0.1:5001) et ses 200 sources, en cas « Passive » |
| **holehe** | Sur quels services une adresse **professionnelle** a un compte |

<p align="center"><img src="docs/img/osint.png" width="820" alt="Onglet OSINT : les outils, et les jobs d'une mission (theHarvester, SPF/DMARC, trufflehog, holehe)"><br><sub><i>Onglet OSINT : les outils, et les jobs d'une mission (theHarvester, SPF/DMARC, trufflehog, holehe)</i></sub></p>

Les panneaux de l'onglet : **Noms → identifiants** (colle ou récupère les noms trouvés, choisis le
format, les logins sans accents partent dans la liste d'utilisateurs de l'AD), **Mots-clés → mots
de passe** (nom de la box/société, employés trouvés, et d'un clic les mots propres au site de la cible, lus par
`chocoscan site-words`, ou les utilisateurs déjà trouvés : des mots de passe candidats, capitalisé,
`+123`, `+année en cours`, proposés ensuite dans le sélecteur de wordlist des outils de spray comme
NetExec ou hydra), **Infrastructure** (drapeaux, résumé par pays, lien carte, IP derrière un CDN
signalée), **Messagerie**, **Métadonnées**, **Google dorks** et **Sites OSINT** (bgp.he.net,
crt.sh, Shodan, Censys, historique des IP, Wayback, GitHub, Hunter, Pappers), des liens déjà
remplis que ChocoScan n'interroge pas lui-même.

<p align="center"><img src="docs/img/osint-resultats.png" width="820" alt="Résultats OSINT : messagerie usurpable (DMARC p=none), secret AWS valide dans un dépôt, comptes d'une adresse pro"><br><sub><i>Résultats OSINT : messagerie usurpable (DMARC p=none), secret AWS valide dans un dépôt, comptes d'une adresse pro</i></sub></p>

**Garde-fous** : seulement un domaine, une organisation, une adresse `@domaine` ou une IP du scope.
Pas de recherche sur les comptes personnels de quelqu'un, et pas de géolocalisation de l'IP d'une
personne. holehe et CrossLinked sont masqués en bug bounty.

### Recon

nmap (rapide, tous les ports, UDP), WhatWeb, ffuf (répertoires et vhosts), gobuster,
feroxbuster, nikto, et pour le web public subfinder, httpx, gau, katana, dnsx et les captures
d'écran (httpx `-ss`). Les URLs, sous-domaines et noms d'hôte trouvés remplissent la fiche de la
cible et nourrissent les outils suivants. Les pages trouvées par ffuf, gobuster et feroxbuster et les
remarques de nikto vont dans les résultats ; une page vue par plusieurs de ces outils n'y est qu'une fois.

**WordPress.** WPScan détecte la version du cœur WordPress et, en option, les extensions et thèmes
vulnérables (avec CVE) et les comptes. La version trouvée passe aussi à la recherche de CVE du NVD,
comme les autres applis web reconnues.

<p align="center"><img src="docs/img/recon.png" width="820" alt="Recon : résultats de ffuf filtrés (admin, backup.zip, .git…) et sortie colorée dans la console"><br><sub><i>Recon : résultats de ffuf filtrés (admin, backup.zip, .git…) et sortie colorée dans la console</i></sub></p>

**Domaine et /etc/hosts.** ChocoScan repère tout seul les noms à ajouter :

| Où | Ce qui est trouvé |
| --- | --- |
| redirection HTTP (`Did not follow redirect to http://box.htb/`) | le domaine du site |
| LDAP d'un DC, `rdp-ntlm-info`, `smb-os-discovery` | le domaine AD et le nom du DC |
| certificat TLS (`ssl-cert`) | les noms du certificat |
| ffuf vhosts | chaque vhost (`dev.box.htb`), qui devient aussi une URL à fuzzer |
| fichiers rapatriés d'un partage SMB | les noms en `.htb`, `.thm`, `.vl`, `.lab` et les sous-domaines du domaine de la cible |

Un bandeau propose **Utiliser le domaine** (scope et URLs mis à jour). La fenêtre **Noms d'hôte
trouvés** lit `/etc/hosts`, montre ce qui manque ou pointe vers une ancienne IP, et un bouton
**Ajouter** met le fichier à jour : l'ancienne IP d'un nom est remplacée, le reste ne change pas, et
la version d'avant est gardée dans `~/.chocoscan/hosts.bak`. Si `sudo` veut un mot de passe, la
fenêtre le demande ; il sert une fois et n'est jamais enregistré. La commande à copier reste
disponible, et sous Windows il faut lancer ChocoScan en administrateur.

Le **pilote automatique** (mode CTF) ajoute les noms tout seul entre deux étapes, mais seulement si
aucun mot de passe n'est nécessaire (root ou `sudo` sans mot de passe), et seulement les noms de lab
(`.htb`, `.local`, `.thm`…) vus sur une IP du scope.

<p align="center"><img src="docs/img/fichier-hosts.png" width="640" alt="Noms d'hôte trouvés (redirection HTTP, vhosts ffuf) et la ligne à ajouter dans /etc/hosts"><br><sub><i>Noms d'hôte trouvés (redirection HTTP, vhosts ffuf) et la ligne à ajouter dans /etc/hosts</i></sub></p>

### Énumération

SMB (smbclient, NetExec, enum4linux-ng), NFS, SNMP, DNS (reverse et transfert de zone, dont les noms
rejoignent la fiche), et les **conteneurs exposés**. Les mots de passe GPP (`cpassword`) trouvés dans
SYSVOL sont déchiffrés et ajoutés aux identifiants :

- **Partages SMB** : lister les partages en session nulle, invité (`-U guest%`) ou avec un
  identifiant, puis **SMB rapatrier les fichiers** (`smb-grab`) descend dans les partages lisibles
  et télécharge leur contenu sous `loot/smb/` du workspace — avec un plafond de taille, et les
  fichiers au nom parlant (`web.config`, `.kdbx`, scripts de sauvegarde…) surlignés. C'est souvent
  là qu'on trouve le premier identifiant d'une box ;
- **API Docker** (`docker -H tcp://cible:2375`) : version, conteneurs, images ;
- **kubelet** (`kubeletctl`, 10250/10255) : pods, scan RCE ;
- **API Kubernetes** (`kubectl --kubeconfig=/dev/null`, anonyme ou avec un jeton de compte de
  service volé) : `auth can-i --list`, pods, secrets ;
- **etcd** (`etcdctl`, 2379).

Chacun devient une quête avec sa commande prête, pas juste une ligne « API ouverte » à exploiter à la
main : une API Docker qui répond devient « monte le disque de l'hôte pour en être root » ; un conteneur
où `scan rce` a marché devient `kubeletctl exec` avec son pod et son namespace déjà remplis ; des droits
`*` (ou `create` sur les pods) sur l'API Kubernetes deviennent un pod privilégié avec `hostPID` et
`nsenter` pour sortir sur le nœud ; une clé `/registry/secrets/…` lisible dans etcd devient sa commande
`etcdctl get`.

<p align="center"><img src="docs/img/enumeration.png" width="820" alt="Énumération : playbook SMB / AD, outils, et utilisateurs trouvés par enum4linux-ng surlignés dans la console"><br><sub><i>Énumération : playbook SMB / AD, outils, et utilisateurs trouvés par enum4linux-ng surlignés dans la console</i></sub></p>

**SNMP et NFS.** La sortie de `snmpwalk` est résumée : système, comptes Windows, ports en écoute, autres réseaux, et
surtout les mots de passe passés en argument d'un processus, rangés dans les identifiants. Chaque partage de
`showmount` devient une quête avec la commande pour le monter.

**MongoDB et rsync.** `mongo-noauth` teste l'accès sans identifiant et liste les bases ; `mongo-client` ouvre une
session mongosh interactive. `rsync-list` liste les modules exposés par un démon rsync (port 873) et `rsync-grab`
copie un module dans les fichiers rapatriés (`loot/rsync/`), puis y cherche les mots de passe.

L'onglet regroupe aussi les outils de test manuel du web (voir [Tests web guidés](#tests-web-guidés-et-mode-quête) et
[Bug bounty](#bug-bounty--recon-pistes-méthodo-et-rapports)).

#### Repeater HTTP

Le bouton **🔁 Repeater** (en haut, disponible dans tous les onglets) ouvre un Repeater à la Burp :
méthode, URL, en-têtes et corps, puis **Envoyer** (ou Ctrl+Entrée). La réponse s'affiche avec son
statut, ses en-têtes, sa taille et son temps, avec une recherche surlignée et un affichage JSON lisible.
Modifie un paramètre et renvoie : chaque envoi est gardé dans l'**historique** de la cible
(`repeater/`), où on le recharge d'un clic pour le rejouer, l'annoter ou le retirer.

- **Coller une requête brute** : « Copy request » de Burp ou les en-têtes copiés depuis le navigateur ;
- **Copier en curl** : la même requête en commande, pour le writeup ;
- **📌 Épingler au journal** : requête et réponse vont dans le journal de bord ;
- **🔗 Lier à un résultat** : note une vulnérabilité, ou complète un résultat, avec cette requête et sa réponse
  comme preuve (voir [Preuves liées](#preuves-liées)) ;
- **🔁 Repeater** sur chaque résultat qui a une URL (ffuf, URLs, nuclei…) pour partir de là ;
- **Envoi brut** : le chemin part octet pour octet, pour les exploits path-based (IIS/ASP.NET), et un en-tête écrit deux
  fois part deux fois (en envoi normal, seul le dernier part : la réponse le signale) ;
- **§FUZZ§ (Intruder)** : une série de 200 variations au plus, avec les écarts de taille surlignés ;
- **Fichier (multipart/form-data)** : choisis un fichier, son champ de formulaire, le nom et le
  Content-Type envoyés (indépendants du fichier réel, pour tester un contournement de filtre
  d'upload, ex. `shell.php.jpg` en `image/jpeg`) — les octets partent sans réencodage ;
- **Basic Auth** : utilisateur/mot de passe ajoutent l'en-tête `Authorization` tout seuls (sans
  écraser un en-tête déjà tapé à la main dans les en-têtes).

Le bouton **🧪 Décodeur** (en haut) traite Base64, PowerShell `-EncodedCommand`, URL, hexadécimal, JWT,
ViewState, hashes et timestamps, ainsi que le **mot de passe d'une session Roundcube** : colle le champ
chiffré (ou la ligne de session entière, utilisateur compris) et la `des_key` de `config.inc.php`.
**Mot de passe TeamCity** relit une valeur `zxx…`, ou tout le fichier qui la contient : TeamCity ne fait que
[brouiller](https://www.jetbrains.com/help/teamcity/security-notes.html) les mots de passe de sa configuration avec une
clé fixe, sauf si l'administrateur a mis la sienne. Un fichier rapatrié ou une sortie collée sont relus tout seuls.

**Atelier JWT.** Une fois un jeton décodé dans le Décodeur, trois boutons :

- **Essayer alg=none** prépare les variantes (casse de l'algorithme, avec ou sans point final) qu'un serveur qui ne
  vérifie pas l'algorithme accepte sans signature ;
- **Préparer le cassage** donne la commande hashcat (`-m 16500`, pour HS256, HS384 et HS512) qui cherche le secret hors
  ligne ;
- **Forger un jeton** signe un nouveau contenu avec un secret connu : celui trouvé par hashcat, ou la clé publique du
  serveur pour une confusion RS256 → HS256.

Chaque jeton obtenu repart au Repeater, là où l'original a été trouvé (en-tête, cookie, corps ou URL).

Même garde-fou que les autres outils : l'URL **et** l'en-tête `Host` (vhost) doivent être dans le
scope et hors des exclusions, sinon la requête est refusée (403) avant de partir. Les redirections ne
sont suivies que si tu coches l'option, et jamais hors scope. L'en-tête du programme (bug bounty) est
ajouté à chaque envoi.

<p align="center"><img src="docs/img/repeater.png" width="820" alt="Repeater HTTP : historique, requête modifiable et réponse avec recherche surlignée"><br><sub><i>Repeater HTTP : historique, requête modifiable et réponse avec recherche surlignée</i></sub></p>

### Active Directory

Rangé dans l'ordre d'une attaque, avec un rappel en haut de l'onglet :

1. **Sans compte** : contextes LDAP (trouve le domaine), rpcclient en session nulle, NetExec
   utilisateurs (`--rid-brute`), kerbrute, AS-REP roasting, password spraying.
2. **Avec un compte** (prérempli depuis Identifiants) : NetExec LDAP, BloodHound CE, Kerberoasting,
   Certipy (ADCS), délégations, bloodyAD (objets modifiables), adidnsdump, ldapdomaindump. Certipy auth
   ajoute tout seul le hash NT qu'il obtient aux identifiants (prêt pour secretsdump ou evil-winrm `-H`).
3. **Domaine compromis** : secretsdump, par mot de passe ou par hash (DCSync avec le hash d'un
   compte à droits DCSync, un DC$ ou celui rendu par certipy auth).

Le panneau **🎫 Tickets Kerberos** réunit les `.ccache` obtenus par les outils ou importés. Le ticket
activé est transmis (`KRB5CCNAME`) à tous les outils lancés sur la cible.

Le panneau « Aussi utiles pour l'AD » reprend les outils d'autres onglets (SMB, Evil-WinRM,
hashcat). Le spraying refuse la wordlist géante par défaut : il faut une vraie liste
d'utilisateurs (kerbrute, rpcclient, OSINT) pour ne pas verrouiller des comptes au hasard.

**🕒 Horloge Kerberos.** Une VM pas synchronisée en NTP fait échouer Kerberos (`KRB_AP_ERR_SKEW`) dès
que l'écart dépasse 5 minutes avec le contrôleur de domaine. **Vérifier l'horloge Kerberos** mesure
l'écart par une requête NTP (UDP/123, sans identifiants : le service W32Time de Windows y répond par
défaut) et, au-delà du seuil, corrige automatiquement l'heure des outils AD du workspace avec
`libfaketime` (`LD_PRELOAD`), sans toucher à l'horloge système.

**Responder et ntlmrelayx.** Responder écoute LLMNR / NBT-NS / mDNS et répond à la place de la
cible : un partage mal résolu ou un WPAD suffit à récupérer un hash NetNTLMv2, ajouté tout seul aux
identifiants (bouton **Casser** → hashcat `-m 5600` ou john). ntlmrelayx relaie cette authentification
vers une cible qui n'exige pas la signature SMB, au lieu de juste la capturer. Les deux demandent les
droits root (ports privilégiés, sockets bruts) et sont marqués **bruyant**.

<p align="center"><img src="docs/img/active-directory.png" width="820" alt="Active Directory : le playbook dans l'ordre d'une attaque, et kerbrute qui valide 7 comptes"><br><sub><i>Active Directory : le playbook dans l'ordre d'une attaque, et kerbrute qui valide 7 comptes</i></sub></p>

<p align="center"><img src="docs/img/tableau-de-bord-ad.png" width="820" alt="Tableau de bord d'un DC : carte des ports par type (Kerberos, LDAP, SMB…) et hash AS-REP récupéré"><br><sub><i>Tableau de bord d'un DC : carte des ports par type (Kerberos, LDAP, SMB…) et hash AS-REP récupéré</i></sub></p>

**Certighost (CVE-2026-54121).** Dès que Certipy voit une autorité de certification, ChocoScan signale
Certighost **à vérifier** : une AD CS non corrigée (avant juillet 2026) laisse un compte ordinaire se
faire passer pour un DC via l'enrôlement « chase », puis DCSync. Certipy ne la détecte pas ; ChocoScan
rappelle quoi vérifier (MachineAccountQuota > 0, modèle Machine enrôlable).

**Chemins d'attaque.** Les sorties de BloodHound (le zip collecté), de `bloodyAD get writable`, de Certipy et de
findDelegation sont lues et croisées avec les comptes dont tu as un identifiant. Chaque droit exploitable devient une
quête dans l'onglet : « john : ForceChangePassword sur mary », « AD CS ESC1 », « chemin vers le domaine en 3 étapes »,
avec la commande à copier ou l'outil à ouvrir. Un mot de passe trouvé plus tard fait apparaître les droits de ce compte
sans relancer la collecte. Le mot de passe n'est jamais écrit dans la commande (`<MDP>`), et rien n'est lancé sans toi.

La collecte BloodHound est aussi lue pour :
- les **GPO modifiables** : la quête compte les machines où la GPO s'applique (OU et conteneurs, `CN=Computers` compris)
  et prépare la commande pyGPOAbuse qui t'ajoute administrateur local au prochain rafraîchissement ;
- les **relations de confiance** qui acceptent les comptes de ton domaine. Dans la même forêt et sans filtrage SID :
  `impacket-ticketer` (ticket doré avec SID history). Sinon les SID d'administration sont filtrés, et la quête propose
  d'énumérer l'autre domaine avec ton compte, en commençant par le Kerberoasting ;
- les **sessions** : une session d'un administrateur du domaine sur une machine (hors contrôleur de domaine) devient une
  quête avec la commande NetExec qui lit LSASS (`-M lsassy`), à lancer avec un compte administrateur local.

Ça reste une lecture simplifiée (blocage d'héritage des GPO et filtres WMI/sécurité ignorés, par exemple), pas un
remplacement de BloodHound CE pour une analyse fine.

### Recherche d'exploits et CVE

Il n'y a pas de base de CVE locale (sauf le catalogue KEV, voir plus bas). Après chaque scan nmap, ChocoScan interroge
l'[API du NVD](https://nvd.nist.gov/developers/vulnerabilities) pour chaque produit (grâce au CPE de
nmap) et compare lui-même la **version exacte** aux plages vulnérables.

Les **applis web derrière un reverse proxy** (Langflow, LiteLLM, Ollama, Grafana, Gitea, Jenkins,
WordPress…) sont cherchées aussi : leur version vient de WhatWeb, de httpx (`-td`) ou de l'outil
**Versions des applis web** (`chocoscan webver`, dans la Recon complète), qui demande sa version à
chaque appli par les routes qu'elle expose (`/api/v1/version`, `/health/readiness`, `/openapi.json`…) et lit
celle de Next.js dans les scripts de la page d'accueil.

- **Pas de version précise, pas de CVE.** ChocoScan se méfie aussi de ce que nmap écrit : « Samba smbd 4.6.2 » est
  un texte fixe donné à tout Samba récent (ignoré), « 5.5.5-10.11.14-MariaDB » est un MariaDB 10.11.14, et
  « 9.6.0 or later » n'est pas une version (CVE *à vérifier*, seulement si un exploit existe ou si elle est au KEV).
- Une CVE n'est **probable** que si la version est dans la plage, que l'attaque se fait **à distance**
  et qu'il existe un **exploit public** ou une **exploitation connue** (CISA KEV, badge 🔥).
- Le reste passe en **à vérifier**, masqué par défaut : version partielle, paquet Ubuntu/Debian/RHEL
  (correctif souvent **rétroporté**), attaque locale, aucun exploit connu.
- Chaque résultat garde ses deux actions les plus utiles sur la ligne ; les autres sont dans le menu **⋯**.
- **Vérifier** lance une commande de preuve ([`checks.yaml`](chocoscan/checks.yaml)) : la CVE passe
  en *confirmé* ou *écarté*. **⬇ Vérification .sh** l'exporte en script autonome.
- **ⓘ Détails** ouvre ce que renvoie le NVD : description complète, score et vecteur CVSS (lien vers
  la calculatrice du FIRST), CWE, et les liens de référence triés (exploits, correctifs, avis) avec leurs tags.
- **⬇ Exploit EDB-xxxxx** copie l'exploit public depuis la copie locale d'Exploit-DB dans
  `workspaces/<cible>/exploits/`, **sans droit d'exécution**. Relis-le avant de le lancer (**▶ Lancer** ou l'atelier). Seul le [pilote automatique](#automatiser--playbooks-et-pilote-automatique) en lance un sans clic.
- **🗄️ Placard à CVE** : Exploit-DB est loin d'avoir tous les PoC. Cherche une CVE ou un produit sur GitHub
  (bouton **PoC GitHub** d'une CVE, ou en bas de l'onglet), ou colle le lien que tu as trouvé toi-même : dépôt,
  dossier, fichier ou gist. Le code est téléchargé dans `~/.chocoscan/placard/` et reste disponible pour **toutes
  tes cibles**. **⬇ Copier dans la cible** le met dans `exploits/`, prêt à adapter et à lancer. **Lis-le d'abord** :
  il existe de faux PoC piégés. Rien ici ne s'exécute sans toi, même avec 🚀 Tout lancer.
- **🧪 Atelier Scripts / PoC** : écris, modifie et lance un script Python ou shell du workspace.
  `{target}`, `{domain}`, `{url}`, `{lhost}`, `{lport}` et `{ws_dir}` sont remplacés dans les arguments,
  et le script passe par le pivot si le routage est actif. Un script Python part avec le **Python du système**
  (celui de Kali, avec impacket et requests), même quand ChocoScan est installé avec `pipx`.

**L'IP redirige vers un nom ?** Un exploit web lancé sur `http://10.10.11.5` ne reçoit alors que la redirection
vers `http://box.htb` (code 302), jamais la page, et peut annoncer à tort que la cible n'est pas vulnérable.
Quand nmap a vu cette redirection, ChocoScan demande quoi viser avant de lancer le script : **Viser box.htb**,
**Garder l'IP**, ou **Régler le fichier hosts** si le nom n'y mène pas encore à la box. La question est la même
pour **▶ Lancer**, **▶ Tenter l'accès**, l'atelier et les PoC des quêtes ; `{url}` donne directement le nom.
Le pilote automatique, lui, vise le nom s'il est dans le fichier hosts, sinon il garde l'IP et le signale.
Un module Metasploit garde l'IP : tape `set VHOST box.htb` avant `run`.

**Technos courantes ↔ CVE KEV récentes.** Pour IIS / ASP.NET, Exchange, SharePoint et RDP, la version
visible ne dit rien du niveau de correctifs (« IIS 10.0 » couvre tous les Windows Server depuis 2016,
`X-AspNet-Version: 4.0.30319` ne donne pas le build de System.Web.dll). ChocoScan garde donc une copie
locale du [catalogue KEV de la CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
(miroir GitHub `cisagov/kev-data` en secours) et, dès que l'une de ces technos est détectée, même sans
version, remonte les CVE **ajoutées au KEV ces trois derniers mois** : en *à vérifier*, avec le badge
**KEV récente · vérifier le build**, toujours visibles et notées dans le journal. Exemple : IIS 10 sur
HTB DarkTrust → CVE-2026-142748 (.NET Framework, KEV du 2026-12-09).

**searchsploit** cherche chaque logiciel de la cible, services et applis web, **sous le nom que lui donne
Exploit-DB** : nmap écrit « Microsoft IIS httpd 6.0 », « HttpFileServer httpd 2.3 » ou « MiniServ 1.910 », et ces mots
exacts ne trouvent rien. La fenêtre de l'outil propose les logiciels trouvés, et les résultats qui ne parlent que d'une
extension (plugins WordPress) ou d'une appli écrite en PHP sont écartés.

Les réponses du NVD restent 24 h en cache, le catalogue KEV 12 h. L'onglet a aussi nmap `--script vuln` et
nuclei (dont `-tags takeover`).

<p align="center"><img src="docs/img/recherche-exploits.png" width="820" alt="CVE du NVD triées par confiance : CVSS, 🔥 exploitée (CISA KEV), exploit public, boutons Vérifier, Analyser et Exploit EDB"><br><sub><i>CVE du NVD triées par confiance : CVSS, 🔥 exploitée (CISA KEV), exploit public, boutons Vérifier, Analyser et Exploit EDB</i></sub></p>

### Tests web guidés et mode quête

Quand aucune CVE ne colle, l'outil **Tests web guidés** (onglet Énumération, ou `chocoscan webprobe`)
essaie chaque paramètre trouvé : lecture de fichier (LFI), injection de template (SSTI), injection
de commandes (en option en aveugle), injection de code Python et **XXE** (quand le paramètre est du
XML brut ou encodé en base64, comme sur HTB BountyHunter). C'est de la détection : une lecture de
`/etc/passwd` ou un calcul effectué par le serveur. Ce qui réagit s'ouvre dans le **Repeater** avec
la requête exacte, et l'exploitation reste à toi. Pour un formulaire POST, donne la page et son
corps (`ip=127.0.0.1`).

**Contourner un filtre d'upload** (onglet Énumération, ou `chocoscan upload-probe`) dépose un script
qui n'affiche qu'un jeton, en variant extension (`.phtml`, `.phar`, `.pht`, double extension comme
`shell.php.jpg`), casse et Content-Type, avec ou sans en-tête `GIF89a`. Un upload simplement accepté
(code 200) ne suffit pas : l'outil devine ensuite où le fichier a pu atterrir (dossiers usuels, ou
nom vu dans la réponse) et vérifie que le jeton s'y lit avant de remonter un résultat. Rien ne part
sans toi : le script accepte un paramètre `?c=` pour lancer une commande, mais seule la quête générée
le propose.

**Sonder une API GraphQL** (onglet Énumération, ou `chocoscan graphql-probe`) teste l'introspection
(le schéma complet, requêtes et mutations avec leurs arguments, en une seule requête quand le serveur
ne l'a pas coupée) et le batching (plusieurs requêtes dans un seul POST, pour contourner une limite
de tentatives). Donne l'endpoint s'il est connu (`/graphql`), ou une URL de base avec l'option deviner
pour essayer les chemins usuels. Détection seulement : rejouer une mutation trouvée se fait à la main
dans le Repeater, où la quête générée pré-remplit déjà la requête.

**Écoute SSRF / injections aveugles** (onglet Énumération) ouvre un serveur HTTP qui note chaque requête reçue
(méthode, chemin, en-têtes, corps). En CTF ou en labo, l'IP de ton VPN (tun0) suffit, sans service externe comme Burp
Collaborator ou interactsh : donne-la à la cible dans le paramètre testé (SSRF, webhook, import d'URL) ou dans une charge
aveugle. Chaque requête apparaît dans les résultats dès qu'elle arrive, sans attendre l'arrêt du job.

Les **quêtes** commencent dès l'énumération : paramètres à tester, dépôt `.git` exposé, page de
connexion, partage SMB, identifiant à essayer, avec à chaque fois pourquoi. Le bouton
**🗺️ Quêtes** en haut les coupe, cible par cible, pour faire une box sans aide. Les cinq meilleures pistes
sont affichées, puis **Voir tout** ; les CVE d'un même service tiennent sur une seule piste. Le tableau de
bord les montre toutes, les autres onglets seulement celles qui les concernent.

### Accès initial et shells

Générateur de reverse shells (IP `tun0` détectée), **listener netcat** intégré, hydra SSH,
NetExec pour tester un identifiant sur SMB, WinRM, LDAP, MSSQL, RDP, SSH ou FTP, hashcat, john,
Evil-WinRM et xfreerdp.

**✉️ Parler à un serveur mail.** Quand 25, 465 ou 587 est ouvert, **Interroger le serveur mail** (onglet Énumération)
demande à swaks le nom du serveur, ce qu'il propose et si une adresse existe, sans envoyer de message. **Envoyer un
e-mail** (onglet Accès initial) écrit à une adresse de la cible, avec ou sans fichier : c'est l'étape des labs où un
utilisateur simulé lit ses messages. Le destinataire doit être dans le scope, car un serveur mal réglé relaierait
sinon le message sur Internet. Sur une vraie mission, il faut que le client l'ait autorisé par écrit.

**Casser un fichier protégé.** Dans **Rapatrier un fichier** (onglets Accès initial et
Post-exploitation), le bouton **Casser** sur une clé SSH, une
archive `.zip`, une base KeePass (`.kdbx`), un document Office (`.doc`/`.docx`/`.xls`/`.xlsx`/`.ppt`/`.pptx`
protégé par mot de passe), un PDF ou un volume LUKS rapatrié détecte le type, enchaîne le bon
convertisseur (`ssh2john`, `zip2john`, `keepass2john`, `office2john`, `pdf2john`, `luks2john`) puis
john avec la wordlist : le mot de passe trouvé est ajouté tout seul aux identifiants. VeraCrypt n'est
pas détecté automatiquement (le volume est conçu pour ressembler à des données aléatoires, déni
plausible oblige) : le champ **Forcer le type** du dialogue de lancement permet de le préciser à la
main (utile aussi pour corriger un fichier mal détecté). Et dans l'onglet **Identifiants**, le bouton
**Casser** sur un hash bascule tout seul sur john quand hashcat n'a pas de mode pour ce format
(yescrypt des `/etc/shadow` Linux récents, par exemple).

**Choisir et adapter l'exploit.** Sur une CVE, le bouton **🎯 Adapter l'exploit** rassemble les
exploits candidats repérés dans les champs déjà remplis (checks.yaml, références « Exploit » du NVD) :
pour un module **Metasploit**, le bloc prêt à coller dans `msfconsole` (`use` / `set RHOSTS` /
`set LHOST`…), options déjà remplies depuis le workspace (cible, IP `tun0`, port d'écoute) ; pour un
exploit public **Exploit-DB**, la copie dans le workspace en un clic. Et une fois l'exploit copié,
**🎯 Adapter à la cible** lit son code et liste les valeurs en dur à régler (RHOST, RPORT, LHOST,
LPORT, URL) avec la valeur suggérée à côté — fini de relire tout le PoC pour trouver quoi changer.
**▶ Ouvrir msfconsole** charge le module avec ses options, sans taper `run` ; **▶ Lancer** exécute
l'exploit Exploit-DB récupéré. Hors pilote automatique, rien ne part sans ton clic.

**Bureau à distance.** NetExec (`nxc rdp`) ne fait que vérifier qu'un identifiant ouvre le RDP ;
**xfreerdp** ouvre la vraie session graphique, avec le certificat auto-signé ignoré par défaut.

<p align="center"><img src="docs/img/acces-initial.png" width="820" alt="Accès initial : « ⚡ Tout préparer » sert le payload, lance le listener et donne la commande à exécuter"><br><sub><i>Accès initial : « ⚡ Tout préparer » sert le payload, lance le listener et donne la commande à exécuter</i></sub></p>

Quand un shell tourne, des boutons sous la console envoient les commandes classiques :

- **Linux** : PTY python3 ou `script`, `TERM` + `stty rows/cols` à la taille de la console,
  « Qui suis-je », linpeas, et pour les conteneurs « Conteneur ? » (.dockerenv, cgroup,
  docker.sock, capacités, compte de service K8s), **deepce**, **CDK** et « Jeton K8s » ;
- **Windows** : `whoami /all`, passage en PowerShell, « Tâches planifiées » (`schtasks`), winPEAS ;
- et Ctrl-C. Le champ sous la console envoie une ligne dans le shell ; **Clavier direct (PTY)** y
  envoie chaque touche.

Sous Linux, deux boutons cherchent ce qui se lance tout seul :

- **Tâches planifiées** lit les crontabs, `cron.daily` et les autres dossiers, les timers systemd, `at`,
  incron et les superviseurs. La fin, **MODIFIABLE PAR TOI**, liste ce que ton compte peut changer.
- **Surveiller root (70 s)** affiche les programmes que les autres comptes lancent, comme pspy mais sans
  rien déposer sur la cible. Il montre le cron de root même si sa crontab est illisible.

Plusieurs shells peuvent tourner en parallèle : la barre **Shells** permet de passer de l'un à l'autre,
de les nommer et de revoir leur historique.

Un shell reçu s'utilise aussi depuis ton terminal ou un script, pendant que ChocoScan tourne :

```bash
export CHOCOSCAN_TOKEN=…                      # ce qui suit « #t= » dans l'URL affichée au lancement
ls ~/.chocoscan/workspaces/<cible>/jobs/      # <job> est le nom du fichier .log du listener, sans « .log »
chocoscan shell <job> --ws <cible>            # une invite ; « exit » détache sans fermer le shell
chocoscan shell <job> --ws <cible> --cmd id   # une seule commande
```

<p align="center"><img src="docs/img/console-listener.png" width="820" alt="Listener netcat : shell reçu de la cible, id et sudo -l tapés dans la console, boutons PTY, linpeas, conteneur…"><br><sub><i>Listener netcat : shell reçu de la cible, id et sudo -l tapés dans la console, boutons PTY, linpeas, conteneur…</i></sub></p>

**Autres raccourcis.**

- **Mots de passe par défaut** : dans l'onglet **Workspace & rapport**, le bouton **🔑 Défaut** à côté d'un service essaie
  une courte liste de classiques (Tomcat, SSH, FTP, MySQL, PostgreSQL, MSSQL, VNC, Redis), sans force brute.
- **Commandes d'un service** : le bouton **📋 Commandes**, sur chaque port du tableau de bord et de **Workspace &
  rapport**, ouvre la checklist sur les cases qui parlent de ce service (mail, Telnet, Oracle, Memcached…), avec son IP.
- **Pass-the-hash** : Evil-WinRM, PsExec et WmiExec acceptent un hash NTLM récolté.
- **Scripts `vuln` de nmap** : une faille prouvée (MS17-010, vsftpd…) devient une CVE confirmée, avec
  son exploit proposé.

#### Reverse shell en un clic

Dans le panneau **Reverse shells**, vérifie LHOST et LPORT, choisis la cible (Linux ou Windows)
et clique sur **⚡ Tout préparer**. ChocoScan :

1. écrit le payload (`rev.sh` ou `rev.ps1`) et le sert sur un port HTTP libre ;
2. lance le listener et ouvre sa console ;
3. affiche la commande à exécuter sur la cible (`curl … | bash`, ou
   `IEX(New-Object Net.WebClient).DownloadString(…)` sous Windows), avec un bouton **Copier**.

Un deuxième clic réutilise le serveur et le listener encore en attente. Si le port est déjà pris,
ChocoScan le dit et ne lance rien. En script : `POST /api/workspaces/<cible>/revshell` avec
`lhost`, `lport` et `os` (LHOST détecté s'il est vide).

### Pivot

- **chisel** (serveur, `--reverse`) : l'aide donne la commande client pour un proxy SOCKS5 ou un
  port précis ;
- **ligolo-ng** (proxy) : l'interface ligolo se pilote depuis la console du job, avec la route
  `ip route add` à ajouter ;
- **sshuttle** : un sous-réseau interne routé à travers un pivot SSH, comme un VPN ;
- **proxy SOCKS SSH** (`ssh -D`) ;
- **reGeorg / Neo-reGeorg** : un proxy SOCKS via un simple accès web, sans shell interactif ni socket à
  ouvrir sur la cible — juste un fichier (`tunnel.jsp/.php/.aspx`) uploadé sur son serveur. « Générer les
  scripts de tunnel » les dépose dans `~/tools/peas` (servis par « Servir linpeas/winpeas ») ; une fois
  le fichier qui correspond uploadé sur la cible (webshell existant, upload non filtré, LFI vers RFI…),
  « reGeorg / Neo-reGeorg » s'y connecte et ouvre le proxy.

Le sous-réseau interne (`{pivot_subnet}`) se règle une fois. Les machines internes deviennent des
cibles à part, regroupées par réseau dans la vue d'ensemble.

- **Tunnel** : choisis le tunnel monté (son état est réellement testé), puis coche le routage. Scans,
  Repeater et vérification des CVE passent alors par lui, avec proxychains pour un proxy SOCKS.
  Une machine interne (« Atteinte en passant par » une autre cible) sort d'elle-même par le tunnel de cette
  cible, de proche en proche, et ChocoScan prévient quand aucun n'est debout.
- **Réseau interne vu depuis la cible** : des commandes de lecture partent dans le shell, et ChocoScan
  en tire les sous-réseaux, les voisins, les ports en écoute et les prochaines cibles.
- **Balayage actif du sous-réseau** : un voisin qui n'a encore jamais parlé à la cible n'apparaît ni dans
  l'ARP ni dans les connexions établies, ce qui arrive souvent avec un autre conteneur sur le même pont
  Docker. ChocoScan ouvre alors une vraie connexion TCP vers chaque hôte du sous-réseau (un ping sweep qui
  n'a pas besoin de `ping`, sans privilège ICMP requis, ni de nmap) et regarde une trentaine de ports
  utiles : web, bases de données, SMB/RDP, et surtout l'API Docker (2375/2376) ou Kubernetes
  (6443/10250), dont l'accès donne en général un accès root immédiat. Deux commandes prêtes à coller ou à
  lancer dans le shell actif : un script Python3 (rapide, en parallèle) et un repli en bash pur
  (`/dev/tcp` + `xargs -P`) si Python3 n'est pas installé — aucune ne nécessite une sortie Internet
  depuis la cible. Limité à 1024 adresses (un /22) pour rester « léger » ; « Analyser » ajoute les hôtes
  trouvés aux cibles déjà repérées, sans écraser la carte existante.
- **Double pivot (Pro Labs, réseaux imbriqués)** : une fois sur une machine elle-même atteinte en passant
  par un premier pivot, une quête « Pivoter encore plus loin » rappelle de regarder si elle voit un réseau de plus.
  Elle ne donne pas de commande toute faite : cette machine ne joint en général pas ton LHOST directement, et la
  quête renvoie à la documentation de ligolo-ng.

<p align="center"><img src="docs/img/pivot.png" width="820" alt="Pivot : chisel, ligolo-ng, sshuttle et proxy SOCKS SSH"><br><sub><i>Pivot : chisel, ligolo-ng, sshuttle et proxy SOCKS SSH</i></sub></p>

### Post-exploitation

**Servir linpeas/winpeas** ouvre un serveur HTTP sur `~/tools/peas` (mets-y aussi `deepce.sh`, `cdk`,
`les.sh` pour linux-exploit-suggester, et les binaires `agent` (ligolo-ng) et `chisel`) ; les boutons
du shell téléchargent depuis ta machine. Le bouton « linpeas » le dépose dans `/tmp` et le rend
exécutable, sans le lancer : tape ensuite `/tmp/linpeas.sh`. Les boutons « ligolo agent » et
« chisel client » vont plus loin : ils téléchargent le binaire **et** le connectent directement à
ton ligolo-proxy ou chisel-server déjà lancé (onglet Pivot) — un seul clic, sans rien taper à la
main sur la cible. Le tunnel tourne en arrière-plan : ton shell reste libre, et les premières lignes de son journal
disent si la connexion a marché (sous Linux, il est dans `/tmp/agent.log` ou `/tmp/chisel.log`). Si le dossier n'existe pas ou ne
contient ni linpeas ni winPEAS, la fenêtre Lancer le signale (sinon la cible n'aurait que des 404) :
récupère-les sur [PEASS-ng](https://github.com/peass-ng/PEASS-ng/releases). **ChocoPrivesc** corrèle une sortie
linpeas/winPEAS avec GTFOBins et LOLBAS. Dans la console, « Importants » lit les couleurs de
linpeas : les vecteurs à 95 % (rouge sur jaune) remontent en tête.

**🗺️ Quêtes (après l'accès)** : un journal de missions à valider, façon RPG, pour ne jamais rester sans « prochaine
action » une fois le shell obtenu.

- La **ligne principale** donne le cap (prendre pied → user.txt → élever les privilèges → root.txt) et se coche toute
  seule quand le journal et les shells montrent que l'étape est faite.
- Chaque piste de la sonde PrivEsc devient une **quête secondaire** avec sa commande : celle de GTFOBins pour un
  `sudo NOPASSWD` sous Linux ; sous Windows, GodPotato ou PrintSpoofer pour `SeImpersonatePrivilege`, `msiexec` pour
  `AlwaysInstallElevated`, `reg save` pour `SeBackupPrivilege`. **▶ Shell** l'envoie dans le shell actif, et rien ne part
  sans ton clic.
- Un mot de passe trouvé devient une quête : le rejouer sur les autres comptes. **🔑 Tester** le fait avec `su` dans le
  shell actif et marque les identifiants qui marchent comme valides.
- Une **clé API ou un jeton** reconnu à sa forme (clé AWS, jeton GitHub/GitLab/Slack, clé Google, clé API OpenAI,
  clé API Stripe, jeton npm, chaîne de connexion Azure Storage, compte de service GCP, SECRET_KEY Flask, JWT, clé
  privée, URI avec identifiants) devient aussi une quête avec la commande qui en vérifie l'usage tout de suite :
  `aws sts get-caller-identity` pour une clé AWS, l'API `/user` pour un jeton GitHub/GitLab, `auth.test` pour un jeton
  Slack, `/v1/models` puis `/v1/files` pour une clé OpenAI (sk-, sk-proj-, sk-svcacct-, sk-admin-), Basic Auth pour
  une clé Stripe, `/-/whoami` pour un jeton npm, `az storage container list` pour Azure Storage, `gcloud auth
  activate-service-account` pour un compte de service GCP, un cookie forgé avec `flask-unsign` pour une SECRET_KEY
  Flask, décodage + cassage (hashcat) pour un JWT, `ssh -i` pour une clé privée. Ces valeurs viennent de la cible :
  elles sont toujours citées, donc un secret piégé n'exécute rien sur ta machine quand tu colles la commande.
- Une **clé AWS trouvée** et un **bucket S3 repéré ailleurs pendant la recon** (cloud_enum) se rejoignent tout seuls :
  une quête propose directement `aws s3 ls` sur ce bucket précis avec la clé en main, plutôt que de laisser les deux
  informations séparées dans des onglets différents.
- **Dans un conteneur**, chaque façon d'en sortir a sa quête et sa commande : socket Docker monté, conteneur privilégié,
  disque de l'hôte visible, **CAP_SYS_ADMIN** (évasion par `release_agent` d'un cgroup v1, sans `--privileged`),
  **CAP_SYS_MODULE** (chargement d'un module noyau par `insmod` : root direct sur l'hôte), **CAP_DAC_READ_SEARCH**
  (exploit historique **shocker** via `open_by_handle_at`, source embarquée et compilée à la volée avec `cc`),
  **namespace PID partagé** avec l'hôte (`--pid=host` → `nsenter` sur son PID 1), **runc/containerd vulnérables**
  (CVE-2019-5736, CVE-2024-21626, CVE-2020-15257), **confinement désactivé** (seccomp/AppArmor `unconfined`),
  **user namespaces** non privilégiés et **montages** hôte collés par erreur. S'il n'y a pas de sortie évidente, une
  piste d'orientation la remplace (variables d'environnement, passerelle de l'hôte).
- Un compte ordinaire dans le **groupe root** (`uid=1000 gid=0(root)`, fréquent en conteneur) a sa quête : la sonde liste
  les fichiers de root que ce groupe peut écrire ou lire (`/etc/passwd`, `/etc/sudoers`, dossiers montés…). Si
  **`no_new_privs`** est actif, une autre quête prévient que SUID, sudo et `su` ne donneront rien.
- La sonde repère aussi les services internes et les tâches cron de root. **🔌 Tunnel direct** monte un tunnel SSH SOCKS
  avec un identifiant déjà valide et l'active comme route, pour atteindre un service interne en un clic.

Tu coches ou masques les pistes secondaires à la main ; la progression est rappelée sur le tableau de bord.

Avant même d'avoir un shell, les quêtes couvrent aussi l'**entrée** : chaque CVE repérée par le
lookup NVD (version qui colle) et chaque résultat `searchsploit` devient une piste priorisée. Sur
une quête PoC, **⬇ Récupérer le PoC** télécharge le code depuis Exploit-DB dans le workspace et
l'affiche pour que tu le lises ; **▶ Lancer** l'exécute avec la cible pré-remplie, uniquement après
que tu aies vu le code, en restant dans le scope de la mission et sans passer par un shell.

**Triage PrivEsc** : **🔍 Sonder le shell actif** lance des commandes de lecture dans le shell et en
tire les pistes. Tu peux aussi coller une sortie à la main.

- **Linux** : sudo (même les longues règles que `sudo -l` coupe en plusieurs lignes), SUID, capabilities, groupes,
  docker.sock, ports internes, conteneur, fichiers et dossiers inscriptibles hors de ton compte. Un fichier que root
  utilise (crontab, unité systemd, script de démarrage, règle incron) et que ton compte peut modifier passe en tête,
  avec la commande pour voir qui l'appelle.
- **Root par ses tâches et ses programmes** : cron à risque (joker `*`, commande sans chemin complet, script relatif),
  règles `incron`, processus lancés hors des dossiers système, programmes avec un débogueur ouvert (Node `--inspect`,
  Java JDWP, debugpy, port de débogage de Chrome).
- **Configuration** : variables que `sudo` laisse passer (`env_keep`, `SETENV`), partages NFS `no_root_squash`. Pour un
  programme système autorisé par sudo, la commande proposée affiche sa version et son aide.
- **Windows** : privilèges et groupes du compte.

**📦 Hub de transfert de fichiers** : dépose tes outils, sers-les en HTTP ou en SMB, puis copie la
commande de téléchargement adaptée à la cible ou envoie-la dans le shell actif.

**Flags** : un flag lu dans un shell (`cat user.txt`, `type root.txt`, `HTB{…}`, ou le nom d'un Pro Lab ou d'un
Fortress comme `DANTE{…}`) va tout seul dans le journal, une seule fois. Si rien ne prouve que c'en est un (un MD5
affiché par `cat`, par exemple), ChocoScan pose la question et **🏁 Enregistrer le flag** l'ajoute. Un flag qui
n'est ni user.txt ni root.txt ne valide aucune étape : l'énumération continue.

**Secrets de l'environnement** (onglet Accès initial) aide à ramasser les secrets une fois le shell obtenu, sans tout
taper à la main. Les commandes ne font que lire, et rien n'est envoyé dehors :

1. choisis Linux ou Windows : chaque bouton a sa commande de lecture (variables d'environnement, `/proc/*/environ`,
   fichiers `.env`, `config.php`, `settings.py`…, bases SQLite comme `langflow.db`, profil Firefox, historiques de shell) ;
2. **Lancer** l'envoie dans le shell actif, ou **Copier** si le shell est ailleurs ;
3. colle la sortie dans **Analyser une sortie** : les secrets probables s'affichent masqués, et **Enregistrer** les range
   dans les Identifiants.

Sont reconnus : clés d'API, jetons GitHub et JWT, clés AWS, URI avec identifiants, clés privées, et les affectations
`NOM=valeur` ou clés JSON dont le nom parle. Une clé privée est gardée en entier, même lue dans un JSON ou un YAML : le
bouton **SSH 🔑** des Identifiants l'écrit avec les bons droits et ouvre SSH. Un nom qui finit par `password`, `passwd` ou `pwd` donne un **mot de
passe** réutilisable, avec le compte lu dans le `…_USER` (`_USERNAME`, `_LOGIN`) du même préfixe s'il n'y en a qu'un. Un
champ `encrypted…` d'un profil Firefox n'est décodé que s'il redonne du texte lisible, et un bout de code
(`os.environ[…]`, `$_POST[…]`) n'est pas pris pour une valeur.

Sont aussi lus, avec leur login quand il est là : les mots de passe d'un fichier PHP (`define`,
`'password' =>`), d'un `Unattend.xml` (base64 décodé), d'une URL ou d'un formulaire (`user=bob&password=…`), d'un
script PowerShell (`ConvertTo-SecureString`, avec le compte du `PSCredential`), d'un `web.config`, d'un `.netrc` ou
d'un `.pgpass`, et ceux qu'un historique ou une liste de processus montre en ligne de commande (`sshpass`, `mysql -p`,
`curl -u`, `net use`, `net user … /add`, `smbclient -U user%…`, `ldapsearch -w`, `PGPASSWORD=…`, `echo … | sudo -S`).
Une commande dédiée affiche en clair le SSID et le mot de passe de chaque **profil Wi-Fi mémorisé** sur un host Windows
déjà compromis (`netsh wlan show profile … key=clear`, droits admin requis) : fiable en anglais seulement (netsh traduit
ses libellés selon la langue de Windows). Côté Windows, la sortie de `whoami /all` signale les groupes sensibles (Backup Operators, Server Operators, DnsAdmins, AD Recycle Bin…).

La même analyse reconnaît aussi :

- les **hashes** d'un dump de table (bcrypt, phpass, argon2…), de `/etc/shadow` ou d'un `htpasswd`, enregistrés avec leur
  utilisateur et prêts à casser. Un MD5, SHA-1 ou SHA-256 sans préfixe est reconnu dans une ligne de table ou un `INSERT`
  qui nomme le compte ; la commande « Comptes d'une base MySQL/MariaDB » affiche les tables à coller ;
- les lignes de la table `user` de **Gitea/Forgejo** (commande « Comptes Gitea/Forgejo »), converties au format hashcat
  (`-m 10900`) : **Enregistrer**, puis **Casser** dans les Identifiants ;
- la version de **Docker, runc et containerd**, et des outils souvent derrière sudo ou un SUID (**sudo, pkexec, screen,
  needrestart, snapd**) : « Ajouter comme cible CVE » lance la recherche NVD dessus, alors qu'aucun scan de ports ne les
  voit. Une application nommée avec sa version (« Gitea Version: 1.21.0 » recopié d'un pied de page) marche aussi ;
- la commande **« Logiciels installés (CVE) »** colle `dpkg -l`, `rpm -qa` ou `apk info -v` (celui qui existe) et la
  distribution lue dans `/etc/os-release` ; les paquets reconnus (**OpenSSL/libssl, Bash, glibc, curl/libcurl,
  OpenSSH, Python, Perl, Git, SQLite, BusyBox, GnuPG, Node.js, PHP, zlib, polkit**…) deviennent eux aussi une cible
  CVE, exactement comme un service vu par nmap. Très utile dans un conteneur : une image minimale (Alpine, Debian
  slim) traîne souvent une version ancienne d'une de ces bibliothèques ;
- la commande **« Secrets de build (docker history) »** liste les images locales et colle l'historique complet de
  leurs layers (`docker history --no-trunc`) : les `ENV`/`ARG` passés au build (mots de passe, clés API) y restent
  visibles même retirés du Dockerfile final.

Et ailleurs, sans rien coller : la version de Roundcube est lue dans sa page de connexion, « 🎯 Par où commencer » (onglet
Recherche d'exploits) liste aussi les CVE sans exploit repéré pour chercher un PoC sur GitHub, et un mot de passe
enregistré s'ouvre en Basic Auth dans le Repeater.

**Fichiers d'un partage.** Ceux que « SMB rapatrier les fichiers » télécharge sont fouillés tout seuls : texte, Word,
Excel, PowerPoint, LibreOffice et PDF (ce dernier avec `pdftotext`, du paquet `poppler-utils`). Les mots de passe
trouvés, en français comme en anglais, arrivent dans les Identifiants, et les noms d'hôte dans la fenêtre **Noms d'hôte
trouvés**. Pour un partage NFS monté ou un autre dossier, `chocoscan secrets /mnt/nfs` affiche les deux. Il lit
5 000 fichiers au plus et prévient s'il en reste.

**Rapatrier un fichier** (onglets Accès initial et Post-exploitation) fait revenir un fichier de la cible
**par la console du shell**, sans ouvrir de port ni installer d'outil : indique son chemin (ex. `langflow.db`),
et **Lancer** envoie dans le shell la commande qui l'encode en base64. La cible l'imprime entre deux
marqueurs ; **Récupérer depuis la console** le décode et le range dans `loot/` du workspace (`base64` suffit
côté Linux, PowerShell côté Windows). Pour des fichiers de quelques Mo au plus : tout passe par la console.

**Analyser un fichier.** Au même endroit, dépose un fichier de ta machine (capture, image ou programme d'un challenge
Root-Me ou HTB) ou prends un fichier déjà rapatrié, puis clique sur **Analyser**. ChocoScan reconnaît son type par son
contenu et le lit sans jamais l'exécuter :

| Fichier | Ce qui en sort |
|---|---|
| Capture réseau (`.pcap`, `.pcapng`) | mots de passe en clair (FTP, Telnet, HTTP, POP3, IMAP, SMTP, SNMP), hashes NetNTLM, fichiers transférés en HTTP et FTP, noms DNS |
| Image ou son | métadonnées, données ajoutées après la fin, texte ou fichier dans les bits faibles (PNG 8 bits, BMP), hauteur truquée d'un PNG, fichier caché par `steghide` sans mot de passe |
| Programme (ELF, PE) | NX, PIE, canari, RELRO, ASLR, DEP, fonctions dangereuses, chaînes intéressantes, UPX, PyInstaller, .NET |
| Archive, base SQLite, document, texte | contenu, mots de passe et hashes |

Les flags sont cherchés partout, même en base64, en hexadécimal, en ROT13 ou à l'envers. Les identifiants vont dans
**Identifiants**, les fichiers extraits dans `loot/extraits/`. Pour une image de disque, une copie de mémoire ou un APK,
il te donne la commande de l'outil adapté. Le trafic chiffré (HTTPS, SSH) n'est pas déchiffré.

**Déchiffrer un profil Firefox** (mêmes onglets) : une fois `key4.db` + `logins.json` (profil récent) ou
`key3.db` + `signons.sqlite` (vieux profil) rapatriés par le bouton ci-dessus, le panneau les repère tout
seul par leur contenu (même renommés en double) et affiche les identifiants en clair, sans passer par un
autre shell ni un outil externe comme `firefox_decrypt`. Vérifié sur des profils écrits par la bibliothèque
de Mozilla (NSS), aux formats de Firefox 75 à 144. Si le profil a un Primary Password : tape-le, ou lance
« Casser avec une wordlist », qui utilise tous les cœurs du processeur et affiche son avancement.
Les identifiants trouvés sont ajoutés tout seuls aux Identifiants.

**Ouvrir une base KeePass** (même onglet) : une fois un `.kdbx` rapatrié et son mot de passe maître
connu ou cassé (bouton **Casser** dans **Rapatrier un fichier**, `keepass2john` + john), le panneau l'ouvre directement et
liste titre/utilisateur/mot de passe/URL de chaque entrée — pur Python (`cryptography` pour AES/ChaCha20,
`argon2-cffi` pour le KDF Argon2d/Argon2id). Les formats **KDBX 4** et **3.1** (celui que KeePass 2 écrit
encore tant que la base ne demande pas Argon2) sont lus, avec le mot de passe maître seul : fichier de clé,
compte Windows et chiffrement Twofish ne sont pas gérés. Les anciens mots de passe gardés par la base sont
listés aussi, « (ancien) » au bout du titre.
Les identifiants trouvés sont ajoutés tout seuls aux Identifiants.

**Déchiffrer des mots de passe Chrome/Chromium/Edge/Brave** (même onglet) : une fois le fichier
`Login Data` (SQLite, dossier `Default/` du profil) rapatrié, le panneau le déchiffre sans aucun mot de
passe à fournir — mais seulement si le navigateur tournait sous **Linux sans trousseau de bureau
déverrouillé** (serveur, conteneur, VM minimale : le cas fréquent d'une machine HTB/CTF), le seul où
Chromium retombe sur une clé fixe et documentée publiquement plutôt que sur une clé liée à la session.
Windows (DPAPI), macOS (Keychain) et Linux avec un trousseau libsecret/KWallet déverrouillé ne sont pas
gérés : il faut alors un accès direct à la machine cible (SharpChrome/Mimikatz existent déjà pour
Windows), une architecture différente de celle de ChocoScan. Les entrées hors de ce cas sont signalées
avec une erreur au lieu d'être ajoutées ; les autres sont ajoutées tout seuls aux Identifiants.

<div align="center"><img src="docs/img/console-linpeas.png" width="600" alt="Sortie linpeas filtrée sur les lignes importantes"></div>

### Wi-Fi : du scan à la nouvelle cible

Sur les réseaux que la mission t'autorise à tester (onglet masqué en bug bounty) :

1. **Reconnaissance** : libérer la carte (`airmon-ng check kill`), mode moniteur, réseaux et
   clients (`airodump-ng`, le tableau se remplit en direct), réseaux WPS (`wash`).
2. **Capture** : handshake d'un réseau, désauthentification d'**un** appareil, PMKID ou handshake
   avec `hcxdumptool` limité au BSSID visé (`chocoscan wifi-pmkid`).
3. **Cassage, sans matériel** : `hcxpcapngtool` → hash 22000 dans Identifiants → « Casser »
   (`hashcat -m 22000`). `aircrack-ng` reste possible. Marche sur une capture fournie (Root-Me).
4. **WPS** : Pixie Dust avec `reaver -K` ou `bully -d`.
5. **Après la clé** : « Se connecter » (`nmcli`), puis « Nouvelle cible pour ce réseau ».

**Garde-fous** : un *scope Wi-Fi* (BSSID ou ESSID). Capture, désauthentification, WPS et connexion
refusent tout réseau hors scope ; la désauthentification vise toujours une adresse MAC précise
(jamais en broadcast), entre 1 et 20 paquets. **Badges de matériel** : 📡 carte mode moniteur ou
injection, 💻 PC portable, 🎮 GPU, ✅ sans matériel ; le panneau « Matériel conseillé » donne les
chipsets reconnus par Kali.

<table><tr>
<td width="50%"><img src="docs/img/wifi.png" alt="Onglet Wi-Fi : badges root, matériel et bruyant sur chaque outil"><br><sub><i>Onglet Wi-Fi : badges root, matériel et bruyant sur chaque outil</i></sub></td>
<td width="50%"><img src="docs/img/wifi-reseaux.png" alt="Scope Wi-Fi et réseaux vus : seul Client-Lab est visé, Voisin1 est hors scope"><br><sub><i>Scope Wi-Fi et réseaux vus : seul Client-Lab est visé, Voisin1 est hors scope</i></sub></td>
</tr></table>

### Cloud : AWS, Azure et Microsoft 365

1. **Recon externe, sans compte** (🌐, aussi en bug bounty) : `chocoscan cloud-recon` (tenant
   Microsoft 365 / Entra ID, région, authentification gérée ou fédérée), `cloud_enum` (buckets S3,
   stockages Azure, buckets GCP d'un mot-clé), « Lister » (`aws s3 ls --no-sign-request`).
2. **Identité** : une clé AWS trouvée dans un JavaScript arrive dans Identifiants. « Qui suis-je »
   (AWS ou Azure) enregistre le compte ou le tenant de la session.
3. **Audit** : Prowler pour AWS, Azure et Microsoft 365 ; les échecs critiques, hauts et moyens vont
   dans les résultats, le rapport HTML se télécharge.
4. **Escalade AWS** : Pacu (`chocoscan cloud-pacu`, sans interaction), permissions IAM et scan des
   chemins d'escalade. Jamais d'exploitation.
5. **Entra ID** : AzureHound (pour BloodHound CE) et ROADrecon (mot de passe ou code d'appareil si
   MFA, collecte, accès conditionnels, interface web).

**Garde-fous** : un *scope cloud* (compte AWS, tenant, domaine, mot-clé). Les outils 🔑 ne partent
qu'après un « Qui suis-je » de moins de 12 h qui confirme un compte du scope : impossible d'auditer
le mauvais compte avec un profil oublié. En bug bounty, seuls les outils 🌐 restent.

<table><tr>
<td width="50%"><img src="docs/img/cloud.png" alt="Onglet Cloud : badges 🌐 sans identifiants et 🔑 profil ou session requis"><br><sub><i>Onglet Cloud : badges 🌐 sans identifiants et 🔑 profil ou session requis</i></sub></td>
<td width="50%"><img src="docs/img/cloud-resultats.png" alt="Qui suis-je bloque le profil hors scope ; tenant Microsoft 365 et buckets ouverts"><br><sub><i>Qui suis-je bloque le profil hors scope ; tenant Microsoft 365 et buckets ouverts</i></sub></td>
</tr></table>

---

## Automatiser : playbooks et pilote automatique

| Playbook | Phase | Étapes |
|---|---|---|
| **Recon complète** | Recon | nmap → reverse DNS (port 53) → WhatWeb, ffuf, versions des applis web, WPScan et nuclei → ffuf vhosts (si domaine) → searchsploit |
| **Vhosts (domaine détecté)** | Recon | ffuf vhosts → ffuf vhosts (noms composés) → transfert de zone DNS |
| **Énumération conteneurs** | Énumération | API Docker, API Kubernetes et etcd, chacune si son port est ouvert |
| **Recon approfondie** | Recon | nmap tous les ports → nmap `--script vuln` |
| **Recon bug bounty** | Recon | subfinder → httpx → gau → katana (pas de scan de ports ni de vulnérabilités) |
| **Prises de contrôle de sous-domaines** | Exploits | dnsx → nuclei `-tags takeover` |
| **Énumération SMB / AD** | Énumération | smbclient (partages + rapatriement des fichiers), nxc, enum4linux-ng, LDAP, NFS, SNMP, chacun si son port est ouvert |
| **Active Directory** | Active Directory | Sans compte : rpcclient, kerbrute, AS-REP. Avec un identifiant : BloodHound, Kerberoasting, Certipy, ldapdomaindump |
| **Recherche en sources ouvertes** | OSINT | whois → enregistrements DNS → theHarvester → protection e-mail du domaine (SPF, DMARC) ; sources publiques et requêtes DNS seulement |
| **Recherche cloud sans compte** | Cloud | tenant Microsoft 365 → stockages publics portant le mot-clé (déclare d'abord le scope cloud) |
| **Réutiliser les identifiants** | Accès initial | NetExec avec l'identifiant valide sur chaque service ouvert |
| **Chercher des exploits** | Exploits | searchsploit sur chaque version → nmap `--script vuln` |

Chaque étape relit la fiche de la cible ; les outils absents sont sautés et signalés, et *Arrêter*
stoppe tout.

**🚀 Tout lancer** (tableau de bord, mode CTF seulement) enchaîne, chacun si la cible s'y prête :

1. Recon complète, recon approfondie (tous les ports), vhosts, SMB/AD, conteneurs, Active Directory
   sur un DC et réutilisation des identifiants ;
2. le **cassage des hashes** récoltés avec hashcat (5 minutes au plus par type), puis de nouveau
   Active Directory et la réutilisation des identifiants si un mot de passe est sorti ;
3. une **tentative d'accès initial** : le meilleur exploit **Exploit-DB** est copié et **lancé sans
   clic**. Les modules Metasploit ne sont jamais lancés ;
4. une **tentative d'élévation** si un shell est connecté : sonde PrivEsc, puis la meilleure piste
   est envoyée dans le shell.

> ⚠️ À l'étape 3, ChocoScan exécute **sur ta machine** un script public que tu n'as pas relu.
> Réserve **Tout lancer** aux box de CTF et aux labs, de préférence dans une VM. Pour garder la main,
> lance les playbooks un par un.

À la fin, il écrit un **rapport Markdown** (services, CVE fiables, noms d'hôte, URLs, identifiants
masqués, prochaines actions, commandes lancées) dans `workspaces/<cible>/rapports/`.

---

## Modes CTF, réel et bug bounty

Le mode se bascule en haut à droite, pour chaque cible (ou pour un seul lancement) :

- **⚡ CTF** : rapide, sans se soucier du bruit (`nmap -T4`, `ffuf -t 50`…) ;
- **🛡️ Réel** : lent et discret (`nmap -T3 --max-rate 100`, `ffuf -t 5 -rate 20`, `hydra -t 1`…).
  Les outils bruyants demandent une confirmation et les playbooks les sautent ;
- **🐞 Bug bounty** : aussi lent, avec en plus les exclusions, l'en-tête et le débit du programme.

<details>
<summary><b>Options disponibles pour les principaux outils</b></summary>

| Outil | Options |
|---|---|
| Nmap rapide / tous les ports | `-sC`, `-sV`, `-O`, `-Pn`, `--open`, `--reason`, top 100 ou `-p-` |
| Nmap UDP | top 20 / 100 / 1000 ou ports clés, `-sV`, `--version-intensity 0`, `-sC`, `-Pn`, `--open` |
| Nmap vuln | tous les scripts vuln, `vuln and safe` ou `vulners` ; `-p-`, `-Pn`, `--open` |
| ffuf (répertoires, vhosts) | extensions, récursion, `-r`, `-mc all -fc 404`, `-ic`, `-v` |
| Gobuster / Feroxbuster | `-x`, `-k`, `-r`, récursion, filtres |
| Nikto | `-nointeractive`, `-Tuning x6` (pas de DoS), `-ssl`, `-maxtime 10m` |
| NetExec SMB / utilisateurs | `--shares`, `--pass-pol`, `--smb-sessions`, `--rid-brute`, `--groups`, `-M spider_plus`, `--local-auth` |
| enum4linux-ng | `-A` ou `-As`, `-R`, `-d` |
| kerbrute, AS-REP, Kerberoasting | `--downgrade`, format hashcat ou john, `-request`, `-stealth` |
| BloodHound / Certipy | `-c All`, `Default` ou `DCOnly`, `--dns-tcp` ; `-vulnerable`, `-enabled`, `-hide-admins` |
| NetExec (tester un identifiant) | protocole, `--local-auth`, `--continue-on-success` |
| hashcat | `-O`, règles best64, `--force`, `-w 3` |
| Subfinder / Httpx / Gau / Katana | `-all`, `-recursive` ; `-fr`, ports web ; `--subs`, liste noire ; `-jc`, `-d 5` |
| Nuclei / Arjun | sévérité, sans DoS/fuzz/brute force ; `-m POST` / `JSON`, `--passive` |
| Prowler | seulement les échecs, sévérité critique et haute, services |
| theHarvester / trufflehog | sources sans clé ou toutes, `-l 500` ; secrets vérifiés ou tous, issues et PR |
| Docker / kubelet / Kubernetes | version, conteneurs, images ; pods, scan RCE, port 10255 ; `can-i`, pods, secrets |

</details>

---

## Bug bounty : recon, pistes, méthodo et rapports

À la création, choisis **Bug bounty** et donne le domaine (`*.site.com` s'écrit `site.com`), les
**exclusions** et l'**en-tête** demandé (`X-Bug-Bounty: ton_pseudo`).

<p align="center"><img src="docs/img/bug-bounty.png" width="820" alt="Tableau de bord bug bounty : scope, exclusions, en-tête, débit, et compteurs (sous-domaines, sites, pistes, IDOR…)"><br><sub><i>Tableau de bord bug bounty : scope, exclusions, en-tête, débit, et compteurs (sous-domaines, sites, pistes, IDOR…)</i></sub></p>

**Pourquoi un mode centré sur le test manuel.** Des agents automatisés chassent en continu sur les
programmes publics : ce qu'un scanner trouve seul part vite en doublon. Ce qui paie encore, c'est le
contrôle d'accès avec deux comptes, la logique métier et un rapport reproduit à la main. ChocoScan
s'occupe du socle pour te laisser du temps pour ça.

- **📥 Importer le scope** : colle la section Scope (HackerOne, YesWeHack, Intigriti, Bugcrowd) ou le
  CSV de HackerOne. ChocoScan en tire domaines, wildcards, URLs, IP et CIDR, in / out of scope,
  l'en-tête et le **débit maximum** ; tu relis avant d'appliquer.
- **Scope strict, débit et en-tête** : un hôte exclu est refusé, tout ce qui sort du scope est ignoré
  dans les résultats, et les outils reçoivent l'en-tête imposé. Avec un débit maximum, chaque outil
  est réglé dessus (`-rl`, `--throttle`, `-Pause`…) et **un seul à la fois** touche la cible, playbooks
  compris. Un outil incapable de tenir la limite (git-dumper, captures d'écran, scripts nmap…) te
  demande confirmation, et les playbooks le sautent. Les redirections suivies par un outil peuvent
  s'ajouter à la limite.
- **🆕 Nouveautés** : sous-domaines, sites et URLs datés à leur apparition ; recon relancée seule
  chaque jour, tous les 3 jours ou chaque semaine.
- **Pistes** : paramètres à tester (`next=`, `url=`, `file=`, `id=`, `q=`…), fichiers sensibles,
  chemins intéressants (`/api`, `/graphql`, `/.git`…). **Vérifier les pistes** (`chocoscan leads`)
  confirme une redirection ouverte ou un reflet non encodé.
- **👥 Comparateur deux comptes** (`chocoscan ab`) : rejoue les requêtes du compte A avec la session
  de B puis sans session, et signale les IDOR.
- **Analyse JavaScript** (`chocoscan js`) : routes, clés et jetons probables (AWS, Google, GitHub,
  Slack, Stripe, JWT…), source maps.
- **Prises de contrôle de sous-domaines** : CNAME vers un service dont la ressource n'existe plus,
  à confirmer avec nuclei.
- **Captures d'écran** filtrables, **Burp** (fichier de scope, et `chocoscan burp` qui rejoue les
  URLs choisies par le proxy), listes prêtes (`subdomains.txt`, `urls.txt`, `endpoints.txt`).
- **📝 Rapport** par résultat au format HackerOne, YesWeHack ou Intigriti, et **📌 Mes rapports**
  pour suivre statut et primes (taux de doublons, primes reçues et primes annoncées pas encore payées).
- **Méthodo et checklist** dans le Pense-bête, cochées quand les outils tournent.

<p align="center"><img src="docs/img/bug-bounty-comparateur.png" width="820" alt="👥 Comparateur deux comptes : sessions A et B, requêtes de A rejouées, IDOR confirmées dans les résultats"><br><sub><i>👥 Comparateur deux comptes : sessions A et B, requêtes de A rejouées, IDOR confirmées dans les résultats</i></sub></p>

<p align="center"><img src="docs/img/bug-bounty-surface.png" width="820" alt="Surface d'attaque (sites vivants et technos) et 📌 Mes rapports : statut, doublons, primes reçues et annoncées"><br><sub><i>Surface d'attaque (sites vivants et technos) et 📌 Mes rapports : statut, doublons, primes reçues et annoncées</i></sub></p>

> Lis toujours les règles du programme avant de lancer quoi que ce soit : beaucoup interdisent
> les scanners automatiques, limitent le débit ou excluent des assets.

---

## Mode IA : l'IA de ton choix

Le bouton **🤖 Mode IA** s'ajoute au mode choisi, cible par cible.

| IA | Modèle par défaut | Autres modèles proposés | Clé |
|---|---|---|---|
| Claude (Anthropic) | `claude-opus-5-5` | `claude-opus-5-6`, `claude-sonnet-5-6`, `claude-haiku-5-5` | [platform.claude.com](https://platform.claude.com/settings/keys), `ANTHROPIC_API_KEY` ou `ant auth login` |
| Gemini (Google) | `gemini-3.8-flash` | `gemini-4-argon`, `gemini-3.5-flash-lite` | [aistudio.google.com](https://aistudio.google.com/apikey) ou `GEMINI_API_KEY` |
| DeepSeek | `deepseek-flash` | `deepseek-v4-pro` | [platform.deepseek.com](https://platform.deepseek.com/api_keys) ou `DEEPSEEK_API_KEY` |
| Modèle local | celui que tu as téléchargé | Ollama, LM Studio, llama.cpp (format OpenAI) | aucune : rien ne sort de ta machine |

Le champ « Modèle » accepte n'importe quel nom ; « Tester la connexion » vérifie la clé.
Claude a besoin du paquet `anthropic`, à installer à part : s'il manque, les réglages du mode IA donnent la commande.

Toujours à ta demande, l'IA peut :

- dire **quoi faire ensuite** (3 à 5 actions classées, appuyées sur la fiche de la cible) ;
- répondre à une **question** sur la cible ;
- **🤖 Analyser** un résultat (faux positif ou pas, vérification, impact, chances d'acceptation) ;
- **🤖 Expliquer** la sortie d'un job ;
- **🔎 Trier** un linpeas, winPEAS, pspy ou `sudo -l` (pistes, ligne qui les montre, commande GTFOBins / LOLBAS) ;
- **🖼 Analyser une capture d'écran** (Claude, Gemini et les modèles locaux qui voient les images) ;
- **🤖 Améliorer** un brouillon de rapport bug bounty, avec `[À COMPLÉTER]` là où une preuve manque.

**Objectif et pas à pas guidé.** Fixe un objectif (🎯 *obtenir un shell*, *lire root.txt*, *trouver
un IDOR*…) puis « ▶ Commencer » : l'IA donne **une seule étape** (pourquoi, quoi lancer, quoi
regarder, la notion à retenir). Tu la lances toi-même, tu notes le résultat, « Étape suivante ».
**L'IA n'exécute rien** : chaque étape passe par toi, c'est fait pour apprendre.

<table><tr>
<td width="50%"><img src="docs/img/mode-ia.png" alt="Assistant IA : objectif « obtenir un shell » et pas à pas guidé, étape 2"><br><sub><i>Assistant IA : objectif « obtenir un shell » et pas à pas guidé, étape 2</i></sub></td>
<td width="50%"><img src="docs/img/ia-note.png" alt="Une étape du pas à pas : pourquoi, quoi lancer, quoi regarder, ce que tu apprends"><br><sub><i>Une étape du pas à pas : pourquoi, quoi lancer, quoi regarder, ce que tu apprends</i></sub></td>
</tr></table>

**Ce qui part, et ce qui ne part pas :** le texte envoyé est montré avant l'envoi ; les secrets sont
masqués (mots de passe, hashes, sessions A/B, en-tête, cookies, jetons, JWT, clés, clés privées, et tout ce que
**Analyser une sortie** reconnaît, même si ce n'est pas encore rangé dans les Identifiants) ;
une image ne peut pas être masquée, donc l'aperçu est toujours montré ; la clé API est dans
`~/.chocoscan/ai.json` (droits 600) et n'est jamais réaffichée. Avec Claude, le repli automatique
(`fallbacks`) est activé.

> ⚠️ En bug bounty, certains programmes interdisent d'envoyer leurs données à un service tiers :
> lis les règles ou utilise un modèle local. Et ne soumets jamais un rapport écrit par une IA sans
> avoir reproduit le bug toi-même.

---

## Ce que ChocoScan garde pour toi

**Console.** Sortie en direct avec les couleurs ANSI (y compris dans un shell reçu), filtre texte
ou `/regex/`, **Inverser**, **Importants** (ports ouverts, `[+]`, mots de passe, CVE, flags…),
**Copier**, et **📌 Épingler** dans le journal. Les barres de progression n'affichent que leur
dernier état. Chaque `CVE-…` et `EDB-…` devient un lien.

**Identifiants, hashes et utilisateurs.**

- Bloc-notes des identifiants (utilisateur, secret, type, service, origine, validité), préremplis
  dans les outils qui demandent un compte.
- Hashes AS-REP, Kerberoast, secretsdump, Wi-Fi 22000 récupérés tout seuls ; **Casser** choisit le
  mode hashcat (18200, 13100, 1000, 5600, 22000…) et le mot de passe trouvé devient un identifiant.
- Utilisateurs récoltés par kerbrute, rpcclient, NetExec, enum4linux-ng, l'OSINT et les
  métadonnées, sans doublon ni compte machine : `users.txt` est toujours à jour.
- Descriptions AD piégées (« Password set to Welcome123! ») signalées en tête des prochaines actions.
- Exports `users.txt`, `passwords.txt`, `hashes.txt` et commandes `nxc` de réutilisation.
- **Où ça marche** : le bouton **Tester partout** (ou le playbook « Réutiliser les identifiants ») lance NetExec sur
  SMB, WinRM, LDAP, MSSQL, RDP, SSH et FTP et lit sa réponse. Chaque accès devient un badge (administrateur, ouvert,
  mot de passe à changer, refusé, compte verrouillé) et une quête avec le bon outil déjà prêt (`ssh-client`,
  `evil-winrm`, `secretsdump` si administrateur SMB…) ; un hash NTLM se teste de la même façon, sans le casser. Un
  refus ne rend jamais l'identifiant invalide : il peut encore servir ailleurs (site web, `su`). Si SMB refuse ou
  verrouille le compte, les autres services Windows du même compte sont sautés.

<p align="center"><img src="docs/img/identifiants.png" width="820" alt="Identifiants : utilisateurs trouvés, hashes AS-REP et NTLM avec « Casser », et hashcat qui retrouve le mot de passe"><br><sub><i>Identifiants : utilisateurs trouvés, hashes AS-REP et NTLM avec « Casser », et hashcat qui retrouve le mot de passe</i></sub></p>

**Pense-bête.** La checklist de machine (203 cases), la méthodo bug bounty et le guide
d'utilisation, avec une progression par cible. `$IP`, `$DC`, `$DOMAIN`, `$URL`, `$WL` et
`ATTACKER_IP` sont remplis, chaque commande se copie, les sections inutiles sont masquées (sans
445, pas de SMB), et une case se coche quand l'outil correspondant a tourné.

<p align="center"><img src="docs/img/pense-bete.png" width="820" alt="Pense-bête : la checklist de machine, avec la progression de la cible et les sections inutiles masquées"><br><sub><i>Pense-bête : la checklist de machine, avec la progression de la cible et les sections inutiles masquées</i></sub></p>

**Journal de bord et writeup.** Chaque job (commande exacte et trouvailles) est noté à la minute, comme
les shells obtenus (« Reverse shell reçu : www-data@box », « Shell WinRM : bob@10.10.11.5 ») et les flags.
« Je suis root », « Vulnérabilité » et les notes s'ajoutent à la main ; ✎ complète une entrée, pour
dire par exemple comment tu as obtenu le shell.
Exports **writeup HTB** et **rapport de pentest** (périmètre, synthèse, constats, déroulé, annexe),
chemins raccourcis et **flags masqués** par défaut.

<p align="center"><img src="docs/img/journal.png" width="820" alt="Journal de bord : accès, flags, vulnérabilités et commandes, chacun à la minute"><br><sub><i>Journal de bord : accès, flags, vulnérabilités et commandes, chacun à la minute</i></sub></p>

<p align="center"><img src="docs/img/writeup.png" width="620" alt="Export du writeup HTB"><br><sub><i>Export du writeup HTB</i></sub></p>

**Carnet entre les boxes.** Chaque box CTF où quelque chose a marché a sa page, remplie toute seule à partir
du journal et des shells : l'accès, le passage root (la commande tapée juste avant de devenir root), les CVE
confirmées, les mots de passe cassés. Quand la cible en cours partage une techno, une CVE ou une piste
d'élévation avec une ancienne box, le panneau **📓 Déjà vu** apparaît sur le tableau de bord (et dans
Post-exploitation pour une piste d'élévation) :

- les commandes sont déjà réécrites avec l'adresse et le domaine de ta cible, et ton `LHOST` ; survole-en une
  pour voir l'originale. Rien ne part tout seul : **Copier**, puis à toi de jouer ;
- si la version n'est pas la même ici, c'est écrit à côté, car ce qui marchait là-bas ne marchera peut-être pas ;
- plus une techno est rare dans tes boxes, plus elle compte. Un SSH et un Apache en commun ne font rien ressortir.

Une fois la box rootée, ChocoScan te demande en une phrase ce que tu en retiens. Elle ressort avec le reste,
s'ajoute au writeup HTB et se modifie dans **Journal & writeup**. Tout le carnet se parcourt et se cherche depuis
**Tout le carnet** ou **Ctrl+K**. Il reste sur ton PC, sans les flags, et rien n'y vient d'une cible en mode réel
ou bug bounty.

<p align="center"><img src="docs/img/carnet.png" width="720" alt="Déjà vu : une ancienne box qui ressemble à la cible, avec ce qui y a marché et les commandes adaptées"><br><sub><i>Déjà vu : une ancienne box qui ressemble à la cible, avec ce qui y a marché et les commandes adaptées</i></sub></p>

**Workspace & rapport.** Domaine, scope, exclusions, services, URLs et tous les résultats de la cible au même endroit, avec leurs exports et le bouton **💾 Sauvegarder la session**.

<p align="center"><img src="docs/img/workspace-rapport.png" width="820" alt="Workspace & rapport : fiche complète de la cible"><br><sub><i>Workspace & rapport : fiche complète de la cible</i></sub></p>

#### Preuves liées

Chaque résultat peut porter ses preuves (10 au plus), reprises telles quelles dans le writeup, le rapport de
pentest et le brouillon bug bounty :

- **automatiquement** : une CVE confirmée par **Vérifier** garde la commande et les lignes qui la prouvent ; un
  résultat nuclei (sévérité low et plus) garde la requête et la réponse exactes ;
- **depuis le Repeater** : **🔗 Lier à un résultat**, existant ou nouveau ;
- **depuis la console** : sélectionne les lignes utiles, puis **🔗 Preuve**.

Le bouton **🔗 Preuve** d'un résultat les affiche, ouvre la console d'origine et permet de les retirer. Ce sont
des copies : vider l'historique du Repeater ne les efface pas. Dans les rapports, les en-têtes `Cookie`,
`Authorization` et jetons courants sont masqués, dans les preuves comme dans les commandes. Le corps des réponses ne l'est pas : relis-le
avant d'envoyer.

---

## Personnaliser ChocoScan

Tout ce que tu ajoutes vit dans `~/.chocoscan/`, survit aux mises à jour et se partage en envoyant
le fichier.

### Ajouter un outil

Depuis la carte **+ Ajouter un outil** de chaque phase : **Créer** (formulaire), **Importer un
.yaml** (lien GitHub ou définition collée) ou **Installer depuis GitHub** (ChocoScan propose le
binaire de la dernière release, `pipx`, `go install`, `cargo install` ou `git clone`). Un outil est un
fichier `~/.chocoscan/tools.d/<id>.yaml` :

```yaml
id: nuclei
name: Nuclei
phase: exploits      # osint | recon | enum | ad | exploits | access | pivot | post | wifi | cloud
needs: nuclei                    # binaire requis
cmd: nuclei -u {url} {options} {mode}
help: Scan de vulnérabilités par templates.
noisy: true                      # confirmation en mode réel, sauté par les playbooks
highlight: ['\[(critical|high)\]']   # lignes « importantes » dans la console
options:
  - {id: crit, label: "Seulement high/critical", args: "-s high,critical", default: true}
  - {id: tech, label: "Templates tech", args: "-tags tech", group: tags}
  - {id: cve,  label: "Templates CVE",  args: "-tags cve",  group: tags}   # un seul par groupe
modes:
  ctf: "-c 50 -rl 300"
  reel: "-c 5 -rl 10"
```

- Chaque `{variable}` devient un champ, prérempli quand ChocoScan la connaît : `{target}`, `{url}`,
  `{domain}`, `{lhost}`, `{user}`, `{password}`, `{wordlist_users}`… `{options}` et `{mode}` sont
  remplacés par les arguments fixes du YAML ; `{header}` reçoit l'en-tête du programme.
- Champs facultatifs : `install:` (`apt`, `pipx`, `go`, `github`, `gem`, `git`, `web`), `hardware: [monitor, laptop]`,
  `access: aws`, `nobounty: true`.
- Un outil du même `id` qu'un outil fourni le remplace : utile si l'un de tes binaires porte un autre nom.
- Un `chocoscan.yaml` à la racine d'un dépôt GitHub est détecté et proposé à l'import.

### Ajouter un playbook

```yaml
playbooks:
  - id: web-rapide
    name: Web rapide
    phase: recon
    help: ffuf puis nuclei sur chaque URL
    steps:
      - tool: ffuf-dirs
        for_each: url          # url | service
        max: 5
      - tool: nuclei
        for_each: url
      - tool: nxc-smb
        when_port: [445]       # ou when: [domain] / [user]
        options: [shares]
```

### Ajouter des vérifications de CVE

Dans `~/.chocoscan/checks.d/*.yaml`, une commande qui prouve la vulnérabilité et l'exploit à
utiliser :

```yaml
- id: CVE-2021-41773
  title: Apache 2.4.49 — path traversal
  exploit: EDB-50383 · msf exploit/multi/http/apache_normalize_path_rce
  check:
    needs: curl
    cmd: curl -s --path-as-is {url}/cgi-bin/.%2e/.%2e/.%2e/.%2e/.%2e/etc/passwd
    confirm: 'root:.*:0:0:'
```

### Écrire ses pense-bêtes

Fichiers `~/.chocoscan/docs/*.md` (le même nom qu'un fichier fourni le remplace) :

```markdown
# Mon pense-bête AD
## Kerberos {ports: 88}
- [ ] Kerberoast :: impacket-GetUserSPNs $DOMAIN/user:pass -dc-ip $DC -request {auto: kerberoast}
- [ ] Lire la description des comptes >> Elle contient parfois un mot de passe.
## Web {web}
- [ ] Fuzz :: ffuf -u $URL/FUZZ -w $WL/Discovery/Web-Content/raft-medium-words.txt {auto: ffuf-dirs}
```

| Syntaxe | Effet |
|---|---|
| `{ports: 88, 389}` sur un titre | Section affichée seulement si un de ces ports est ouvert |
| `{web}` sur un titre | Section affichée seulement s'il y a du web |
| `{windows}` sur un titre | Section masquée quand la cible est reconnue comme Linux |
| `Libellé :: commande` | Commande copiable, variables remplies |
| `Libellé >> explication` | Ligne d'explication sous la case |
| `{auto: outil1,outil2}` | Case cochée quand ChocoScan a lancé l'outil |

---

## Où sont tes données

```
~/.chocoscan/
├── workspaces/<cible>/
│   ├── state.json       cible, scopes, mode, services, résultats, identifiants, OSINT, cloud, journal…
│   ├── users.txt        utilisateurs trouvés, toujours à jour
│   ├── subdomains.txt   cible + sous-domaines du scope
│   ├── urls.txt         sites web vivants
│   ├── endpoints.txt    URLs collectées (gau, katana, analyse JavaScript)
│   ├── nouveautes.jsonl date d'apparition de chaque sous-domaine, site et URL
│   ├── repeater.json    historique du Repeater HTTP : la liste des 200 dernières requêtes
│   ├── repeater/        une requête et sa réponse par fichier
│   ├── documents/       documents publiés du client, pour les métadonnées (OSINT)
│   ├── hashes/          fichiers préparés pour hashcat
│   ├── exploits/        exploits copiés (Exploit-DB, placard à CVE) et tes scripts de l'atelier
│   ├── revshell/        payload servi par « ⚡ Tout préparer »
│   ├── files/           fichiers du hub de transfert
│   ├── loot/            fichiers rapatriés de la cible
│   ├── kerberos/        tickets .ccache
│   ├── rapports/        rapports du pilote automatique
│   └── jobs/            sortie brute de chaque outil + fichiers écrits (zip BloodHound, rapport Prowler…)
├── sauvegardes/<cible>/ sessions sauvegardées : un .zip daté par sauvegarde + son résumé (.json)
├── placard/             PoC GitHub rangés par toi, communs à toutes les cibles
├── ai.json              mode IA : fournisseur, modèle, clé API (droits 600)
├── tools.d/             tes outils et playbooks
├── checks.d/            tes commandes de vérification de CVE
├── docs/                tes pense-bêtes
├── cache/nvd/           réponses du NVD (gardées 24 h)
├── cache/kev/           catalogue CISA KEV (gardé 12 h)
├── wordlists/           wordlists téléchargées (chocoscan wordlists)
├── logs/interface.log   erreurs JavaScript de l'interface (une ligne JSON par erreur)
└── bin/  opt/           outils installés depuis GitHub
```

---

## Sécurité et garde-fous

ChocoScan lance des commandes sur ta machine, donc :

- le serveur écoute sur `127.0.0.1` et exige un **jeton aléatoire** présent dans l'URL affichée au
  lancement : un autre site ouvert dans ton navigateur ne peut pas l'utiliser ;
- la page n'exécute que les scripts de ChocoScan et ne s'affiche dans aucun autre site (règle CSP) ;
- `~/.chocoscan` est **fermé aux autres comptes** de la machine (droits 700) : les fiches contiennent des mots de passe en
  clair. Un dossier choisi avec `CHOCOSCAN_HOME` garde ses droits s'il existait déjà ;
- **aucune commande ne passe par un shell** : elle est découpée avant d'être remplie, donc une
  valeur saisie reste toujours un seul argument ;
- chaque cible a un **scope** (IP, CIDR, domaine, exclusions) : un outil qui vise autre chose est refusé ;
- **Wi-Fi** : scope de réseaux, jamais de désauthentification en broadcast ;
- **cloud** : scope de comptes, et « Qui suis-je » obligatoire avant tout outil authentifié ;
- **OSINT** : seulement l'organisation, ses adresses professionnelles et son infrastructure, jamais
  les comptes ou l'IP d'une personne ; holehe et CrossLinked masqués en bug bounty ;
- **e-mail** : un seul destinataire à la fois, et seulement dans le scope de la cible ; masqué en bug bounty, confirmation
  demandée en mode réel ;
- la sortie des outils et les réponses de l'IA ne sont jamais interprétées comme du HTML, et un
  lien de résultat n'est cliquable que s'il est en `http(s)` ;
- une page ou une sortie **piégée** par la cible (ligne interminable, balises jamais fermées, archive abîmée) ne fige pas
  ChocoScan : il garde ce qui se lit et passe le reste ;
- le mode IA n'envoie rien sans ton clic, montre ce qui part, masque les secrets et **n'exécute
  jamais de commande** ;
- un exploit copié n'est pas rendu exécutable et attend ton clic, **sauf avec 🚀 Tout lancer** (mode CTF),
  qui lance tout seul un exploit Exploit-DB et une tentative d'élévation ;
- installer un outil depuis GitHub exécute le code de son auteur : seuls les liens `github.com`
  sont acceptés, la commande est affichée avant confirmation, et rien n'est lancé avec `sudo` ;
- un paquet apt s'installe depuis l'interface seulement si ton système te le fait autoriser lui-même (`pkexec`).

> ⚠️ N'utilise ChocoScan que sur des cibles que tu as le droit de tester : plateformes de CTF,
> labs personnels, programmes de bug bounty dans leur scope, ou missions avec autorisation écrite.

---

## Architecture

Environ 40 000 lignes de Python et de JavaScript natif, moins de dix dépendances, aucune étape de build.

```
chocoscan/
├── cli.py          chocoscan gui | tools | wordlists | session | shell, et les outils intégrés lancés comme des jobs
├── server.py       serveur FastAPI : jeton, démarrage, page unique
├── routes/         routes de l'API, un fichier par sujet (context.py : ce qu'ils partagent)
├── tools.yaml      registre des outils fournis : phases, options, modes, playbooks
├── install.yaml    comment installer chaque binaire (apt, pipx, go, GitHub, winget)
├── registry.py     outils fournis + tools.d, construction des commandes (sans shell)
├── filecache.py    fichiers YAML relus seulement quand ils changent
├── explain.py, explain.yaml   « Que fait cette commande ? » : chaque drapeau et chaque valeur en clair
├── update.py, version.py   chocoscan update (depuis le clone ou GitHub), commit et date de la version installée
├── winsupport.py   Windows : outils sans version Windows lancés dans Kali (WSL2)
├── wordlists.py    wordlists connues : où elles sont, téléchargement, valeur par défaut
├── jobs.py         lancement, sortie en direct, stdin, arrêt, parseurs, fusion des résultats
├── playbooks.py    enchaînement d'outils (for_each, conditions, identifiants)
├── autopilot.py    pilote automatique et rapport final
├── proofs.py       preuves liées aux résultats
├── workspace.py    fiche de la cible, scopes, fusion des résultats, users.txt
├── dashboard.py    carte de la cible, avancement, prochaines actions
├── overview.py     vue d'ensemble de toutes les cibles
├── mission.py      mission : coffre d'identifiants commun, chemin d'attaque
├── machines.py     une cible par machine après un scan de réseau
├── ratelimit.py    débit max du bug bounty : options de chaque outil, outils non limitables
├── nvd.py, cves.py recherche NVD (CPE, cache, débit) et comparaison des versions
├── versions.py     nom et version à croire dans ce que dit nmap, et nom du logiciel sur Exploit-DB
├── kev.py          catalogue CISA KEV local : techno courante ↔ CVE exploitées récemment
├── webapps.py      applis web avec version (WhatWeb, httpx, chocoscan webver) pour leurs CVE
├── checks.yaml     commandes de vérification des CVE connues
├── exploits.py     script de vérification, copie des exploits Exploit-DB
├── access.py       « Par où commencer » : exploit candidat, bloc msfconsole, valeurs à adapter dans un PoC
├── placard.py      placard à CVE : recherche et rangement de PoC GitHub
├── hashes.py       type de hash et mode hashcat
├── logins.py, defaultcreds.py   où un identifiant marche (NetExec, hydra) ; mots de passe par défaut
├── osint.py        scope OSINT, identifiants, SPF/DMARC, infrastructure, métadonnées
├── osinttools.py   chocoscan osint-mail | osint-ip | osint-meta
├── sitewords.py    mots propres au site de la cible, pour la wordlist sur mesure (chocoscan site-words)
├── importer.py     résultat obtenu ailleurs (fichier ou terminal collé) : outil reconnu, rangé comme un job
├── guides.py, guides.yaml   petit guide de chaque outil : but, quand, quoi lire, et après
├── cloud.py        scope cloud, « Qui suis-je », buckets, tenants
├── cloudtools.py   chocoscan cloud-recon | cloud-whoami | cloud-pacu
├── wifi.py         scope Wi-Fi, réseaux, captures (wifitools.py : chocoscan wifi-pmkid)
├── webtools.py     chocoscan js | burp
├── webprobe.py, webupload.py, graphql.py, ssrf.py   chocoscan webprobe | upload-probe | graphql-probe | ssrf-listen
├── manualtests.py  chocoscan ab | leads
├── repeater.py     Repeater HTTP : envoi manuel dans le scope, historique
├── scopeimport.py  import du scope d'un programme de bug bounty
├── ai.py           mode IA : fournisseurs, masquage des secrets, pas à pas guidé
├── remote.py       « Suivre ailleurs » (accès local temporaire, QR code)
├── clienterrors.py erreurs JS de l'interface : terminal du serveur et logs/interface.log
├── journal.py, report.py   journal de bord, exports Markdown
├── carnet.py       carnet entre les boxes : ce qui a marché avant, rapproché de la cible en cours
├── sessions.py     sauvegardes de session : historique, restauration, copie, export / import .zip
├── docs.py, docs/  pense-bêtes et progression par cible
├── installer.py, toolinstall.py   installation depuis GitHub et bouton « Installer »
├── hostsfile.py, revshells.py     /etc/hosts, reverse shells et IP tun0
├── shells.py       shells reçus : sessions, historique, ports
├── pivot.py        tunnels, routage des outils, carte du réseau interne
├── postexploit.py, loot.py        secrets, triage PrivEsc, flags ; fichiers rapatriés
├── quests.py, adpaths.py          quêtes : pistes PrivEsc, et droits exploitables dans l'Active Directory
├── smbtools.py, rsynctools.py   chocoscan smb-grab | rsync-grab : rapatrient un partage SMB ou un module rsync dans loot/
├── docsecrets.py, gpp.py   mots de passe des fichiers d'un partage (chocoscan secrets), et ceux des GPP
├── teamcity.py     mots de passe de la configuration de TeamCity (« zxx… »)
├── filehub.py      hub de transfert de fichiers (HTTP, SMB)
├── kerberos.py     tickets .ccache
├── kerberos_clock.py  écart d'horloge avec le DC (NTP) et correction libfaketime (chocoscan clock-check)
├── filecrack.py, cracktools.py  cassage de fichiers protégés : détection, ssh2john/zip2john/keepass2john/
│                   office2john/pdf2john/luks2john/veracrypt2john (--kind) + john
│                   (chocoscan crack-file | crack-hash | firefox-crack)
├── filescan.py, pcap.py  analyse d'un fichier sans l'exécuter : capture, image, programme, archive (chocoscan file-scan)
├── nsscrypt.py     déchiffrement d'un profil Firefox (key4.db/key3.db) en pur Python, sans firefox_decrypt
├── kdbx.py         ouverture d'une base KeePass (.kdbx, KDBX 3.1 et 4) une fois son mot de passe maître connu
├── chromedecrypt.py  déchiffrement Chrome/Chromium/Edge/Brave (Login Data), cas Linux sans trousseau
├── codec.py        décodeur / encodeur
├── fuzzext.py      extensions de fuzzing selon la techno
├── parsers/        nmap, ffuf, webenum (gobuster, feroxbuster, nikto), searchsploit, hashes, secretsdump, hashcat, users, bounty,
│                   wifi, cloud, osint, filecrack, johncrack, firefoxcrack, responder, wpscan…
└── static/         index.html, style.css, theme.js, js/ (un fichier par sujet), poses de Noctali
```

---

## Développement

```bash
pip install -e '.[dev]'
pytest                    # plus de 2 000 tests (aussi lancés sous Windows par GitHub Actions)
```

**Un bug d'interface ne passe plus inaperçu.** Une erreur JavaScript non rattrapée (bouton qui
plante, promesse oubliée) s'affiche en rouge en bas de l'écran, apparaît dans le terminal du
serveur (`[interface] error : …`) et reste dans `~/.chocoscan/logs/interface.log` avec sa pile,
la cible et l'onglet ouverts : joins cette ligne à ton issue. Plus besoin d'ouvrir F12 pour voir
qu'un clic a échoué.

**Tests d'interface.** `tests/e2e` lance le vrai ChocoScan dans Chromium et refait le parcours d'une
box : créer la cible, nmap (simulé), tous les onglets sur ordinateur et mobile, reverse shell reçu, flag,
Repeater, writeup, coffre de mission. Une erreur JavaScript, une erreur 500 ou une page qui déborde fait échouer le test.
Rien ne sort de la machine. Sans Playwright, ces tests sont ignorés.

```bash
pip install -e '.[dev,e2e]' && playwright install chromium
pytest tests/e2e          # une à deux minutes, sous Linux
```

Les parseurs sont testés sur des sorties types de chaque outil et sur des textes piégés de 200 000 caractères,
les garde-fous (scopes, bug bounty, valeurs piégées) ont leurs propres tests, et ceux du serveur lancent de vrais processus.
Sur GitHub, les tests tournent à chaque pull request et à chaque push sur `main` (Python 3.10,
3.12 et 3.13), sur ChocoScan installé comme avec `pipx`. Une idée, un bug, un outil à ajouter ?
Ouvre une issue ou une pull request.
