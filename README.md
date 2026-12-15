<div align="center">

<img src="chocoscan/static/logo.png" width="300" alt="ChocoScan">

# ChocoScan v2

[![Tests](https://github.com/Mathys-CASTELLA/ChocoScan/actions/workflows/tests.yml/badge.svg)](https://github.com/Mathys-CASTELLA/ChocoScan/actions/workflows/tests.yml)

**Ta boîte à outils de pentest dans le navigateur : un bouton par outil, pour chaque phase.**

Recon, énumération, recherche d'exploits, accès initial, pivot, post-exploitation : les outils se
lancent depuis l'interface, leur sortie s'affiche en direct, et ce qu'ils trouvent remplit
la fiche de la cible.

*Par [Mathys-CASTELLA](https://github.com/Mathys-CASTELLA), pour les CTF (HackTheBox, Root-Me…)
et les labs autorisés.*

![Tableau de bord de ChocoScan](docs/screenshot.png)

</div>

---

## Sommaire

- [Ce que fait ChocoScan](#ce-que-fait-chocoscan)
- [Ce qui change par rapport à la v1](#ce-qui-change-par-rapport-à-la-v1)
- [Installation](#installation)
- [Prise en main : une box du début à la fin](#prise-en-main--une-box-du-début-à-la-fin)
- [L'interface](#linterface)
- [Fonctionnalités en détail](#fonctionnalités-en-détail)
- [Personnaliser ChocoScan](#personnaliser-chocoscan)
- [Où sont tes données](#où-sont-tes-données)
- [Sécurité](#sécurité)
- [Architecture](#architecture)
- [Développement](#développement)

---

## Ce que fait ChocoScan

| | |
|---|---|
| 🖱️ **Un clic par outil** | 50 outils prêts à l'emploi (nmap, ffuf, nxc, kerbrute, BloodHound, hashcat, Evil-WinRM, subfinder, httpx, nuclei, dnsx, chisel, ligolo-ng…), avec leurs options en cases à cocher et l'aperçu de la commande exacte. |
| ▶️ **Des phases entières en un clic** | 7 playbooks enchaînent les outils : nmap, puis ffuf et WhatWeb sur chaque URL trouvée, puis searchsploit sur chaque version… |
| 🐞 **Un mode bug bounty** | Centré sur le test manuel (comparateur deux comptes pour les IDOR, tri des pistes, suivi de tes rapports). Scope et débit importés depuis HackerOne, YesWeHack ou Intigriti, exclusions et en-tête du programme respectés, recon planifiée, recon subfinder → httpx → gau → katana, nouveautés depuis ta dernière visite, prises de contrôle de sous-domaines, analyse du JavaScript, captures d'écran, scope et pistes envoyés vers Burp, nuclei et arjun, méthodo et checklist, et un brouillon de rapport par vulnérabilité. |
| 🚀 **Un pilote automatique** | **Tout lancer** enchaîne recon, SMB/AD, Active Directory et réutilisation des identifiants selon les ports trouvés (mode CTF), puis écrit un **petit rapport Markdown** de ce qui a été trouvé. |
| 🗺️ **Un tableau de bord par cible** | Ports regroupés par type, avancement de chaque phase et **prochaines actions conseillées**, lançables directement. |
| 🎯 **Des CVE sans faux positifs** | Recherchées **en ligne sur le NVD** pour la version exacte de chaque service, triées par exploit public, exploitation connue (CISA KEV) et score CVSS, avec un bouton qui **vérifie** la vulnérabilité. |
| 🔑 **Identifiants et hashes** | Les hashes (AS-REP, Kerberoast, NTLM) arrivent tout seuls, se cassent en un clic avec le bon mode hashcat, et les mots de passe trouvés sont réutilisés partout. |
| 👥 **Utilisateurs récoltés** | kerbrute, rpcclient, nxc et enum4linux remplissent un `users.txt` par cible, prêt pour l'AS-REP roasting et les sprays. |
| 🐚 **Shells confortables** | Listener intégré, boutons pour stabiliser le shell (PTY, `stty`), couleurs, linpeas et winPEAS servis et triés. |
| ⚡/🛡️ **Mode CTF ou réel** | Rapide et agressif pour un CTF, lent et discret pour une vraie mission. |
| 📋 **Pense-bête** | Ta checklist de machine (196 cases) et un guide d'utilisation, cochés cible par cible et automatiquement quand un outil a tourné. |
| 📝 **Journal et writeup** | Chaque commande est horodatée ; un clic exporte un **writeup HTB** ou une **trame de rapport de pentest** en Markdown. |
| 🧩 **Extensible** | Ajoute un outil depuis l'interface, un fichier YAML ou un simple lien GitHub. |

---

## Ce qui change par rapport à la v1

La v1 affichait surtout des commandes à copier-coller dans un terminal. La v2 les **lance
pour toi** et exploite leurs résultats.

| | v1 | v2 |
|---|---|---|
| Taille | ~27 000 lignes, 43 modules | ~5 300 lignes (Python + JS), 5 dépendances |
| Utilisation | CLI à 64 options | Interface web, un bouton par outil |
| Commandes | Affichées, à copier | Lancées, sortie en direct, entrée clavier possible |
| Résultats | À relire soi-même | Ports, URLs, hashes, utilisateurs et CVE extraits automatiquement |
| CVE | Beaucoup de faux positifs | Recherche NVD sur la version exacte, filtres anti faux positifs, vérification en un clic |
| Ajout d'outils | Modifier le code | Formulaire, YAML ou lien GitHub |

La v1 reste disponible dans l'historique Git du dépôt.

---

## Installation

**Prérequis :** Python 3.10 ou plus récent, et les outils de pentest habituels. Sur Kali
Linux, presque tous sont déjà là.

```bash
git clone https://github.com/Mathys-CASTELLA/ChocoScan && cd ChocoScan
pipx install .            # ou : pip install .
chocoscan                 # ouvre l'interface dans le navigateur
```

Le terminal affiche une URL du type `http://127.0.0.1:8000/#t=…`. Le jeton après `#t=` protège
l'interface (voir [Sécurité](#sécurité)) : garde l'URL complète.

| Commande | Effet |
|---|---|
| `chocoscan` | Lance l'interface (comme `chocoscan gui`) |
| `chocoscan gui --port 8080` | Change de port |
| `chocoscan gui --no-browser` | N'ouvre pas le navigateur |
| `chocoscan tools` | Liste les outils, ceux qui sont installés, et comment installer les autres |

Variables d'environnement utiles :

- `CHOCOSCAN_HOME=/chemin` : dossier des données (par défaut `~/.chocoscan`) ;
- `NVD_API_KEY=…` : clé gratuite du NVD ([demande ici](https://nvd.nist.gov/developers/request-an-api-key)),
  qui rend la recherche de CVE environ 10 fois plus rapide ;
- `GITHUB_TOKEN=ghp_…` : si tu dépasses la limite de 60 requêtes par heure de l'API GitHub
  en installant des outils.

### Les outils de pentest

ChocoScan **pilote** les outils installés sur ta machine (nmap, ffuf, nxc…) : il ne les
contient pas. S'il en manque :

- `chocoscan tools` liste ce qui est installé et donne la commande `sudo apt install -y …`
  pour tout le reste ;
- dans l'interface, la carte d'un outil absent a un bouton **Installer** :
  - **pipx**, **go** ou **binaire d'une release GitHub** : l'installation se lance depuis
    l'interface, sans sudo, dans ton dossier personnel (`~/.chocoscan/bin`, `~/.local/bin`,
    `~/go/bin`) ;
  - **apt** : ChocoScan ne lance jamais `sudo`, il te donne la commande à coller dans ton
    terminal, puis « J'ai installé, revérifier » ;
- en haut de chaque phase, « Installer ce qui manque » regroupe tout en une seule commande.

Les méthodes connues sont dans [`install.yaml`](chocoscan/install.yaml).

> Les outils Windows/AD utilisent les noms des paquets Kali (`impacket-GetNPUsers`,
> `bloodhound-ce-python`, `certipy-ad`…). Sur une autre distribution, voir
> [Personnaliser ChocoScan](#personnaliser-chocoscan).

---

## Prise en main : une box du début à la fin

> Le même parcours existe dans l'application : onglet **Pense-bête**, puis « Guide
> d'utilisation de ChocoScan » dans le sélecteur. Ses cases se cochent au fur et à mesure.

1. **Créer la cible.** « + Nouvelle cible » : un nom, l'IP, le domaine s'il y en a un
   (`box.htb`), et le mode (CTF ou réel). Le **scope** limite les outils à cette cible.
2. **Lancer la recon.** Le tableau de bord propose « Recon complète » : nmap, puis WhatWeb et
   ffuf sur chaque URL trouvée, les vhosts si un domaine est défini, puis searchsploit.
3. **Suivre les prochaines actions.** Le tableau de bord se met à jour : énumérer SMB si le
   445 est ouvert, utiliser le domaine détecté et l'ajouter à `/etc/hosts`, vérifier une CVE probable, lancer le playbook
   Active Directory sur un DC…
4. **Énumérer.** Onglet Énumération : SMB, LDAP, NFS, SNMP et AD. Les utilisateurs trouvés
   arrivent dans l'onglet Identifiants et dans `users.txt`.
5. **Chercher des exploits.** Après chaque scan, les CVE sont recherchées sur le NVD. Les
   probables et confirmées s'affichent avec leur score CVSS et leur exploit public. Le bouton **Vérifier** lance la preuve.
6. **Obtenir un accès.** Générateur de reverse shells (IP `tun0` détectée), listener intégré,
   réutilisation des identifiants avec NetExec, Evil-WinRM. Stabilise le shell avec les
   boutons sous la console.
7. **Élever ses privilèges.** Sers linpeas ou winPEAS, lance-le depuis le shell, puis coche
   « Importants » : les vecteurs à 95 % remontent en tête.
8. **Rédiger.** Dans « Journal & writeup », note l'accès, l'élévation et les flags, puis
   exporte ton writeup en Markdown.

---

## L'interface

À gauche, les **onglets** ; à droite, la liste des **jobs** et la **console** du job
sélectionné.

| Onglet | Contenu |
|---|---|
| **Tableau de bord** | Carte de la cible (ports par type, CVE), avancement des phases, prochaines actions |
| **Recon** | nmap (rapide, tous les ports, UDP), WhatWeb, ffuf (répertoires, vhosts), gobuster, feroxbuster, nikto |
| **Énumération** | smbclient, nxc, enum4linux-ng, ldapsearch, showmount, snmpwalk, rpcclient, kerbrute, AS-REP roasting, Kerberoasting, BloodHound CE, Certipy, ldapdomaindump |
| **Recherche d'exploits** | searchsploit sur chaque version, nmap `--script vuln`, CVE détectées |
| **Accès initial** | Reverse shells, listener nc, hydra SSH, NetExec (SMB, WinRM, LDAP, MSSQL, RDP, SSH, FTP), Evil-WinRM, hashcat |
| **Pivot** | chisel (serveur), ligolo-ng (proxy), sshuttle, proxy SOCKS SSH (`ssh -D`) — tunnels vers les réseaux internes |
| **Post-exploitation** | Serveur HTTP pour linpeas/winPEAS, ChocoPrivesc, secretsdump |
| **Identifiants** | Identifiants et hashes, utilisateurs récoltés, commandes de réutilisation |
| **Pense-bête** | Checklist de machine et guide d'utilisation |
| **Journal & writeup** | Chronologie de la box et export Markdown |
| **Workspace & rapport** | Domaine, scope, services, URLs, résultats et notes libres |

Chaque carte d'outil indique son nombre d'options, s'il est **bruyant**, et s'il est absent de
ta machine (la commande reste alors copiable).

<div align="center"><img src="docs/img/options.png" width="520" alt="Fenêtre de lancement de Nmap avec ses options"></div>

### Personnalisation de l'interface

Le bouton **🎨 Apparence**, en haut à droite, ouvre le panneau de personnalisation libre de
l'interface :

- **Thèmes visuels** : **Classique** (bleu nuit ChocoScan), **Cyberpunk** (néon noir, grille cyber
  et contrastes électriques) et **Frutiger Aero** (verre translucide brillant et ciel aqua), chacun
  entièrement personnalisable ensuite.
- **Couleur d'accent (RGB 0–255)** : trois curseurs + champs numériques synchronisés pour R, G et B,
  une pipette couleur native et un champ texte libre acceptant `255 255 0`, `255, 255, 0`,
  `rgb(255, 255, 0)`, `#ffff00` ou `#ff0`. Les variantes (`--accent-soft`, `--accent-border`,
  `--accent-glow`) et le contraste du texte (`--accent-contrast`) sont calculés automatiquement.
- **Police d'écriture** : Système, Inter, Space Grotesk, JetBrains Mono ou Fira Code (chargées via
  Google Fonts si connecté, avec polices de secours locales).
- **Taille du texte** (`12px` à `20px`) et **arrondi des bordures** (`0px` à `18px`), appliqués en
  temps réel à toute l'interface.

Tes préférences sont sauvegardées automatiquement dans le navigateur (`chocoscan_ui_prefs`) et
appliquées dès le chargement de la page pour éviter tout flash visuel. Un bouton **Réinitialiser**
restaure les valeurs par défaut de ChocoScan. La console reste sombre afin que les couleurs ANSI des
outils restent lisibles.

### Suivre un scan depuis un autre appareil

Le bouton **📱 Suivre ailleurs**, dans la barre supérieure, ouvre un accès réseau local temporaire
(`0.0.0.0`, partageant les scans et la console en direct sans redémarrer ChocoScan) et affiche
l'URL prête à ouvrir ainsi qu'un **QR code** à scanner depuis un téléphone ou une tablette. Un mode
**lecture seule** est disponible et le bouton **Couper l'accès distant** ferme immédiatement le port
et révoque le jeton temporaire. À n'utiliser que sur un réseau privé de confiance (Wi-Fi maison,
Tailscale).

---

## Fonctionnalités en détail

### Playbooks : une phase en un clic

| Playbook | Phase | Étapes |
|---|---|---|
| **Recon complète** | Recon | nmap → WhatWeb et ffuf sur chaque URL → ffuf vhosts (si domaine) → searchsploit sur chaque version |
| **Recon approfondie** | Recon | nmap tous les ports → nmap `--script vuln` |
| **Recon bug bounty** | Recon | subfinder → httpx → gau → katana sur chaque site vivant (pas de scan de ports ni de vulnérabilités) |
| **Prises de contrôle de sous-domaines** | Recherche d'exploits | dnsx (CNAME et réponses DNS) → nuclei `-tags takeover` |
| **Énumération SMB / AD** | Énumération | smbclient, nxc, enum4linux-ng, LDAP, NFS, SNMP, chacun si son port est ouvert |
| **Active Directory** | Énumération | Sans compte : rpcclient, kerbrute, AS-REP roasting. Avec un identifiant : BloodHound, Kerberoasting, Certipy, ldapdomaindump |
| **Réutiliser les identifiants** | Accès initial | NetExec avec l'identifiant valide (sinon le premier non testé) sur chaque service ouvert |
| **Chercher des exploits** | Recherche d'exploits | searchsploit sur chaque version → nmap `--script vuln` |

Chaque étape relit la fiche de la cible : les URLs trouvées par nmap alimentent directement
ffuf. Les outils absents sont sautés et signalés, la progression s'affiche en direct, et
*Arrêter* stoppe tout.

### Pilote automatique : tout lancer et lire le rapport

En haut du tableau de bord, **Tout lancer** enchaîne les playbooks utiles selon ce qui est
trouvé, comme AutoRecon :

1. **Recon complète** ;
2. **Énumération SMB / AD** si un port SMB, LDAP, NFS ou SNMP est ouvert ;
3. **Active Directory** si la cible ressemble à un contrôleur de domaine (88, 389, 3268).
   Le domaine trouvé par nmap est appliqué tout seul s'il n'est pas encore réglé ;
4. **Réutiliser les identifiants** si un identifiant a été trouvé ;
5. **Recon approfondie** (tous les ports, puis `--script vuln`), puis attente des CVE.

Le pilote ne tourne qu'en **mode CTF**, respecte le scope, ne lance aucun exploit et
s'arrête avec *Arrêter*. Chaque étape sautée est expliquée dans la bannière.

À la fin (même s'il est arrêté), il écrit un **rapport Markdown** dans
`~/.chocoscan/workspaces/<cible>/rapports/` : services et nombre de CVE par port, noms
d'hôte et ligne `/etc/hosts` à ajouter, URLs et résultats ffuf intéressants, CVE fiables,
identifiants (mots de passe masqués), prochaines actions, ce que le pilote a fait et les
commandes lancées. **📄 Voir le rapport** l'ouvre dans l'interface, avec Télécharger et
Copier ; **📄 Dernier rapport** retrouve le plus récent.

### Mode CTF, réel ou bug bounty, et options

Le mode se bascule en haut à droite, pour chaque cible :

- **⚡ CTF** : rapide, sans se soucier du bruit (`nmap -T4`, `ffuf -t 50`, `whatweb -a 3`…) ;
- **🛡️ Réel** : lent et discret (`nmap -T3 --max-rate 100`, `ffuf -t 5 -rate 20`,
  `hydra -t 1 -W 5`…). Les outils bruyants (nmap vuln, nikto, hydra) demandent une
  confirmation, et les playbooks les sautent.
- **🐞 Bug bounty** : aussi lent que le mode réel, avec en plus les exclusions du programme
  et l'en-tête imposé (voir [Bug bounty](#bug-bounty--recon-pistes-méthodo-et-rapports)).

Le mode peut aussi être changé pour un seul lancement, dans la fenêtre de l'outil.

<details>
<summary><b>Options disponibles pour chaque outil</b></summary>

| Outil | Options |
|---|---|
| Nmap rapide / tous les ports | `-sC`, `-sV`, `-O`, `-Pn`, `--open`, `--reason`, top 100 ou `-p-` |
| Nmap UDP | top 20 / 100 / 1000 ou ports clés (SNMP, TFTP, NTP, IPMI, IKE, mDNS), `-sV`, `--version-intensity 0`, `-sC`, `-Pn`, `--open` |
| Nmap vuln | tous les scripts vuln, seulement `vuln and safe`, ou `vulners` ; `-p-`, `-Pn`, `--open` |
| WhatWeb | `-v`, `--no-errors` (agressivité selon le mode) |
| ffuf (répertoires, vhosts) | extensions, récursion, `-r`, `-mc all -fc 404`, `-ic`, `-v` |
| Gobuster | `-x`, `-k`, `-r`, `-e`, `--no-error` |
| Feroxbuster | `-x`, `-n` ou `-d 2`, `-k`, `-r`, `-C 404` |
| Nikto | `-nointeractive`, `-Tuning x6` (pas de DoS), `-ssl`, `-maxtime 10m` |
| smbclient | SMBv1 pour les vieilles box, `-g` |
| nxc SMB | `--shares`, `--pass-pol`, `--sessions`, `--loggedon-users`, `-M spider_plus`, `--local-auth` |
| nxc utilisateurs | `--rid-brute`, `--pass-pol`, `--groups`, `--local-auth` |
| enum4linux-ng | `-A` ou `-As`, `-R`, `-d` |
| ldapsearch | `-LLL`, `-ZZ` |
| showmount | `-e`, `-a` ou `-d` |
| snmpwalk | v1 ou v2c, communauté au choix, `-t 2 -r 1`, `-Oqv` |
| searchsploit | `-t`, `-e`, `-s` |
| Hydra | `-e nsr`, `-f`, `-I`, `-V` |
| rpcclient | `enumdomusers`, `enumdomgroups`, `querydispinfo` ou `srvinfo` |
| kerbrute | `--downgrade`, `-v` (vitesse selon le mode) |
| AS-REP / Kerberoasting | format hashcat ou john ; `-request`, `-stealth` |
| BloodHound | `-c All`, `Default` ou `DCOnly`, `--dns-tcp` |
| Certipy | `-vulnerable`, `-enabled`, `-hide-admins` |
| NetExec (tester un identifiant) | protocole (SMB, WinRM, LDAP, MSSQL, RDP, SSH, FTP), `--local-auth`, `--continue-on-success` |
| hashcat | `-O`, règles best64, `--force`, `-w 3` |
| Evil-WinRM | `-S` (5986) |
| secretsdump | `-just-dc-ntlm` ou `-just-dc` |
| Subfinder | `-all`, `-recursive` |
| Httpx | `-fr`, ports web courants, `-ip` |
| Gau | `--subs`, liste noire images/polices/CSS, `--fp` |
| Katana | `-jc`, `-kf robotstxt,sitemapxml`, `-d 5`, filtre images/polices/CSS |
| Nuclei | sévérité low+ ou high+, sans DoS/fuzz/brute force, `-as`, `-ni` |
| Arjun | `-m POST` ou `-m JSON`, `--passive` |

</details>

### Bug bounty : recon, pistes, méthodo et rapports

À la création de la cible, choisis le mode **Bug bounty** et donne le domaine du programme
(`*.site.com` s'écrit `site.com`), les **exclusions** (ex : `admin.site.com`) et l'**en-tête**
demandé par le programme (ex : `X-Bug-Bounty: ton_pseudo`). Tout se modifie ensuite dans
*Workspace & rapport*.

**Pourquoi un mode centré sur le test manuel.** Des agents IA chassent maintenant en continu
sur les programmes publics : ce qu'un scanner trouve seul (nuclei, fichiers exposés,
takeovers évidents) part vite en doublon. Ce qui paie encore, c'est ce que les machines
font mal : le contrôle d'accès avec deux comptes, la logique métier, les enchaînements,
et un rapport reproduit et vérifié à la main. ChocoScan s'occupe du socle (scope strict,
recon, surveillance des nouveaux assets) pour te laisser du temps pour ça.

- **👥 Comparateur deux comptes** (Énumération, outil `chocoscan ab`) : colle les sessions
  des comptes A et B (Cookie ou Authorization) et les requêtes de A qui touchent ses objets.
  ChocoScan les rejoue avec B puis sans session. Si la donnée propre à A (e-mail, pseudo)
  apparaît dans la réponse de B, c'est signalé comme IDOR ; sinon la ressemblance des
  réponses guide la vérification. GET et HEAD seulement, sauf si tu autorises
  POST/PUT/PATCH/DELETE. Les sessions restent dans `state.json`, jamais dans les commandes.
- **Vérifier les pistes** (`chocoscan leads`) : pour chaque paramètre repéré dans les URLs
  ou par Arjun, une requête vers `example.com` pour voir si la redirection ouverte est
  réelle, et une valeur témoin pour voir si elle revient sans encodage (XSS à creuser).
- **📌 Mes rapports** : chaque brouillon de rapport se suit (plateforme, lien, statut
  envoyé / trié / doublon / payé, prime). Le tableau de bord donne ton taux de doublons et
  tes primes, tous programmes confondus.
- **📥 Importer le scope** : colle la section Scope de la page du programme (HackerOne,
  YesWeHack, Intigriti, Bugcrowd) ou le CSV exporté depuis HackerOne. ChocoScan en tire les
  domaines, wildcards, URLs, IP et plages CIDR, sépare « in scope » et « out of scope »,
  repère l'en-tête demandé (`X-Bug-Bounty: …`) et le **débit maximum** (« 5 requests per
  second »), et ignore les applis mobiles. Tu relis et corriges la proposition avant de
  l'appliquer.
- **Débit du programme** : en mode bug bounty, chaque outil est ralenti à ce débit
  (`-rl`, `-rate`, `--rate-limit`, `--delay`), jamais accéléré.

- **Scope strict** : un outil qui vise un hôte exclu est refusé, et tout ce qui sort du scope
  ou des exclusions est ignoré dans les résultats (sous-domaines, URLs, nuclei).
- **En-tête imposé** ajouté par ChocoScan à httpx, katana, nuclei, arjun, ffuf, gobuster,
  feroxbuster et WhatWeb. Dans tes outils perso, place `{header}` dans la commande
  (`header_flag` si l'option n'est pas `-H`).
- **Playbook « Recon bug bounty »** : subfinder → httpx → gau → katana sur chaque site
  vivant. Pas de scan de ports, pas de scan de vulnérabilités : nuclei et arjun se lancent
  à part, quand le programme les autorise.
- **Pistes** : dans les URLs collectées, ChocoScan signale les paramètres à tester
  (`next=` ou `url=` pour une redirection ouverte ou une SSRF, `file=` pour une LFI, `id=`
  pour une IDOR, `q=` pour une XSS…), les fichiers sensibles (`.zip`, `.env`, `.bak`…) et les
  chemins intéressants (`/api`, `/graphql`, `/swagger`, `/.git`…).
- **Tableau de bord dédié** : sous-domaines, sites vivants, URLs collectées, pistes,
  résultats nuclei high/critical, prises de contrôle probables, secrets JavaScript,
  surface d'attaque, captures et prochaines actions.
- **🆕 Nouveautés** : chaque sous-domaine, site vivant et URL est daté à sa première
  apparition. Le tableau de bord montre ce qui est apparu depuis ta dernière visite
  (« Tout marquer comme vu »). La recon peut se relancer seule chaque jour, tous les 3 jours,
  chaque semaine… tant que ChocoScan tourne ; sinon il propose de la relancer au bout de 7 jours.
- **Prises de contrôle de sous-domaines** : dnsx lit le CNAME et la réponse DNS de chaque
  sous-domaine. Un CNAME vers un service connu (S3, Heroku, GitHub Pages, Azure, Netlify,
  Shopify, Zendesk…) dont la ressource n'existe plus est signalé « probable », à confirmer
  avec nuclei `-tags takeover` (playbook « Prises de contrôle de sous-domaines »).
- **Analyse JavaScript** (`chocoscan js`) : télécharge les fichiers `.js` du scope
  collectés par katana et gau, en extrait les routes (ajoutées aux URLs collectées, celles
  d'API signalées), les clés et jetons probables (AWS, Google, GitHub, Slack, Stripe, JWT,
  clés privées…) et les source maps exposées. Lent par défaut, avec l'en-tête du programme.
- **Captures d'écran** : httpx `-ss` photographie chaque site vivant ; la galerie du tableau
  de bord se filtre par URL, titre ou statut pour repérer logins et panneaux d'admin.
- **Burp** : « ⬇ Scope Burp » donne un fichier de scope (mode avancé, exclusions comprises)
  à charger dans *Settings > Project > Scope*. L'outil « Envoyer vers Burp »
  (`chocoscan burp`) rejoue en GET, par le proxy de Burp, les URLs à pistes, les sites
  vivants, les fichiers JS ou toutes les URLs collectées : elles arrivent dans l'historique,
  prêtes pour Repeater. Seules les URLs du scope partent.
- **Listes prêtes** (`subdomains.txt`, `urls.txt`, `endpoints.txt`) à télécharger pour tes
  propres outils, et les URLs collectées filtrables (`?id=`, `.js`, `/api/`…).
- **📝 Rapport** sur chaque résultat : brouillon au format HackerOne, YesWeHack ou
  Intigriti (sévérité, asset, étapes, requête HTTP avec l'en-tête, impact, remédiation).
- **Méthodo et checklist** dans le *Pense-bête* « Bug bounty : méthodo et checklist » :
  règles du programme, recon passive, cartographie, tests automatiques, tests manuels
  (IDOR, auth, injections, SSRF, logique métier…) et rapport. Les cases des outils lancés
  par ChocoScan se cochent seules.

Sur Kali, `/usr/bin/httpx` est le client HTTP de Python, pas l'outil de ProjectDiscovery :
ChocoScan l'ignore et utilise `httpx-toolkit` (`sudo apt install httpx-toolkit`) ou le httpx
installé avec Go. De même, gau s'appelle `getallurls` dans le paquet Kali.

> Lis toujours les règles du programme avant de lancer quoi que ce soit : beaucoup
> interdisent les scanners automatiques, limitent le débit ou excluent des assets.

### Mode IA : l'IA de ton choix (Claude, Gemini, DeepSeek ou modèle local)

Le bouton **🤖 Mode IA** (en haut, à côté de CTF / Réel / Bug bounty) s'ajoute au mode
choisi : une cible en bug bounty reste en bug bounty, avec l'IA en plus. Il s'active par cible.

La première fois, choisis l'IA et colle ta clé API :

| IA | Modèle par défaut | Autres modèles proposés | Clé |
|---|---|---|---|
| Claude (Anthropic) | `claude-opus-5-5` | `claude-sonnet-5-5`, `claude-haiku-5-5` | [platform.claude.com](https://platform.claude.com/settings/keys), `ANTHROPIC_API_KEY` ou `ant auth login` |
| Gemini (Google) | `gemini-3.8-flash` | `gemini-4-argon`, `gemini-3.5-flash-lite` | [aistudio.google.com](https://aistudio.google.com/apikey) ou `GEMINI_API_KEY` |
| DeepSeek | `deepseek-flash` | `deepseek-v4-pro` | [platform.deepseek.com](https://platform.deepseek.com/api_keys) ou `DEEPSEEK_API_KEY` |
| Modèle local | celui que tu as téléchargé | Ollama, LM Studio, llama.cpp (format OpenAI) | aucune : rien ne sort de ta machine |

Le champ « Modèle » accepte n'importe quel nom, pour suivre les nouvelles versions.
« Tester la connexion » vérifie la clé tout de suite.

Ce que fait l'IA, toujours à ta demande :

- **Que faire ensuite ?** (tableau de bord) : 3 à 5 actions classées, appuyées sur les
  services, résultats et notes de la cible. En bug bounty, elle privilégie les tests manuels
  (IDOR, contrôle d'accès, logique métier) ;
- **Poser une question** sur la cible, avec tout son contexte ;
- **🤖 Analyser** sur chaque résultat : faux positif ou pas, vérification à la main étape par
  étape, impact réel, et en bug bounty les chances qu'il soit accepté ;
- **🤖 Expliquer** dans la console : ce que montre la sortie d'un job et la suite ;
- **🤖 Améliorer avec l'IA** sur un brouillon de rapport bug bounty : résumé, impact, CVSS,
  et `[À COMPLÉTER]` partout où une preuve manque (elle n'invente rien).

Les réponses restent dans le panneau « Assistant IA » et s'ajoutent au journal de bord avec 📌.

**Objectif et pas à pas guidé.** Fixe un objectif dans le panneau (🎯 *obtenir un shell*,
*passer root et lire root.txt*, *trouver un IDOR*…) : toutes les réponses s'orientent vers lui.
« ▶ Commencer » lance le **pas à pas guidé** : l'IA donne **une seule étape** (pourquoi, la
commande ou l'outil ChocoScan à lancer, ce qu'il faut regarder, la notion à retenir). Tu la
lances toi-même, tu notes ce que ça a donné, puis « Étape suivante » : l'IA relit ton résultat
et le dernier job lancé, et propose la suite (ou une autre voie si ça a échoué). Rien n'est
exécuté par l'IA : chaque étape passe par toi, c'est fait pour apprendre. Changer d'objectif
repart de zéro.

**Analyser une capture d'écran.** « 🖼 Analyser une capture » : choisis ou colle (Ctrl+V) une
capture (page web, formulaire, message d'erreur, configuration) avec une question facultative.
L'IA dit ce que l'image révèle (technologies, versions, fonctions sensibles) et les tests à tenter.
La capture est réduite dans le navigateur avant l'envoi (moins de jetons). Marche avec Claude,
Gemini et les modèles locaux qui voient les images (llava, llama3.2-vision…). **Une image ne peut
pas être masquée** : l'aperçu est donc toujours montré, floute avant tout secret visible.

**Trier une sortie.** « 🔎 Trier une sortie » (panneau) ou « 🔎 Pistes » (console, sur un job) :
colle un linpeas, winPEAS, pspy, `sudo -l`… et l'IA classe les pistes, avec la ligne qui
les montre, la commande pour les vérifier (GTFOBins / LOLBAS) et les faux positifs classiques.

**Ce qui part, et ce qui ne part pas :**

- avant chaque envoi, ChocoScan montre exactement le texte envoyé ;
- les secrets sont masqués avant l'envoi : mots de passe et hashes de l'onglet
  Identifiants, sessions du comparateur A/B, en-tête du programme, cookies, jetons,
  JWT, clés AWS / Google / GitHub, clés privées ;
- la clé API est gardée dans `~/.chocoscan/ai.json` (droits 600) et l'interface ne la
  réaffiche jamais ;
- avec Claude Opus 5.5 ou Sonnet 5.5, le repli automatique (`fallbacks`) est activé : si le
  modèle refuse une demande jugée sensible, l'API la repasse à un autre modèle Claude.

> ⚠️ Bug bounty : certains programmes interdisent d'envoyer leurs données à un service
> tiers. Lis les règles, ou utilise un modèle local. Et ne soumets jamais un rapport écrit
> par une IA sans avoir reproduit le bug toi-même : les programmes bannissent pour ça.

### Vue d'ensemble : toutes tes cibles sur une carte

Le bouton **🗺 Vue d'ensemble** (en haut) montre toutes les cibles de la session :

- en haut, le total : cibles, jobs en cours, boxes avec user / root, résultats critiques, et
  en bug bounty les rapports en attente et les primes reçues ;
- une barre d'avancement de la session : combien de cibles sont *nouvelles*, en
  *énumération*, avec un *accès* (user.txt, accès noté, identifiant valide) ou *root* ;
- les cibles rangées par mode, puis **par réseau** : les box HTB d'un même /24 ensemble, les
  machines internes atteintes par pivot dans leur propre réseau, les programmes de bug bounty
  par domaine ;
- sur chaque carte : l'avancement des phases, ports, résultats, identifiants, flags 🏁, IDOR
  et rapports, jobs en cours, objectif du mode IA, prochaine action conseillée et dernière
  activité. Un clic ouvre la cible.

Filtre par mode ou cherche une cible, une IP ou un domaine.

### Wi-Fi : du scan à la nouvelle cible

L'onglet **Wi-Fi** (masqué en bug bounty) range les outils dans l'ordre d'un test d'intrusion
sans fil, sur les réseaux que la mission t'autorise à tester :

1. **Reconnaissance** : libérer la carte (`airmon-ng check kill`), mode moniteur
   (`airmon-ng start`), réseaux et clients autour (`airodump-ng`, le tableau de l'onglet se
   remplit en direct), réseaux avec WPS (`wash`).
2. **Capture** : handshake d'un réseau (`airodump-ng --bssid -c`), désauthentification d'**un**
   appareil (`aireplay-ng -c`), PMKID ou handshake avec `hcxdumptool`, limité au BSSID visé
   par un filtre BPF (`chocoscan wifi-pmkid`).
3. **Cassage, sans matériel** : `hcxpcapngtool` convertit la capture au format hashcat 22000 ;
   le hash arrive dans Identifiants, et « Casser » lance `hashcat -m 22000`. `aircrack-ng` reste
   possible sur le CPU. Marche aussi sur une capture fournie (Root-Me).
4. **WPS** : Pixie Dust avec `reaver -K` ou `bully -d`. La clé trouvée va dans Identifiants.
5. **Après la clé** : « Se connecter » (`nmcli`), puis « Nouvelle cible pour ce réseau » lit
   l'adresse de la carte (ex : `192.168.1.0/24`) et ouvre la création de cible.

**Garde-fous** : un *scope Wi-Fi* (BSSID ou ESSID, un par ligne) dans l'onglet. Capture,
désauthentification, WPS et connexion refusent tout réseau hors scope. La désauthentification
vise toujours une adresse MAC précise (jamais `FF:FF:FF:FF:FF:FF`), entre 1 et 20 paquets.

**Badges de matériel** sur chaque outil : 📡 carte Wi-Fi mode moniteur ou injection,
💻 PC portable recommandé, 🎮 GPU recommandé, ✅ sans matériel. Le panneau « Matériel
conseillé » donne les chipsets reconnus par Kali (Atheros AR9271, MediaTek MT7612U, Realtek
RTL8812AU). Un outil perso peut déclarer `hardware: [monitor, laptop]`.

### Cloud : AWS, Azure et Microsoft 365

L'onglet **Cloud** suit l'ordre d'un test d'intrusion cloud :

1. **Recon externe, sans compte** (🌐, aussi en bug bounty) : `chocoscan cloud-recon` dit si
   le domaine est sur Microsoft 365 / Entra ID, donne l'ID et la région du tenant, et si
   l'authentification est gérée ou fédérée (ADFS). `cloud_enum` cherche les buckets S3,
   stockages Azure et buckets GCP d'un mot-clé ; « Lister » lance `aws s3 ls --no-sign-request`
   sur un bucket ouvert.
2. **Identité** : une clé AWS (`AKIA…`) trouvée dans un JavaScript arrive dans Identifiants.
   « Qui suis-je (AWS) » (`sts get-caller-identity`) et « Qui suis-je (Azure) »
   (`az account show`) enregistrent le compte ou le tenant de la session.
3. **Audit de configuration** : Prowler pour AWS, Azure et Microsoft 365. Les échecs
   critiques, hauts et moyens vont dans les résultats, le rapport HTML se télécharge dans l'onglet.
4. **Escalade AWS** : Pacu (`chocoscan cloud-pacu`, sans interaction) pour les permissions IAM
   et le scan des chemins d'escalade. Scan seulement : ChocoScan ne lance jamais l'exploitation.
5. **Entra ID** : AzureHound (export pour BloodHound CE, comme l'onglet AD) et ROADrecon
   (connexion par mot de passe ou par code d'appareil si MFA, collecte, accès conditionnels,
   interface web).

**Garde-fous** : un *scope cloud* dans l'onglet (ID de compte AWS, ID de tenant, domaine,
mot-clé). Les outils sans compte ne visent qu'un mot-clé, un domaine ou un bucket du scope. Les
outils 🔑 Profil AWS et 🔑 Session az login refusent de partir tant que « Qui suis-je » n'a pas
confirmé, il y a moins de 12 h, que le profil ou la session pointe vers un compte du scope :
impossible d'auditer le mauvais compte avec un profil oublié. En bug bounty, seuls les outils 🌐
restent.

**Badges d'accès** sur chaque outil : 🌐 sans identifiants, 🔑 profil AWS, 🔑 compte Entra ID,
🔑 session az login, 🔑 jeton ROADrecon. Un outil perso peut déclarer `access: aws`.

### OSINT : l'organisation avant la première requête

L'onglet **OSINT** vient en premier, avant Recon. Il cherche ce qui est public sur
l'**organisation** cliente, sans rien envoyer à ses serveurs :

- **theHarvester** (sources sans clé d'API par défaut) : adresses e-mail et noms d'hôtes du domaine.
  Les adresses donnent le **format des identifiants** (prenom.nom, p.nom…), les hôtes vont dans
  Recon s'ils sont dans le scope de la cible ;
- **Noms → identifiants** : colle des « Prénom Nom » (site, LinkedIn, organigramme), choisis le
  format, ChocoScan génère les logins sans accents et les ajoute à la liste d'utilisateurs de
  l'onglet AD (kerbrute, AS-REP roasting, spraying). Les adresses trouvées s'ajoutent aussi d'un clic ;
- **Usurpation d'e-mail** (`chocoscan osint-mail`) : MX (Microsoft 365, Google), SPF et DMARC, et
  un verdict « usurpation possible » qui devient un résultat du rapport ;
- **trufflehog** : secrets dans l'historique des dépôts publics de l'organisation GitHub, vérifiés
  par défaut. Un secret valide arrive dans Identifiants (valeur masquée dans les résultats) ;
- **Infrastructure et géolocalisation** (`chocoscan osint-ip`) : pour chaque IP et nom du client, pays,
  ville, fournisseur (hébergeur, cloud, CDN ou réseau propre du client d'après le bloc RDAP) et les
  ports et CVE déjà vus par Shodan (InternetDB, sans clé). Une IP derrière un CDN est signalée :
  il faut chercher le vrai serveur. Jeton ipinfo facultatif : `export IPINFO_TOKEN=…` ;
- **Métadonnées des documents** (`chocoscan osint-meta`, exiftool) : dépose les PDF, documents
  Office et images publiés par le client dans le dossier affiché, ChocoScan en tire les noms et
  logins des auteurs, les logiciels et versions, les chemins internes (`C:\Users\…`) et les
  coordonnées GPS ;
- **CrossLinked** : noms et postes des employés d'après les profils LinkedIn indexés par Google et
  Bing. Les noms (comme ceux des auteurs de documents) arrivent dans « Noms → identifiants » ;
- **SpiderFoot** : l'interface web (http://127.0.0.1:5001) et ses 200 sources, en cas « Passive » ;
- **holehe** : sur quels services une adresse professionnelle a un compte ;
- **Google dorks** : des liens prêts à ouvrir (documents, pages de connexion, fichiers sensibles,
  buckets…). ChocoScan ne fait aucune requête à Google lui-même.
- **Sites OSINT** : bgp.he.net (plages IP), crt.sh, Shodan, Censys, historique des IP (pour
  contourner un CDN), Wayback Machine, GitHub, Hunter, Pappers, déjà remplis avec le domaine.

**Garde-fous** : un *scope OSINT* (domaines et `github.com/organisation`), le domaine de la cible
compte aussi. Les outils ne visent qu'un domaine, une organisation, une adresse `@domaine` ou une
IP du scope : pas de recherche sur les comptes personnels de quelqu'un, et pas de géolocalisation
de l'IP d'une personne. holehe et CrossLinked sont masqués en bug bounty (les programmes excluent
presque toujours les employés).

### Docker et Kubernetes

Pas d'onglet à part : les conteneurs suivent les phases existantes.

- **Énumération** : API Docker exposée (`docker -H tcp://cible:2375`), kubelet (`kubeletctl` sur
  10250/10255 : pods, scan RCE), API Kubernetes (`kubectl` avec `--kubeconfig=/dev/null`, en anonyme
  ou avec un jeton de compte de service volé : `auth can-i --list`, pods, secrets) et etcd
  (`etcdctl`, port 2379). Ports et jeton sont vérifiés avant le lancement.
- **Post-exploitation** : sous la console d'un shell Linux, « Conteneur ? » (.dockerenv, cgroup,
  docker.sock, capacités, compte de service K8s), « deepce » et « CDK » téléchargés depuis ta
  machine (mets `deepce.sh` et `cdk` dans `~/tools/peas` avec linpeas), « Jeton K8s ».

### Domaine et /etc/hosts

Sur HTB, presque chaque box demande d'ajouter un nom dans `/etc/hosts`. ChocoScan repère
ces noms tout seul :

| Où | Ce qui est trouvé |
| --- | --- |
| redirection HTTP (`Did not follow redirect to http://box.htb/`) | le domaine du site |
| LDAP d'un contrôleur de domaine, `rdp-ntlm-info`, `smb-os-discovery` | le domaine AD et le nom du DC (`htb.local`, `forest.htb.local`) |
| certificat TLS (`ssl-cert`) | les noms du certificat |
| ffuf vhosts | chaque vhost trouvé (`dev.box.htb`), qui devient aussi une URL à fuzzer |

Quand un domaine est trouvé, un bandeau apparaît en haut (« Domaine détecté : box.htb ») et
le tableau de bord propose **Utiliser le domaine**. Un clic le définit, l'ajoute au scope et
passe les URLs web sur le nom (`http://box.htb`). Le domaine AD passe avant celui d'une
redirection web.

La fenêtre **Noms d'hôte trouvés** lit `/etc/hosts` et montre, pour chaque nom, s'il y est,
s'il manque, ou s'il pointe encore vers une ancienne IP (box relancée). Elle donne la
commande à copier, une ligne par IP :

```bash
echo "10.10.10.161 htb.local forest.htb.local" | sudo tee -a /etc/hosts
```

ChocoScan ne modifie jamais `/etc/hosts` lui-même : il faudrait sudo. Après l'avoir ajouté,
« J'ai ajouté, revérifier » met la liste à jour.

### Console : sortie en direct, triée et en couleurs

- **Filtre** texte ou `/regex/`, **Inverser** (comme `grep -v`), **Importants** (ports
  ouverts, `[Status: 200]`, `[+]`, mots de passe, CVE, flags…) et **Copier** les lignes
  affichées.
- **Couleurs ANSI** (16, 256 et RGB), y compris dans un shell reçu. Les barres de progression
  n'affichent que leur dernier état.
- Sur une sortie **linpeas/winPEAS**, « Importants » lit les couleurs : les vecteurs à 95 %
  (rouge sur jaune) remontent en tête.
- **Entrée clavier** : tape dans le shell reçu par le listener directement sous la console.
- **📌 Épingler** garde la sélection, ou les lignes filtrées, dans le journal de bord.

<div align="center"><img src="docs/img/console-linpeas.png" width="600" alt="Sortie linpeas filtrée sur les lignes importantes"></div>

### CVE : recherchées en ligne, filtrées sévèrement

Il n'y a pas de base de CVE locale. Après chaque scan nmap, ChocoScan interroge
l'[API du NVD](https://nvd.nist.gov/developers/vulnerabilities) pour chaque produit détecté
(grâce au CPE que donne nmap, par exemple `cpe:/a:apache:http_server:2.4.49`), puis compare
lui-même la **version exacte** aux plages vulnérables de chaque CVE.

Pour éviter les faux positifs de la v1 :

- **pas de version précise, pas de CVE** ;
- une CVE n'est **probable** que si la version est dans la plage, que l'attaque se fait **à
  distance**, et qu'il existe un **exploit public** (référence « Exploit » du NVD) ou une
  **exploitation connue** (catalogue CISA KEV, badge 🔥) ;
- tout le reste passe en **à vérifier**, masqué par défaut : version partielle, paquet
  Ubuntu/Debian/RHEL (correctif souvent **rétroporté** sans changer de version), attaque
  locale, aucun exploit connu, ou « toutes les versions » ;
- tri par exploitation connue, exploit public, puis score CVSS ;
- **Vérifier** lance une commande de preuve (script nmap ou `curl`) quand ChocoScan en connaît
  une ([`checks.yaml`](chocoscan/checks.yaml)) : la CVE passe en *confirmé* ou en *écarté*.

Les réponses du NVD restent **24 h en cache** (`~/.chocoscan/cache/nvd/`), ce qui rend les
scans suivants instantanés et permet de travailler hors ligne. Sans clé, le NVD limite à
5 requêtes par 30 s : compte quelques secondes par produit. Avec `NVD_API_KEY`, c'est presque
immédiat. La barre au-dessus des résultats indique l'état de la recherche (en cours, à jour,
hors ligne) et permet de la relancer.

Chaque CVE renvoie vers sa fiche NVD, et chaque `EDB-xxxxx` vers Exploit-DB, y compris dans la
console.

Deux boutons apparaissent sous une CVE (et sous un résultat searchsploit) :

- **⬇ Vérification .sh** : la commande de preuve dans un script bash autonome, avec la cible
  déjà remplie. Il affiche `[+] VULNÉRABLE` ou `[-] Preuve non trouvée`. Pratique pour la
  relancer hors de ChocoScan ou la garder pour le rapport. Il ne fait que tester.
- **⬇ Exploit EDB-xxxxx** : copie l'exploit public depuis la copie locale d'Exploit-DB (comme
  `searchsploit -m`, paquet `exploitdb` de Kali) dans `~/.chocoscan/workspaces/<cible>/exploits/`.
  Le code s'affiche pour être lu, et peut être téléchargé. Le fichier est copié **sans droit
  d'exécution** et ChocoScan ne le lance jamais : à toi de le lire, de l'adapter, puis de le
  lancer sur une cible autorisée. Les exploits copiés sont listés dans l'onglet Recherche
  d'exploits, et la copie est notée dans le journal.

### Identifiants, hashes et utilisateurs

- **Bloc-notes des identifiants** : utilisateur, secret, type, service, où il a été trouvé,
  et s'il est valide. Ils sont préremplis dans les outils qui demandent un compte.
- **Hashes automatiques** : ceux de l'AS-REP roasting, du Kerberoasting et de secretsdump
  arrivent tout seuls.
- **Casser** reconnaît le type et lance hashcat avec le bon mode (18200, 13100, 1000, 5600,
  1800, 3200…). « Casser tous les … » regroupe les hashes du même type. Le mot de passe
  trouvé devient un nouvel identifiant.
- **Utilisateurs récoltés** par kerbrute, rpcclient, nxc (`--users`, `--rid-brute`) et
  enum4linux-ng, sans doublon ni compte machine. `users.txt` est toujours à jour et sert de
  liste par défaut pour l'AS-REP roasting et les sprays.
- **Descriptions piégées** : une description AD du type « Password set to Welcome123! » est
  signalée et remonte en tête des prochaines actions.
- Exports `users.txt`, `passwords.txt` et `hashes.txt`, et commandes `nxc` de réutilisation
  toutes prêtes.

<div align="center"><img src="docs/img/identifiants-hashes.png" width="620" alt="Onglet Identifiants avec des hashes à casser"></div>

### Shells

Quand un listener ou Evil-WinRM tourne, des boutons sous la console envoient les commandes
classiques :

- **Linux** : PTY python3 ou `script`, `TERM` + `stty rows/cols` à la taille de la console,
  « Qui suis-je », linpeas téléchargé depuis ta machine, « Conteneur ? », deepce, CDK et « Jeton K8s »
  pour sortir d'un conteneur, Ctrl-C ;
- **Windows** : `whoami /all`, passage en PowerShell, winPEAS, Ctrl-C.

### Pense-bête

- Ta **checklist de machine** (196 cases) et le **guide d'utilisation**, avec une progression
  propre à chaque cible.
- `$IP`, `$DC`, `$DOMAIN`, `$URL`, `$WL` et `ATTACKER_IP` sont remplacés par les valeurs de la
  cible, et chaque commande se copie en un clic.
- Les sections inutiles sont masquées : sans port 445, pas de section SMB.
- Une case se coche toute seule quand l'outil correspondant a tourné.
- Recherche plein texte et « Masquer ce qui est fait ».

<div align="center"><img src="docs/img/pense-bete.png" width="620" alt="Onglet Pense-bête"></div>

### Journal de bord et writeup

- **Automatique** : la commande exacte de chaque job et ce qu'il a trouvé (ports, hashes,
  mots de passe cassés, CVE confirmées, descriptions suspectes), à la minute près.
- **À la main** : « J'ai un shell », « Je suis root / admin », « user.txt », « root.txt »,
  « Vulnérabilité », notes libres et extraits de console épinglés.
- **Writeup HTB** : résumé, une section par phase avec les commandes et les extraits, flags,
  chronologie.
- **Rapport de pentest** : périmètre, synthèse, constats avec recommandations, déroulé
  technique, annexe des commandes.
- Les chemins internes sont raccourcis (`-oX nmap-quick.xml`) et les **flags sont masqués**
  par défaut, pour ne pas publier ceux d'une box active.

<div align="center"><img src="docs/img/writeup.png" width="620" alt="Export du writeup HTB"></div>

---

## Personnaliser ChocoScan

Tout ce que tu ajoutes vit dans `~/.chocoscan/`, survit aux mises à jour et se partage en
envoyant le fichier.

### Ajouter un outil

Depuis l'interface, carte **+ Ajouter un outil** de chaque phase :

| Onglet | Ce qu'il fait |
|---|---|
| **Créer** | Formulaire : nom, phase, binaire, commande avec `{variables}`, aide |
| **Importer un .yaml** | Depuis un lien GitHub (`blob` ou `raw`), ou en collant la définition |
| **Installer depuis GitHub** | Colle `https://github.com/auteur/outil` : ChocoScan propose le binaire de la dernière release, `pipx`, `go install`, `cargo install` ou `git clone`, affiche la commande, puis l'installe comme un job |

Un outil est un fichier `~/.chocoscan/tools.d/<id>.yaml` :

```yaml
id: nuclei
name: Nuclei
phase: recon                     # recon | enum | exploits | access | pivot | post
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

- `install:` (facultatif) dit comment installer le binaire : `apt`, `pipx`, `go` (avec
  `@version`) ou `github` (lien du dépôt). Exemple : `install: {go: "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"}`.
- Chaque `{variable}` devient un champ, prérempli quand ChocoScan la connaît : `{target}`,
  `{url}`, `{domain}`, `{lhost}`, `{user}`, `{password}`, `{wordlist_users}`…
- `{options}` et `{mode}` sont remplacés par les arguments fixes écrits dans le YAML.
- Un outil du même `id` qu'un outil fourni le remplace. C'est la solution si tes binaires
  s'appellent `GetUserSPNs.py` ou `certipy` au lieu des noms Kali.
- **Pour les auteurs d'outils :** un `chocoscan.yaml` à la racine d'un dépôt est détecté et
  proposé à l'import en un clic.

### Ajouter un playbook

Dans le même dossier `tools.d/` :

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

Les CVE viennent du NVD. Tu peux seulement ajouter, pour une CVE, une commande qui prouve la
vulnérabilité et le module d'exploit à utiliser, dans `~/.chocoscan/checks.d/*.yaml` :

```yaml
- id: CVE-2021-41773
  title: Apache 2.4.49 — path traversal          # titre affiché à la place de celui du NVD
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
Un paragraphe sous un titre s'affiche comme introduction.
- [ ] Kerberoast :: impacket-GetUserSPNs $DOMAIN/user:pass -dc-ip $DC -request {auto: kerberoast}
- [ ] Lire la description des comptes >> Elle contient parfois un mot de passe.
## Web {web}
- [ ] Fuzz :: ffuf -u $URL/FUZZ -w $WL/Discovery/Web-Content/raft-medium-words.txt {auto: ffuf-dirs}
```

| Syntaxe | Effet |
|---|---|
| `{ports: 88, 389}` sur un titre | Section affichée seulement si un de ces ports est ouvert |
| `{web}` sur un titre | Section affichée seulement s'il y a du web |
| `Libellé :: commande` | Commande copiable, variables remplies |
| `Libellé >> explication` | Ligne d'explication sous la case |
| `{auto: outil1,outil2}` | Case cochée quand ChocoScan a lancé l'outil |

---

## Où sont tes données

```
~/.chocoscan/
├── workspaces/<cible>/
│   ├── state.json      cible, scope, mode, services, résultats, identifiants, journal…
│   ├── users.txt       utilisateurs trouvés, toujours à jour
│   ├── hashes/         fichiers préparés pour hashcat
│   ├── rapports/       rapports du pilote automatique
│   ├── subdomains.txt  cible + sous-domaines (bug bounty, dans le scope)
│   ├── urls.txt        sites web vivants (nuclei -l)
│   ├── endpoints.txt   URLs collectées par gau, katana et l'analyse JavaScript
│   ├── nouveautes.jsonl date d'apparition de chaque sous-domaine, site et URL
│   └── jobs/           sortie brute de chaque outil + fichiers qu'il écrit (zip BloodHound…)
├── ai.json             mode IA : fournisseur, modèle, clé API (droits 600)
├── tools.d/            tes outils et playbooks
├── checks.d/           tes commandes de vérification de CVE
├── cache/nvd/          réponses du NVD (gardées 24 h)
├── docs/               tes pense-bêtes
├── bin/  opt/          outils installés depuis GitHub
```

---

## Sécurité

ChocoScan lance des commandes sur ta machine, donc :

- le serveur écoute sur `127.0.0.1` uniquement et exige un **jeton aléatoire** présent dans
  l'URL affichée au lancement. Un autre site ouvert dans ton navigateur ne peut pas
  l'utiliser ;
- chaque cible a un **scope** (IP, CIDR, domaine) : un outil qui vise autre chose est refusé ;
- en Wi-Fi, un **scope de réseaux** (BSSID / ESSID) : pas de capture, de WPS ni de désauthentification
  hors scope, et jamais de désauthentification en broadcast ;
- dans le cloud, un **scope de comptes** (compte AWS, tenant, domaine, mot-clé) : Prowler, Pacu
  et les autres outils authentifiés ne partent qu'après un « Qui suis-je » qui confirme un compte du scope ;
- en OSINT, un **scope d'organisation** (domaines, organisation GitHub) : seulement l'organisation
  et ses adresses professionnelles, jamais les comptes personnels de quelqu'un ; holehe est masqué
  en bug bounty, et les Google dorks ne sont que des liens ;
- **aucune commande ne passe par un shell** : elle est découpée avant d'être remplie, donc une
  valeur saisie reste toujours un seul argument ;
- la sortie des outils et les réponses de l'IA ne sont jamais interprétées comme du HTML ;
- le mode IA n'envoie rien sans ton clic, montre d'abord ce qui part et masque les secrets ;
- installer un outil depuis GitHub exécute le code de son auteur : seuls les liens
  `github.com` sont acceptés, la commande est affichée avant confirmation, et rien n'est
  lancé avec `sudo`.

> ⚠️ N'utilise ChocoScan que sur des machines que tu as le droit de tester : plateformes de
> CTF, labs personnels, ou missions avec autorisation écrite.

---

## Architecture

```
chocoscan/
├── cli.py          chocoscan gui | tools
├── server.py       API FastAPI + WebSocket + page unique
├── tools.yaml      registre des outils, options, modes et playbooks
├── registry.py     outils fournis + tools.d, construction des commandes (sans shell)
├── jobs.py         lancement, sortie en direct, stdin, arrêt, parseurs
├── playbooks.py    enchaînement d'outils (for_each, conditions, identifiants)
├── autopilot.py    pilote automatique : playbooks enchaînés selon les ports, rapport final
├── workspace.py    fiche de la cible, scope, fusion des résultats, users.txt
├── dashboard.py    carte de la cible, avancement, prochaines actions
├── nvd.py          recherche des CVE sur l'API du NVD (CPE de nmap, cache, limite de débit)
├── cves.py         version exacte contre les plages du NVD, backport, niveaux de confiance
├── checks.yaml     commandes de vérification et modules d'exploit pour des CVE connues
├── hashes.py       détection du type de hash et du mode hashcat
├── journal.py      journal de bord automatique
├── report.py       exports Markdown (état, writeup HTB, rapport de pentest)
├── docs.py         pense-bêtes Markdown, progression par cible
├── docs/           checklist-machine.md, bug-bounty.md, guide-chocoscan.md
├── installer.py    analyse d'un dépôt GitHub et installation
├── toolinstall.py  bouton « Installer » des outils absents (install.yaml)
├── hostsfile.py    noms d'hôte trouvés et ce qui manque dans /etc/hosts
├── exploits.py     script de vérification d'une CVE, copie des exploits Exploit-DB
├── revshells.py    reverse shells + détection de l'IP tun0
├── scopeimport.py  import du scope d'un programme (texte copié ou CSV HackerOne)
├── webtools.py     chocoscan js (analyse JavaScript) et chocoscan burp (envoi vers Burp)
├── manualtests.py  chocoscan ab (comparateur deux comptes) et chocoscan leads (tri des pistes)
├── parsers/        nmap, ffuf, searchsploit, cvecheck, hashes, secretsdump, hashcat, users,
│                   bounty (subfinder, httpx, gau/katana, nuclei, arjun, dnsx, captures, JS)
└── static/         index.html, app.js, theme.js, style.css (JavaScript natif, sans build)
```

---

## Développement

```bash
pip install -e '.[dev]'
pytest                    # 180 tests
```

Les parseurs sont testés sur des sorties types de chaque outil ; les tests du serveur lancent
de vrais processus. Sur GitHub, les tests tournent à chaque pull request et à chaque push sur
`main` (Python 3.10, 3.12 et 3.13), sur ChocoScan installé comme avec `pipx` : un fichier
oublié dans le paquet se voit tout de suite. Le badge en haut de cette page montre le
dernier résultat. Une idée, un bug, un outil à ajouter ? Ouvre une issue ou une pull request.
