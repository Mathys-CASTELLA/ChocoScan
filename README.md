<div align="center">

<img src="chocoscan/static/logo.png" width="320" alt="ChocoScan">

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

1. **+ Nouvelle cible** : nom, IP, domaine éventuel (`box.htb`). Le **Tableau de bord** montre
   la carte de la cible (ports regroupés par type : web, SMB/AD, accès distant, bases de
   données…, avec leurs CVE), l'avancement de chaque phase et les **prochaines actions
   conseillées** (fuzzer le web, énumérer SMB, définir le domaine détecté, vérifier les CVE…),
   chacune lançable en un clic.
2. Onglet **Recon** puis **Nmap rapide**. Les ports trouvés remplissent le workspace, et les
   URL HTTP deviennent les valeurs proposées pour ffuf, gobuster, whatweb…
3. **Recherche d'exploits** : le playbook « Chercher des exploits » lance searchsploit sur
   chaque version détectée. Les résultats s'affichent avec la commande `searchsploit -m`.
4. **Accès initial** : générateur de reverse shells (IP tun0 détectée automatiquement) et
   listener netcat. Tu peux taper dans le shell reçu depuis la console du job.
5. **Post-exploitation** : sers linpeas/winpeas en HTTP, puis analyse leur sortie avec
   ChocoPrivesc.
6. **Identifiants** : bloc-notes des identifiants trouvés (mot de passe, hash NTLM, clé SSH,
   token…), avec où ils ont été trouvés, où ils marchent, et s'ils sont valides. Copie en un
   clic, export `users.txt` / `passwords.txt` / `hashes.txt`, commandes `nxc` de réutilisation,
   et proposés directement dans les outils qui demandent un utilisateur et un mot de passe.
7. **Pense-bête** : ta checklist de machine (196 cases) et le guide d'utilisation, cochés cible par cible.
8. **Journal & writeup** : chronologie horodatée de la box, et export en writeup HTB ou en trame de rapport.
9. **Workspace & rapport** : services, URLs, résultats, notes, et export Markdown de l'état.

| Phase | Outils |
|---|---|
| Recon | nmap (rapide, complet, UDP), whatweb, ffuf (dirs, vhosts), gobuster, feroxbuster, nikto |
| Énumération | smbclient, nxc (partages, utilisateurs), enum4linux-ng, ldapsearch, showmount, snmpwalk |
| Active Directory | rpcclient, kerbrute, AS-REP roasting et Kerberoasting (impacket), BloodHound CE (bloodhound-ce-python), Certipy (ADCS), ldapdomaindump |
| Exploits | searchsploit (auto sur tous les services), nmap `--script vuln` |
| Accès | reverse shells, listener nc, hydra SSH, NetExec (SMB, WinRM, LDAP, MSSQL, RDP, SSH, FTP), Evil-WinRM |
| Post-exploitation | serveur HTTP pour PEAS, ChocoPrivesc, secretsdump |

Les outils Windows/AD utilisent les noms des paquets Kali : `impacket-GetNPUsers`,
`impacket-GetUserSPNs`, `impacket-secretsdump`, `bloodhound-ce-python`, `certipy-ad`. Avec
une autre distribution (`GetUserSPNs.py`, `certipy`…), crée un outil perso du même id dans
`~/.chocoscan/tools.d/` avec ton nom de binaire.

Deux playbooks pour Windows :

- **Active Directory** (Énumération) : sans compte, rpcclient, kerbrute et AS-REP roasting ;
  avec un identifiant de l'onglet Identifiants, BloodHound, Kerberoasting, Certipy et
  ldapdomaindump. Chaque étape ne tourne que si ses ports sont ouverts.
- **Réutiliser les identifiants** (Accès) : teste l'identifiant valide (sinon le premier pas
  encore testé) avec NetExec sur chaque service ouvert.

Les fichiers écrits par les outils (zip BloodHound, hashes…) atterrissent dans le dossier du
job : `~/.chocoscan/workspaces/<cible>/jobs/`.

## Pense-bête

L'onglet **Pense-bête** affiche une checklist en Markdown, avec une progression par cible :

- les cases cochées sont enregistrées dans le workspace (chaque box a sa propre progression) ;
- `$IP`, `$DC`, `$DOMAIN`, `$URL`, `$WL` et `ATTACKER_IP` sont remplacés par les valeurs de la
  cible, et chaque commande se copie en un clic ;
- les sections inutiles sont masquées : pas de port 445, pas de section SMB ; pas de web, pas
  de section web ;
- une case passe à « fait par ChocoScan » quand l'outil correspondant a déjà tourné ;
- recherche plein texte (« kerberoast », « sqli »…), et « Masquer ce qui est fait ».

Tes propres pense-bêtes vont dans `~/.chocoscan/docs/*.md` (même nom qu'un fichier fourni =
le remplace). Le format :

```markdown
# Mon pense-bête AD
## Kerberos {ports: 88}
- [ ] Kerberoast :: GetUserSPNs.py $DOMAIN/user:pass -dc-ip $DC -request
- [ ] AS-REP roast :: GetNPUsers.py $DOMAIN/ -usersfile users.txt -dc-ip $DC
## Web {web}
- [ ] Fuzz :: ffuf -u $URL/FUZZ -w $WL/Discovery/Web-Content/raft-medium-words.txt {auto: ffuf-dirs}
```

`{ports: ...}` et `{web}` sur un titre disent quand la section est utile, `{auto: outil}` sur
une case la coche quand ChocoScan a lancé cet outil.

`Libellé >> explication` ajoute une ligne d'explication sous la case, et un paragraphe juste
sous un titre de section s'affiche comme texte d'introduction.

**Guide d'utilisation** : choisis « Guide d'utilisation de ChocoScan » dans le sélecteur du
Pense-bête. Il suit une box du début à la fin (lancer, créer la cible, tableau de bord,
options, sortie, identifiants, shells, ajout d'outils) et se coche tout seul au fur et à
mesure que tu utilises les fonctions correspondantes.

## Mode CTF / réel et options

Chaque cible a un **mode**, qui se bascule en haut à droite :

- **⚡ CTF** : rapide, peu importe le bruit (`nmap -T4`, `ffuf -t 50`, `whatweb -a 3`…).
- **🛡 Réel** : lent et discret pour une mission ou du bug bounty (`nmap -T3 --max-rate 100
  --max-retries 2`, `ffuf -t 5 -rate 20`, `gobuster --delay 200ms`, `hydra -t 1 -W 5`…). Les
  outils bruyants (nmap vuln, nikto, hydra) demandent une confirmation, et les playbooks les
  sautent.

Dans la fenêtre de lancement, chaque outil propose ses **options cochables** avec l'aperçu de
la commande en direct. Tous les outils qui ont des options utiles en ont :

| Outil | Options |
|---|---|
| Nmap rapide / tous les ports | `-sC`, `-sV`, `-O`, `-Pn`, `--open`, `--reason`, top 100 ou `-p-` |
| Nmap UDP | top 20 / 100 / 1000 ou ports clés (SNMP, TFTP, NTP, IPMI, IKE, mDNS), `-sV`, `--version-intensity 0`, `-sC`, `-Pn`, `--open` |
| Nmap vuln | tous les scripts vuln, seulement `vuln and safe`, ou `vulners` ; `-p-`, `-Pn`, `--open` |
| WhatWeb | `-v`, `--no-errors` (agressivité selon le mode) |
| ffuf (dirs, vhosts) | extensions, récursion, `-r`, `-mc all -fc 404`, `-ic`, `-v` |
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
| Evil-WinRM | `-S` (5986) |
| secretsdump | `-just-dc-ntlm` ou `-just-dc` |

Le listener nc, le serveur HTTP pour PEAS et ChocoPrivesc n'en ont pas besoin. Le mode peut
aussi être changé pour un seul lancement.

Pour tes outils perso (YAML) :

```yaml
cmd: nuclei -u {url} {options} {mode}
noisy: true                      # confirmation en mode réel, sauté par les playbooks
options:
  - {id: crit, label: "Seulement high/critical", args: "-s high,critical", default: true}
  - {id: tech, label: "Templates tech", args: "-tags tech", group: tags}
  - {id: cve,  label: "Templates CVE",  args: "-tags cve",  group: tags}   # un seul par groupe
modes:
  ctf: "-c 50 -rl 300"
  reel: "-c 5 -rl 10"
```

`{options}` et `{mode}` sont remplacés par des arguments fixes écrits dans le YAML : rien de
ce que tu tapes dans les champs ne peut s'y glisser.

## CVE : peu, mais fiables

Après chaque scan nmap, les versions détectées sont comparées à [`cves.yaml`](chocoscan/cves.yaml),
une base courte et vérifiée de vulnérabilités **exploitables à distance avec un exploit public**
(vsftpd 2.3.4, Apache 2.4.49/50, Samba usermap/SambaCry, EternalBlue, Webmin, ActiveMQ…).

Pour éviter les faux positifs de la v1 :

- **pas de version précise, pas de CVE** ;
- **backport** : si la bannière indique Ubuntu, Debian, RHEL…, la CVE passe en « à vérifier »,
  car la distribution corrige souvent sans changer le numéro de version ;
- trois niveaux : **confirmé**, **probable** et **à vérifier**. Par défaut, seuls les deux premiers
  sont affichés ;
- bouton **Vérifier** : lance la commande de preuve (script nmap ou `curl`). Si la preuve est
  trouvée, la CVE passe en *confirmé*, sinon en *écarté*.

Chaque CVE est un lien cliquable vers NVD, et chaque `EDB-xxxxx` un lien vers Exploit-DB,
y compris dans la sortie des outils. Ajoute les tiennes dans `~/.chocoscan/cves.d/*.yaml`.

## Playbooks : une phase en un clic

En haut de chaque phase, les cartes **▶ Playbook** enchaînent plusieurs outils :

| Playbook | Étapes |
|---|---|
| **Recon complète** | nmap → WhatWeb et ffuf sur chaque URL trouvée → ffuf vhosts (si domaine) → searchsploit sur chaque version |
| **Recon approfondie** | nmap tous les ports → nmap `--script vuln` |
| **Énumération SMB / AD** | smbclient, nxc, enum4linux-ng, LDAP, NFS, SNMP, chacun seulement si son port est ouvert |
| **Chercher des exploits** | searchsploit sur chaque version → nmap `--script vuln` |

Chaque étape relit le workspace : les URL trouvées par nmap alimentent directement ffuf.
Les outils non installés sont sautés (et signalés), la progression s'affiche en direct et
le bouton *Arrêter* stoppe tout. Les étapes `for_each` tournent en parallèle (3 à la fois).

Tu peux écrire les tiens dans `~/.chocoscan/tools.d/` :

```yaml
playbooks:
  - id: web-rapide
    name: Web rapide
    phase: recon
    help: Ffuf + nuclei sur chaque URL
    steps:
      - tool: ffuf-dirs
        for_each: url        # url | service
        max: 5
      - tool: nuclei
        for_each: url
      - tool: nxc-smb
        when_port: [445]     # ou when: domain
```

## Trier la sortie

- **Console de chaque job** : filtre texte ou `/regex/`, case *Inverser* (comme `grep -v`),
  case *Importants* qui ne garde que les lignes surlignées (ports ouverts, `[Status: 200]`,
  `[+]`, mots de passe, CVE, flags…), et *Copier* pour récupérer les lignes affichées.
- **Résultats** : tableau triable par colonne (clic sur l'en-tête), recherche, filtre par
  source et par code HTTP (200, 301, 403…).

Chaque outil peut définir ses propres lignes importantes dans `tools.yaml` :

```yaml
  highlight:
    - '\[Status: (2\d\d|3\d\d|401|403)'
```

## Hashes : récupérés et cassés automatiquement

- Les hashes de l'**AS-REP roasting**, du **Kerberoasting** et de **secretsdump** arrivent
  tout seuls dans l'onglet Identifiants (type, utilisateur, source).
- Le bouton **Casser** reconnaît le type et lance hashcat avec le bon mode : AS-REP 18200,
  TGS 13100/19600/19700, NTLM 1000, NetNTLMv2 5600, sha512crypt 1800, bcrypt 3200, md5crypt
  500… « Casser tous les … » envoie tous les hashes du même type dans un seul fichier.
- Options hashcat : `-O`, règles best64, `--force` (VM sans GPU), `-w 3`.
- Le mot de passe trouvé est ajouté comme nouvel identifiant (« cassé (hash AS-REP) »), prêt
  pour le playbook « Réutiliser les identifiants ».

## Utilisateurs récoltés automatiquement

Les comptes trouvés par **kerbrute**, **rpcclient** (`enumdomusers`, `querydispinfo`),
**nxc** (`--users`, `--rid-brute`), **enum4linux-ng** et l'**AS-REP roasting** remplissent la
liste « Utilisateurs trouvés » de l'onglet Identifiants, sans doublon ni compte machine.

- `~/.chocoscan/workspaces/<cible>/users.txt` est toujours à jour (utilisateurs trouvés +
  utilisateurs des identifiants).
- Ce fichier devient la liste d'utilisateurs par défaut de l'AS-REP roasting, du playbook AD
  et des sprays. kerbrute garde la grosse wordlist, puisque c'est lui qui remplit la liste.
- Les descriptions AD qui parlent de mot de passe (« Password set to Welcome123! ») sont
  signalées en jaune, et remontent en tête des prochaines actions du tableau de bord.
- Ajout ou suppression à la main, téléchargement de `users.txt`, copie du chemin.

## Journal de bord et writeup

L'onglet **Journal & writeup** garde la chronologie de la box, sans rien saisir :

- chaque job ajoute sa **commande exacte** et son résumé ; ce qu'il trouve s'ajoute aussi
  (nouveaux ports, hashes, mots de passe cassés, CVE confirmées, descriptions AD suspectes) ;
- **📌 Épingler** (au-dessus de la console) garde la sélection, ou les lignes filtrées, comme
  preuve. Un extrait épinglé depuis un shell après l'accès initial est rangé en post-exploitation ;
- boutons rapides : « J'ai un shell », « Je suis root / admin », « user.txt », « root.txt »,
  « Vulnérabilité », plus des notes libres. Tout se modifie ou se supprime ensuite.

**Exporter** produit du Markdown :

- **Writeup HTB** : résumé (accès, élévation, flags), une section par phase avec les commandes,
  les extraits et tes notes, puis la chronologie. Une commande relancée n'apparaît qu'une fois ;
- **Rapport de pentest** : périmètre, synthèse, constats avec recommandation (CVE confirmées,
  mots de passe cassés, mot de passe dans une description, identifiants valides, vulnérabilités
  notées), déroulé technique, et en annexe toutes les commandes lancées.

Les chemins internes sont raccourcis (`-oX nmap-quick.xml`, `./users.txt`). Les flags sont
masqués par défaut, puisqu'il ne faut pas publier ceux d'une box active : coche « Inclure les
flags en clair » pour ton usage perso.

## Stabiliser un shell

Quand un listener (ou Evil-WinRM) tourne, des boutons au-dessus de l'entrée envoient les
commandes classiques dans le shell :

- **Linux** : PTY python3 ou `script`, `TERM` + `stty rows/cols` à la taille de la console,
  « Qui suis-je » (id, noyau, réseau, `sudo -n -l`), linpeas téléchargé depuis « Servir
  linpeas/winpeas », Ctrl-C.
- **Windows** : `whoami /all`, passage en PowerShell, winPEAS, Ctrl-C.

## Couleurs dans la console

La console affiche les couleurs ANSI des outils (16, 256 et RGB, gras, souligné, inversé), y
compris dans un shell reçu par le listener. Les outils sont lancés avec `TERM=xterm-256color`
et `FORCE_COLOR=1` pour garder leurs couleurs. Les parseurs, le filtre et « Copier »
travaillent toujours sur le texte brut, et les barres de progression (`\r`) n'affichent que
leur dernier état.

Sur une sortie **linpeas/winPEAS**, « Importants » lit les couleurs : les lignes rouge sur
jaune (vecteurs à 95 %) remontent en tête, suivies des lignes rouges. Le compteur indique
le nombre de vecteurs à 95 %.

## Ajouter des outils

Tout se fait depuis l'interface, avec la carte **+ Ajouter un outil** de chaque phase :

| Onglet | Ce qu'il fait |
|---|---|
| **Créer** | Formulaire : nom, phase, binaire, commande avec `{variables}`, aide. |
| **Importer un .yaml** | Depuis un lien GitHub (`github.com/.../blob/...` ou raw) ou en collant la définition. |
| **Installer depuis GitHub** | Colle `https://github.com/auteur/outil`. ChocoScan analyse le dépôt et propose : binaire de la dernière release (Linux, bonne architecture) → `~/.chocoscan/bin`, `pipx install`, `go install`, `cargo install`, ou `git clone` dans `~/.chocoscan/opt/`. La commande exacte est affichée et l'installation tourne comme un job (sortie en direct, arrêt possible). |

Tes outils sont enregistrés dans `~/.chocoscan/tools.d/<id>.yaml` : ils survivent aux
mises à jour de ChocoScan et se partagent en envoyant le fichier.

```yaml
id: nuclei
name: Nuclei
phase: recon
needs: nuclei
cmd: nuclei -u {url} -severity {severity}
help: Scan de vulnérabilités par templates.
highlight: ['\\[(critical|high)\\]']
```

Chaque `{variable}` devient un champ dans l'interface, pré-rempli quand ChocoScan la connaît
(`{target}`, `{url}`, `{domain}`, `{lhost}`, wordlists…). La commande est découpée *avant*
d'être remplie, donc une valeur reste toujours un seul argument : pas de shell, pas
d'injection.

**Astuce pour les auteurs d'outils :** un fichier `chocoscan.yaml` à la racine d'un dépôt
est détecté automatiquement, et ChocoScan propose de l'importer en un clic.

L'API GitHub limite les requêtes anonymes à 60 par heure. Si tu l'atteins :
`GITHUB_TOKEN=ghp_xxx chocoscan`.

## Sécurité

Le serveur lance des commandes sur ta machine, donc :

- il écoute sur `127.0.0.1` uniquement, et exige un **jeton aléatoire** donné dans l'URL
  affichée au lancement (un autre site ouvert dans ton navigateur ne peut pas l'utiliser) ;
- chaque workspace a un **scope** (IP, CIDR, domaine) et tout outil visant une cible hors
  scope est refusé ;
- aucune commande ne passe par un shell, et la sortie des outils n'est jamais interprétée
  comme du HTML ;
- installer un outil depuis GitHub exécute le code de son auteur : seuls les liens
  `github.com` sont acceptés, la commande est recalculée côté serveur et affichée avant
  confirmation, et rien n'est lancé avec `sudo`.

À n'utiliser que sur des machines que tu as le droit de tester.

## Architecture

```
chocoscan/
├── cli.py          chocoscan gui | tools
├── server.py       API FastAPI + WebSocket + page unique
├── tools.yaml      le registre des outils
├── registry.py     outils fournis + ~/.chocoscan/tools.d, construction des commandes
├── installer.py    analyse d'un dépôt GitHub et installation (release, pipx, go…)
├── jobs.py         lancement, sortie en direct, stdin, arrêt
├── playbooks.py    enchaînement d'outils (for_each url/service, conditions)
├── workspace.py    ~/.chocoscan/workspaces/<cible>/ (state.json + jobs/), scope
├── cves.yaml       base de CVE vérifiées (+ ~/.chocoscan/cves.d)
├── cves.py         correspondance version/plage, backport, niveaux de confiance
├── dashboard.py    carte de la cible, avancement des phases, prochaines actions
├── docs.py         pense-bêtes Markdown (+ ~/.chocoscan/docs), progression par cible
├── docs/           checklist-machine.md (ton pense-bête converti)
├── parsers/        nmap, ffuf, searchsploit, cvecheck -> alimentent le workspace
├── revshells.py    reverse shells + détection de l'IP tun0
├── report.py       export Markdown
└── static/         index.html, app.js, style.css (JS natif, sans build)
```

## Tests

```bash
pip install -e '.[dev]' && pytest
```

La v1 reste disponible sur la branche `main` (historique Git).
