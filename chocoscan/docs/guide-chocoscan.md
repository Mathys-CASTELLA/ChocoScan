<!-- Guide d'utilisation de ChocoScan, affiché dans l'onglet Pense-bête.
     Même format que la checklist : ## section, « - [ ] Titre >> explication :: commande ».
     Coche les étapes au fur et à mesure pour suivre ta prise en main. -->
# Guide d'utilisation de ChocoScan

Prise en main rapide, de l'installation au rapport. Coche les étapes au fur et à mesure : la progression est gardée pour la cible ouverte. Les commandes se copient avec le bouton Copier.

## 1. Installer et lancer

ChocoScan est une interface web locale : un serveur sur ta machine, une page dans ton navigateur. Il lance les outils déjà installés (Kali en a la plupart).

- [ ] Installer >> Depuis le dossier du projet, avec pipx (ou pip). :: pipx install .
- [ ] Lancer l'interface >> Le navigateur s'ouvre tout seul. L'URL contient un jeton secret : garde-la pour toi. :: chocoscan
- [ ] Mettre à jour >> Installe la dernière version de GitHub. Relance ensuite ChocoScan : il propose de fermer l'ancien s'il est encore ouvert. La date de ta version est à côté du logo. Refaire « pipx install . » ne suffit pas : pipx garde la version déjà installée. :: chocoscan update
- [ ] Vérifier les outils présents >> Liste chaque outil et dit s'il est installé. Dans chaque onglet, les outils absents sont repliés sous « N outil(s) absent(s) de ta machine », avec un bouton Installer. :: chocoscan tools
- [ ] Lancer en root si besoin >> Les scans marqués « root » (nmap -O, UDP…) demandent les droits root. ChocoScan n'utilise jamais sudo tout seul. :: sudo -E chocoscan

## 2. Créer une cible

Une cible = un workspace : services trouvés, résultats, identifiants, jobs et notes, rangés dans ~/.chocoscan/workspaces/NOM.

- [ ] Créer la cible >> Bouton « + Nouvelle cible » : nom, IP, domaine (ex. box.htb) et scope. Tout outil visant une cible hors scope est refusé.
- [ ] Choisir le mode >> ⚡ CTF = rapide et bruyant. 🛡 Réel = lent et discret (mission, bug bounty) ; les outils bruyants demandent une confirmation et les playbooks les sautent. Le mode 🐞 Bug bounty respecte en plus le débit max et l'en-tête imposés par le programme. Bascule en haut à droite.
- [ ] Ajouter le domaine à /etc/hosts >> Indispensable pour les vhosts sur HTB. Quand nmap trouve un domaine (redirection web, LDAP, NTLM, certificat), le bandeau en haut et le tableau de bord proposent « Utiliser ce domaine » et un bouton ajoute à /etc/hosts tous les noms trouvés, vhosts de ffuf compris. :: echo "$IP $DOMAIN" | sudo tee -a /etc/hosts

## 3. Le tableau de bord

Le point de départ de chaque box : carte des ports par catégorie (web, SMB/AD, accès distant, bases de données…), avancement des phases et prochaines actions.

- [ ] Lancer la Recon complète >> Nmap, puis WhatWeb et ffuf sur chaque URL, vhosts si un domaine est défini, puis searchsploit sur les versions. Un clic sur « Go » dans les prochaines actions, ou le playbook dans l'onglet Recon. {auto: nmap-quick}
- [ ] Suivre les prochaines actions >> Elles changent avec ce qui est trouvé : fuzzer le web, énumérer SMB/AD, vérifier les CVE, tester un identifiant, mot de passe repéré dans une description AD…
- [ ] Regarder « 📓 Déjà vu » >> Le panneau apparaît quand la cible ressemble à une box que tu as déjà faite : ce qui y avait marché, avec les commandes à l'adresse de ta nouvelle cible. Tout le carnet : Ctrl+K, puis « carnet ».
- [ ] Scanner tous les ports >> Nmap rapide ne voit que le top 1000 : lance « Nmap tous les ports » en parallèle. {auto: nmap-full}

## 4. Lancer un outil

Chaque onglet de phase (OSINT, Recon, Énumération, Active Directory, Exploits, Accès initial, Pivot, Post-exploitation, Wi-Fi, Cloud) a ses outils et ses playbooks. L'onglet Active Directory range les outils dans l'ordre d'une attaque : sans compte, avec un compte, puis domaine compromis. Il est masqué en mode bug bounty, comme l'onglet Wi-Fi (scan, capture du handshake ou du PMKID, WPS, cassage, puis nouvelle cible pour le réseau, sur les seuls réseaux du scope Wi-Fi). Les badges 📡 💻 🎮 ✅ sur les outils indiquent le matériel conseillé. L'onglet Cloud enchaîne la recon sans compte (tenant Microsoft 365, buckets publics), « Qui suis-je » (qui vérifie que le profil AWS ou la session az pointe vers un compte du scope cloud), Prowler, Pacu, AzureHound et ROADrecon ; les badges 🌐 / 🔑 disent si un outil demande des identifiants, et seuls les outils 🌐 restent en bug bounty. L'onglet OSINT, en premier, cherche ce qui est public sur l'organisation (adresses et format des identifiants avec theHarvester, SPF/DMARC, secrets GitHub avec trufflehog, géolocalisation et fournisseur des IP du client avec les ports vus par Shodan, métadonnées des documents publiés, employés via CrossLinked, SpiderFoot, Google dorks et sites OSINT) et transforme une liste de « Prénom Nom » en identifiants pour l'onglet AD ; il ne vise que les domaines et l'organisation GitHub de son scope. Docker et Kubernetes sont dans Énumération (API Docker, kubelet, API Kubernetes, etcd).

- [ ] Comprendre un outil >> Le bouton « ? » de sa carte : à quoi il sert, quand l'utiliser, quoi lire dans sa sortie, et quoi faire ensuite. Le même guide est dans la fenêtre « Lancer ».
- [ ] Ouvrir la fenêtre de lancement >> Bouton « Lancer » sur la carte de l'outil. Les champs sont préremplis : cible, URL trouvée, domaine, identifiant, liste d'utilisateurs…
- [ ] Cocher les options >> Chaque outil propose ses options (-sC, -sV, -O, -Pn, tous les ports, extensions, récursion…). L'aperçu de la commande se met à jour en direct : c'est exactement ce qui sera lancé.
- [ ] Changer le mode pour un seul lancement >> Le sélecteur CTF / Réel de la fenêtre n'affecte que ce lancement.
- [ ] Lancer un playbook >> Une phase entière en un clic. Les étapes ne tournent que si leurs ports sont ouverts, et les outils absents sont sautés. Le déroulé s'affiche à droite, au-dessus des jobs.

## 5. Lire la sortie

La console à droite affiche la sortie en direct, en couleurs. Clique sur un job de la liste pour revoir sa sortie.

- [ ] Filtrer >> Texte simple, ou /regex/ (ex. /\b(200|301)\b/). « Inverser » cache ce qui correspond, « Copier » copie les lignes affichées.
- [ ] Garder l'essentiel >> « Importants » ne montre que les lignes utiles de l'outil (ports ouverts, [+], VULNERABLE, mots de passe…). Sur linpeas/winPEAS : les vecteurs à 95 % (rouge sur jaune) d'abord, puis les lignes rouges.
- [ ] Importer un résultat >> Une commande lancée dans ton propre terminal ? « 📥 Importer », au-dessus des jobs : colle sa sortie ou dépose son fichier. L'outil est reconnu, tu relis, puis « Ranger dans la fiche ». {auto: import}
- [ ] Trier les résultats >> Les tableaux de résultats (ffuf, searchsploit, CVE…) se trient par colonne et se filtrent par source et par statut.
- [ ] Vérifier une CVE >> Les CVE sont recherchées sur le NVD après chaque scan, pour la version exacte ; seules celles avec un exploit public ou exploitées (🔥) sont « probables ». « Vérifier » lance une preuve sans danger : la CVE passe en « confirmé » ou « écarté ». Le lien ouvre la fiche NVD.
- [ ] Rejouer une requête >> Le Repeater HTTP (bouton « 🔁 Repeater ») envoie une requête à la main, dans le scope, et garde chaque envoi dans un historique rejouable. « Coller une requête brute » importe une requête copiée depuis Burp ou le navigateur.
- [ ] Savoir quoi faire après le shell >> Onglet Post-exploitation, « 🗺️ Quêtes » : « 🔍 Sonder le shell actif » liste les pistes d'élévation en missions à valider. Chaque piste a sa commande (GTFOBins pour un sudo NOPASSWD, etc.) ; « ▶ Shell » l'envoie dans le shell actif, que tu valides en cliquant. La ligne principale (pied-à-terre → user.txt → root → root.txt) se coche toute seule.
- [ ] Lier une preuve à un résultat >> « 🔗 Lier à un résultat » dans le Repeater, ou « 🔗 Preuve » dans la console après avoir sélectionné les lignes utiles. Le writeup et le rapport bug bounty reprennent la requête ou la commande exacte, cookies et jetons de session masqués.
- [ ] Envoi brut (sans réencodage) >> Coche « Envoi brut » pour que le chemin parte octet pour octet (backslashes, « ? » multiples, segments « ... », U+2028) : indispensable pour les exploits path-based IIS/ASP.NET (type NemesIIS) que urllib casserait en réencodant. ChocoScan parle alors la socket directement (comme Burp), montre la ligne de requête envoyée telle quelle et affiche la réponse brute, même un « 400 Invalid URL » de http.sys, au lieu d'un échec muet. Il avertit aussi quand un segment dépasse ~260 caractères décodés (limite http.sys).
- [ ] Exec via en-tête >> Quand « / », « [ », « ] », « + » (même encodés) cassent une injection dans le chemin, le bouton « Exec via en-tête » prépare une requête brute avec un déclencheur court dans le chemin et la charge utile longue dans un en-tête HTTP (ex. lu côté cible par `Request.Headers("X-C")`). Motif réutilisable pour les RCE path-based IIS/ASP.NET.

## 6. Identifiants et utilisateurs

L'onglet Identifiants regroupe tout ce qui permet de s'authentifier, et le réutilise partout.

- [ ] Noter un identifiant >> Utilisateur, secret, type, service, où il a été trouvé. Marque-le « valide » une fois testé : il sera prérempli dans les outils et utilisé par les playbooks.
- [ ] Récolter les utilisateurs >> kerbrute, rpcclient, nxc --users / --rid-brute et enum4linux-ng remplissent « Utilisateurs trouvés ». Les descriptions qui parlent de mot de passe sont signalées en jaune. {auto: rpcclient,kerbrute-users,nxc-users,enum4linux}
- [ ] Utiliser users.txt >> Toujours à jour, et utilisé par défaut par l'AS-REP roasting et les sprays. Bouton « Copier le chemin » pour tes propres commandes.
- [ ] Casser un hash >> Les hashes AS-REP, Kerberoast et NTLM (secretsdump) arrivent tout seuls. « Casser » lance hashcat avec le bon mode, et le mot de passe trouvé devient un nouvel identifiant. {auto: hashcat}
- [ ] Analyser un fichier >> Accès initial, « Rapatrier un fichier » : dépose une capture, une image ou un programme, puis « Analyser ». Mots de passe, flags et fichiers cachés remontent tout seuls. {auto: file-scan}
- [ ] Réutiliser partout >> Le playbook « Réutiliser les identifiants » (Accès initial) teste l'identifiant sur chaque service ouvert avec nxc. {auto: nxc-auth}

## 7. Shells

- [ ] Préparer un reverse shell >> Onglet Accès initial : l'IP tun0 est détectée. « ⚡ Tout préparer » sert le payload, lance le listener et donne la commande à exécuter sur la cible. Sinon, copie un payload de la liste et lance le « Listener netcat » sur le même port.
- [ ] Stabiliser le shell reçu >> Sous la console du listener : « 1. PTY python3 », puis « 2. TERM + taille ». Ensuite su, sudo, nano et Ctrl-C fonctionnent. {auto: listener}
- [ ] Garder plusieurs shells en parallèle >> La barre « Shells » au-dessus de la console liste toutes les sessions reçues (un listener par port : le bouton « + Shell » propose un port libre). Un clic bascule la console sur une session ; « ✏️ Nommer » lui donne un nom (« conteneur web », « DC01 ») et le segment Linux / Windows choisit ses commandes. La session visée par les boutons « Lancer » des panneaux est affichée en bout de barre, et si ce shell tombe, ChocoScan bascule tout seul sur une session encore en vie.
- [ ] Taper des commandes >> Le champ sous la console envoie une ligne dans le shell. Les boutons « Qui suis-je », « linpeas » et « winPEAS » envoient les commandes classiques.
- [ ] Sortir d'un conteneur >> Dans le shell : « Conteneur ? » dit si tu es dans Docker ou un pod. Mets deepce.sh et cdk dans ~/tools/peas, lance « Servir linpeas/winpeas », puis les boutons « deepce » ou « CDK ». « Jeton K8s » affiche le jeton du compte de service, à coller dans « API Kubernetes (kubectl) ».
- [ ] Servir linpeas / winPEAS >> Mets linpeas.sh et winPEASx64.exe dans ~/tools/peas, lance « Servir linpeas/winpeas », puis le bouton « linpeas » dans le shell : il le télécharge dans /tmp et le rend exécutable, tu le lances ensuite avec /tmp/linpeas.sh. {auto: serve-peas}

## 8. Pivoter vers le réseau interne

- [ ] Cartographier l'interne depuis le shell >> Onglet Pivot, « Réseau interne vu depuis la cible » : les commandes (lecture seule) partent dans le shell actif d'un clic, puis « Analyser la console » en tire les sous-réseaux, les voisins ARP, les ports en écoute et les cibles à viser. Un shell dans un conteneur est signalé : la passerelle (souvent 172.17.0.1) est l'hôte, donc la vraie cible. « + Cible » crée directement le workspace de l'hôte interne.
- [ ] Faire sortir les outils par le tunnel >> Onglet Pivot, bloc « Tunnel » : choisis le tunnel monté (son état est vérifié par une vraie poignée de main SOCKS), puis coche « Router scan, Repeater et vérification des CVE à travers le tunnel ». Les commandes sont préfixées par proxychains sur la conf du workspace (ton /etc/proxychains.conf n'est jamais touché) et les scans en paquets bruts (-sS, -sU) sont ramenés à -sT -Pn, les seuls qui passent. Avec ligolo-ng ou sshuttle, rien n'est préfixé : les routes suffisent.
- [ ] Repérer les réseaux accessibles depuis la cible >> Dans ton shell : ip a, arp -a, route print (Windows). Un sous-réseau non routable depuis ton Kali = une cible de pivot.
- [ ] Monter un proxy SOCKS avec chisel >> Onglet Pivot, « Chisel (serveur) » (écoute sur 8080, --reverse). Sur la cible : chisel client TON_IP:8080 R:1080:socks. Un SOCKS5 apparaît sur 127.0.0.1:1080, à utiliser avec proxychains. {auto: chisel-server}
- [ ] Ou monter une interface TUN avec ligolo-ng >> « Ligolo-ng (proxy) » (root, interface « ligolo »). Pose l'agent sur la cible (agent -connect TON_IP:11601 -ignore-cert), ajoute la route du sous-réseau via ligolo, puis « start » dans la console du job. Avantage : nmap direct, sans proxychains. {auto: ligolo-proxy}
- [ ] Ou router tout un sous-réseau par SSH >> Si tu as un accès SSH à la cible : « sshuttle » (comme un VPN, rien à poser) ou « SSH proxy SOCKS (-D) ». Le mot de passe se tape dans la console du job. {auto: sshuttle,ssh-socks}
- [ ] Relier les cibles d'une mission >> « + Cible » (onglet Pivot) relie la machine interne à celle d'où tu viens. Onglet Identifiants : le coffre de la mission propose les identifiants des autres cibles, « Utiliser ici » en copie un à tester. Marque-le « valide » : le lien apparaît sur la carte « chemin d'attaque » de la Vue d'ensemble.
- [ ] Rescanner à travers le tunnel >> Crée une nouvelle cible pour chaque machine interne et reprends la recon (proxychains nmap -sT -Pn, ou nmap direct via ligolo).

## 9. Pense-bête et notes

- [ ] Suivre la checklist de la box >> Ce même onglet, document « Pense-bête : checklist complète ». Les sections des services fermés sont masquées, les commandes ont $IP, $DOMAIN et $URL remplis, et les cases se cochent quand ChocoScan a lancé l'outil.
- [ ] Faire une wordlist sur mesure >> Onglet OSINT, « Mots-clés → mots de passe » : « Lire les mots du site », puis mets d'un clic ces mots et les utilisateurs trouvés, retire ce qui ne sert pas, et génère.
- [ ] Partir d'un port ouvert >> Bouton « 📋 Commandes » sur chaque port (tableau de bord, Workspace & rapport) : la checklist s'ouvre sur les cases de ce service, commandes prêtes à copier.
- [ ] Ajouter tes propres pense-bêtes >> Un fichier Markdown par document, même format que celui-ci. Un fichier du même nom qu'un document fourni le remplace. :: mkdir -p ~/.chocoscan/docs && cp mon-pense-bete.md ~/.chocoscan/docs/
- [ ] Prendre des notes >> Onglet Workspace & rapport : notes libres, enregistrées automatiquement.

## 10. Ajouter des outils

- [ ] Créer un outil >> « + Ajouter un outil » dans une phase : nom, binaire, commande avec {target}, {url}, {domain}… Chaque {variable} reste un seul argument : pas d'injection possible.
- [ ] Importer un YAML >> Pour les options cochables ({options}), les vitesses CTF/réel ({mode}), un parseur ou des playbooks. Exemple complet dans le README. :: ls ~/.chocoscan/tools.d/
- [ ] Installer depuis GitHub >> Colle le lien du dépôt : ChocoScan propose release, pipx, go install ou cargo, affiche la commande, puis l'installe dans ~/.chocoscan/bin. Si GitHub limite les requêtes, exporte un jeton. :: export GITHUB_TOKEN=ghp_...

## 11. Finir la box

- [ ] Exporter le rapport >> Onglet Journal & writeup : writeup HTB (étapes, commandes, preuves) ou rapport de pentest, en Markdown. L'onglet Workspace & rapport exporte la fiche brute : services, résultats, identifiants et notes.
- [ ] Écrire ce que tu en retiens >> Une phrase, demandée sur le tableau de bord une fois la box rootée (ou dans Journal & writeup). Le carnet te la ressortira sur une box qui ressemble à celle-ci.
- [ ] Sauvegarder le workspace >> Bouton « 💾 Sessions » : un point de reprise daté (résultats, identifiants, notes, jobs), à restaurer plus tard, copier en nouvelle cible ou exporter en .zip pour un autre PC. Facultatif : la cible s'enregistre déjà toute seule. :: chocoscan session sauver NOM -m "fin de la box"

## En cas de problème

- [ ] « Impossible d'écouter… déjà utilisé » >> Un programme occupe le port 8000. Si c'est un ChocoScan resté ouvert, réponds « o » pour le fermer. Sinon, le terminal dit lequel c'est et donne la commande. « kill » attend un PID, pas un port : pour fermer par le port, c'est fuser. :: fuser -k -TERM 8000/tcp
- [ ] Un outil est annoncé absent >> Son binaire n'est pas trouvé dans le PATH (ni dans ~/.chocoscan/bin, ~/.local/bin, ~/go/bin, ~/.cargo/bin). Clique sur Installer, ou installe-le à la main puis recharge la page. :: chocoscan tools
- [ ] « hors scope » >> La valeur visée n'est pas dans le scope de la cible : ajoute-la dans Workspace & rapport (IP, CIDR ou domaine).
- [ ] Les vhosts ou le web ne répondent pas >> Le domaine n'est sans doute pas dans /etc/hosts. L'action « Ajouter … à /etc/hosts » du tableau de bord ajoute ce qui manque et corrige un nom qui pointe encore vers l'ancienne IP de la box. :: grep -i "$DOMAIN" /etc/hosts
- [ ] Un outil Windows est introuvable hors Kali >> Les commandes utilisent les noms Kali (impacket-GetUserSPNs, certipy-ad…). Les noms de pipx (GetUserSPNs.py, certipy…) sont reconnus aussi. Pour un autre nom, crée un outil perso du même id avec ton nom de binaire.
