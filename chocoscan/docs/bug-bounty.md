<!-- Méthodo et checklist bug bounty pour ChocoScan.
     Format : ## section, ### sous-section, « - [ ] Titre >> explication :: commande ».
     {auto: outil} = cochée automatiquement quand ChocoScan a lancé cet outil ;
     {web} = section pertinente s'il y a un site web. -->
# Bug bounty : méthodo et checklist

Le bug bounty n'est pas un CTF. La cible est en production, de vrais utilisateurs l'utilisent, et seules les règles du programme te protègent. La méthode tient en cinq étapes : lire les règles, cartographier sans bruit, laisser les outils trouver le facile, chercher à la main ce que les outils ratent (contrôle d'accès, logique métier), puis écrire un rapport qui prouve l'impact. Les vrais bugs sont presque toujours dans l'étape 4. C'est encore plus vrai depuis que des bots IA chassent en continu : ce qu'un scanner trouve seul est vite signalé par quelqu'un d'autre (doublon), alors que le contrôle d'accès à deux comptes, la logique métier et les enchaînements de bugs restent difficiles à automatiser. `$DOMAIN` et `$URL` sont à remplacer par le domaine et une URL du programme.

## 0. Avant de commencer : les règles du programme

On ne touche à rien avant d'avoir lu la page du programme en entier. Un asset hors scope ou une technique interdite peut te faire bannir, même si le bug est réel.

- [ ] Page du programme lue en entier >> scope, exclusions, types de bugs refusés (DoS, social engineering, « best practices », rate limit…) :: noter tout dans les notes du workspace
- [ ] Scope et exclusions reportés dans ChocoScan >> colle la section Scope (ou le CSV HackerOne) dans « 📥 Importer le scope », relis puis applique ; un domaine couvre ses sous-domaines, les exclusions passent avant :: tableau de bord, bouton 📥 Importer le scope
- [ ] En-tête imposé configuré >> beaucoup de programmes demandent un en-tête ou un User-Agent qui t'identifie :: onglet Workspace & rapport, champ En-tête (ex : X-Bug-Bounty: ton_pseudo)
- [ ] Débit maximum noté >> souvent 5 à 10 requêtes/s ; l'import du scope le lit dans la page du programme, chaque outil est ralenti à ce débit et un seul tourne à la fois ; ceux qui ne savent pas le tenir demandent confirmation :: onglet Workspace & rapport, champ Débit max
- [ ] Scanners automatiques autorisés ? >> si non : pas de nuclei, pas de ffuf, uniquement du passif et du manuel
- [ ] Comptes de test créés >> deux comptes (A et B) pour tester les IDOR, avec l'adresse e-mail fournie par la plateforme si elle existe
- [ ] Burp configuré >> charge le fichier « ⬇ Scope Burp » (Settings > Project > Scope > Load), puis ajoute l'en-tête avec une règle « Match and replace » :: tableau de bord, bouton ⬇ Scope Burp

## 1. Recon passive : sans toucher la cible

Tout ce qui suit interroge des sources publiques (certificats, archives, DNS), jamais les serveurs du programme. C'est sans risque et ça donne souvent les assets oubliés : préprod, anciennes API, back-offices.

- [ ] Sous-domaines >> sources passives, résultats filtrés sur le scope et les exclusions :: subfinder -d $DOMAIN -all -silent {auto: subfinder}
- [ ] Certificats (crt.sh) >> les certificats listent souvent des noms internes :: curl -s "https://crt.sh/?q=%25.$DOMAIN&output=json" | jq -r '.[].name_value' | sort -u
- [ ] URLs archivées >> anciennes pages, paramètres, fichiers oubliés ; les pistes sont signalées dans Recon :: gau --subs $DOMAIN {auto: gau}
- [ ] Fuites sur GitHub >> clés d'API, mots de passe, URLs internes. Un secret trouvé se signale, il ne s'utilise pas :: rechercher "$DOMAIN" avec password, api_key, token, secret
- [ ] Google dorks >> pages d'admin, fichiers exposés :: site:$DOMAIN inurl:admin | site:$DOMAIN ext:env | site:$DOMAIN ext:log
- [ ] Wildcard DNS vérifié >> sinon chaque nom inventé « existe » et les résultats sont faux :: dig +short nimportequoi123.$DOMAIN
- [ ] CNAME des sous-domaines >> un CNAME vers un service supprimé (S3, Heroku, GitHub Pages, Azure…) = prise de contrôle possible :: dnsx -l subdomains.txt -cname -a -resp {auto: dnsx}

## 2. Cartographie active : légère et lente

On touche maintenant la cible, au débit du mode Bug bounty, avec l'en-tête du programme. Le but est de savoir ce qui répond et ce qui tourne dessus, pas encore d'attaquer.

- [ ] Hôtes web vivants >> code, titre, serveur et technos de chaque sous-domaine :: httpx -l subdomains.txt -sc -title -td {auto: httpx}
- [ ] Sites triés >> commencer par les titres rares : login, admin, staging, API, vieilles technos
- [ ] Crawl de chaque site >> toutes les URLs, y compris celles du JavaScript :: katana -u $URL -jc {auto: katana}
- [ ] JavaScript analysé >> routes d'API cachées, clés, source maps ; les routes rejoignent les URLs collectées :: outil « Analyse JavaScript » (chocoscan js) {auto: js-analyse}
- [ ] Captures d'écran des sites >> repérer d'un coup d'œil logins, panneaux d'admin, pages par défaut et erreurs :: httpx -l urls.txt -ss {auto: httpx-captures}
- [ ] Technos et versions notées >> chaque version précise mérite une recherche de CVE
- [ ] Répertoires des sites intéressants >> seulement si autorisé, débit bas :: ffuf -u $URL/FUZZ -w raft-small-words.txt -rate 10 {auto: ffuf-dirs,feroxbuster,gobuster-dir}
- [ ] Paramètres cachés >> sur une page précise (debug=1, admin=true, redirect=…) :: arjun -u $URL {auto: arjun}

## 3. Tests automatiques : seulement si le programme les autorise

Les scanners (et les bots IA qui tournent en continu sur les programmes publics) trouvent surtout ce que d'autres ont déjà trouvé. Ils servent à ne rien rater d'évident, pas à remplacer les tests manuels. Chaque résultat doit être reproduit à la main avant d'être signalé.

- [ ] Nuclei, sévérité low et plus >> lent, sans DoS ni brute force :: nuclei -l urls.txt -s low,medium,high,critical -etags dos,fuzz,intrusive,bruteforce -rl 10 {auto: nuclei}
- [ ] Prises de contrôle de sous-domaines >> confirmer les CNAME suspects ; ne réclame la ressource que si le programme l'autorise, avec une page neutre :: nuclei -l subdomains.txt -tags takeover {auto: nuclei-takeover}
- [ ] Chaque résultat vérifié à la main >> un faux positif envoyé fait baisser ta réputation sur la plateforme

## 4. Tests manuels : là où sont les vrais bugs {web}

Navigue dans l'application avec Burp, comme un utilisateur normal, et note chaque fonctionnalité. Ensuite, pour chaque requête intéressante, demande-toi « que se passe-t-il si je change ça ? ».

- [ ] Pistes triées >> pour chaque paramètre repéré : la redirection ouverte est-elle réelle, la valeur revient-elle sans encodage ? Une ou deux requêtes GET, sans charge offensive :: outil « Vérifier les pistes » (chocoscan leads) {auto: lead-check}
- [ ] Pistes envoyées dans Burp >> les URLs à pistes (paramètres, routes d'API du JavaScript) passent par le proxy de Burp et remplissent l'historique, prêtes pour Repeater :: outil « Envoyer vers Burp » (Burp ouvert sur 127.0.0.1:8080) {auto: burp-send}

### Contrôle d'accès (IDOR, BAC)

- [ ] Comparateur deux comptes lancé >> sessions de A et B, requêtes qui touchent les objets de A, rejouées avec B puis sans session ; la donnée propre à A rend le verdict fiable :: Énumération, panneau « Comparateur deux comptes » {auto: ab-compare}
- [ ] IDOR avec deux comptes, à la main >> rejouer les requêtes de A avec la session de B, et l'inverse, y compris POST/PUT/DELETE sur tes comptes de test :: remplacer chaque identifiant (id, uuid, email) de A par celui de B
- [ ] Fonctions d'admin en simple utilisateur >> pages et appels d'API vus dans le JavaScript
- [ ] Méthodes HTTP >> un GET protégé n'implique pas un PUT ou DELETE protégé
- [ ] Mass assignment >> ajouter des champs au JSON (role, isAdmin, price, user_id)
- [ ] Anciennes versions d'API >> /api/v1 moins protégée que /api/v2 ?

### Authentification et session

- [ ] Réinitialisation de mot de passe >> jeton réutilisable ou prévisible, injection d'en-tête Host, jeton dans le Referer
- [ ] OAuth >> redirect_uri modifiable, paramètre state absent
- [ ] 2FA contournable >> sauter l'étape, réutiliser un code, pas de limite d'essais
- [ ] JWT >> alg none, clé faible, signature non vérifiée :: jwt_tool ou l'extension JWT Editor de Burp
- [ ] Limite d'essais sur login et OTP >> seulement si le programme accepte ce type de rapport

### Injections

- [ ] XSS réfléchi, stocké et DOM >> chaque valeur renvoyée dans la page, les pistes « valeur réfléchie » de ChocoScan
- [ ] Injection SQL >> à la main d'abord ; sqlmap seulement si autorisé :: sqlmap -u "$URL" --level 1 --risk 1 --delay 1 --batch
- [ ] Injection de template (SSTI) >> ${7*7}, {{7*7}}, <%= 7*7 %> renvoient 49 ?
- [ ] Injection de commande >> paramètres de type cmd, ping, host

### Côté serveur

- [ ] SSRF >> url=, webhook, import d'image ou de PDF ; utiliser un serveur à toi (Burp Collaborator, interactsh) :: jamais de requête vers les métadonnées cloud sans accord explicite
- [ ] LFI et path traversal >> paramètres de type file, page, template :: ../../../../etc/passwd, puis encodages
- [ ] Upload de fichiers >> extension, Content-Type, SVG avec XSS, fichiers polyglottes
- [ ] XXE >> imports XML, DOCX, SVG

### Logique métier

- [ ] Quantités et prix >> négatifs, décimaux, très grands
- [ ] Coupons et crédits >> réutilisation, cumul
- [ ] Race conditions >> deux requêtes au même moment (envoi groupé de Burp Repeater)
- [ ] Parcours sautés >> aller directement à l'étape 3 d'un formulaire en 3 étapes

### Configuration

- [ ] CORS >> Origin reflétée avec Access-Control-Allow-Credentials: true
- [ ] Redirection ouverte >> faible seule, intéressante en chaîne (OAuth, SSRF)
- [ ] Fichiers exposés >> .git, .env, sauvegardes, swagger, actuator ; les pistes de gau et katana les signalent

## 5. Rapport

Un bon rapport se lit en deux minutes et se reproduit en cinq. Le bouton « 📝 Rapport » de chaque résultat donne un brouillon à compléter.

- [ ] Doublon vérifié >> rapports publics (hacktivity) et changelog du programme
- [ ] Impact démontré >> ce que l'attaquant obtient vraiment, sur un compte à toi
- [ ] Étapes reproductibles >> requêtes brutes copiées depuis Burp, dans l'ordre
- [ ] Sévérité calculée avec CVSS >> sans gonfler : le triage la corrige de toute façon
- [ ] Arrêt dès la preuve obtenue >> pas de données réelles d'autres utilisateurs téléchargées, pas d'accès gardé
- [ ] Rapport écrit et vérifié par toi >> jamais un rapport généré par une IA sans reproduction : les programmes bannissent pour ça, et certains ont fermé à cause de ce bruit
- [ ] Mode IA : envoi de données à une IA autorisé par le programme ? >> sinon, modèle local (Ollama) uniquement. L'IA aide à trier et à rédiger, la preuve vient de toi
- [ ] Rapport relu puis envoyé >> titre clair : type de bug, où, impact (ex : « IDOR sur /api/orders/{id} : lecture des commandes de tous les clients »)
- [ ] Rapport suivi dans ChocoScan >> statut (trié, doublon, payé) et prime : ton taux de doublons dit si tu chasses là où tout le monde chasse :: bouton 📌 Suivre ce rapport

## 6. Surveiller le programme

Les nouveaux assets sont les moins testés : celui qui les voit en premier a le plus de chances de trouver un bug non dupliqué.

- [ ] Nouveautés marquées comme vues après la première recon >> les recons suivantes ne montreront que ce qui est apparu :: tableau de bord, panneau 🆕 Nouveautés
- [ ] Recon relancée régulièrement >> planifiée (chaque jour, chaque semaine…) tant que ChocoScan tourne, sinon rappelée au bout de 7 jours :: panneau 🆕 Nouveautés, « Relancer seule »
- [ ] Nouveaux sous-domaines et sites testés en priorité >> captures, analyse JavaScript et CNAME d'abord, puis tests manuels
