# Upload de fichiers et XXE

**Pourquoi.** Dans les writeups relus, l'upload de fichiers revient le plus souvent (une dizaine de
fois sur 130 machines du catalogue consulté), devant le XXE (3 fois : Nocturnal, BountyHunter,
Conversor via XSLT). `webprobe.py` teste déjà LFI/SSTI/commandes/eval sur un paramètre ; rien ne
teste un formulaire d'upload, et XXE n'est pas couvert.

**But**
- XXE : détecter qu'un paramètre qui transporte du XML (brut ou en base64, comme dans
  BountyHunter) laisse lire un fichier du serveur.
- Upload : essayer plusieurs contournements de filtre (extension, Content-Type, en-tête de
  fichier) et confirmer que le fichier déposé s'exécute vraiment, pas seulement qu'il est accepté.

**Hors sujet** : XSLT (architecture trop différente pour le même outil, à voir plus tard), XSS,
désérialisation, forensic/stéganographie.

## Approches

**XXE** : ajouter un test `xxe` à `Prober` dans `webprobe.py` (retenu). Il réutilise toute
l'infrastructure existante (Target, parseur, quête, Repeater) : aucune nouvelle commande. Seule
différence avec LFI/SSTI : le payload remplace tout le contenu XML du paramètre, pas une sous-chaîne,
et se réencode en base64 si la valeur d'origine l'était.

**Upload** : un nouvel outil `chocoscan upload-probe`, sur le modèle de `webprobe.py` (détection
seulement, aucun payload destructeur). Alternative rejetée : étendre `webprobe.py` lui-même,
mais l'upload est une requête multipart avec un fichier, pas un paramètre d'URL substituable :
la mécanique de `Target` ne s'y prête pas.

## Comment

**XXE** : le paramètre testé est décodé (brut ou base64) ; si son contenu commence par `<`, c'est
du XML. Le nom de sa balise racine est repris pour construire
`<!DOCTYPE racine [<!ENTITY xxe SYSTEM "file://CHEMIN">]><racine>&xxe;</racine>`, avec le même
chemin et la même preuve que LFI (`/etc/passwd`, `win.ini`). Si la réponse ne reflète rien, une
XXE aveugle reste possible à la main : mettre l'URL de l'écoute SSRF de ChocoScan dans le
`SYSTEM`.

**Upload** : `chocoscan upload-probe --page <url_du_formulaire> --field <nom_du_champ>`. Chaque
variante (double extension, `.phtml`/`.phar`/`.pht`, casse mélangée, Content-Type `image/jpeg`,
en-tête `GIF89a;`) dépose un script PHP qui affiche un jeton unique et rien d'autre, sauf si on
lui ajoute `?c=<commande>` ensuite — jamais tout seul. Après l'envoi, ChocoScan devine où le
fichier a pu atterrir (dossiers courants `uploads/`, `upload/`, `files/`… et tout nom de fichier
mentionné dans la réponse du serveur) et vérifie si le jeton s'affiche. Seule une exécution
confirmée devient un résultat ; un upload simplement accepté (200) sans jeton retrouvé ne l'est
pas.

Ordre du travail et approches choisies par Claude, pas encore relues par Mathys (suite de la PR
identifiants, même décision du coordinateur).
