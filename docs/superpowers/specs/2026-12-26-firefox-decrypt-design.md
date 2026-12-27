# Déchiffrer un profil Firefox directement dans ChocoScan

**Pourquoi.** Rapatrier `key4.db`/`cert9.db`/`logins.json` dans le butin ne sert à rien tant qu'il faut ouvrir un
second terminal, cloner `firefox_decrypt` et lancer `python3 firefox_decrypt.py` à la main (vécu par Mathys sur un
profil HTB). Passer par un shell externe casse exactement ce que ChocoScan promet : rapatrier *et* exploiter sans
quitter l'interface.

**But**
- Détecter dans le butin d'un workspace les fichiers d'un profil Firefox (nouveau : `key4.db` + `logins.json` ;
  vieux : `key3.db` + `signons.sqlite`), même renommés par un deuxième rapatriement (`key4-2.db`, `logins-2.json`…).
- Déchiffrer entièrement en Python : pas de `ctypes` vers `libnss`, pas de binaire externe.
- Gérer les deux algorithmes NSS (3DES historique, AES-256/PBKDF2 depuis Firefox 75) et le cas « pas de chiffrement
  du tout » (`encType: 0`, vu par Mathys sur son profil HTB — juste du base64).
- Gérer le Primary Password : essai à vide, champ de saisie, cassage par wordlist.
- Afficher site / utilisateur / mot de passe dans l'onglet Butin et ranger le résultat dedans.

**Hors sujet** : export direct vers hashcat (`$mozilla$*...*`, modes 26000/26100/26150) — le format est documenté en
commentaire dans `nsscrypt.py` pour une PR suivante si une wordlist CPU devient trop lente ; `cert8.db`/`cert9.db`
(pas utiles au déchiffrement des mots de passe, seulement reconnus et ignorés proprement) ; Thunderbird (même
format NSS, mais pas testé, pas dans le butin de ChocoScan).

Travail de cette PR et approche choisis par Claude et le coordinateur du projet, pas encore relus par Mathys.

## Approches

1. **Pur Python, `cryptography` pour les primitives symétriques (retenue).** NSS protège les secrets avec soit
   `pbeWithSha1AndTripleDES-CBC` (OID `1.2.840.113549.1.12.5.1.3`), soit PBES2/PBKDF2-SHA256/AES-256-CBC (OID
   `1.2.840.113549.1.5.13`) — deux algorithmes publiquement documentés (dérivation SHA1/HMAC de
   drh-consultancy/key3.html, implémentations de référence firepwd et firefox_decrypt, lues pour comprendre
   l'algorithme et reproduites indépendamment). `hashlib`/`hmac` (stdlib) suffisent pour la dérivation de clé ; seul
   le chiffrement symétrique (3DES-CBC, AES-256-CBC) manque à la stdlib. `cryptography` est la dépendance la plus
   standard de l'écosystème Python pour ça (wheels prêts à l'emploi partout, y compris Windows, aucune bibliothèque
   système à lier) : ajoutée aux dépendances de base de `pyproject.toml`. Le DER (ASN.1) est lu à la main (~4 types
   utilisés : SEQUENCE / OCTETSTRING / INTEGER / OID) pour éviter une deuxième dépendance (`pyasn1`).
2. `ctypes` vers `libnss3.so`/`.dll` (ce que fait `firefox_decrypt` historique) : rejeté explicitement par la
   demande — lie une bibliothèque système absente par défaut hors poste Linux avec Firefox installé, rien sous une
   install Windows minimale, et plus fragile (ABI, chemin de la lib) qu'une dépendance pip.
3. Garder le script externe (type `firefox_decrypt.py`), juste documenté/embarqué : ne résout rien (toujours « un
   autre terminal », ou un sous-processus Python à la place), et licence GPLv3 incompatible avec un simple fichier
   ajouté tel quel au dépôt.

## Comment

- `chocoscan/nsscrypt.py` : moteur de déchiffrement, sans dépendance au workspace (testable avec des fichiers
  construits à la main, sans profil Firefox réel).
  - `classify(path)` reconnaît un fichier **par son contenu**, jamais par son nom : tables SQLite `metaData` +
    `nssPrivate` → `key4` ; `moz_logins` → `signons_sqlite` ; en-tête Berkeley DB 1.85 + clé `global-salt` → `key3` ;
    JSON avec une clé `logins` → `logins_json`. Un doublon renommé par le butin (`key4-2.db`) est reconnu pareil.
  - `check_password(key_path, password) -> bool` ne déchiffre que le petit bloc « password-check » (rapide : sert
    au cassage par wordlist, inutile de toucher `logins.json`).
  - `decrypt_profile(key_path, logins_path, password) -> list[{hostname, user, password}]` déchiffre tout.
    `encType == 0` : pas de PBE du tout, juste du base64, aucune clé nécessaire (traité avant d'appeler le moteur
    NSS).
  - Vieux profils : `key3.db` (Berkeley DB 1.85 « hash ») lu à la main (format documenté, en-tête fixe puis pages de
    taille fixe) ; pas de dépendance `bsddb3` (qui lierait `libdb`, hors sujet ici).
- Primary Password : la route essaie d'abord `""`, puis le mot de passe donné. Un nouvel outil `firefox-crack`
  (même mécanique que `crack-file` / `crack-hash` : phase `access`, wordlist `~/.chocoscan/wordlists`, job +
  marqueur `CHOCOSCAN_FIREFOX_CRACKED`, parseur dédié) l'ajoute aux identifiants une fois trouvé — réutilisé tout
  seul au prochain essai de déchiffrement (prérempli depuis les identifiants).
- Onglet Butin : un bloc « Déchiffrer Firefox » apparaît dès qu'un groupe de fichiers reconnu existe dans le butin,
  avec le choix manuel si plusieurs candidats (plusieurs rapatriements). Le résultat est écrit dans
  `loot/firefox-<profil>.json` et fusionné dans les identifiants (comme `docsecrets`), avec le nom d'hôte en
  service.
