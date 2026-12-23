# Mots de passe sur mesure à partir de l'OSINT

## Intention

`wordlists.py` ne télécharge que des listes génériques (rockyou, SecLists) : rien ne construit
une liste de mots de passe propre à la cible (nom de la box/société, employés trouvés), alors que
ChocoScan sait déjà transformer des noms d'employés en identifiants (`osint.py`, panneau
« Noms → identifiants »). C'est le même genre d'entrée (des noms, un nom de société ou de box),
mais pour des mots de passe à essayer, pas des comptes. Mathys a validé cette piste le 2026-12-23
(après GraphQL).

## Portée

Pas de nouvel outil externe ni de job (pas de binaire à appeler) : une génération locale, pure,
sur le modèle exact de `osint.generate()`/`osint.username()` déjà en place pour les identifiants.

- **Mots-clés** : ce que l'utilisateur tape (nom de la box/société, projet…), prérempli par
  défaut avec le nom et le domaine de la cible (modifiable avant de générer, comme la liste de
  noms du panneau « Noms → identifiants »).
- **Noms** : les mêmes « Prénom Nom » que le panneau voisin, dont on tire prénom et nom séparément
  comme bases supplémentaires.
- **Variantes** par mot de base : lui-même, capitalisé, `+123`, `+123!`, `+<année en cours>`,
  capitalisé `+<année en cours>!`. Volontairement limité (pas un clone de cupp) : assez pour un
  spray réaliste, sans fichier démesuré qui déclenche un verrouillage de compte.

Hors scope : deviner la politique de mots de passe de la cible, ou toute règle hashcat avancée
(leet speak complet, substitutions multiples) — `hashcat`/`john` avec leurs propres règles
prennent le relais si Mathys veut aller plus loin.

## Approche

- `chocoscan/osint.py` : `passwords(keywords, names)`, à côté de `generate()`/`username()`.
  Réutilise `_ascii()` et `split_name()` déjà là.
- `chocoscan/workspace.py` : `Workspace.osint_passwords_file` (un fichier texte de plus dans le
  workspace, comme `users_file`), généré à la demande (pas réécrit à chaque `save()` comme
  `users.txt`, puisque ce n'est pas une donnée confirmée mais une proposition).
- `chocoscan/server.py` : `POST /api/workspaces/{name}/osint/passwords`, sur le modèle exact de
  `/osint/users` ; `osint_password_count`/`osint_passwords_file` ajoutés à la réponse de
  `GET /api/workspaces/{name}` (comme `user_count`/`users_file`).
- `chocoscan/static/app.js` : un panneau « Mots-clés → mots de passe » juste après
  « Noms → identifiants » dans l'onglet OSINT, et la liste générée proposée automatiquement dans
  le sélecteur de wordlist `wordlist_passwords` (comme « users.txt de la cible » l'est déjà pour
  `wordlist_users`).

## Ce qui reste au codeur

Le nom exact du fichier (`osint-passwords.txt`, pour ne pas se confondre avec la route déjà
existante `/creds/passwords.txt`, qui exporte des identifiants confirmés), et la borne du nombre
total de mots de passe générés (assez pour être utile, assez peu pour rester raisonnable en
mode CTF comme en mode réel/furtif).
