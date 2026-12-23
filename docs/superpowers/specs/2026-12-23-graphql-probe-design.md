# GraphQL : introspection et batching (`chocoscan graphql-probe`)

## Intention

`/graphql` n'est aujourd'hui repéré que comme chemin « sensible » (`SENSITIVE_PATH` dans
`parsers/bounty.py`) : jamais testé. C'est un vrai trou, courant en CTF et en bug bounty.
Mathys a validé cette piste (après GraphQL, wordlists sur-mesure) le 2026-12-23.

## Portée (v1)

Deux vérifications, détection seulement (jamais d'exploitation automatique) :

1. **Introspection.** Une requête standard (`{__schema{types{name,fields{name,args{name}}}}}`)
   révèle, quand le serveur ne l'a pas désactivée, tout le schéma : noms des types, des champs
   `Query`/`Mutation` et leurs arguments. C'est souvent la carte complète de l'API, avec des
   mutations qu'aucun crawler classique (ffuf, katana) ne trouve (`changePassword`, `isAdmin`…).
2. **Batching.** Un tableau de deux requêtes dans un seul POST (`[{"query":"..."}, {"query":"..."}]`).
   Si le serveur répond par un tableau de deux résultats valides, il traite un lot de requêtes en
   un seul appel HTTP : un moyen classique de contourner une limite de tentatives (brute force
   sur une mutation de connexion).

Hors scope v1, comme l'XXE avait laissé XSLT de côté :

- **Deviner les opérations quand l'introspection est coupée** (à la façon de `clairvoyance`) :
  underscore, mais une v2 si Mathys en a besoin après avoir buté dessus sur une box.
- **Rejouer une mutation trouvée** : reste manuel, dans le Repeater (comme XXE/upload le font
  déjà), ChocoScan ne doit pas authentifier ou modifier des données tout seul.

## Approche

Un nouveau module `chocoscan/graphql.py`, sur le modèle exact de `webupload.py` : même
`opener()`/`send()` de `webtools.py`/`manualtests.py`, même forme de sortie JSONL, même
câblage (`registry.py`, `tools.yaml`, `cli.py`, parseur dédié dans `parsers/bounty.py`,
quête dans `quests.py`, source ajoutée dans `static/app.js`).

Pas d'extension de `webprobe.py` : son modèle (`Target` = une URL/un corps où substituer un
paramètre déjà vu) ne correspond pas à une requête POST JSON vers un endpoint fixe.

### CLI

```
chocoscan graphql-probe --dir WS --url URL [--guess] [-H header] [-k] [--delay 0.3] -o OUT.json
```

- `--url` : l'endpoint s'il est connu (`https://cible/graphql`), ou une URL de base avec `--guess`.
- `--guess` : si `--url` ne répond pas comme un GraphQL (pas de JSON `data`/`errors` cohérent),
  essaie une courte liste de chemins usuels (`graphql`, `api/graphql`, `v1/graphql`, `graphiql`,
  `api/v1/graphql`, `query`) relatifs à `--url`, et s'arrête au premier qui répond.

### Sortie

Un JSONL avec une ligne par endpoint qui a répondu comme un vrai GraphQL :
`{"url":..., "introspection": bool, "operations": [...], "batching": bool}`.
`operations` : `"query.users(id)"`, `"mutation.changePassword(token, newPassword)"`, limité à 40.

### Parseur et quête

`parse_graphql` (dans `parsers/bounty.py`, comme `parse_upload`) : une Finding `severity=medium`
si l'introspection a marché (titre avec le nombre d'opérations, détail = la liste), une autre
`severity=low` si le batching marche. Quête : pour l'introspection, proposer d'essayer une
mutation sensible repérée dans le Repeater ; pour le batching, proposer d'empiler plusieurs
tentatives de connexion dans un seul lot.

## Ce qui reste au codeur

Choisir la regex exacte qui reconnaît une réponse GraphQL valide (clé `data` ou `errors` au
premier niveau du JSON), et le nombre exact de requêtes dans le test de batching (2 suffisent
à prouver que ça marche, sans bruit inutile).
