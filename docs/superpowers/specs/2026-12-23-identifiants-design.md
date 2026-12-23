# Savoir où un identifiant marche

**Pourquoi.** Dans les 11 writeups HTB relus, un identifiant trouvé quelque part ouvre autre chose (SSH, `su`, WinRM,
SMB). ChocoScan lance déjà NetExec, mais ne lit pas sa réponse : il faut regarder la console et noter le résultat à la
main. Les hashes NTLM ne sont pas testés du tout.

**But**
- Lire les réponses de NetExec et noter, pour chaque identifiant, où il marche.
- Tester aussi les hashes NTLM.
- Proposer la suite logique (SSH, WinRM, MSSQL, bureau à distance, dump).
- Ne pas verrouiller un compte pour rien.

**Hors sujet** : forensic, stéganographie, tests web (PR suivante), essais au hasard de mots de passe.

## Approches

1. **Lire la réponse et tester en un clic (retenue).** Rien ne part tout seul en dehors des playbooks déjà lancés à la
   main.
2. Tester chaque nouvel identifiant dès qu'il arrive. Plus rapide, mais bruyant et risqué : un mauvais mot de passe
   essayé sur cinq services compte pour cinq échecs sur le même compte.
3. Garder les commandes à copier. C'est l'état actuel, donc le manque relevé.

Ordre du travail (identifiants, puis web) et approche choisis par Claude et le coordinateur du projet, pas encore
relus par Mathys.

## Comment

- `Cred.access` : `{"ssh": "ok", "smb": "admin", "winrm": "no"}`. Une machine autre que la cible s'écrit `smb@10.0.0.5`.
  États : `admin`, `ok`, `partial` (bon mot de passe, session refusée),
  `change` (bon mot de passe, à changer), `no`, `locked`.
- Un succès rend l'identifiant valide. Un refus ne le rend **pas** invalide : il peut servir ailleurs (site web, `su`).
- Une session « Guest » n'est pas un succès : le serveur accepte n'importe quel mot de passe. Une panne réseau ne
  compte ni comme un succès ni comme un refus.
- Un compte trouvé par le spraying est ajouté aux identifiants.
- Playbook « Réutiliser les identifiants » : tous les identifiants pas encore testés sur chaque service ouvert. Si SMB a
  refusé, WinRM, LDAP, MSSQL et RDP sont sautés pour cet identifiant (même compte Windows). Un compte verrouillé n'est plus
  essayé.
- Onglet Identifiants : badges par service et bouton « Tester partout ».
- Quêtes : une par accès ouvert, avec le bon identifiant déjà rempli. Le secret n'apparaît jamais dans une quête.
