"""
Routes de l'API, un fichier par sujet. Chacun a une fonction register(app, ctx) qui déclare ses routes ;
ctx (voir context.py) porte ce qu'ils partagent.
"""
from chocoscan.routes import (access, ad, ai, bounty, cloud, creds, cves, exploits, findings, jobs, journal, live,
                              osint, pivot, playbooks, postexploit, quests, repeater, sessions, shells, tools,
                              wifi, workspaces)

# L'ordre compte : la première route qui correspond à l'adresse répond, et playbooks se sert de jobs
ALL = (live, tools, workspaces, findings, bounty, repeater, jobs, wifi, cloud, osint, playbooks, cves, exploits,
       creds, journal, ai, access, pivot, shells, postexploit, quests, ad, sessions)
