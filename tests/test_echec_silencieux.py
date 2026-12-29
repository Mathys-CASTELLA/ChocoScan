"""
Beaucoup d'outils finissent sans code d'erreur même quand ils n'ont rien pu faire. Avec un mauvais mot de passe ou une cible
éteinte, ChocoScan concluait « aucun hash trouvé », « rien à exploiter » ou « 0 résultat(s) » : on passait à côté de la
vraie raison. Les sorties ci-dessous viennent des vrais outils, lancés contre un faux contrôleur de domaine ou une IP morte.
"""
import asyncio
import json
import os
import sys

import pytest
from fastapi.testclient import TestClient

from chocoscan import adpaths, manualtests, webapps, webtools
from chocoscan.jobs import JobManager
from chocoscan.parsers import get_parser
from chocoscan.registry import Tool, build_argv, load_registry
from chocoscan.server import create_app
from chocoscan.workspace import Workspace

H = {"X-Token": "t"}

IMPACKET = "Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies \n\n"
CERTIPY = "Certipy v5.1.0 - by Oliver Lyak (ly4k)\n\n"
BIND = ("[-] Error in bindRequest -> invalidCredentials: 8009030C: LdapErr: DSID-0C0904DC, comment: AcceptSecurityContext "
        "error, data 52e, v1db1\n")
SPN = ("ServicePrincipalName          Name     MemberOf\n----------------------------  -------  --------\n"
       "MSSQLSvc/dc01.choco.lan:1433  svc_sql\n\n\n[-] CCache file is not found. Skipping...\n")
SANS_PREAUTH = "[-] User bob doesn't have UF_DONT_REQUIRE_PREAUTH set\n"


def job(parser, sortie, rc=0, fichier=("", ""), pty=False):
    """Le job d'un outil qui affiche cette sortie, écrit ce fichier (suffixe, contenu) et finit avec ce code."""
    async def go():
        ws, jm = Workspace("box"), JobManager()
        ws.create("10.10.10.10")
        outil = Tool(id="o", name="Outil", phase="ad", cmd="python3", parser=parser, pty=pty)
        base = jm.new_out_base(ws, outil)
        script = f"import sys; sys.stdout.reconfigure(encoding='utf-8'); sys.stdout.write({sortie!r}); sys.exit({rc})"
        if fichier[0]:
            base.with_name(base.name + fichier[0]).write_text(fichier[1], encoding="utf-8")
        fait = await jm.start(ws, outil, [sys.executable, "-c", script], base)
        return await asyncio.wait_for(jm.wait(fait.id), 20)
    return asyncio.run(go())


@pytest.mark.parametrize("parser, sortie, raison", [
    ("hashes", IMPACKET + BIND, "invalidCredentials"),                                              # mot de passe refusé
    ("hashes", IMPACKET + SPN + "[-] Kerberos SessionError: KRB_AP_ERR_SKEW(Clock skew too great)\n", "KRB_AP_ERR_SKEW"),
    ("hashes", IMPACKET + SPN + "[-] Principal: choco.lan\\svc_sql - Kerberos SessionError: KDC_ERR_ETYPE_NOSUPP(KDC has no "
     "support for encryption type)\n", "KDC_ERR_ETYPE_NOSUPP"),
    ("hashes", IMPACKET + "[-] [Errno Connection error (10.10.11.98:88)] [Errno 111] Connection refused\n", "Connection refused"),
    ("delegation", IMPACKET + BIND, "invalidCredentials"),
    ("certipy", CERTIPY + "[-] Got error: socket connection error while opening: [Errno 111] Connection refused\n"
     "[-] Use -debug to print a stacktrace\n", "Connection refused"),
    ("secretsdump", IMPACKET + "[-] RemoteOperations failed: SMB SessionError: code: 0xc000006d - STATUS_LOGON_FAILURE - The "
     "attempted logon is invalid.\n[*] Cleaning up... \n", "STATUS_LOGON_FAILURE"),
    ("users", "result was NT_STATUS_ACCESS_DENIED\n", "NT_STATUS_ACCESS_DENIED"),                    # rpcclient sans droits
    ("users", "SMB  10.10.11.51  445  DC01  [-] choco.lan\\bob:faux STATUS_LOGON_FAILURE \n", "STATUS_LOGON_FAILURE"),
    (None, IMPACKET + "Kerberos SessionError: KDC_ERR_PREAUTH_FAILED(Pre-authentication information was invalid)\n",
     "KDC_ERR_PREAUTH_FAILED"),                                                                     # getTGT, sans parseur
    ("whatweb", "ERROR Opening: http://10.10.11.98 - Connection refused - connect(2) for \"10.10.11.98\" port 80\n",
     "Connection refused"),
    ("feroxbuster", "Could not connect to http://10.10.11.98/, skipping...\n  => error sending request for url "
     "(http://10.10.11.98/)\nERROR: Could not connect to any target provided\n", "Could not connect"),
    ("nikto", "- Nikto v2.1.5\n+ No web server found on 10.10.11.98:80\n+ 0 host(s) tested\n", "No web server found"),
    ("nmap", "Failed to resolve \"inconnu.htb\".\nWARNING: No targets were specified, so 0 hosts scanned.\n",
     "Failed to resolve"),
    ("ffuf", ":: Progress: [2/30] :: Job [1/1] :: 0 req/sec :: Duration: [0:00:00] :: Errors: 0 :::: Progress: [30/30] :: "
     "Job [1/1] :: 0 req/sec :: Duration: [0:00:00] :: Errors: 30 ::\n", "30 erreurs sur 30")])
def test_un_outil_qui_n_a_rien_pu_faire_dit_pourquoi(parser, sortie, raison):
    fini = job(parser, sortie)
    assert fini.status == "failed" and fini.parsed.startswith("échec") and raison in fini.parsed
    assert raison in fini.diagnostic


@pytest.mark.parametrize("parser, sortie, resume", [
    # Comptes inconnus, désactivés ou protégés : l'essai AS-REP a bien eu lieu, il n'y a simplement rien
    ("hashes", IMPACKET + SANS_PREAUTH + "[-] Kerberos SessionError: KDC_ERR_C_PRINCIPAL_UNKNOWN(Client not found in Kerberos "
     "database)\n[-] Kerberos SessionError: KDC_ERR_CLIENT_REVOKED(Clients credentials have been revoked)\n", "aucun hash trouvé"),
    ("delegation", IMPACKET + "No entries found!\n", "rien à exploiter"),
    ("certipy", CERTIPY + "[*] Finding certificate templates\n[*] Found 33 certificate templates\n", "rien à exploiter"),
    ("ffuf", ":: Progress: [4614/4614] :: Job [1/1] :: 900 req/sec :: Duration: [0:00:05] :: Errors: 12 ::\n", "aucun résultat"),
    # Un compte trouvé avant l'erreur : le job a servi
    ("users", "user:[alice] rid:[0x451]\nresult was NT_STATUS_ACCESS_DENIED\n", "1 utilisateur(s)")])
def test_ne_rien_trouver_n_est_pas_un_echec(parser, sortie, resume):
    fini = job(parser, sortie)
    assert fini.status == "done" and fini.diagnostic == ""
    assert fini.parsed.startswith(resume) and "échec" not in fini.parsed


def test_un_code_d_erreur_ne_se_cache_pas_derriere_rien_a_exploiter():
    fini = job("writable", "Traceback (most recent call last):\n  raise err\nbadldap.commons.exceptions.LDAPBindException: "
               "invalidCredentials — Reason:(SEC_E_LOGON_DENIED) The logon attempt failed.\n", rc=1)
    assert fini.status == "failed" and fini.parsed.startswith("échec (rc=1)") and "SEC_E_LOGON_DENIED" in fini.parsed


def test_une_erreur_au_milieu_d_une_session_n_est_pas_un_echec():
    fini = job(None, IMPACKET + "[-] SMB SessionError: code: 0xc0000034 - STATUS_OBJECT_NAME_NOT_FOUND\nC:\\>exit\n", pty=True)
    assert (fini.status, fini.parsed) == ("done", "")


def test_un_essai_rate_ne_vide_pas_les_droits_deja_trouves():
    """bloodyAD relancé avec un mauvais mot de passe ou le VPN coupé : les chemins AD connus disparaissaient."""
    ws = Workspace("box")
    ws.create("10.10.10.10")
    droits = "distinguishedName: CN=IT,CN=Users,DC=choco,DC=lan\nmember: WRITE\n\n"
    adpaths.merge(ws.dir, get_parser("writable")(ws.dir / "j", droits, None).ad)
    avant = adpaths.load(ws.dir)["writable"]
    assert avant[""]
    adpaths.merge(ws.dir, get_parser("writable")(ws.dir / "j", "invalidCredentials — Reason:(SEC_E_LOGON_DENIED)\n", None).ad)
    assert adpaths.load(ws.dir)["writable"] == avant


@pytest.mark.parametrize("parser, sortie", [
    ("hydra", "[ERROR] all children were disabled due too many connection errors\n"), ("hydra", "[DATA] attacking ssh://10.10.11.98:22/\n[ERROR] could not connect to ssh://10.10.11.98:22 - Connection refused\n"),
    ("snmp", "Timeout: No Response from 10.10.11.98\n"), ("abcompare", "Renseigne d'abord les sessions des comptes A et B\n")])
def test_un_code_d_erreur_donne_la_raison_dans_le_resume(parser, sortie):
    fini = job(parser, sortie, rc=1)
    assert fini.parsed == "échec (rc=1) : " + sortie.splitlines()[-1]


def test_la_derniere_ligne_de_hydra_n_est_pas_la_raison():
    fini = job("hydra", "[ERROR] all children were disabled due too many connection errors\n0 of 1 target completed, 0 valid "
               "password found\nHydra (https://github.com/vanhauser-thc/thc-hydra) finished at 2026-12-29 16:03:08\n", rc=255)
    assert "too many connection errors" in fini.parsed


def test_hashcat_au_bout_de_sa_liste_n_est_pas_une_panne():
    # code 1 = liste épuisée ; « timeout » dans un avertissement du pilote n'explique rien
    fini = job("hashcat", "* Device #1: WARNING! Kernel exec timeout is not disabled.\nStatus...........: Exhausted\n", rc=1)
    assert (fini.status, fini.parsed) == ("done", "aucun mot de passe trouvé")


XML = '<?xml version="1.0"?><nmaprun>{hote}<runstats><hosts up="{up}" down="{down}" total="1"/></runstats></nmaprun>'
HOTE = '<host><status state="up"/><address addr="10.10.10.10" addrtype="ipv4"/><ports><extraports state="closed" count="1000"/></ports></host>'


def test_nmap_distingue_une_machine_eteinte_d_une_machine_sans_port_ouvert():
    eteinte = job("nmap", "Note: Host seems down.\nNmap done: 1 IP address (0 hosts up) scanned in 3.04 seconds\n",
                  fichier=(".xml", XML.format(hote="", up=0, down=1)))
    assert eteinte.status == "failed" and "ne répond pas" in eteinte.parsed and "-Pn" in eteinte.parsed
    fermee = job("nmap", "Nmap done: 1 IP address (1 host up) scanned in 3.04 seconds\n",
                 fichier=(".xml", XML.format(hote=HOTE, up=1, down=0)))
    assert (fermee.status, fermee.parsed) == ("done", "aucun port ouvert")


def test_wpscan_dit_que_le_site_n_est_pas_un_wordpress():
    raison = "The remote website is up, but does not seem to be running WordPress."
    fini = job("wpscan", "", rc=4, fichier=(".json", json.dumps({"scan_aborted": raison, "target_url": "http://box.htb/"})))
    assert fini.status == "failed" and raison in fini.parsed


def test_wpscan_sans_sa_base_le_dit():
    raison = "Unable to get https://data.wpscan.org/metadata.json.sha512 (Couldn't resolve host name)"
    fini = job("wpscan", "", rc=4, fichier=(".json", json.dumps({"update_aborted": raison + "\nIf this issue persists, you can:"})))
    assert fini.parsed == f"échec (rc=4) : {raison}"

@pytest.mark.parametrize("commande, manque", [
    (webtools.cmd_js, "Aucun fichier .js"), (webapps.cmd_webver, "Aucune URL web"), (manualtests.cmd_leads, "Aucune piste")])
def test_un_outil_de_chocoscan_sans_rien_a_tester_le_dit(commande, manque, tmp_path):
    # Il finissait sur « Terminé : 0 … », résumé en « rien de suspect » : rien n'avait été testé
    ws = Workspace("box")
    ws.create("10.10.10.10")
    args = type("Args", (), dict(dir=str(ws.dir), out=str(tmp_path / "o"), header="", delay=0, max=10, insecure=False))
    with pytest.raises(SystemExit, match=manque):
        commande(args)


@pytest.mark.skipif(os.name == "nt", reason="Windows ne lance que des .exe")
@pytest.mark.parametrize("contenu", ["Rate limit exceeded", "#!/opt/venv-disparu/bin/python3\nprint(1)\n"])
def test_un_programme_abime_donne_un_message_clair(contenu, isolated_home, monkeypatch, tmp_path):
    """Téléchargement raté, ou venv pipx cassé par une mise à jour de Python : « Internal Server Error », ou « pas installé »."""
    (isolated_home / "tools.d").mkdir(parents=True)
    (isolated_home / "tools.d" / "casse.yaml").write_text(json.dumps(
        {"id": "casse", "name": "Cassé", "phase": "recon", "needs": "outil-casse", "cmd": "outil-casse {target}"}))
    outil = tmp_path / "outil-casse"
    outil.write_text(contenu)
    outil.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    Workspace("box").create("10.10.10.10")
    with TestClient(create_app("t"), raise_server_exceptions=False) as c:
        r = c.post("/api/workspaces/box/jobs", headers=H, json={"tool": "casse", "values": {}})
        assert r.status_code == 400 and "outil-casse" in r.json()["detail"] and "réinstalle" in r.json()["detail"]
        assert c.get("/api/workspaces/box/jobs", headers=H).json() == []


def test_kubectl_sans_jeton_se_presente_en_anonyme():
    """Sans aucun identifiant, kubectl demande un nom d'utilisateur et attend : l'essai anonyme ne finissait jamais."""
    outil, valeurs = load_registry().tools["k8s-api"], {"target": "10.10.10.10", "k8s_port": "6443"}
    argv = build_argv(outil, {**valeurs, "k8s_token": ""})
    assert "--username=anonyme" in argv and not any(a.startswith("--token") for a in argv)
    argv = build_argv(outil, {**valeurs, "k8s_token": "eyJ"})
    assert "--token=eyJ" in argv and not any(a.startswith("--username") for a in argv)


def test_erreur_au_milieu_d_une_session_meme_sans_pty_reel_windows(monkeypatch):
    """Sur le CI Windows, un outil interactif tourne sans vrai PTY (job.pty=False) : l'erreur de session
    repassait pour un échec. C'est l'interactivité de l'outil (tool.pty) qui compte, pas le PTY alloué."""
    import chocoscan.jobs as jobs_mod
    monkeypatch.setattr(jobs_mod, "WINDOWS", True)
    fini = job(None, IMPACKET + "[-] SMB SessionError: code: 0xc0000034 - STATUS_OBJECT_NAME_NOT_FOUND\nC:\\>exit\n", pty=True)
    assert fini.pty is False                                   # comme sur Windows : aucun PTY alloué
    assert (fini.status, fini.parsed) == ("done", "")
