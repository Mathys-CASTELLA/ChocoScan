import json
from pathlib import Path

from chocoscan.parsers.ffuf import parse_json
from chocoscan.parsers.nmap import parse_xml
from chocoscan.parsers.searchsploit import parse_text

FIX = Path(__file__).parent / "fixtures"


def test_nmap_sample():
    res = parse_xml((FIX / "nmap_sample.xml").read_text())
    ports = {s.port for s in res.services}
    assert {21, 22, 80, 443, 3306, 445} <= ports
    assert "http://192.168.1.1" in res.urls
    assert "https://192.168.1.1" in res.urls


def test_nmap_uses_domain_and_detects_redirect():
    xml = """<nmaprun><host><address addr="10.10.11.5" addrtype="ipv4"/><ports>
      <port protocol="tcp" portid="8080"><state state="open"/>
        <service name="http" product="nginx" version="1.18.0"/>
        <script id="http-title" output="Did not follow redirect to http://box.htb/"/></port>
      <port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl"/></port>
      <port protocol="tcp" portid="25"><state state="closed"/></port>
    </ports></host></nmaprun>"""
    res = parse_xml(xml, domain="box.htb")
    assert len(res.services) == 2
    assert res.urls == ["http://box.htb:8080", "https://box.htb"]
    assert [(h.name, h.ip, h.kind) for h in res.hostnames] == [("box.htb", "10.10.11.5", "domain")]
    assert res.hostnames[0].source == "redirection HTTP port 8080"


def test_ffuf_dirs_and_vhosts():
    dirs = parse_json({"commandline": "ffuf -u http://x/FUZZ -w w",
                       "results": [{"url": "http://x/admin", "status": 301, "length": 10, "words": 1,
                                    "redirectlocation": "/admin/"}]})
    assert dirs.findings[0].title == "301 http://x/admin"
    vh = parse_json({"commandline": "ffuf -u http://x -H Host: FUZZ.box.htb -w w",
                     "results": [{"url": "http://x", "host": "dev.box.htb", "status": 200, "length": 5}]})
    assert vh.findings[0].title.startswith("vhost dev.box.htb")


def test_searchsploit_json():
    out = json.dumps({"SEARCH": "vsftpd 2.3.4", "RESULTS_EXPLOIT": [
        {"Title": "vsftpd 2.3.4 - Backdoor Command Execution", "EDB-ID": "49757",
         "Type": "remote", "Platform": "unix", "Path": "/usr/share/exploitdb/exploits/unix/remote/49757.rb"}]})
    res = parse_text("$ searchsploit -j vsftpd 2.3.4\n" + out)
    assert res.findings[0].title.startswith("vsftpd 2.3.4")
    assert "searchsploit -m 49757" in res.findings[0].detail
    assert res.findings[0].edb_id == "49757"
    assert res.findings[0].poc_path.endswith("49757.rb")
    assert parse_text("garbage").findings == []


def test_ffuf_keeps_status_and_size_for_sorting():
    res = parse_json({"commandline": "ffuf -u http://x/FUZZ",
                      "results": [{"url": "http://x/a", "status": 403, "length": 12, "words": 1}]})
    assert (res.findings[0].status, res.findings[0].size) == (403, 12)


def test_builtin_highlights_match_real_lines():
    import re
    from chocoscan.registry import load_registry
    reg = load_registry()
    samples = {
        "nmap-quick": "22/tcp   open  ssh     OpenSSH 8.9p1",
        "ffuf-dirs": "admin                   [Status: 301, Size: 0, Words: 1, Lines: 1, Duration: 20ms]",
        "gobuster-dir": "/admin                (Status: 301) [Size: 0]",
        "hydra-ssh": "[22][ssh] host: 10.10.11.5   login: bob   password: hunter2",
        "nxc-smb": "SMB  10.10.11.5  445  DC  ADMIN$  READ,WRITE",
    }
    for tool_id, line in samples.items():
        assert any(re.search(p, line, re.I) for p in reg.get(tool_id).highlight), tool_id
    assert not any(re.search(p, "999 closed tcp ports (reset)", re.I) for p in reg.get("nmap-quick").highlight)


def test_dns_reverse_revele_le_domaine():
    """Reverse DNS (dig -x) sur Cronos : le PTR donne ns1.cronos.htb et le domaine cronos.htb,
    classé « domain » pour que l'autopilote l'applique et débloque vhosts + transfert de zone."""
    from chocoscan.parsers.dns import parse
    from chocoscan.workspace import State
    out = "13.10.10.10.in-addr.arpa. 604800 IN PTR ns1.cronos.htb."
    res = parse(None, out, State("cronos", "10.10.10.13"))
    names = {h.name: h.kind for h in res.hostnames}
    assert names.get("cronos.htb") == "domain" and names.get("ns1.cronos.htb") == "host"


def test_dns_axfr_liste_les_vhosts():
    """Transfert de zone : chaque A/NS devient un nom d'hôte (vhost à fuzzer), l'apex SOA = domaine."""
    from chocoscan.parsers.dns import parse
    from chocoscan.workspace import State
    out = ("cronos.htb.\t604800\tIN\tSOA\tcronos.htb. admin.cronos.htb. 3 604800 86400 2419200 604800\n"
           "cronos.htb.\t604800\tIN\tA\t10.10.10.13\n"
           "admin.cronos.htb.\t604800\tIN\tA\t10.10.10.13\n"
           "www.cronos.htb.\t604800\tIN\tA\t10.10.10.13\n")
    res = parse(None, out, State("cronos", "10.10.10.13"))
    names = {h.name: h.kind for h in res.hostnames}
    assert names["cronos.htb"] == "domain"
    assert names["admin.cronos.htb"] == "host" and names["www.cronos.htb"] == "host"


def test_dns_ignore_les_non_noms():
    """Une sortie dig sans enregistrement exploitable ne crée aucun nom (pas de .in-addr.arpa, pas d'IP)."""
    from chocoscan.parsers.dns import parse
    from chocoscan.workspace import State
    res = parse(None, "; Transfer failed.\n10.10.10.13.in-addr.arpa. IN A 10.10.10.13\n", State("b", "10.10.10.13"))
    assert res.hostnames == []


def test_gpp_parser_recupere_le_mot_de_passe_depuis_la_ligne_marqueur():
    """smb-grab a déjà déchiffré le cpassword et affiché la ligne [GPP] : le parseur n'a plus
    qu'à la lire pour créer l'identifiant (Active)."""
    from chocoscan.parsers.gpp import parse
    from chocoscan.workspace import State
    console = ("$ smb-grab 10.10.10.100 (session nulle)\n"
               "[GPP] cpassword déchiffré (smb/SYSVOL/active.htb/Policies/.../Groups.xml) : "
               "user=active.htb\\SVC_TGS password=GPPstillStandingStrong2k18\n")
    res = parse(None, console, State("active", "10.10.10.100"))
    assert len(res.creds) == 1
    c = res.creds[0]
    assert c.user == "active.htb\\SVC_TGS" and c.secret == "GPPstillStandingStrong2k18"
    assert c.kind == "mot de passe" and "GPP" in c.source


def test_gpp_parser_compte_avec_espaces_et_parentheses():
    """« Administrator (built-in) » : le nom que Windows met lui-même dans Groups.xml pour le compte Administrateur."""
    from chocoscan.parsers.gpp import parse
    from chocoscan.workspace import State
    console = ("[GPP] cpassword déchiffré (smb/Replication/Groups (1).xml) : user=Administrator (built-in) "
               "password=Local*P4ssword !\n")
    [c] = parse(None, console, State("active", "10.10.10.100")).creds
    assert (c.user, c.secret, c.source) == ("Administrator (built-in)", "Local*P4ssword !",
                                            "GPP cpassword (smb/Replication/Groups (1).xml)")


def test_gpp_parser_sans_ligne_marqueur_ne_cree_rien():
    from chocoscan.parsers.gpp import parse
    from chocoscan.workspace import State
    res = parse(None, "$ smb-grab 10.10.10.100\nTerminé : 3 fichier(s)\n", State("active", "10.10.10.100"))
    assert res.creds == []
