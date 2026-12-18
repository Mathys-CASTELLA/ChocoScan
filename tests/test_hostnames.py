"""Noms d'hôte trouvés (domaine, DC, vhosts) et /etc/hosts."""

from fastapi.testclient import TestClient

from chocoscan import hostsfile
from chocoscan.parsers.ffuf import parse_json
from chocoscan.parsers.nmap import parse_xml
from chocoscan.server import create_app
from chocoscan.workspace import HostName, State, Workspace, merge_hostnames

H = {"X-Token": "t"}

DC_XML = """<nmaprun><host><address addr="10.10.10.161" addrtype="ipv4"/><ports>
  <port protocol="tcp" portid="389"><state state="open"/>
    <service name="ldap" product="Microsoft Windows Active Directory LDAP"
             extrainfo="Domain: htb.local0., Site: Default-First-Site-Name"/></port>
  <port protocol="tcp" portid="3389"><state state="open"/><service name="ms-wbt-server"/>
    <script id="rdp-ntlm-info" output="&#xa;  Target_Name: HTB&#xa;  NetBIOS_Domain_Name: HTB&#xa;  DNS_Domain_Name: htb.local&#xa;  DNS_Computer_Name: FOREST.htb.local&#xa;  Product_Version: 10.0.14393"/></port>
  <port protocol="tcp" portid="636"><state state="open"/><service name="ldapssl"/>
    <script id="ssl-cert" output="Subject: commonName=FOREST.htb.local&#xa;Subject Alternative Name: DNS:FOREST.htb.local, DNS:*.htb.local, DNS:localhost"/></port>
</ports>
<hostscript><script id="smb-os-discovery" output="&#xa;  OS: Windows Server 2016&#xa;  Computer name: FOREST&#xa;  Domain name: htb.local&#xa;  FQDN: FOREST.htb.local"/></hostscript>
</host></nmaprun>"""


def test_nmap_finds_ad_domain_and_dc_name():
    res = parse_xml(DC_XML)
    st = State(name="f", target="10.10.10.161")
    assert merge_hostnames(st, res.hostnames) == 2          # doublons, *.htb.local et localhost écartés
    assert [(h.name, h.kind) for h in st.hostnames] == [("htb.local", "domain"), ("forest.htb.local", "host")]
    assert st.hostnames[0].source == "LDAP port 389"
    assert hostsfile.best_domain(st) == "htb.local"


def test_ad_domain_preferred_over_web_redirect():
    st = State(name="f", target="10.10.10.5")
    merge_hostnames(st, [HostName("intranet.corp.local", "10.10.10.5", "redirection HTTP port 80", "domain"),
                         HostName("corp.local", "10.10.10.5", "LDAP port 389", "domain")])
    assert hostsfile.best_domain(st) == "corp.local"


def test_merge_rejects_bad_names_and_ips():
    st = State(name="f", target="10.10.10.5")
    bad = [HostName("10.10.10.5", "10.10.10.5"), HostName("box", "10.10.10.5"),
           HostName("box.htb;id", "10.10.10.5"), HostName("box.htb", "pas-une-ip"),
           HostName("-x.htb", "10.10.10.5"), HostName("box.localdomain", "10.10.10.5")]
    assert merge_hostnames(st, bad) == 0
    merge_hostnames(st, [HostName("Box.HTB.", "10.10.10.5", "x", "host")])
    merge_hostnames(st, [HostName("box.htb", "10.10.10.5", "redirection", "domain")])
    assert [(h.name, h.kind) for h in st.hostnames] == [("box.htb", "domain")]


def test_ffuf_vhost_becomes_hostname_and_url():
    st = State(name="b", target="10.10.11.5", domain="box.htb")
    data = {"commandline": 'ffuf -u http://box.htb -H "Host: FUZZ.box.htb" -w w',
            "results": [{"url": "http://box.htb", "host": "dev.box.htb", "status": 200, "length": 5, "words": 1,
                         "input": {"FUZZ": "dev"}},
                        {"url": "http://box.htb:8080/", "host": "", "status": 200, "length": 5, "words": 1,
                         "input": {"FUZZ": "api"}}]}
    res = parse_json(data, st)
    assert [(h.name, h.ip) for h in res.hostnames] == [("dev.box.htb", "10.10.11.5"), ("api.box.htb", "10.10.11.5")]
    assert res.urls == ["http://dev.box.htb", "http://api.box.htb:8080"]


def test_check_hosts_file(tmp_path):
    hosts = tmp_path / "etc_hosts"
    hosts.write_text("127.0.0.1 localhost\n10.10.11.5 box.htb  # HTB\n10.10.11.9 old.htb\n")
    st = State(name="b", target="10.10.11.5")
    merge_hostnames(st, [HostName("dev.box.htb", "10.10.11.5", "vhost (ffuf)", "host"),
                         HostName("box.htb", "10.10.11.5", "redirection HTTP port 80", "domain"),
                         HostName("old.htb", "10.10.11.5", "certificat", "host")])
    r = hostsfile.check(st, hosts)
    status = {n["name"]: n["status"] for n in r["names"]}
    assert status == {"box.htb": "ok", "dev.box.htb": "manquant", "old.htb": "autre-ip"}
    assert r["missing"] == 2
    assert r["lines"] == ["10.10.11.5 old.htb dev.box.htb"]
    if hostsfile.WINDOWS:
        assert r["command"] == f'Add-Content -Path "{hostsfile.HOSTS_PATH}" -Value "10.10.11.5 old.htb dev.box.htb"'
    else:
        assert r["command"] == f'echo "10.10.11.5 old.htb dev.box.htb" | sudo tee -a {hostsfile.HOSTS_PATH}'
    assert r["stale"] == ["old.htb pointe vers 10.10.11.9 au lieu de 10.10.11.5"]


def test_hosts_endpoint_and_domain_patch():
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5"})
        ws = Workspace("box")

        def add(st):
            st.hostnames.append(HostName("box.htb", "10.10.11.5", "redirection HTTP port 80", "domain"))
        ws.update(add)
        assert c.get("/api/workspaces/box", headers=H).json()["hosts_missing"] == 1
        r = c.get("/api/workspaces/box/hosts", headers=H).json()
        assert r["domain"] == "box.htb" and r["lines"] == ["10.10.11.5 box.htb"]
        d = c.get("/api/workspaces/box/dashboard", headers=H).json()
        assert any(a["kind"] == "domain" and a["target"] == "box.htb" for a in d["actions"])
        # « Utiliser ce domaine » : le domaine entre dans le scope
        st = c.patch("/api/workspaces/box", headers=H, json={"domain": "box.htb"}).json()
        assert st["domain"] == "box.htb" and "box.htb" in st["scope"]
        d = c.get("/api/workspaces/box/dashboard", headers=H).json()
        assert not any(a["kind"] == "domain" for a in d["actions"])
        assert c.get("/api/workspaces/nope/hosts", headers=H).status_code == 404


# Box Windows hors domaine (HTB DarkTrust) : aucun nom avec un point, mais le nom de la machine compte
WORKGROUP_XML = """<nmaprun><host><address addr="10.10.11.90" addrtype="ipv4"/><ports>
  <port protocol="tcp" portid="443"><state state="open"/><service name="https" tunnel="ssl"/>
    <script id="ssl-cert" output="Subject: commonName=DarkTrust&#xa;Issuer: commonName=DarkTrust"/></port>
  <port protocol="tcp" portid="3389"><state state="open"/><service name="ms-wbt-server"/>
    <script id="rdp-ntlm-info" output="&#xa;  Target_Name: DARKTRUST&#xa;  NetBIOS_Domain_Name: DARKTRUST&#xa;  NetBIOS_Computer_Name: DARKTRUST&#xa;  DNS_Domain_Name: DarkTrust&#xa;  DNS_Computer_Name: DarkTrust&#xa;  Product_Version: 10.0.26100"/></port>
</ports></host></nmaprun>"""


def test_workgroup_machine_name_kept():
    res = parse_xml(WORKGROUP_XML)
    st = State(name="d", target="10.10.11.90", scope=["10.10.11.90"])
    assert merge_hostnames(st, res.hostnames) == 1
    h = st.hostnames[0]
    assert (h.name, h.kind, h.single) == ("darktrust", "domain", True)
    assert hostsfile.best_domain(st) == "darktrust"
    assert hostsfile.check(st)["scope_missing"] == ["darktrust"]


def test_netbios_only_when_no_dns_name():
    xml = WORKGROUP_XML.replace("DNS_Domain_Name: DarkTrust&#xa;  DNS_Computer_Name: DarkTrust&#xa;  ", "")
    xml = xml.replace('<script id="ssl-cert" output="Subject: commonName=DarkTrust&#xa;Issuer: commonName=DarkTrust"/>', "")
    st = State(name="d", target="10.10.11.90")
    merge_hostnames(st, parse_xml(xml).hostnames)
    assert [h.name for h in st.hostnames] == ["darktrust"]
    # Un FQDN existe : le nom NetBIOS seul n'est pas ajouté
    st2 = State(name="f", target="10.10.10.161")
    merge_hostnames(st2, parse_xml(DC_XML).hostnames)
    assert "forest" not in [h.name for h in st2.hostnames]


def test_hosts_to_scope_endpoint():
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", json={"name": "dt", "target": "10.10.11.90"}, headers=H)
        ws = Workspace("dt")
        ws.update(lambda st: merge_hostnames(st, parse_xml(WORKGROUP_XML).hostnames + [
            HostName("evil.htb", "10.10.99.99", "redirection HTTP port 80", "domain")]))
        r = c.get("/api/workspaces/dt/hosts", headers=H).json()
        assert r["scope_missing"] == ["darktrust"]          # evil.htb : vu sur une IP hors scope, jamais proposé
        assert c.get("/api/workspaces/dt", headers=H).json()["scope_missing"] == 1
        r = c.post("/api/workspaces/dt/hosts/scope", json={}, headers=H).json()
        assert r["added"] == ["darktrust"] and "darktrust" in r["scope"]
        assert c.get("/api/workspaces/dt/hosts", headers=H).json()["scope_missing"] == []
