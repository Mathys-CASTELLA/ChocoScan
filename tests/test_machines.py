"""Une cible par machine : ce qu'un scan de réseau a trouvé, réparti machine par machine."""
import pytest
from fastapi.testclient import TestClient

from chocoscan import machines, pivot
from chocoscan.server import create_app
from chocoscan.workspace import Cred, Finding, HostName, Service, WebApp, Workspace

H = {"X-Token": "t"}
WEB, DC, SQL = "10.10.110.10", "10.10.110.20", "10.10.110.35"


@pytest.fixture
def client():
    with TestClient(create_app("t")) as c:
        yield c


def new(client, name, target, **kw):
    r = client.post("/api/workspaces", headers=H, json={"name": name, "target": target, **kw})
    assert r.status_code == 201, r.text
    return r.json()


def scanned(name, **kw):
    """Ce qu'un nmap du réseau laisse dans la cible : trois machines, un domaine porté par le DC."""
    def apply(st):
        st.services = [Service(WEB, 22, name="ssh", product="OpenSSH", version="8.2p1"),
                       Service(WEB, 80, name="http", product="Apache httpd", version="2.4.49"),
                       Service(DC, 88, name="kerberos-sec"), Service(DC, 80, name="http", product="Microsoft IIS httpd"),
                       Service(SQL, 1433, name="ms-sql-s")]
        st.hostnames = [HostName("choco.lab", DC, "LDAP port 389", "domain"), HostName("dc01.choco.lab", DC, "certificat TLS port 636"),
                        HostName("choco.lab", SQL, "ms-sql-ntlm-info port 1433", "domain"),
                        HostName("sql01.choco.lab", SQL, "ms-sql-ntlm-info port 1433")]
        st.domain = "choco.lab"
        st.scope.append("choco.lab")
        st.urls = [f"http://{WEB}/", "http://choco.lab/"]
        st.webapps = [WebApp(f"http://{WEB}/blog/", WEB, 80, "WordPress", "5.8", "cpe:/a:wordpress:wordpress", "whatweb")]
        st.findings = [
            Finding("cve", "CVE-2021-41773 — Apache", url="https://nvd.nist.gov/vuln/detail/CVE-2021-41773", cve="CVE-2021-41773",
                    confidence="probable", host=WEB, port=80, job="aaaa1111", target=f"{WEB}:80 Apache httpd 2.4.49"),
            Finding("ffuf", "/admin", url=f"http://{WEB}/admin", status=200),
            Finding("ffuf", "/certsrv", url="http://choco.lab/certsrv", status=401),
            Finding("searchsploit", "Apache 2.4.49 - Path Traversal", url="https://www.exploit-db.com/exploits/50383")]
        for key, value in kw.items():
            setattr(st, key, value)
    Workspace(name).update(apply)


def listing(client, name):
    r = client.get(f"/api/workspaces/{name}/machines", headers=H)
    assert r.status_code == 200, r.text
    return r.json()["items"]


def create(client, name, *ips):
    return client.post(f"/api/workspaces/{name}/machines", headers=H, json={"ips": list(ips)})


def test_chaque_machine_recoit_ce_qui_la_concerne(client):
    new(client, "choco", "10.10.110.0/24")
    scanned("choco")
    assert [(m["ip"], m["name"], m["target"]) for m in listing(client, "choco")] == [
        (WEB, "choco-10", ""), (DC, "choco-20", ""), (SQL, "choco-35", "")]
    r = create(client, "choco", WEB, DC, SQL)
    assert r.status_code == 201 and r.json()["created"] == ["choco-10", "choco-20", "choco-35"]

    web = Workspace("choco-10").load()
    assert web.target == WEB and [s.port for s in web.services] == [22, 80]
    assert web.urls == [f"http://{WEB}/"] and [a.name for a in web.webapps] == ["WordPress"]
    assert [f.title for f in web.findings] == ["CVE-2021-41773 — Apache", "/admin"]
    assert web.findings[0].job == ""                                  # la console reste dans la cible réseau
    assert web.domain == "" and web.hostnames == []

    dc = Workspace("choco-20").load()
    assert [s.port for s in dc.services] == [80, 88]
    assert {h.name for h in dc.hostnames} == {"choco.lab", "dc01.choco.lab"}
    assert dc.urls == ["http://choco.lab/"] and [f.title for f in dc.findings] == ["/certsrv"]

    # La cible réseau garde tout
    network = Workspace("choco").load()
    assert len(network.services) == 5 and len(network.findings) == 4 and network.findings[0].job == "aaaa1111"


def test_le_domaine_va_a_la_machine_qui_le_porte(client):
    new(client, "choco", "10.10.110.0/24")
    scanned("choco")
    create(client, "choco", DC, SQL)
    dc, sql = Workspace("choco-20").load(), Workspace("choco-35").load()
    assert dc.domain == "choco.lab" and "choco.lab" in dc.scope
    # Le serveur SQL est membre du domaine, il ne le porte pas : le nom reste proposé dans sa fiche
    assert sql.domain == "" and sql.urls == [] and {h.name for h in sql.hostnames} == {"choco.lab", "sql01.choco.lab"}


def test_les_regles_de_la_mission_suivent(client):
    new(client, "web", "10.10.11.5")
    new(client, "choco", "10.10.110.0/24", via="web", mode="reel", exclude=["10.10.110.1"], header="X-Pentest: choco")
    scanned("choco", rate_limit=5.0, lhost="10.10.14.7")
    create(client, "choco", WEB)
    st = Workspace("choco-10").load()
    assert (st.mission, st.via) == ("web", "web")                     # même tunnel que le réseau scanné
    assert (st.mode, st.header, st.rate_limit, st.lhost) == ("reel", "X-Pentest: choco", 5.0, "10.10.14.7")
    assert st.exclude == ["10.10.110.1"] and st.scope == [WEB]


def test_un_reseau_sans_mission_en_cree_une(client):
    """Le coffre d'identifiants et la carte servent dès que les machines sont séparées."""
    new(client, "choco", "10.10.110.0/24")
    scanned("choco")
    create(client, "choco", WEB, DC)
    assert {n: Workspace(n).load().mission for n in ("choco", "choco-10", "choco-20")} == dict.fromkeys(
        ("choco", "choco-10", "choco-20"), "choco")
    Workspace("choco-10").update(lambda st: st.creds.append(Cred(id="aaaaaaaa", user="svc_web", secret="Choco123!")))
    vault = client.get("/api/workspaces/choco-20/mission", headers=H).json()["vault"]
    assert [i["user"] for i in vault] == ["svc_web"]


def test_une_machine_deja_en_cible_n_est_pas_recreee(client):
    new(client, "entree", WEB)                                        # créée à la main avant le scan
    new(client, "ailleurs", DC, via="entree")                         # même adresse, mais derrière un pivot : autre réseau
    new(client, "choco", "10.10.110.0/24")
    scanned("choco")
    assert {m["ip"]: m["target"] for m in listing(client, "choco")} == {WEB: "entree", DC: "", SQL: ""}
    assert create(client, "choco", WEB, DC).json()["created"] == ["choco-20"]
    assert create(client, "choco", WEB, DC).json()["created"] == []   # une deuxième fois : plus rien à faire
    assert len(Workspace("entree").load().services) == 0


def test_machines_exclues_et_ta_propre_adresse(client):
    new(client, "choco", "10.10.110.0/24", exclude=[DC])
    scanned("choco", lhost=SQL)
    assert [m["ip"] for m in listing(client, "choco")] == [WEB]
    assert create(client, "choco", DC).status_code == 400
    assert create(client, "choco", "10.10.110.99").status_code == 400     # jamais vue par le scan
    assert create(client, "choco", "../../etc").status_code == 400
    assert Workspace.list_all() == ["choco"]


@pytest.mark.parametrize("network, ip, name", [
    ("10.10.110.0/24", "10.10.110.10", "choco-10"), ("10.10.110.0/28", "10.10.110.10", "choco-10"),
    ("172.16.0.0/16", "172.16.8.10", "choco-8-10"), ("172.16.0.0/12", "172.17.8.10", "choco-17-8-10"),
    ("10.0.0.0/7", "11.1.2.3", "choco-11-1-2-3"), ("fd00:1::/64", "fd00:1::20", "choco-fd00-1--20")])
def test_nom_propose(network, ip, name):
    assert machines.propose("choco", network, ip, set()) == name


def test_nom_deja_pris_ou_trop_long(client):
    assert machines.propose("choco", "10.0.0.0/24", "10.0.0.5", {"choco-5"}) == "choco-5-2"
    assert machines.propose("choco", "10.0.0.0/24", "10.0.0.5", {"choco-5", "choco-5-2"}) == "choco-5-3"
    long = machines.propose("c" * 64, "10.0.0.0/24", "10.0.0.5", set())
    assert len(long) <= 64 and long.endswith("-5")
    # Un nom pris par une tout autre cible ne l'écrase jamais
    new(client, "choco-10", "192.168.7.7")
    new(client, "choco", "10.10.110.0/24")
    scanned("choco")
    assert create(client, "choco", WEB).json()["created"] == ["choco-10-2"]
    assert Workspace("choco-10").load().target == "192.168.7.7"


def test_hotes_vus_depuis_une_machine(client):
    """« Rechercher un pivot » a vu trois hôtes : autant de cibles, atteintes en passant par cette machine."""
    new(client, "web", "10.10.11.5")
    text = ("eth1 UP 172.31.77.2/24\n172.31.77.5 dev eth1 lladdr 00:11:22:33:44:55 REACHABLE\n"
            "172.31.77.9 dev eth1 lladdr 00:11:22:33:44:66 REACHABLE\n")
    pivot.save_map(Workspace("web"), pivot.parse_network(text, []))
    items = listing(client, "web")
    assert [(m["ip"], m["name"], m["via"]) for m in items] == [
        ("172.31.77.5", "interne-172-31-77-5", "web"), ("172.31.77.9", "interne-172-31-77-9", "web")]
    assert all(m["why"] for m in items)
    assert len(create(client, "web", "172.31.77.5", "172.31.77.9").json()["created"]) == 2
    st = Workspace("interne-172-31-77-9").load()
    assert (st.target, st.via, st.mission, st.scope) == ("172.31.77.9", "web", "web", ["172.31.77.9"])
    assert listing(client, "web") == []


def test_une_seule_machine_ne_propose_rien(client):
    new(client, "box", "10.10.11.5")
    Workspace("box").update(lambda st: st.services.append(Service("10.10.11.5", 80, name="http")))
    assert listing(client, "box") == []


def test_le_journal_garde_la_trace(client):
    new(client, "choco", "10.10.110.0/24")
    scanned("choco")
    create(client, "choco", WEB, DC)
    assert any("2 cible(s) créée(s)" in e.text and "choco-10" in e.text for e in Workspace("choco").load().journal)
    texts = [e.text for e in Workspace("choco-10").load().journal]
    assert any("choco" in t and "2 port(s)" in t for t in texts)


def test_ordre_naturel_des_cibles(client):
    """dante-3 avant dante-20 et dante-100, dans la liste comme sur la carte de la mission."""
    for n in ("dante-100", "dante-20", "dante-3", "autre"):
        new(client, n, "10.10.110." + (n.split("-") + ["7"])[1], mission="dante")
    order = ["autre", "dante-3", "dante-20", "dante-100"]
    assert client.get("/api/workspaces", headers=H).json() == order
    assert [n["name"] for n in client.get("/api/workspaces/autre/mission", headers=H).json()["nodes"]] == order


def test_le_tableau_de_bord_le_propose(client):
    def offered():
        actions = client.get("/api/workspaces/choco/dashboard", headers=H).json()["actions"]
        return [a for a in actions if a["kind"] == "machines"]
    new(client, "choco", "10.10.110.0/24")
    assert offered() == []
    scanned("choco")
    assert "3 machines" in offered()[0]["why"]
    create(client, "choco", WEB, DC, SQL)
    assert offered() == []
