"""Pivot réseau : état du tunnel, routage des outils, carte du réseau interne."""

import shlex
import socket
import threading

import pytest
from fastapi.testclient import TestClient

from chocoscan import pivot
from chocoscan.server import create_app
from chocoscan.workspace import Cred, Workspace

TOKEN = "test-token"
H = {"X-Token": TOKEN}
_which = __import__("shutil").which


@pytest.fixture
def client():
    with TestClient(create_app(TOKEN)) as c:
        yield c


@pytest.fixture
def ws(tmp_path):
    w = Workspace("box", root=tmp_path / "ws")
    w.create("10.10.11.5")
    return w


def job(jid, *, tool="chisel-server", status="running", started=1.0, argv=None):
    argv = argv if argv is not None else ["chisel", "server", "-p", "8080", "--reverse"]
    return {"id": jid, "tool": tool, "tool_name": tool, "status": status, "started": started,
            "argv": argv, "command": " ".join(argv), "workspace": "box"}


class FakeSocks:
    """Petit serveur qui répond correctement à la négociation SOCKS5 (pour sonder l'état)."""

    def __init__(self, reply=b"\x05\x00"):
        self.reply = reply
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(4)
        self.port = self.srv.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.srv.accept()
            except OSError:
                return
            with conn:
                try:
                    conn.recv(16)
                    if self.reply:
                        conn.sendall(self.reply)
                except OSError:
                    pass

    def close(self):
        self.srv.close()


# ── Sonde SOCKS ───────────────────────────────────────────────────────────────

def test_socks_alive_vrai_sur_un_vrai_socks():
    s = FakeSocks()
    try:
        assert pivot.socks_alive(s.port) is True
    finally:
        s.close()


def test_socks_alive_faux_sur_un_port_qui_ne_parle_pas_socks():
    """Un `nc -lvnp` ou un job mort laissent le port pris : ce n'est pas un tunnel."""
    s = FakeSocks(reply=b"coucou")
    try:
        assert pivot.socks_alive(s.port) is False
    finally:
        s.close()


def test_socks_alive_faux_quand_aucune_methode_acceptee():
    s = FakeSocks(reply=b"\x05\xff")
    try:
        assert pivot.socks_alive(s.port) is False
    finally:
        s.close()


def test_socks_alive_faux_sur_port_ferme_ou_invalide():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        free = probe.getsockname()[1]
    assert pivot.socks_alive(free) is False
    assert pivot.socks_alive(0) is False
    assert pivot.socks_alive(99999) is False
    assert pivot.socks_alive("pas un port") is False


# ── Lecture des jobs de pivot ─────────────────────────────────────────────────

def test_port_socks_lu_dans_la_commande():
    assert pivot.job_socks_port(job("a", tool="ssh-socks", argv=["ssh", "-D", "1080", "-N", "u@h"])) == 1080
    assert pivot.job_socks_port(job("b", argv=["chisel", "client", "h:8080", "R:1081:socks"])) == 1081
    assert pivot.job_socks_port(job("c")) is None


def test_is_pivot_job():
    assert pivot.is_pivot_job(job("a"))
    assert pivot.is_pivot_job(job("b", tool="sshuttle"))
    assert not pivot.is_pivot_job(job("c", tool="nmap-quick"))


def test_tunnel_socks_debout_et_actif(ws):
    s = FakeSocks()
    try:
        jobs = [job("t1", tool="ssh-socks", argv=["ssh", "-D", str(s.port), "-N", "u@h"])]
        view = pivot.tunnels(ws, jobs)
        t = view["tunnels"][0]
        assert t["up"] and t["probed"] and t["socks_port"] == s.port
        assert view["active"] == "t1" and view["up"] == 1
        assert view["socks"] == {"host": "127.0.0.1", "port": s.port}
        assert view["route_tools"] is False              # pas encore demandé
        assert pivot.active_socks(ws, lambda _: jobs) is None
        pivot.set_route_tools(ws, jobs, True)
        assert pivot.active_socks(ws, lambda _: jobs) == {"host": "127.0.0.1", "port": s.port}
    finally:
        s.close()


def test_tunnel_tun_sans_socks_a_sonder(ws):
    jobs = [job("t1", tool="sshuttle", argv=["sshuttle", "-r", "u@h", "172.16.0.0/24"])]
    view = pivot.tunnels(ws, jobs)
    assert view["tunnels"][0]["kind"] == "tun"
    assert view["tunnels"][0]["up"] and not view["tunnels"][0]["probed"]
    pivot.set_route_tools(ws, jobs, True)
    view = pivot.tunnels(ws, jobs)
    assert view["route_tools"] and view["kind"] == "tun" and view["socks"] is None


def test_tunnel_tombe_le_routage_suit(ws):
    s = FakeSocks()
    try:
        jobs = [job("t1", tool="ssh-socks", argv=["ssh", "-D", str(s.port), "-N", "u@h"])]
        pivot.set_route_tools(ws, jobs, True)
        jobs[0]["status"] = "failed"
        view = pivot.tunnels(ws, jobs)
        assert view["up"] == 0 and view["active"] == "" and view["route_tools"] is False
        assert view["route_requested"] is True           # le réglage reste, mais il ne s'applique plus
        assert pivot.active_socks(ws, lambda _: jobs) is None
    finally:
        s.close()


def test_port_socks_renseigne_a_la_main(ws):
    s = FakeSocks()
    try:
        jobs = [job("t1", argv=["chisel", "server", "-p", "8080", "--reverse"])]
        assert pivot.tunnels(ws, jobs)["tunnels"][0]["socks_port"] is None
        view = pivot.set_socks_port(ws, jobs, "t1", s.port)
        assert view["tunnels"][0]["socks_port"] == s.port and view["tunnels"][0]["up"]
        with pytest.raises(ValueError):
            pivot.set_socks_port(ws, jobs, "t1", 0)
    finally:
        s.close()


def test_choix_du_tunnel(ws):
    jobs = [job("t1", tool="sshuttle", started=1.0), job("t2", tool="sshuttle", started=2.0)]
    assert pivot.tunnels(ws, jobs)["active"] == "t2"      # le plus récent debout
    assert pivot.set_active(ws, jobs, "t1")["active"] == "t1"
    with pytest.raises(ValueError):
        pivot.set_active(ws, jobs, "inconnu")


def test_sous_reseaux_valides(ws):
    view = pivot.set_subnets(ws, [], ["172.17.0.0/16", "pas un réseau", "10.0.0.5/24", "172.17.0.0/16"])
    assert view["subnets"] == ["172.17.0.0/16", "10.0.0.0/24"]


# ── Routage des commandes ─────────────────────────────────────────────────────

def test_should_route_ne_route_que_ce_qui_vise_la_cible():
    assert pivot.should_route("nmap-quick", "recon")
    assert pivot.should_route("ffuf-dir", "enum")
    assert not pivot.should_route("listener", "access")       # un listener écoute, il ne sort pas
    assert not pivot.should_route("chisel-server", "pivot")    # le tunnel lui-même
    assert not pivot.should_route("theharvester", "osint")     # a besoin d'Internet
    assert not pivot.should_route("airodump-scan", "wifi")


def test_through_tunnel_prefixe_proxychains(ws):
    argv, warn = pivot.through_tunnel(ws, ["nmap", "-sS", "-p-", "172.17.0.1"],
                                      {"host": "127.0.0.1", "port": 1080},
                                      which=lambda n: "/usr/bin/proxychains4" if n == "proxychains4" else None)
    assert argv[:3] == ["proxychains4", "-q", "-f"]
    conf = ws.dir / "proxychains.conf"
    assert argv[3] == str(conf)
    text = conf.read_text(encoding="utf-8")
    assert "socks5 127.0.0.1 1080" in text
    # scan SYN impossible à travers un SOCKS : ramené à -sT -Pn, et c'est dit
    assert "-sS" not in argv and "-sT" in argv and "-Pn" in argv
    assert warn and "SOCKS" in warn[0]


def test_through_tunnel_sans_proxychains_ne_ment_pas(ws):
    argv, warn = pivot.through_tunnel(ws, ["nmap", "172.17.0.1"], {"host": "127.0.0.1", "port": 1080},
                                      which=lambda n: None)
    assert argv == ["nmap", "172.17.0.1"]
    assert warn and "proxychains" in warn[0]


def test_through_tunnel_interface_tun_ne_prefixe_rien(ws):
    argv, warn = pivot.through_tunnel(ws, ["nmap", "-sS", "172.16.0.5"], None, kind="tun")
    assert argv == ["nmap", "-sS", "172.16.0.5"] and warn == []


def test_through_tunnel_sans_tunnel(ws):
    argv, warn = pivot.through_tunnel(ws, ["nmap", "1.2.3.4"], None)
    assert argv == ["nmap", "1.2.3.4"] and warn and "direct" in warn[0]


def test_proxychains_conf_refuse_un_hote_bizarre(ws):
    with pytest.raises(ValueError):
        pivot.proxychains_conf(ws, "pas-une-ip", 1080)
    with pytest.raises(ValueError):
        pivot.proxychains_conf(ws, "127.0.0.1", 0)


def test_fix_nmap_args_laisse_les_autres_outils():
    assert pivot.fix_nmap_args(["ffuf", "-u", "http://x/FUZZ"]) == ["ffuf", "-u", "http://x/FUZZ"]
    assert pivot.fix_nmap_args([]) == []


# ── Carte du réseau interne ───────────────────────────────────────────────────

LINUX_OUT = """
lo               UNKNOWN        127.0.0.1/8
eth0             UP             172.17.0.2/16
---
default via 172.17.0.1 dev eth0
172.17.0.0/16 dev eth0 proto kernel scope link src 172.17.0.2
10.10.0.0/24 via 172.17.0.1 dev eth0
---
172.17.0.1 dev eth0 lladdr 02:42:ac:11:00:01 REACHABLE
172.17.0.3 dev eth0 lladdr 02:42:ac:11:00:03 STALE
172.17.0.9 dev eth0 FAILED
---
tcp   LISTEN 0  128  127.0.0.1:3306  0.0.0.0:*
tcp   LISTEN 0  128  0.0.0.0:8080    0.0.0.0:*
---
[!] conteneur
nameserver 127.0.0.11
10.10.0.5  db.interne.lan
"""


def test_carte_linux_conteneur():
    m = pivot.parse_network(LINUX_OUT, reachable=["10.10.11.0/24"])
    nets = {s["subnet"]: s for s in m["subnets"]}
    assert "172.17.0.0/16" in nets and nets["172.17.0.0/16"]["kind"] == "conteneur"
    assert nets["172.17.0.0/16"]["pivot"] is True
    assert m["container"] is True
    # La passerelle du conteneur est la première cible proposée : c'est l'hôte
    assert m["targets"][0]["ip"] == "172.17.0.1"
    assert "hôte du conteneur" in m["targets"][0]["why"]
    ips = [t["ip"] for t in m["targets"]]
    assert "172.17.0.3" in ips and "10.10.0.5" in ips
    assert "172.17.0.9" not in ips                 # voisin FAILED : pas une machine vivante
    ports = {(l["address"], l["port"]): l for l in m["listening"]}
    assert ports[("127.0.0.1", 3306)]["local_only"] is True
    assert ports[("0.0.0.0", 8080)]["local_only"] is False
    assert m["dns"] == ["127.0.0.11"]
    assert "172.17.0.0/16" in m["pivot_subnets"]
    assert "conteneur détecté" in m["summary"]


def test_carte_dit_ce_qui_est_deja_joignable():
    m = pivot.parse_network("eth0             UP             10.10.11.7/24\n", reachable=["10.10.11.0/24"])
    net = m["subnets"][0]
    assert net["subnet"] == "10.10.11.0/24" and net["reachable"] and not net["pivot"]


WIN_OUT = """
   IPv4 Address. . . . . . . . . . . : 10.0.5.20
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
          0.0.0.0          0.0.0.0         10.0.5.1        10.0.5.20
       10.0.9.0    255.255.255.0         On-link         10.0.5.20
  Internet Address      Physical Address      Type
  10.0.5.1              aa-bb-cc-dd-ee-ff     dynamic
  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING
"""


def test_carte_windows():
    m = pivot.parse_network(WIN_OUT, reachable=["192.168.1.0/24"])
    subnets = [s["subnet"] for s in m["subnets"]]
    assert "10.0.5.0/24" in subnets and "10.0.9.0/24" in subnets
    assert "10.0.5.1" in [t["ip"] for t in m["targets"]]
    assert any(n["mac"] == "aa:bb:cc:dd:ee:ff" for n in m["neighbors"])


def test_carte_lit_chaque_ligne_pour_elle_meme():
    m = pivot.parse_network("10.10.11.5\n10.10.11.6 web.box.htb\n")
    assert m["hosts"] == [{"ip": "10.10.11.6", "names": ["web.box.htb"]}]
    m = pivot.parse_network("eth0             UP             172.17.0.2/16 \n10.0.0.0/8 via 172.17.0.1 dev eth0\n")
    assert m["interfaces"] == [{"iface": "eth0", "ips": ["172.17.0.2"]}]      # 10.0.0.0/8 est une route


def test_carte_sur_du_bruit_ne_leve_pas():
    for text in ("", None, "rien à voir ici", "\x00" * 100, "ip a" * 5000):
        m = pivot.parse_network(text)
        assert isinstance(m["subnets"], list) and isinstance(m["targets"], list)
    assert pivot.parse_network("")["summary"] == "rien de reconnu dans cette sortie"


def test_commandes_reseau_lecture_seule():
    danger = (" rm ", " mv ", " dd ", "> /", ">>/", "mkfs", "shutdown", "reboot", "iptables", ":(){")
    for os_name in ("linux", "windows"):
        cmds = pivot.network_commands(os_name)
        assert cmds
        for c in cmds:
            assert set(c) == {"label", "cmd", "why"}
            low = c["cmd"].lower()
            for bad in danger:
                assert bad not in low, f"{bad} dans {c['label']}"


def test_classify_subnet():
    assert pivot.classify_subnet("172.17.0.0/16")["kind"] == "conteneur"
    assert pivot.classify_subnet("10.0.0.0/24")["kind"] == "interne"
    assert pivot.classify_subnet("8.8.8.0/24")["kind"] == "public"
    assert pivot.classify_subnet("pas un réseau")["kind"] == "inconnu"
    assert pivot.classify_subnet("10.0.0.0/24", ["10.0.0.0/24"])["pivot"] is False


# ── API ───────────────────────────────────────────────────────────────────────

def test_api_pivot(client, monkeypatch):
    client.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5"})
    s = FakeSocks()
    jobs = [job("t1", tool="ssh-socks", argv=["ssh", "-D", str(s.port), "-N", "u@h"])]
    monkeypatch.setattr("chocoscan.jobs.JobManager.list_jobs", lambda self, ws: jobs)
    try:
        r = client.get("/api/workspaces/box/pivot", headers=H)
        assert r.status_code == 200 and r.json()["active"] == "t1"

        assert client.post("/api/workspaces/box/pivot/route", headers=H,
                           json={"on": True}).json()["route_tools"] is True
        assert client.post("/api/workspaces/box/pivot/active", headers=H,
                           json={"job": "t1"}).json()["active"] == "t1"
        assert client.post("/api/workspaces/box/pivot/active", headers=H,
                           json={"job": "nope"}).status_code == 404
        assert client.post("/api/workspaces/box/pivot/port", headers=H,
                           json={"job": "t1", "port": 70000}).status_code == 400
        assert client.post("/api/workspaces/box/pivot/subnets", headers=H,
                           json={"subnets": ["172.17.0.0/16"]}).json()["subnets"] == ["172.17.0.0/16"]

        cmds = client.get("/api/pivot/commands?os=linux", headers=H).json()["commands"]
        assert cmds and all("cmd" in c for c in cmds)

        r = client.post("/api/workspaces/box/pivot/map", headers=H, json={"text": LINUX_OUT})
        assert r.status_code == 200 and r.json()["container"] is True
        # la carte est gardée dans le workspace
        assert client.get("/api/workspaces/box/pivot", headers=H).json()["map"]["container"] is True

        assert client.get("/api/workspaces/box/pivot").status_code == 401
        assert client.get("/api/workspaces/inconnu/pivot", headers=H).status_code == 404
    finally:
        s.close()


def test_api_scan_passe_par_le_tunnel(client, monkeypatch):
    """Aperçu de la commande d'un scan quand le routage est actif."""
    client.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5",
                                                    "scope": ["10.10.11.5", "172.17.0.1"]})
    s = FakeSocks()
    jobs = [job("t1", tool="ssh-socks", argv=["ssh", "-D", str(s.port), "-N", "u@h"])]
    monkeypatch.setattr("chocoscan.jobs.JobManager.list_jobs", lambda self, ws: jobs)
    monkeypatch.setattr("shutil.which", lambda n, **kw: "/usr/bin/proxychains4" if n == "proxychains4" else _which(n, **kw))
    try:
        client.post("/api/workspaces/box/pivot/route", headers=H, json={"on": True})
        r = client.post("/api/workspaces/box/jobs", headers=H,
                        json={"tool": "nmap-quick", "preview": True, "values": {"target": "172.17.0.1"}})
        assert r.status_code == 200, r.text
        assert r.json()["command"].startswith("proxychains4 -q -f ")
        assert "172.17.0.1" in r.json()["command"]

        # routage coupé : la commande repart en direct
        client.post("/api/workspaces/box/pivot/route", headers=H, json={"on": False})
        r = client.post("/api/workspaces/box/jobs", headers=H,
                        json={"tool": "nmap-quick", "preview": True, "values": {"target": "172.17.0.1"}})
        assert not r.json()["command"].startswith("proxychains4")
    finally:
        s.close()


def test_api_listener_jamais_route(client, monkeypatch):
    """Un listener écoute chez toi : le préfixer par proxychains le casserait."""
    client.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.11.5"})
    s = FakeSocks()
    jobs = [job("t1", tool="ssh-socks", argv=["ssh", "-D", str(s.port), "-N", "u@h"])]
    monkeypatch.setattr("chocoscan.jobs.JobManager.list_jobs", lambda self, ws: jobs)
    monkeypatch.setattr("shutil.which", lambda n, **kw: "/usr/bin/proxychains4" if n == "proxychains4" else _which(n, **kw))
    try:
        client.post("/api/workspaces/box/pivot/route", headers=H, json={"on": True})
        r = client.post("/api/workspaces/box/jobs", headers=H,
                        json={"tool": "listener", "preview": True, "values": {"lport": "4444"}})
        assert r.status_code == 200 and not r.json()["command"].startswith("proxychains")
    finally:
        s.close()


# ── Repeater à travers le tunnel ──────────────────────────────────────────────

class HttpOverSocks:
    """SOCKS5 minimal qui relaie vers un petit serveur HTTP local (test du Repeater)."""

    def __init__(self, body=b"interne"):
        self.body = body
        self.http = socket.socket()
        self.http.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.http.bind(("127.0.0.1", 0))
        self.http.listen(4)
        self.http_port = self.http.getsockname()[1]
        threading.Thread(target=self._http, daemon=True).start()

        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(4)
        self.port = self.srv.getsockname()[1]
        self.asked: list[tuple[str, int]] = []
        threading.Thread(target=self._socks, daemon=True).start()

    def _http(self):
        while True:
            try:
                conn, _ = self.http.accept()
            except OSError:
                return
            with conn:
                try:
                    conn.recv(4096)
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s"
                                 % (len(self.body), self.body))
                except OSError:
                    pass

    def _socks(self):
        while True:
            try:
                conn, _ = self.srv.accept()
            except OSError:
                return
            try:
                conn.recv(16)
                conn.sendall(b"\x05\x00")
                head = conn.recv(5)                       # VER CMD RSV ATYP LEN
                if len(head) < 5:                         # simple sonde : le tunnel est-il debout ?
                    conn.close()
                    continue
                name = conn.recv(head[4]).decode()
                port = int.from_bytes(conn.recv(2), "big")
                self.asked.append((name, port))
                conn.sendall(b"\x05\x00\x00\x01" + bytes(4) + bytes(2))
                upstream = socket.create_connection(("127.0.0.1", self.http_port), timeout=5)
                threading.Thread(target=self._pipe, args=(conn, upstream), daemon=True).start()
                threading.Thread(target=self._pipe, args=(upstream, conn), daemon=True).start()
            except OSError:
                conn.close()

    @staticmethod
    def _pipe(a, b):
        try:
            while True:
                data = a.recv(4096)
                if not data:
                    break
                b.sendall(data)
        except OSError:
            pass

    def close(self):
        self.srv.close()
        self.http.close()


def test_repeater_sort_par_le_tunnel(ws):
    """Le Repeater doit pouvoir viser une appli interne que la machine ne joint pas."""
    from chocoscan import repeater
    proxy = HttpOverSocks(b"appli interne")
    try:
        st = ws.load()
        st.scope = ["172.17.0.1"]
        entry = repeater.send(st, "GET", "http://172.17.0.1/admin",
                              socks={"host": "127.0.0.1", "port": proxy.port})
        assert entry["response"]["status"] == 200
        assert "appli interne" in entry["response"]["body"]
        assert entry["request"]["via_tunnel"] is True
        assert ("172.17.0.1", 80) in proxy.asked        # la résolution se fait côté pivot
    finally:
        proxy.close()


def test_repeater_dit_quand_le_tunnel_est_mort(ws):
    from chocoscan import repeater
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        free = probe.getsockname()[1]
    st = ws.load()
    st.scope = ["172.17.0.1"]
    entry = repeater.send(st, "GET", "http://172.17.0.1/", socks={"host": "127.0.0.1", "port": free})
    assert entry["response"]["status"] == 0
    assert "SOCKS" in entry["response"]["error"]


# ── Machine interne : le tunnel de la machine par laquelle on y entre ─────────

def tunnel(jid, port):
    return job(jid, tool="ssh-socks", argv=["ssh", "-D", str(port), "-N", "u@h"])


@pytest.fixture
def reseau(client, monkeypatch):
    """« web » est l'entrée ; « sql » s'atteint en passant par elle, et « dc » en passant par « sql ».
    Renvoie les jobs de chaque cible, à remplir."""
    jobs: dict[str, list] = {}
    monkeypatch.setattr("chocoscan.jobs.JobManager.list_jobs", lambda self, ws: jobs.get(ws.name, []))
    monkeypatch.setattr("shutil.which", lambda n, **kw: "/usr/bin/proxychains4" if n == "proxychains4" else _which(n, **kw))
    for name, target, via in (("web", "10.10.11.5", ""), ("sql", "172.16.1.20", "web"), ("dc", "172.16.2.10", "sql")):
        r = client.post("/api/workspaces", headers=H, json={"name": name, "target": target, "via": via})
        assert r.status_code == 201, r.text
    return jobs


def scan(client, name):
    r = client.post(f"/api/workspaces/{name}/jobs", headers=H, json={"tool": "nmap-quick", "preview": True})
    assert r.status_code == 200, r.text
    return r.json()


def test_cible_interne_sort_par_le_tunnel_de_sa_machine_de_passage(client, reseau):
    s = FakeSocks()
    reseau["web"] = [tunnel("t1", s.port)]
    try:
        cmd = scan(client, "sql")["command"]
        assert cmd.startswith("proxychains4 -q -f ") and "172.16.1.20" in cmd
        assert f"socks5 127.0.0.1 {s.port}" in (Workspace("sql").dir / "proxychains.conf").read_text(encoding="utf-8")
        # l'entrée, elle, se joint en direct tant que son propre routage n'est pas coché
        assert not scan(client, "web")["command"].startswith("proxychains4")

        view = client.get("/api/workspaces/sql/pivot", headers=H).json()
        assert view["owner"] == view["via"] == "web" and view["route_tools"] and view["route_requested"]
        assert [(t["id"], t["workspace"], t["active"]) for t in view["tunnels"]] == [("t1", "web", True)]

        off = client.post("/api/workspaces/sql/pivot/route", headers=H, json={"on": False}).json()
        assert off["owner"] == "web" and off["route_tools"] is off["route_requested"] is False
        assert not scan(client, "sql")["command"].startswith("proxychains4")
        client.post("/api/workspaces/sql/pivot/route", headers=H, json={"on": True})
        assert scan(client, "sql")["command"].startswith("proxychains4")
    finally:
        s.close()


def test_le_tunnel_le_plus_proche_passe_avant(client, reseau):
    loin, pres = FakeSocks(), FakeSocks()
    owner = lambda: (lambda v: (v["owner"], v["socks"]["port"]))(client.get("/api/workspaces/dc/pivot", headers=H).json())
    try:
        reseau["web"] = [tunnel("t1", loin.port)]
        assert owner() == ("web", loin.port)              # « sql » n'a pas de tunnel : on remonte d'un cran
        reseau["sql"] = [tunnel("t2", pres.port)]
        assert owner() == ("sql", pres.port)
        reseau["dc"] = [tunnel("t3", loin.port)]
        assert owner() == ("sql", pres.port)              # le sien mène derrière elle, pas à elle
    finally:
        loin.close(), pres.close()


def test_cible_interne_sans_tunnel_la_fenetre_le_dit(client, reseau):
    direct = lambda name: [w for w in scan(client, name)["warnings"] if "en direct" in w]
    assert len(direct("sql")) == 1 and "« web »" in direct("sql")[0]
    assert direct("web") == []
    client.post("/api/workspaces/web/pivot/route", headers=H, json={"on": True})
    assert len(direct("web")) == 1                        # routage coché, mais plus de tunnel
    client.post("/api/workspaces/sql/pivot/route", headers=H, json={"on": False})
    assert direct("sql") == []                            # choix assumé : rien à redire


@pytest.mark.parametrize("route", ["playbooks/recon-complete", "autopilot"])
def test_playbook_sur_une_cible_interne_sans_tunnel_previent(client, reseau, monkeypatch, route):
    monkeypatch.setattr("chocoscan.registry.Tool.installed", property(lambda self: False))      # rien n'est lancé
    note = lambda name: [ln for ln in client.post(f"/api/workspaces/{name}/{route}", headers=H).json()["log"]
                         if "en direct" in ln]
    [line] = note("sql")
    assert "« web »" in line
    assert note("web") == []


def test_repeater_d_une_cible_interne(client, reseau):
    proxy = HttpOverSocks(b"base interne")
    reseau["web"] = [tunnel("t1", proxy.port)]
    try:
        r = client.post("/api/workspaces/sql/repeater/send", headers=H,
                        json={"method": "GET", "url": "http://172.16.1.20/"})
        assert r.status_code == 200, r.text
        assert "base interne" in r.json()["response"]["body"] and ("172.16.1.20", 80) in proxy.asked
    finally:
        proxy.close()


def test_monter_un_tunnel_depuis_la_cible_interne_reste_possible(client, reseau, monkeypatch):
    """Le tunnel de l'entrée ne remplace pas celui qu'on veut monter pour aller plus loin."""
    monkeypatch.setattr("chocoscan.registry.Tool.installed", property(lambda self: False))      # rien n'est lancé
    s = FakeSocks()
    reseau["web"] = [tunnel("t1", s.port)]
    Workspace("sql").update(lambda st: st.creds.append(
        Cred(id="c1", user="bob", secret="s3cret", kind="mot de passe", valid=True)))
    try:
        r = client.post("/api/workspaces/sql/quests/tunnel", headers=H, json={"cred_id": "c1"})
        assert "ssh n'est pas installé" in r.text              # on a bien voulu le lancer
    finally:
        s.close()


# ── Deux tunnels de suite : un réseau derrière un autre réseau ────────────────

def lancer(client, name, tool, **values):
    r = client.post(f"/api/workspaces/{name}/jobs", headers=H, json={"tool": tool, "values": values, "preview": True})
    assert r.status_code == 200, r.text
    return shlex.split(r.json()["command"]), r.json()["warnings"]


def conf_port(name):
    return int((Workspace(name).dir / "proxychains.conf").read_text(encoding="utf-8").split()[-1])


def test_le_deuxieme_tunnel_sort_par_le_premier(client, reseau):
    """« sql » ne répond pas en direct : la connexion qui y monte un tunnel passe par celui de « web »."""
    s = FakeSocks()
    reseau["web"] = [tunnel("t1", s.port)]
    try:
        cmd, _ = lancer(client, "sql", "ssh-socks", user="bob", socks_port=str(s.port))
        assert cmd[0] == "proxychains4" and "bob@172.16.1.20" in cmd and conf_port("sql") == s.port
        assert int(cmd[cmd.index("-D") + 1]) != s.port    # le port local du premier est pris : il en faut un autre
        # la machine d'entrée se joint sans intermédiaire, même quand ses outils sortent par son tunnel
        client.post("/api/workspaces/web/pivot/route", headers=H, json={"on": True})
        cmd, notes = lancer(client, "web", "ssh-socks", user="bob")
        assert cmd[0] == "ssh" and not [n for n in notes if "direct" in n]
    finally:
        s.close()


def test_jamais_par_le_tunnel_de_la_machine_elle_meme(client, reseau):
    """Remplacer le tunnel de « sql » ne peut pas passer par celui qu'on remplace."""
    premier, second = FakeSocks(), FakeSocks()
    reseau["web"], reseau["sql"] = [tunnel("t1", premier.port)], [tunnel("t2", second.port)]
    try:
        client.post("/api/workspaces/sql/pivot/active", headers=H, json={"job": "t2"})
        cmd, _ = lancer(client, "sql", "ssh-socks", user="bob")
        assert cmd[0] == "proxychains4" and conf_port("sql") == premier.port
    finally:
        premier.close(), second.close()


def test_deuxieme_tunnel_sans_le_premier_la_fenetre_le_dit(client, reseau):
    cmd, notes = lancer(client, "sql", "ssh-socks", user="bob")
    assert cmd[0] == "ssh" and any("« web »" in n and "aucun tunnel" in n for n in notes)


def test_un_outil_qui_attend_la_machine_n_est_pas_route(client, reseau):
    """chisel et ligolo écoutent chez toi : c'est la machine qui doit te joindre, et « web » est entre vous."""
    s = FakeSocks()
    reseau["web"] = [tunnel("t1", s.port)]
    try:
        for tool in ("chisel-server", "ligolo-proxy"):
            cmd, notes = lancer(client, "sql", tool)
            assert not cmd[0].startswith("proxychains") and any("« web »" in n and "SSH -D" in n for n in notes)
            assert not [n for n in lancer(client, "web", tool)[1] if "SSH -D" in n]
    finally:
        s.close()


def test_apres_le_deuxieme_tunnel_chacun_prend_le_bon(client, reseau):
    premier, second = FakeSocks(), FakeSocks()
    reseau["web"], reseau["sql"] = [tunnel("t1", premier.port)], [tunnel("t2", second.port)]
    see = lambda n: client.get(f"/api/workspaces/{n}/pivot", headers=H).json()
    used = lambda n: [t["id"] for t in see(n)["tunnels"] if t["active"]]
    try:
        assert see("dc")["socks"]["port"] == second.port and see("dc")["route_tools"]
        # « sql » se joint toujours par « web » : son propre tunnel mène derrière elle
        assert see("sql")["socks"]["port"] == premier.port and see("sql")["route_tools"] and used("sql") == ["t1"]
        assert scan(client, "sql")["command"].startswith("proxychains4") and conf_port("sql") == premier.port

        # « Utiliser » sur l'un ou l'autre, depuis la fiche de « sql »
        pick = lambda **body: client.post("/api/workspaces/sql/pivot/active", headers=H, json=body)
        assert pick(job="t2").status_code == 200
        assert see("sql")["owner"] == "sql" and see("sql")["route_tools"] and used("sql") == ["t2"]
        assert pick(job="t1", workspace="web").status_code == 200
        assert see("sql")["owner"] == "web" and used("sql") == ["t1"]
        assert pick(job="t1", workspace="dc").status_code == 404      # pas une machine de passage
        assert pick(job="zz", workspace="web").status_code == 404
    finally:
        premier.close(), second.close()


def test_premier_tunnel_tombe_le_sien_sert_encore(client, reseau):
    """Un tunnel monté dans l'autre sens (chisel) ne dépend pas de celui de « web »."""
    s = FakeSocks()
    reseau["sql"] = [tunnel("t2", s.port)]
    try:
        assert scan(client, "sql")["command"].startswith("proxychains4") and conf_port("sql") == s.port
        client.post("/api/workspaces/sql/pivot/route", headers=H, json={"on": False})
        assert not scan(client, "sql")["command"].startswith("proxychains4")
    finally:
        s.close()


def test_tunnel_rapide_d_une_machine_interne(client, reseau, monkeypatch):
    """La quête « monter un tunnel » d'une machine interne passe aussi par le premier tunnel."""
    asked = []

    async def start(self, ws, tool, argv, *a, **kw):
        asked.append(argv)
        raise RuntimeError("rien n'est lancé pendant le test")
    monkeypatch.setattr("chocoscan.jobs.JobManager.start", start)
    monkeypatch.setattr("chocoscan.registry.Tool.installed", property(lambda self: True))
    s = FakeSocks()
    reseau["web"] = [tunnel("t1", s.port)]
    Workspace("sql").update(lambda st: st.creds.append(
        Cred(id="c1", user="bob", secret="s3cret", kind="mot de passe", valid=True)))
    try:
        assert client.post("/api/workspaces/sql/quests/tunnel", headers=H, json={"cred_id": "c1"}).status_code == 400
        assert asked[0][0] == "proxychains4" and "bob@172.16.1.20" in asked[0]
    finally:
        s.close()
