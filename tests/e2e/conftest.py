"""
Tests de bout en bout : le vrai serveur ChocoScan, piloté dans un vrai navigateur.

Rien ne sort de la machine : la cible est un petit serveur web local, nmap est remplacé par
un script qui écrit un résultat fixe, et le proxy du serveur ne mène nulle part (NVD, KEV…).
Sans Playwright installé (`pip install -e '.[dev,e2e]'`), ces tests sont ignorés.
"""
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

try:
    from playwright.sync_api import TimeoutError as PlaywrightTimeout, expect, sync_playwright
except ImportError:
    expect = sync_playwright = None

if sync_playwright is None or os.name == "nt":     # listener nc et bash : parcours Linux
    collect_ignore_glob = ["test_*.py"]
else:
    expect.set_options(timeout=10_000)
ROOT = Path(__file__).resolve().parents[2]

FAKE_NMAP = '''#!{python}
import sys, time
time.sleep(0.3)          # la console s'ouvre avant la première ligne, comme avec un vrai scan
args = sys.argv[1:]
xml = args[args.index("-oX") + 1]
open(xml, "w").write("""<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.94"><host><status state="up"/>
<address addr="127.0.0.1" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6"/></port>
<port protocol="tcp" portid="{web}"><state state="open"/><service name="http" product="nginx" version="1.24.0"/></port>
</ports></host></nmaprun>""")
print("22/tcp open ssh")
'''


def lan_ip() -> str:
    """L'adresse de cette machine sur son réseau (aucun paquet envoyé)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            return s.getsockname()[0]
    except OSError:
        return "192.0.2.10"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Box(BaseHTTPRequestHandler):
    """La « box » : une seule page, qui renvoie ce qu'on lui demande."""
    def do_GET(self):
        body = f"<h1>choco box</h1> chemin={self.path}".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture(scope="session")
def box():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Box)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


@pytest.fixture(scope="session")
def server(box, tmp_path_factory):
    """Lance `chocoscan gui` comme un utilisateur ; renvoie (url de base, jeton)."""
    home = tmp_path_factory.mktemp("home")
    bindir = home / ".local" / "bin"
    bindir.mkdir(parents=True)
    nmap = bindir / "nmap"
    nmap.write_text(FAKE_NMAP.replace("{python}", sys.executable).replace("{web}", box.rsplit(":", 1)[1]))
    nmap.chmod(0o755)
    # eth0 garde la vraie adresse (l'accès distant s'y connecte), et un VPN s'y ajoute pour l'alerte LHOST
    fake_ip = bindir / "ip"
    fake_ip.write_text(f'#!/bin/sh\ncase "$*" in *addr*) echo "2: eth0    inet {lan_ip()}/24 scope global eth0";\n'
                       'echo "3: tun0    inet 10.10.14.7/23 scope global tun0";; *) exit 1;; esac\n')
    fake_ip.chmod(0o755)
    dead = "http://127.0.0.1:9"
    env = {**os.environ, "HOME": str(home), "CHOCOSCAN_HOME": str(home / "data"), "PYTHONUNBUFFERED": "1",
           "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}",
           "HTTP_PROXY": dead, "HTTPS_PROXY": dead, "http_proxy": dead, "https_proxy": dead,
           "NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost"}
    port = free_port()
    log = home / "serveur.log"
    with log.open("w") as out:
        proc = subprocess.Popen([sys.executable, "-m", "chocoscan", "gui", "--port", str(port), "--no-browser"],
                                env=env, cwd=home, stdout=out, stderr=subprocess.STDOUT)
    base, token = f"http://127.0.0.1:{port}", ""
    for _ in range(150):
        found = re.search(r"#t=([\w-]+)", log.read_text(errors="replace"))
        if found:
            token = found.group(1)
            try:
                call(base, token, "GET", "/api/workspaces")
                break
            except OSError:
                pass
        if proc.poll() is not None:
            break
        time.sleep(0.1)
    else:
        proc.kill()
    assert proc.poll() is None and token, f"le serveur n'a pas démarré :\n{log.read_text(errors='replace')}"
    yield base, token
    proc.terminate()                                # ChocoScan arrête ses propres jobs
    try:
        proc.wait(10)
    except subprocess.TimeoutExpired:
        proc.kill()


def call(base, token, method, path, body=None):
    req = urllib.request.Request(base + path, method=method, headers={"X-Token": token, "Content-Type": "application/json"},
                                 data=json.dumps(body).encode() if body is not None else None)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=15) as r:
        return json.loads(r.read() or b"null")


@pytest.fixture
def api(server):
    return lambda method, path, body=None: call(*server, method, path, body)


@pytest.fixture(scope="session")
def browser():
    with sync_playwright() as p:
        # E2E_CHROMIUM : un Chromium déjà installé, à la place de celui de « playwright install »
        b = p.chromium.launch(executable_path=os.environ.get("E2E_CHROMIUM") or None)
        yield b
        b.close()


def wait_js(pg, expression, timeout=30_000):
    """Attend qu'une expression JavaScript soit vraie. wait_for_function passe par eval(), que la CSP de la page refuse."""
    end = time.monotonic() + timeout / 1000
    while not pg.evaluate(expression):
        if time.monotonic() > end:
            raise PlaywrightTimeout(f"toujours faux : {expression}")
        pg.wait_for_timeout(50)


def wait_ready(pg):
    """L'interface a chargé le registre des outils : les boutons répondent."""
    wait_js(pg, "typeof S !== 'undefined' && !!S.reg")


@pytest.fixture
def page(browser, server, request):
    """Page ouverte sur ChocoScan. Une erreur JavaScript, une réponse 5xx ou un contenu refusé par la règle
    de sécurité de la page (CSP) fait échouer le test."""
    ctx = browser.new_context(viewport={"width": 1440, "height": 900}, locale="fr-FR")
    pg = ctx.new_page()
    problems = []
    pg.on("pageerror", lambda e: problems.append(f"JavaScript : {e}"))
    pg.on("console", lambda m: problems.append(f"CSP : {m.text}") if "Content Security Policy" in m.text else None)
    pg.on("response", lambda r: problems.append(f"HTTP {r.status} : {r.url}") if r.status >= 500 else None)
    pg.goto(f"{server[0]}/#t={server[1]}")
    wait_ready(pg)
    yield pg
    shots = os.environ.get("E2E_SHOTS")
    if shots:
        Path(shots).mkdir(parents=True, exist_ok=True)
        pg.screenshot(path=f"{shots}/{request.node.name}.png")
    ctx.close()
    assert not problems, "\n".join(problems)


@pytest.fixture
def target(api, page):
    """Une cible neuve par test, déjà ouverte dans l'interface."""
    name = f"box-{uuid.uuid4().hex[:8]}"
    api("POST", "/api/workspaces", {"name": name, "target": "127.0.0.1", "lhost": "127.0.0.1"})
    page.reload()
    wait_ready(page)
    page.locator("#ws-select").select_option(name)
    expect(page.locator("#ws-info")).to_contain_text("127.0.0.1")
    return name


needs_nc = pytest.mark.skipif(not (shutil.which("nc") and shutil.which("bash") and shutil.which("curl")),
                              reason="nc, bash et curl nécessaires")
