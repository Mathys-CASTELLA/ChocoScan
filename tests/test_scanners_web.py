"""Les scanners web vont au bout, et ce que Dalfox trouve arrive dans la fiche (sorties relevées sur Dalfox 3.4.0)."""
import json
import os
import sys
import time

import pytest
from fastapi.testclient import TestClient

from chocoscan.registry import build_argv, load_registry
from chocoscan.server import create_app
from chocoscan.workspace import Workspace

H = {"X-Token": "t"}
posix = pytest.mark.skipif(os.name == "nt", reason="faux outils en scripts à shebang")

# Relevé sur la page d'essai : trois marqueurs aléatoires (class=dlx…) qui changent à chaque scan
DALFOX = """\
\x1b[2m3:13PM\x1b[0m \x1b[36mINF\x1b[0m start scan to http://ex.com
3:13PM INF found reflected 1 params
  └── q valid_specials="/\\'{`<>"();=|}[.:]+,$-" invalid_specials=""
3:13PM WRN XSS found 1 XSS
[POC][V][GET][inHTML] http://ex.com/search?q=%3Csvg%20onload%3Dalert%281%29%20class%3Ddlx{m}%3E
  ├── Issue: XSS payload DOM object identified
  ├── Payload: <svg onload=alert(1) class=dlx{m}>
  ├── L1: y><p>Resultats pour <svg onload=alert(1) class=dlx{m}></p></body></html>
  └── Confidence: high
[POC][A][GET][DOM-XSS] http://ex.com/dom#%3Cimg%20src=x%20onerror=alert(1)%20class=dlx{m}%3E
  ├── Issue: DOM-based XSS via location.hash to innerHTML (needs runtime confirmation)
  ├── Payload: #<img src=x onerror=alert(1) class=dlx{m}>
  └── Confidence: high
[POC][R][GET][inHTML] http://ex.com/p?a=1&name=%3Cb%3E
  ├── Payload: <b>
3:13PM INF scan completed in 0.812 seconds
"""


def fake(home, name, body):
    """Un faux outil (script sh) dans le dossier bin de ChocoScan, que les jobs cherchent en premier."""
    exe = home / "bin" / name
    exe.parent.mkdir(parents=True, exist_ok=True)
    exe.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
    exe.chmod(0o755)


def run(c, tool, seconds=10, **values):
    r = c.post("/api/workspaces/box/jobs", headers=H, json={"tool": tool, "values": values})
    assert r.status_code in (200, 201), r.text
    end = time.time() + seconds
    while time.time() < end:
        job = next(j for j in c.get("/api/workspaces/box/jobs", headers=H).json() if j["id"] == r.json()["id"])
        if job["status"] != "running":
            return job
        time.sleep(0.05)
    c.delete(f"/api/workspaces/box/jobs/{job['id']}", headers=H)
    return job


def box():
    c = TestClient(create_app("t"))
    c.__enter__()
    c.post("/api/workspaces", headers=H, json={"name": "box", "target": "ex.com"})
    return c


@posix
@pytest.mark.parametrize("tool", ["katana", "httpx", "subfinder", "dnsx", "nuclei"])
def test_les_outils_qui_lisent_leur_entree_ne_restent_pas_bloques(isolated_home, tool):
    # Comme les vrais : un tube en entrée est une liste de cibles, lue jusqu'à sa fermeture
    fake(isolated_home, tool, "cat > /dev/null")
    c = box()
    Workspace("box").update(lambda st: st.urls.append("http://ex.com"))         # nuclei ne part pas sur une liste vide
    try:
        assert run(c, tool)["status"] == "done"
    finally:
        c.__exit__(None, None, None)


def test_les_autres_outils_gardent_leur_entree_ouverte(isolated_home):
    """ntlmrelayx et consorts attendent sur leur entrée : la fermer les arrêterait aussitôt."""
    d = isolated_home / "tools.d"
    d.mkdir(parents=True)
    exe = json.dumps(sys.executable)
    (d / "attend.yaml").write_text(json.dumps({"id": "attend", "name": "attend", "phase": "recon",
                                               "cmd": f"{exe} -c 'import sys; sys.stdin.read()' {{target}}"}))
    c = box()
    try:
        assert run(c, "attend", seconds=1.5)["status"] == "running"
    finally:
        c.__exit__(None, None, None)


@posix
def test_dalfox_qui_trouve_des_xss_est_un_succes_range_dans_la_fiche(isolated_home):
    # Dalfox sort avec le code 1 quand il trouve quelque chose
    body = "cat <<'FIN'\n%sFIN\nexit 1"
    fake(isolated_home, "dalfox", body % DALFOX.replace("{m}", "e28d2d3e"))
    c = box()
    try:
        job = run(c, "dalfox", url="http://ex.com/search?q=a")
        assert (job["status"], job["parsed"]) == ("done", "3 XSS : 1 confirmée, 2 à vérifier")
        assert not job.get("diagnostic")
        fake(isolated_home, "dalfox", body % DALFOX.replace("{m}", "69cd196c"))     # nouveau scan, mêmes failles
        run(c, "dalfox", url="http://ex.com/search?q=a")
        found = [f for f in c.get("/api/workspaces/box", headers=H).json()["findings"] if f["source"] == "dalfox"]
    finally:
        c.__exit__(None, None, None)
    assert [(f["severity"], f["title"]) for f in found] == [
        ("high", "XSS confirmée : « q » sur ex.com/search"),
        ("medium", "XSS DOM à vérifier : ex.com/dom"),
        ("low", "XSS possible (valeur reflétée) : « name » sur ex.com/p"),
    ]
    assert found[0]["url"].startswith("http://ex.com/search?q=%3Csvg")
    assert "<svg onload=alert(1)" in found[0]["detail"]
    assert "location.hash to innerHTML" in found[1]["detail"]


@posix
def test_dalfox_en_erreur_reste_un_echec(isolated_home):
    fake(isolated_home, "dalfox", "echo 'proxy unreachable'\nexit 1")
    c = box()
    try:
        assert run(c, "dalfox", url="http://ex.com/")["status"] == "failed"
    finally:
        c.__exit__(None, None, None)


def test_nuclei_peut_aussi_montrer_les_constats_info():
    """En-têtes manquants, cookies et CORS sont classés « info » par Nuclei : une case les inclut."""
    nuclei = load_registry().get("nuclei")
    argv = build_argv(nuclei, {"urls_file": "u", "out": "o"}, ["info", "safe"])
    assert argv[argv.index("-s") + 1] == "info,low,medium,high,critical"
    assert "-s info" not in " ".join(build_argv(nuclei, {"urls_file": "u", "out": "o"}))      # pas coché d'office
