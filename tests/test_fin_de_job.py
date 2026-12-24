"""Un job n'est annoncé terminé qu'une fois ses résultats rangés."""
import json
import sys
import time

from fastapi.testclient import TestClient

from chocoscan.jobs import JobManager
from chocoscan.server import create_app

H = {"X-Token": "t"}


def test_termine_veut_dire_que_les_resultats_sont_la(isolated_home, monkeypatch):
    d = isolated_home / "tools.d"
    d.mkdir(parents=True)
    exe = json.dumps(sys.executable)
    (d / "subs.yaml").write_text(json.dumps({"id": "faux-subs", "name": "subs", "phase": "recon", "parser": "subdomains",
                                             "cmd": f"{exe} -c 'print(\"a.ex.com\")' {{target}}"}))
    analyse = JobManager._analyse

    def lente(*args):
        time.sleep(0.5)                        # grosse fiche ou machine chargée : l'analyse prend du temps
        return analyse(*args)
    monkeypatch.setattr(JobManager, "_analyse", lente)

    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "ex.com"})
        r = c.post("/api/workspaces/box/jobs", headers=H, json={"tool": "faux-subs", "values": {}})
        assert r.status_code in (200, 201), r.text
        for _ in range(200):
            job = c.get("/api/workspaces/box/jobs", headers=H).json()[0]
            if job["status"] != "running":
                break
            time.sleep(0.05)
        assert job["status"] == "done"
        assert job["parsed"] == "1 sous-domaine(s), 1 nouveau(x)"
        assert c.get("/api/workspaces/box", headers=H).json()["subdomains"] == ["a.ex.com"]
