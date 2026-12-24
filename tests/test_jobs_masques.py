"""Masquer des jobs dans la liste : ni arrêtés, ni supprimés."""
import json
import sys
import time

from fastapi.testclient import TestClient

from chocoscan.jobs import JobManager
from chocoscan.server import create_app
from chocoscan.workspace import Workspace

H = {"X-Token": "t"}


def old_job(ws, job_id, status="done"):
    ws.jobs_dir.mkdir(parents=True, exist_ok=True)
    (ws.jobs_dir / f"{job_id}.job.json").write_text(json.dumps(
        {"id": job_id, "workspace": ws.name, "tool": "nmap", "tool_name": "nmap", "argv": ["nmap"], "status": status,
         "started": 1.0, "autre": "gardé"}), encoding="utf-8")


def test_masquer_et_reafficher():
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.10.3"})
        ws = Workspace("box")
        old_job(ws, "a-1"), old_job(ws, "b-2", "running")
        hidden = lambda: {j["id"]: j["hidden"] for j in c.get("/api/workspaces/box/jobs", headers=H).json()}  # noqa: E731
        assert hidden() == {"a-1": False, "b-2": False}               # fiches d'avant cette version
        url = "/api/workspaces/box/jobs/hidden"
        assert c.post(url, headers=H, json={"ids": ["a-1", "a-1", "inconnu", "../../state"]}).json() == {"count": 1}
        assert hidden() == {"a-1": True, "b-2": False}
        meta = json.loads((ws.jobs_dir / "a-1.job.json").read_text())
        assert meta["autre"] == "gardé" and meta["status"] == "done"
        c.post(url, headers=H, json={"ids": ["a-1"], "hidden": False})
        assert hidden() == {"a-1": False, "b-2": False}
        assert c.post(url, json={"ids": ["a-1"]}).status_code in (401, 403)


def test_un_job_en_cours_masque_continue(isolated_home):
    d = isolated_home / "tools.d"
    d.mkdir(parents=True)
    exe = json.dumps(sys.executable)
    (d / "lent.yaml").write_text(json.dumps({"id": "lent", "name": "Lent", "phase": "recon",
                                             "cmd": f"{exe} -c 'import time; time.sleep(1); print(42)'"}))
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.10.3"})
        r = c.post("/api/workspaces/box/jobs", headers=H, json={"tool": "lent", "values": {}})
        assert r.status_code in (200, 201), r.text
        job = r.json()["id"]
        c.post("/api/workspaces/box/jobs/hidden", headers=H, json={"ids": [job]})
        for _ in range(100):
            j = c.get("/api/workspaces/box/jobs", headers=H).json()[0]
            if j["status"] != "running":
                break
            time.sleep(0.05)
        assert j["status"] == "done" and j["hidden"]                  # la fin du job ne le fait pas revenir
    assert JobManager().list_jobs(Workspace("box"))[0]["hidden"]      # et il reste masqué après un redémarrage
