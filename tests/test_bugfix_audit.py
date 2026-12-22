"""Bugs trouvés lors de l'audit de décembre 2026 (un test par bug corrigé)."""

import asyncio
import json
import os
import sys
import time
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

from chocoscan.jobs import JobManager
from chocoscan.parsers import bounty, ffuf, nmap
from chocoscan.registry import Tool
from chocoscan.server import create_app
from chocoscan.workspace import Workspace

H = {"X-Token": "t"}
FIXTURE = Path(__file__).parent / "fixtures" / "nmap_sample.xml"


def _run_job(argv, tool=None):
    async def go():
        ws = Workspace("box")
        ws.create("10.10.10.10")
        jm = JobManager()
        q = jm.subscribe()
        t = tool or Tool(id="x", name="x", phase="post", cmd="python3")
        job = await asyncio.wait_for(jm.start(ws, t, argv, jm.new_out_base(ws, t)), 10)
        job = await asyncio.wait_for(jm.wait(job.id), 20)
        events = []
        while not q.empty():
            events.append(q.get_nowait())
        return ws, jm, job, events
    return asyncio.run(go())


def test_live_output_keeps_accents_split_between_chunks():
    # 1 octet + 5000 « é » (2 octets) : la coupure à 4096 octets tombe au milieu d'un caractère
    _, _, job, events = _run_job([sys.executable, "-c", "import sys; sys.stdout.write('x' + 'é' * 5000)"])
    live = "".join(e["data"] for e in events if e["type"] == "output")
    assert "�" not in live
    assert live == "x" + "é" * 5000


def test_live_output_position_matches_the_log():
    # L'interface complète un log lu en cours de route : chaque morceau dit où il finit dans le fichier
    ws, jm, job, events = _run_job([sys.executable, "-c", "print('é' * 3000)"])
    log = jm.read_log_bytes(ws, job.id)
    chunks = [e for e in events if e["type"] == "output"]
    assert chunks[-1]["pos"] == len(log)
    head = log[:chunks[0]["pos"] - len(chunks[0]["data"].encode())].decode(errors="ignore")
    assert head.startswith("$ ")


def test_job_done_event_set_even_if_pump_crashes(monkeypatch):
    # Un plantage pendant la fin du job (ici : métadonnées impossibles à écrire)
    # ne doit pas bloquer à vie les playbooks qui attendent ce job.
    calls = {"n": 0}
    orig = JobManager._save_meta

    def flaky(ws, job):
        calls["n"] += 1
        if calls["n"] > 1:
            raise OSError("disque plein")
        orig(ws, job)
    monkeypatch.setattr(JobManager, "_save_meta", staticmethod(flaky))
    _, jm, job, _ = _run_job([sys.executable, "-c", "print('ok')"])
    assert job.id not in jm._done and job.id not in jm._procs


def test_corrupt_job_meta_does_not_break_job_list():
    ws, jm, job, _ = _run_job([sys.executable, "-c", "print('ok')"])
    (ws.jobs_dir / "20200101-000000-broken-ab12.job.json").write_text('{"id": "20200101-0')
    ids = [j["id"] for j in JobManager().list_jobs(ws)]
    assert ids == [job.id]


def test_list_jobs_cache_reused_until_file_changes():
    """Un job fini, lu sur le disque, n'est reparsé que si son .job.json a vraiment changé."""
    ws = Workspace("cachebox")
    ws.create("10.10.10.9")
    meta_path = ws.jobs_dir / "fixedid.job.json"
    ws.jobs_dir.mkdir(parents=True, exist_ok=True)
    meta_path.write_text(json.dumps({"id": "fixedid", "workspace": "cachebox", "tool": "nmap-full",
                                     "tool_name": "Nmap", "argv": ["nmap"], "status": "done", "started": 1.0}))
    jm = JobManager()
    a = jm.list_jobs(ws)
    assert a[0]["tool_name"] == "Nmap"
    assert len(jm._disk_cache) == 1
    # Même mtime : on ne retouche pas le fichier -> la copie en cache est réutilisée telle quelle.
    b = jm.list_jobs(ws)
    assert b == a and b[0] is not a[0]        # même contenu, mais jamais le même objet (copie à chaque appel)
    # Le fichier change vraiment (contenu ET mtime) : la nouvelle valeur doit ressortir.
    meta_path.write_text(json.dumps({"id": "fixedid", "workspace": "cachebox", "tool": "nmap-full",
                                     "tool_name": "Nmap (relancé)", "argv": ["nmap"], "status": "done", "started": 1.0}))
    os.utime(meta_path, (time.time() + 5, time.time() + 5))
    c = jm.list_jobs(ws)
    assert c[0]["tool_name"] == "Nmap (relancé)"


def test_nmap_cancelled_scan_keeps_finished_hosts(tmp_path):
    full = FIXTURE.read_text()
    cut = full.index("</host>") + len("</host>")
    base = tmp_path / "scan"
    Path(f"{base}.xml").write_text(full[:cut] + "\n<host starttime=\"1\"><status state=\"up\"/>")
    state = SimpleNamespace(domain="")
    res = nmap.parse(base, "", state)
    assert res.services                                   # les hôtes complets sont gardés
    Path(f"{base}.xml").write_text("")                    # arrêté avant d'avoir écrit quoi que ce soit
    assert nmap.parse(base, "", state).services == []
    Path(f"{base}.xml").write_text('<?xml version="1.0"?>\n<nmaprun scanner="nmap" args="nmap -p-">\n<scaninfo/>')
    assert nmap.parse(base, "", state).services == []


def test_ffuf_and_arjun_truncated_or_odd_json(tmp_path):
    base = tmp_path / "job"
    state = SimpleNamespace(domain="", target="10.10.10.10", scope=["10.10.10.10"], exclude=[], services=[], hostnames=[])
    for text in ('{"results": [', "[]", "null", '{"http://10.10.10.10/": ["a"]}'):
        Path(f"{base}.json").write_text(text)
        assert ffuf.parse(base, "", state).findings == []
        assert bounty.parse_arjun(base, "", state).findings == []


def test_cancel_job_of_another_workspace_is_refused():
    app = create_app("t")
    with TestClient(app) as c:
        for n in ("a", "b"):
            c.post("/api/workspaces", headers=H, json={"name": n, "target": "10.10.10.10"})
        r = c.post("/api/workspaces/a/jobs", headers=H,
                   json={"tool": "serve-peas", "values": {"http_port": "--help", "peas_dir": "/tmp"}})
        job_id = r.json()["id"]
        assert c.delete(f"/api/workspaces/b/jobs/{job_id}", headers=H).status_code == 404
        assert c.delete(f"/api/workspaces/zz/jobs/{job_id}", headers=H).status_code == 404
        assert c.delete(f"/api/workspaces/a/jobs/{job_id}", headers=H).status_code == 200


def test_websocket_ignores_malformed_messages():
    with TestClient(create_app("t")) as c:
        with c.websocket_connect("/ws?t=t") as ws:
            ws.send_text("pas du json")
            ws.send_text(json.dumps([1, 2]))
            ws.send_text(json.dumps({"type": "stdin", "job": "inconnu", "data": "id\n"}))
            ws.send_text(json.dumps({"type": "stdin"}))
            # la connexion est toujours vivante : un nouvel événement arrive bien
            c.app.state.jobs.publish({"type": "ping"})
            assert ws.receive_json() == {"type": "ping"}


def test_job_summary_counts_only_its_own_cves(monkeypatch):
    """Le résumé d'un job ne recopie pas le total des CVE de la cible (« 8 CVE » partout)."""
    from chocoscan import cves
    from chocoscan.workspace import Finding

    def refresh(st):          # la cible a déjà une CVE ; ce job n'en apporte aucune
        if not any(f.source == "cve" for f in st.findings):
            st.findings.append(Finding(source="cve", title="CVE-2021-41773", cve="CVE-2021-41773", host="h", port=80))
        return 1
    monkeypatch.setattr(cves, "refresh", refresh)
    tool = Tool(id="ss", name="Searchsploit", phase="exploits", cmd="python3", parser="searchsploit")
    script = "import json; print(json.dumps({'SEARCH': 'x', 'RESULTS_EXPLOIT': [{'Title': 't', 'EDB-ID': '1'}]}))"
    _, _, first, _ = _run_job([sys.executable, "-c", script], tool)
    assert first.parsed.endswith(", 1 CVE")                       # premier job : la CVE est nouvelle
    ws = Workspace("box")
    jm = JobManager()

    async def again():
        job = await jm.start(ws, tool, [sys.executable, "-c", script], jm.new_out_base(ws, tool))
        return await asyncio.wait_for(jm.wait(job.id), 20)
    second = asyncio.run(again())
    assert second.parsed.startswith("0 service(s)") and "CVE" not in second.parsed   # rien de nouveau
