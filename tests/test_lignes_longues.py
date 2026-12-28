"""Une sortie ou une page piégée (longue ligne, base64, points) ne doit jamais figer ChocoScan."""
import time

import pytest

from chocoscan import docsecrets, gpp, osinttools, pivot, postexploit, webapps, webupload
from chocoscan.parsers import get_parser
from chocoscan.workspace import State

N = 200_000
PIEGES = {
    "points": "." * N, "chiffres": "1." * (N // 2), "a.": "a." * (N // 2), "a-": "a-" * (N // 2), "a@": "a@" * (N // 2),
    "mot": "a" * N, "base64": "<img src=data:image/png;base64," + "A" * N + ">", "shell": "shell." * (N // 6),
    "vides": "\n" * (N // 4), "crlf": "\r\n" * (N // 4), "tabs": "\t" * N, "crochets": "SMB 10.0.0.1 445 DC " + "[+] " * (N // 4),
    "balises": "<" * N, "meta": "<meta " * (N // 6), "script": "<script>" * (N // 8),
}


def chrono(fn, text):
    t = time.perf_counter()
    fn(text)
    return time.perf_counter() - t


@pytest.mark.parametrize("piege", sorted(PIEGES))
def test_analyses_des_sorties_et_des_pages(piege, tmp_path):
    text = PIEGES[piege]
    st = State("box", "10.10.11.5")
    checks = [postexploit.scan_secrets, postexploit.analyze_linux_priv, postexploit.analyze_windows_priv,
              postexploit.detect_flags, pivot.parse_network, docsecrets.scan_text, osinttools.scrape_names,
              lambda s: webupload.guesses("http://h/up.php", "", s, "shell.php"), lambda s: webapps.probe(lambda u: (200, {}, s.encode()), "http://h/")]
    checks += [lambda s, p=p: get_parser(p)(tmp_path / "x", "$ tool\n" + s + "\n", st)
               for p in ("responder", "holehe", "logins", "mongo")]
    for fn in checks:
        assert chrono(fn, text) < 3, "analyse trop lente (retour en arrière dans une expression)"


def test_ce_qui_etait_trouve_l_est_toujours():
    found = {(f["name"], f["value"]) for f in postexploit.scan_secrets(
        "config.db_password=Sup3r!\nexport API_KEY='abc def'\n- redis-pwd: hunter2\nx.http://bob:pw@db.local/")}
    assert {("config.db_password", "Sup3r!"), ("API_KEY", "abc def"), ("redis-pwd", "hunter2")} <= found
    assert any(v == "x.http://bob:pw@db.local" for _, v in found)
    assert webupload.told_names('{"path":"\\/data\\/shell.php5"} http://h:8000/f/1_shell.phtml') == [
        "/data/shell.php5", "http://h:8000/f/1_shell.phtml"]
    assert osinttools.scrape_names("<p>Fergus Smith</p><script>var x = 'Jean Faux';") == ["Fergus Smith"]
    assert dict(gpp._ATTR.findall('<Properties userName="svc" cpassword="AbC"/>')) == {"userName": "svc", "cpassword": "AbC"}


def test_nom_de_fichier_trop_long_refuse_proprement(tmp_path, monkeypatch):
    monkeypatch.setenv("CHOCOSCAN_HOME", str(tmp_path))
    from chocoscan import filehub
    from chocoscan.workspace import Workspace
    ws = Workspace("box")
    (ws.dir / "files").mkdir(parents=True)
    assert filehub.path_in_hub(ws, "a" * 5000) is None
