"""Contournement d'upload : multipart, variantes, devinette du chemin déposé, quête."""

import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from chocoscan import quests, webupload
from chocoscan.parsers.bounty import parse_upload
from chocoscan.webtools import opener
from chocoscan.workspace import Finding, State, merge_results

H = {"X-Token": "t"}

# Un fichier "shell.php" ou "shell.php.jpg" exécute ; les autres variantes sont refusées ou inertes.
_BOUNDARY = re.compile(rb'name="file"; filename="([^"]+)"\r\nContent-Type: ([^\r]+)\r\n\r\n(.*?)\r\n--',
                       re.S)


class Upload(BaseHTTPRequestHandler):
    """Faux site : accepte tout, exécute seulement .php/.php.jpg, sous /uploads/<nom>."""

    def log_message(self, *args):
        pass

    def do_GET(self):
        name = self.path.rsplit("/", 1)[-1]
        content = self.server.files.get(name)
        if content is None:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.end_headers()
        # « Exécute » le PHP (le marqueur n'apparaît que si le serveur interprète le fichier) ;
        # sinon il est servi tel quel, sans le marqueur.
        if self.path.endswith((".php", ".php.jpg")):
            m = re.search(rb'echo "([^"]+)"', content)
            self.wfile.write(m.group(1))
        else:
            self.wfile.write(b"static file, not executed")

    def do_POST(self):
        length = int(self.headers["Content-Length"])
        body = self.rfile.read(length)
        m = _BOUNDARY.search(body)
        self.send_response(200)
        self.end_headers()
        if m is None:
            return
        filename, content_type, content = m.groups()
        self.server.files[filename.decode()] = content
        self.wfile.write(f'{{"path":"/uploads/{filename.decode()}"}}'.encode())


@pytest.fixture
def base():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Upload)
    srv.files = {}
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def _state():
    return State(name="x", target="127.0.0.1", scope=["127.0.0.1"])


def test_multipart_builds_a_valid_body_with_the_filename_and_content_type():
    body, ctype = webupload.multipart("file", "shell.php.jpg", "image/jpeg", b"<?php echo 1; ?>", {})
    assert ctype.startswith("multipart/form-data; boundary=")
    assert b'filename="shell.php.jpg"' in body and b"Content-Type: image/jpeg" in body
    assert b"<?php echo 1; ?>" in body


def test_only_the_executed_variants_are_reported(base):
    op = opener(state=_state())
    hits = webupload.probe(op, base + "/upload", "file", "", {}, 0.0)
    names = {h["filename"] for h in hits}
    assert "shell.php" in names and "shell.php.jpg" in names
    assert "shell.phtml" not in names                        # le faux serveur ne sert que .php/.php.jpg
    assert all(h["url"].endswith(h["filename"]) for h in hits)


def test_a_server_that_refuses_everything_finds_nothing():
    class Refuse:
        def open(self, req, timeout=15):
            raise OSError("refused")
    hits = webupload.probe(Refuse(), "http://127.0.0.1:1/upload", "file", "", {}, 0.0)
    assert hits == []


def _write_jsonl(tmp_path, *lines):
    base = tmp_path / "upload"
    base.with_suffix(".json").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return base


def test_parser_turns_a_hit_into_a_finding_in_scope_only(tmp_path):
    base = _write_jsonl(
        tmp_path,
        '{"filename": "shell.php.jpg", "url": "http://127.0.0.1/uploads/shell.php.jpg", '
        '"content_type": "image/jpeg", "magic": false, "upload_status": 200}',
        '{"filename": "shell.php", "url": "http://ailleurs.com/shell.php", "content_type": "image/jpeg"}',
    )
    res = parse_upload(base, "", State(name="x", target="127.0.0.1", scope=["127.0.0.1"]))
    assert len(res.findings) == 1 and res.findings[0].url == "http://127.0.0.1/uploads/shell.php.jpg"
    assert "extension" in res.findings[0].detail


def test_a_double_extension_bypass_is_named_in_the_finding_detail(tmp_path):
    base = _write_jsonl(tmp_path, '{"filename": "shell.php.jpg", "url": "http://127.0.0.1/uploads/x", "content_type": "image/jpeg"}')
    res = parse_upload(base, "", State(name="x", target="127.0.0.1", scope=["127.0.0.1"]))
    assert "extension" in res.findings[0].detail


def test_a_raw_php_extension_blames_only_the_content_type(tmp_path):
    base = _write_jsonl(tmp_path, '{"filename": "shell.php", "url": "http://127.0.0.1/uploads/x", "content_type": "image/jpeg"}')
    res = parse_upload(base, "", State(name="x", target="127.0.0.1", scope=["127.0.0.1"]))
    assert "extension" not in res.findings[0].detail and "Content-Type" in res.findings[0].detail


def test_an_executed_upload_becomes_a_high_severity_quest_with_the_c_hint():
    st = _state()
    merge_results(st, findings=[Finding(source="upload", severity="high",
                                        title="Upload exécuté : shell.php.jpg",
                                        url="http://127.0.0.1/uploads/shell.php.jpg",
                                        detail="Filtre contourné : extension")])
    q = next(q for q in quests.build(st)["quests"] if q["id"].startswith("enum:upload:"))
    assert q["severity"] == "high" and "?c=" in q["why"]
    assert q["request"]["url"] == "http://127.0.0.1/uploads/shell.php.jpg"


def test_registry_has_no_binary_dependency():
    from chocoscan.registry import load_registry
    tool = load_registry().get("upload-probe")
    assert tool.parser == "upload" and tool.needs == ""
