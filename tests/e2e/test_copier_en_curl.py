"""« Copier en curl » : la commande envoie la même requête que le Repeater, octet pour octet."""
import base64
import subprocess
import threading
from email import message_from_bytes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from .conftest import needs_nc

FIELDS = "titre=un essai \ncommentaire=<script>alert(1)</script>\npseudo=@bob\nchoix=a;type=b\nvide="


@pytest.fixture
def received():
    """Un serveur qui garde ce qu'il reçoit : (adresse, requêtes)."""
    requests = []

    class Keep(BaseHTTPRequestHandler):
        def do_POST(self):
            kind = self.headers.get("Content-Type", "")
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            if kind.startswith("multipart/"):
                parts = message_from_bytes(f"Content-Type: {kind}\r\n\r\n".encode() + body).get_payload()
                body = [(p["Content-Disposition"], p.get("Content-Type"), p.get_payload(decode=True)) for p in parts]
            requests.append((self.command, self.path, self.headers.get("Authorization"), kind.split(";")[0], body))
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_PUT = do_POST

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Keep)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}", requests
    srv.shutdown()


@needs_nc
@pytest.mark.parametrize("request_", [
    {"body": "@/etc/hostname"},                                 # curl lirait ce fichier au lieu d'envoyer le texte
    {"method": "PUT", "body": '{"a": "l\'eau",\n "b": 1}', "headers": "Content-Type: application/json"},
    {"body": "x=1", "basicAuthUser": "admin", "basicAuthPassword": "p'a:ss"},
    {"body": FIELDS, "file": "image.png", "fileField": "photo", "fileContentType": "image/png"},
    {"body": FIELDS, "file": "a;b,c.php", "fileField": "photo", "fileName": "a;b,c.php.jpg"},
], ids=["arobase", "json", "basic", "envoi de fichier", "nom de fichier piégé"])
def test_meme_requete(page, target, api, received, tmp_path, request_):
    base, requests = received
    content = bytes(range(256)) * 4
    q = {"method": "POST", "url": f"{base}/depot?x=1", "headers": "", "body": "", "follow": False, "insecure": True,
         "raw": False, "basicAuthUser": "", "basicAuthPassword": "", "fileField": "file", "fileName": "",
         "fileContentType": "", "file": None, **request_}
    sent = {k: q[k] for k in ("method", "url", "headers", "body", "follow", "insecure", "raw")}
    sent |= {"basic_auth_user": q["basicAuthUser"], "basic_auth_password": q["basicAuthPassword"]}
    if q["file"]:
        (tmp_path / q["file"]).write_bytes(content)
        sent |= {"file_b64": base64.b64encode(content).decode(), "file_name": q["fileName"] or q["file"],
                 "file_field": q["fileField"], "file_content_type": q["fileContentType"]}
    api("POST", f"/api/workspaces/{target}/repeater/send", sent)
    command = page.evaluate("(q) => repCurl({ ...q, file: q.file && { name: q.file } })", q)
    done = subprocess.run(["bash", "-c", command + " --noproxy 127.0.0.1"], cwd=tmp_path, capture_output=True, text=True, timeout=20)
    assert done.returncode == 0, f"{command}\n{done.stderr}"
    from_repeater, from_curl = requests
    assert from_curl == from_repeater
