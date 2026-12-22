import json
from pathlib import Path

from chocoscan.parsers.ffuf import parse_json
from chocoscan.parsers.nmap import parse_xml
from chocoscan.parsers.searchsploit import parse_text

FIX = Path(__file__).parent / "fixtures"


def test_nmap_sample():
    res = parse_xml((FIX / "nmap_sample.xml").read_text())
    ports = {s.port for s in res.services}
    assert {21, 22, 80, 443, 3306, 445} <= ports
    assert "http://192.168.1.1" in res.urls
    assert "https://192.168.1.1" in res.urls


def test_nmap_uses_domain_and_detects_redirect():
    xml = """<nmaprun><host><address addr="10.10.11.5" addrtype="ipv4"/><ports>
      <port protocol="tcp" portid="8080"><state state="open"/>
        <service name="http" product="nginx" version="1.18.0"/>
        <script id="http-title" output="Did not follow redirect to http://box.htb/"/></port>
      <port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl"/></port>
      <port protocol="tcp" portid="25"><state state="closed"/></port>
    </ports></host></nmaprun>"""
    res = parse_xml(xml, domain="box.htb")
    assert len(res.services) == 2
    assert res.urls == ["http://box.htb:8080", "https://box.htb"]
    assert [(h.name, h.ip, h.kind) for h in res.hostnames] == [("box.htb", "10.10.11.5", "domain")]
    assert res.hostnames[0].source == "redirection HTTP port 8080"


def test_ffuf_dirs_and_vhosts():
    dirs = parse_json({"commandline": "ffuf -u http://x/FUZZ -w w",
                       "results": [{"url": "http://x/admin", "status": 301, "length": 10, "words": 1,
                                    "redirectlocation": "/admin/"}]})
    assert dirs.findings[0].title == "301 http://x/admin"
    vh = parse_json({"commandline": "ffuf -u http://x -H Host: FUZZ.box.htb -w w",
                     "results": [{"url": "http://x", "host": "dev.box.htb", "status": 200, "length": 5}]})
    assert vh.findings[0].title.startswith("vhost dev.box.htb")


def test_searchsploit_json():
    out = json.dumps({"SEARCH": "vsftpd 2.3.4", "RESULTS_EXPLOIT": [
        {"Title": "vsftpd 2.3.4 - Backdoor Command Execution", "EDB-ID": "49757",
         "Type": "remote", "Platform": "unix", "Path": "/usr/share/exploitdb/exploits/unix/remote/49757.rb"}]})
    res = parse_text("$ searchsploit -j vsftpd 2.3.4\n" + out)
    assert res.findings[0].title.startswith("vsftpd 2.3.4")
    assert "searchsploit -m 49757" in res.findings[0].detail
    assert res.findings[0].edb_id == "49757"
    assert res.findings[0].poc_path.endswith("49757.rb")
    assert parse_text("garbage").findings == []


def test_ffuf_keeps_status_and_size_for_sorting():
    res = parse_json({"commandline": "ffuf -u http://x/FUZZ",
                      "results": [{"url": "http://x/a", "status": 403, "length": 12, "words": 1}]})
    assert (res.findings[0].status, res.findings[0].size) == (403, 12)


def test_builtin_highlights_match_real_lines():
    import re
    from chocoscan.registry import load_registry
    reg = load_registry()
    samples = {
        "nmap-quick": "22/tcp   open  ssh     OpenSSH 8.9p1",
        "ffuf-dirs": "admin                   [Status: 301, Size: 0, Words: 1, Lines: 1, Duration: 20ms]",
        "gobuster-dir": "/admin                (Status: 301) [Size: 0]",
        "hydra-ssh": "[22][ssh] host: 10.10.11.5   login: bob   password: hunter2",
        "nxc-smb": "SMB  10.10.11.5  445  DC  ADMIN$  READ,WRITE",
    }
    for tool_id, line in samples.items():
        assert any(re.search(p, line, re.I) for p in reg.get(tool_id).highlight), tool_id
    assert not any(re.search(p, "999 closed tcp ports (reset)", re.I) for p in reg.get("nmap-quick").highlight)
