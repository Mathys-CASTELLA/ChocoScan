"""Hashes sans préfixe d'une table, débogueur d'un processus root, versions d'applis et d'outils privilégiés."""

import os
import shlex
import shutil
import subprocess

import pytest

from chocoscan import postexploit, quests, webapps

# ── Dump d'une table d'utilisateurs : MD5 / SHA sans préfixe ──────────────────


def test_unsalted_hashes_of_a_dumped_user_table_are_kept():
    text = ("1|admin|5f4dcc3b5aa765d61d8327deb882cf99|admin\n"
            "INSERT INTO \"users\" VALUES(2,'bob','bob@box.htb','7c4a8d09ca3762af61e59520943dc26494f8941b');\n"
            "| 3 | carol | 8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92 |\n"
            "4\tdave\t25d55ad283aa400af464c76d713c07ad\n")          # mysql -N : colonnes séparées par des tabulations
    creds = postexploit.findings_to_creds(postexploit.scan_secrets(text))
    assert [(c["user"], c["kind"]) for c in creds] == [(u, "hash") for u in ("admin", "bob", "carol", "dave")]


def test_every_row_of_a_mysqldump_insert_is_read():
    text = ("INSERT INTO `users` VALUES (1,'admin','5f4dcc3b5aa765d61d8327deb882cf99'),"
            "(2,'bob','d8578edf8458ce06fbc5bb76a58c5ca4');\n")
    creds = postexploit.findings_to_creds(postexploit.scan_secrets(text))
    assert [(c["user"], c["secret"][:4]) for c in creds] == [("admin", "5f4d"), ("bob", "d857")]


def test_other_hex_strings_are_not_taken_for_passwords():
    text = ("d41d8cd98f00b204e9800998ecf8427e  backup.tar\n"
            "commit 7c4a8d09ca3762af61e59520943dc26494f8941b\n"
            "cat x | grep 5f4dcc3b5aa765d61d8327deb882cf99\n"
            "1|5f4dcc3b5aa765d61d8327deb882cf99\n"
            "INSERT INTO \"cache\" VALUES('5f4dcc3b5aa765d61d8327deb882cf99');\n")
    assert postexploit.scan_secrets(text) == []


# ── Processus de root ─────────────────────────────────────────────────────────


@pytest.mark.skipif(os.name == "nt" or not shutil.which("sh"), reason="la sonde s'exécute avec sh")
def test_kernel_threads_do_not_fill_the_root_process_list(tmp_path):
    lines = "".join(f"root [kworker/{i}]\n" for i in range(100))
    (tmp_path / "ps").write_text(lines + "root /usr/bin/node /opt/app/x.js\nbob sleep 1\n")
    script = postexploit._root_processes(f"cat {shlex.quote(str(tmp_path / 'ps'))}")
    out = subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=30).stdout
    assert out.splitlines() == ["root /usr/bin/node /opt/app/x.js"]


def test_a_root_process_with_a_debugger_is_high():
    raw = ("==ROOTPROC==\nroot /usr/bin/node --inspect=127.0.0.1:9230 /opt/app/worker.js\n"
           "root java -agentlib:jdwp=transport=dt_socket,server=y,address=*:5005 -jar /opt/a.jar\n"
           "root /usr/bin/python3 /usr/bin/tool --inspect\n==NET==\n")
    found = [f for f in postexploit.analyze_linux_priv(raw)["findings"] if f["kind"] == "root-debug"]
    assert [(f["title"], f["severity"]) for f in found] == [
        ("Débogueur ouvert par un processus root : node, port 9230", "high"),
        ("Débogueur ouvert par un processus root : java, port 5005", "high")]
    assert quests._finding_command(found[0]) == (
        "ss -ltnp 2>/dev/null | grep -w 9230; curl -s http://127.0.0.1:9230/json/list")
    assert quests._finding_command(found[1]) == "ss -ltnp 2>/dev/null | grep -w 5005"


# ── Programme système autorisé par sudo ───────────────────────────────────────


def test_sudo_system_program_quest_asks_for_its_version_and_help():
    [f] = postexploit.analyze_linux_priv("    (ALL) NOPASSWD: /usr/sbin/needrestart\n")["findings"]
    assert quests._finding_command(f) == (
        "ls -l /usr/sbin/needrestart; /usr/sbin/needrestart --version 2>&1 | head -n 5; "
        "/usr/sbin/needrestart --help 2>&1 | head -n 40")


@pytest.mark.parametrize("text, name, version, cpe", [
    ("Sudo version 1.9.5p2", "sudo", "1.9.5p2", "cpe:/a:sudo_project:sudo"),
    ("needrestart 3.5 - Restart daemons after library updates.", "needrestart", "3.5",
     "cpe:/a:needrestart_project:needrestart"),
    ("pkexec version 0.105", "polkit (pkexec)", "0.105", "cpe:/a:polkit_project:polkit"),
    ("Screen version 4.05.00 (GNU) 10-Dec-16", "GNU Screen", "4.05.00", "cpe:/a:gnu:screen"),
    ("snapd    2.58+22.04", "snapd", "2.58", "cpe:/a:canonical:snapd"),
    ("Camaleon CMS Version 2.9.0", "Camaleon CMS", "2.9.0", "cpe:/a:tuzitio:camaleon_cms"),
    ("Next.js 15.0.3", "Next.js", "15.0.3", "cpe:/a:vercel:next.js"),
])
def test_pasted_version_becomes_a_cve_target(text, name, version, cpe):
    assert postexploit.scan_host_software(text) == [{"name": name, "version": version, "cpe": cpe}]


# ── Version de Next.js lue dans ses scripts ───────────────────────────────────

HOME = (b'<link rel="preload" href="/_next/static/chunks/webpack-1.js"/>'
        b'<script src="/_next/static/chunks/main-app-2.js" async=""></script>')


def _site(chunk: bytes):
    pages = {"http://box.htb/": (200, {"X-Powered-By": "Next.js"}, HOME),
             "http://box.htb/_next/static/chunks/main-app-2.js": (200, {}, chunk)}
    asked: list[str] = []

    def fetch(url):
        asked.append(url)
        return pages.get(url, (404, {}, b""))
    return fetch, asked


@pytest.mark.parametrize("chunk", [
    b'(self.x=self.x||[]).push([1]);window.next={version:"15.0.3",appDir:!0};',
    b'let u="15.0.3",d=1;window.next={version:u,get router(){return d}};',
])
def test_webver_reads_the_next_js_version_in_its_scripts(chunk):
    fetch, _ = _site(chunk)
    assert [(a["name"], a["version"]) for a in webapps.probe(fetch, "http://box.htb")] == [("Next.js", "15.0.3")]


def test_webver_does_not_fetch_scripts_of_other_sites():
    asked: list[str] = []

    def fetch(url):
        asked.append(url)
        return 200, {}, b'<script src="/static/app.js"></script>' if url == "http://box.htb/" else b""
    webapps.probe(fetch, "http://box.htb")
    assert not any(u.endswith(".js") for u in asked)
