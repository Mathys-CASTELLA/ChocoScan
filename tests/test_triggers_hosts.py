"""Noms d'hôtes des documents, mots de passe des configs web, fichiers que root exécute."""

import os
import shlex
import shutil
import subprocess

import pytest

from chocoscan import docsecrets, postexploit, quests
from chocoscan.parsers import gpp
from chocoscan.workspace import State

# ── Noms d'hôtes lus dans les fichiers ───────────────────────────────────────


def test_hostnames_of_a_document_are_listed():
    text = ("Webmail: http://mail.box.htb/ (ou support@box.htb). Voir settings.local et config.local.php.\n"
            "Intranet : intranet.corp.example")
    assert docsecrets.hostnames(text) == {"mail.box.htb", "box.htb"}
    assert "intranet.corp.example" in docsecrets.hostnames(text, "corp.example")


def test_hostnames_reach_the_hosts_file_list(tmp_path, capsys):
    (tmp_path / "note.txt").write_text("Portail RH : hr.box.htb")
    hosts: set[str] = set()
    docsecrets.report(docsecrets.scan_path(tmp_path, hosts=hosts), hosts)
    found = gpp.parse(tmp_path, capsys.readouterr().out, State(name="t", target="10.0.0.1")).hostnames
    assert [(h.name, h.ip) for h in found] == [("hr.box.htb", "10.0.0.1")]


# ── Sonde : configs web, fichiers exécutés par root ───────────────────────────


def test_harvest_shows_password_lines_of_web_configs():
    [cmd] = [c["cmd"] for c in postexploit.harvest_commands("linux") if c["label"].startswith("Mots de passe dans")]
    assert "grep -rHiE" in cmd and "/var/www" in cmd
    pasted = "/var/www/a/config.inc.php:$db_username = 'app';\n/var/www/a/config.inc.php:$db_password = 'Pw!2026x';"
    assert [(c["user"], c["secret"]) for c in postexploit.findings_to_creds(postexploit.scan_secrets(pasted))] \
        == [("app", "Pw!2026x")]


@pytest.mark.skipif(os.name == "nt" or not shutil.which("sh"), reason="la commande s'exécute avec sh")
def test_the_config_grep_shows_the_usual_password_lines(tmp_path):
    (tmp_path / "c.php").write_text("define('DB_USER', 'app');\n'password' => 'Pw2',\n// rien\n")
    (tmp_path / ".env").write_text("DB_PASSWORD=Pw5\n")
    [cmd] = [c["cmd"] for c in postexploit.harvest_commands("linux") if c["label"].startswith("Mots de passe dans")]
    cmd = cmd.replace("/var/www /opt /srv /app", shlex.quote(str(tmp_path)))
    out = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True, timeout=30).stdout
    assert all(x in out for x in ("DB_USER", "Pw2", "Pw5")) and "rien" not in out


def test_root_process_quest_asks_for_its_version_or_reads_its_script():
    def command(path):
        [f] = [f for f in postexploit.analyze_linux_priv(f"==ROOTPROC==\nroot {path} -x\n")["findings"]
               if f["kind"] == "root-process"]
        return quests._finding_command(f)

    assert command("/usr/local/bin/tool") == "ls -l /usr/local/bin/tool; timeout 3 /usr/local/bin/tool --version 2>&1 | head -n 5"
    assert command("/opt/app/run.sh") == "ls -l /opt/app/run.sh; cat /opt/app/run.sh"
    # un interpréteur versionné n'est pas un script : pas de « cat » sur un binaire
    assert command("/usr/local/bin/python3.11").endswith("/usr/local/bin/python3.11 --version 2>&1 | head -n 5")


def test_a_writable_file_run_by_root_is_high_and_listed_once():
    raw = "==WRITABLE==\n/opt/app/hook.sh\n==TRIGGERS==\n/opt/app/hook.sh\n==NET==\n"
    [f] = postexploit.analyze_linux_priv(raw)["findings"]
    assert (f["kind"], f["severity"]) == ("writable-trigger", "high") and "/opt/app/hook.sh" in f["title"]
    assert quests._finding_command(f).startswith("ls -l /opt/app/hook.sh; grep -rn -- /opt/app/hook.sh /etc/cron")


def test_incron_rule_on_a_known_trigger_folder_is_high():
    raw = ("==INCRON==\n/etc/incron.d/a:/var/spool/x IN_CREATE /usr/bin/do $#\n"
           "==TRIGGERS==\n/var/spool/x\n")
    # le dossier surveillé n'est pas listé une seconde fois comme « modifiable »
    assert [(f["kind"], f["severity"]) for f in postexploit.analyze_linux_priv(raw)["findings"]] \
        == [("incron", "high")]


@pytest.mark.skipif(os.name == "nt" or not shutil.which("sh"), reason="la sonde s'exécute avec sh")
def test_the_probe_lists_only_what_root_runs(tmp_path):
    etc, lib, app = tmp_path / "etc", tmp_path / "lib", tmp_path / "app"
    for d in (etc / "cron.d", etc / "incron.d", etc / "systemd/system", etc / "init.d", lib / "systemd/system",
              app / "watched"):
        d.mkdir(parents=True)
    for name in ("cron.sh", "user-cron.sh", "unit.sh", "user-unit.sh", "init.sh", "incron.sh"):
        (app / name).write_text("")
    (etc / "crontab").write_text(f"* * * * * root {app}/cron.sh >> /dev/null\n* * * * * bob {app}/user-cron.sh\n")
    (etc / "systemd/system/a.service").write_text(f"[Service]\nExecStart={app}/unit.sh --x\n")
    (etc / "systemd/system/b.service").write_text(f"[Service]\nUser=bob\nExecStart={app}/user-unit.sh\n")
    (etc / "init.d/x").write_text(f". {app}/init.sh\n")
    (etc / "incron.d/y").write_text(f"{app}/watched IN_CREATE /bin/true\n"
                                    f"{app}/watched IN_CLOSE_WRITE {app}/incron.sh $#\n")
    script = postexploit._trigger_probe(str(etc), str(lib), skip="^$")
    out = subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=30).stdout.split()
    assert sorted(out) == sorted(str(app / n) for n in ("cron.sh", "unit.sh", "init.sh", "incron.sh", "watched"))


def test_the_probe_marks_the_trigger_section():
    assert "TRIGGERS" in postexploit.privesc_probe_command("linux")
