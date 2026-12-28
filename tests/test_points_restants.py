"""Version de Roundcube, CVE sans exploit dans Accès, processus root, programme sudo inconnu."""

from chocoscan import access, postexploit, quests, webapps
from chocoscan.workspace import Finding, State


def test_roundcube_version_read_from_login_page():
    page = b'<title>Webmail</title><script>rcmail.set_env({"task":"login","rcversion":10610});</script>'

    def fetch(url):
        return (200, {}, page) if url.endswith("/") else (404, {}, b"")

    apps = webapps.from_webver(webapps.probe(fetch, "http://mail.example.htb/"))
    assert [(a.name, a.version, a.cpe) for a in apps] == [("Roundcube", "1.6.10", "cpe:/a:roundcube:webmail")]


def test_cve_without_exploit_is_listed_apart():
    st = State(name="t", target="10.0.0.1")
    st.findings = [Finding(source="cve", title="CVE-2099-0001", cve="CVE-2099-0001", host="10.0.0.1", port=22)]
    assert access.plan(st) == []
    assert [r["cve"] for r in access.unlisted(st)] == ["CVE-2099-0001"]


def test_root_process_outside_system_dirs_is_a_lead():
    raw = "==ROOTPROC==\nroot /usr/sbin/sshd -D\nroot /usr/bin/python3 /opt/app/worker.py\n==NET==\n"
    titles = [f["title"] for f in postexploit.analyze_linux_priv(raw)["findings"]]
    assert titles == ["Processus root : /opt/app/worker.py"]


def test_unknown_sudo_binary_asks_its_version():
    f = postexploit.analyze_linux_priv("==SUDO==\n    (root) NOPASSWD: /opt/tools/mytool\n")["findings"][0]
    cmd = quests._finding_command(f)
    assert "/opt/tools/mytool --version" in cmd and "grep -q text && cat" in cmd


def test_sudo_l_coupe_ses_lignes_a_80_colonnes():
    raw = """Matching Defaults entries for lea on box:
    env_reset, mail_badpass, env_keep+="COLORS DISPLAY HOSTNAME HISTSIZE
    LD_PRELOAD PS1"

User lea may run the following commands on box:
    (root) NOPASSWD: /usr/bin/systemctl status trail.service, /usr/bin/journalctl,
        /usr/bin/find /srv/sauvegardes -name *.tar, /usr/local/bin/sauvegarde.sh
        --tout
    (www-data) NOPASSWD:
        /opt/un/chemin/tellement/long/qu-il/passe/tout/entier/a/la/ligne/lancer.sh
    (ALL : ALL) /usr/bin/vim
"""
    found = {f["title"]: f["evidence"] for f in postexploit.analyze_linux_priv(raw)["findings"]}
    assert {"sudo NOPASSWD: find (root)", "sudo NOPASSWD: sauvegarde.sh (root)", "sudo NOPASSWD: lancer.sh (www-data)",
            "sudo vim (ALL : ALL)"} <= set(found)
    assert found["sudo NOPASSWD: sauvegarde.sh (root)"] == "/usr/local/bin/sauvegarde.sh --tout"
    assert any("LD_PRELOAD" in t for t in found)
