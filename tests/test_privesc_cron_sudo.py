"""Pistes root courantes : cron, variables conservées par sudo, NFS."""

from chocoscan import postexploit


def _titles(raw):
    return [f["title"] for f in postexploit.analyze_linux_priv(raw)["findings"]]


def test_cron_wildcard_relative_script_and_path():
    raw = ("==CRON==\nPATH=/home/user:/usr/bin\n"
           "* * * * * root cd /var/www/uploads && tar -czf /backup/u.tgz *\n"
           "*/5 * * * * root cd /opt/app && python3 sync.py\n"
           "* * * * * root cleanup.sh\n==NET==\n")
    assert _titles(raw) == ["Cron root : joker * passé à tar", "Cron root : tar sans chemin complet",
                            "Cron root : /opt/app/sync.py",
                            "Cron root : cleanup.sh sans chemin complet"]


def test_default_debian_crontabs_raise_nothing():
    raw = ("==CRON==\nSHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n"
           "17 *\t* * *\troot    cd / && run-parts --report /etc/cron.hourly\n"
           "25 6\t* * *\troot\ttest -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )\n"
           "09,39 * * * * root [ -x /usr/lib/php/sessionclean ] && /usr/lib/php/sessionclean\n"
           "30 3 * * 0 root test -e /run/systemd/system || SERVICE_MODE=1 /usr/lib/e2scrub/e2scrub_all_cron\n"
           "0 */12 * * * root test -x /usr/bin/certbot && perl -e 'sleep int(rand(43200))' && certbot -q renew\n")
    assert _titles(raw) == []


def test_sudo_env_keep_setenv_and_nfs():
    raw = ("==SUDO==\nMatching Defaults entries for www:\n    env_reset, env_keep+=LD_PRELOAD\n"
           "    (root) SETENV: NOPASSWD: /opt/scripts/check.py\n"
           "==EXPORTS==\n/srv/share *(rw,sync,no_root_squash)\n/srv/ro *(ro)\n")
    titles = _titles(raw)
    assert "sudo conserve LD_PRELOAD" in titles and "sudo SETENV : check.py" in titles
    assert "Partage NFS sans root_squash : /srv/share" in titles
    assert not any("/srv/ro" in t for t in titles)


def test_probe_reads_the_exports_file():
    assert "/etc/exports" in postexploit.privesc_probe_command("linux")
