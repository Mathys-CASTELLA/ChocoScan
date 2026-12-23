"""SNMP et NFS : ce qui est tiré des sorties, et les quêtes qui en découlent."""

from chocoscan import quests
from chocoscan.parsers import get_parser
from chocoscan.registry import load_registry
from chocoscan.workspace import State, merge_results

# Sans les MIB : OID numériques ; avec : noms symboliques
NUMERIC = """\
iso.3.6.1.2.1.1.1.0 = STRING: "Linux pandora 5.4.0"
iso.3.6.1.2.1.1.5.0 = STRING: "pandora"
iso.3.6.1.2.1.4.20.1.1.10.10.11.5 = IpAddress: 10.10.11.5
iso.3.6.1.2.1.4.20.1.1.172.16.0.1 = IpAddress: 172.16.0.1
iso.3.6.1.2.1.6.13.1.1.0.0.0.0.22.0.0.0.0.0 = INTEGER: 2
iso.3.6.1.2.1.6.13.1.1.127.0.0.1.3306.0.0.0.0.0 = INTEGER: 2
iso.3.6.1.2.1.25.4.2.1.4.800 = STRING: "/bin/sh"
iso.3.6.1.2.1.25.4.2.1.5.800 = STRING: "-c sleep 30; /usr/bin/host_check -u daniel -p HotelBabylon23"
iso.3.6.1.2.1.25.4.2.1.4.801 = STRING: "/usr/sbin/sshd"
iso.3.6.1.2.1.25.4.2.1.5.801 = STRING: "-D -p 22"
iso.3.6.1.4.1.77.1.2.25.1.1.5.65.108.105.99.101 = STRING: "Alice"
"""

SYMBOLIC = """\
SNMPv2-MIB::sysDescr.0 = STRING: Linux box
HOST-RESOURCES-MIB::hrSWRunName.12 = STRING: "backup"
HOST-RESOURCES-MIB::hrSWRunParameters.12 = STRING: "--url ftp://bob:s3cr3t@127.0.0.1/ --password $PASS"
TCP-MIB::tcpConnState.0.0.0.0.80.0.0.0.0.0 = INTEGER: listen(2)
"""

SHOWMOUNT = """\
Export list for 10.10.11.5:
/var/nfs/general *
/srv/my backups   10.0.0.0/24,192.168.1.0/24
"""


def _state():
    return State(name="box", target="10.10.11.5", scope=["10.10.11.5"])


def test_snmp_picks_out_the_password_and_not_the_port_number():
    res = get_parser("snmp")(None, NUMERIC, _state())
    assert [(c.user, c.secret) for c in res.creds] == [("daniel", "HotelBabylon23")]
    assert [u.name for u in res.users] == ["Alice"]
    titles = [f.title for f in res.findings]
    assert "Mot de passe possible dans un processus : sh" in titles
    assert not any("sshd" in t for t in titles)
    assert "Ports TCP en écoute : 22, 3306" in titles
    assert "Autres adresses de la machine : 172.16.0.1" in titles
    assert next(f for f in res.findings if "Ports" in f.title).detail.endswith(": 3306")


def test_snmp_with_symbolic_names():
    res = get_parser("snmp")(None, SYMBOLIC, _state())
    assert [(c.user, c.secret) for c in res.creds] == [("bob", "s3cr3t")]
    assert "Ports TCP en écoute : 80" in [f.title for f in res.findings]
    assert not get_parser("snmp")(None, "Timeout: No Response from 10.10.11.5\n", _state()).findings


def test_nfs_exports_become_mount_quests():
    st = _state()
    res = get_parser("showmount")(None, SHOWMOUNT, st)
    assert [(f.target, f.severity) for f in res.findings] == [("/var/nfs/general", "high"),
                                                              ("/srv/my backups", "medium")]
    merge_results(st, findings=res.findings)
    nfs = [q for q in quests.build(st)["quests"] if "NFS" in q["title"]]
    assert nfs[0]["local"] and nfs[0]["command"].endswith("10.10.11.5:/var/nfs/general /mnt/nfs")
    assert nfs[1]["command"].endswith("'10.10.11.5:/srv/my backups' /mnt/nfs")


def test_the_tools_use_these_parsers():
    reg = load_registry()
    assert reg.get("snmpwalk").parser == reg.get("snmpwalk-ext").parser == "snmp"
    assert reg.get("showmount").parser == "showmount"


MONGO_LIST = """\
test> db.adminCommand({listDatabases:1})
{
  databases: [
    { name: 'admin', sizeOnDisk: 40960, empty: false },
    { name: 'langflow', sizeOnDisk: 3309568, empty: false },
    { name: 'config', sizeOnDisk: 61440, empty: false }
  ],
  totalSize: 3411968,
  ok: 1
}
"""

MONGO_DENIED = """\
MongoServerError: command listDatabases requires authentication
"""

RSYNC_LIST = """\
backup          Nightly backups
www             Site web
"""


def test_mongo_lists_databases_without_credentials():
    res = get_parser("mongo")(None, MONGO_LIST, _state())
    assert res.findings[0].title == "MongoDB sans identifiant : 3 base(s)"
    assert "langflow" in res.findings[0].detail
    assert not get_parser("mongo")(None, MONGO_DENIED, _state()).findings


def test_rsync_modules_become_a_grab_quest():
    st = _state()
    res = get_parser("rsync")(None, RSYNC_LIST, st)
    assert [(f.target, f.detail) for f in res.findings] == [("backup", "Nightly backups"), ("www", "Site web")]
    merge_results(st, findings=res.findings)
    q = next(q for q in quests.build(st)["quests"] if "backup" in q["title"])
    assert q["tool"] == "rsync-grab" and q["values"] == {"module": "backup"}
    assert not get_parser("rsync")(None, "@ERROR: Unknown module 'x'\n", st).findings


def test_the_db_and_files_tools_use_their_parsers():
    reg = load_registry()
    assert reg.get("mongo-noauth").parser == "mongo"
    assert reg.get("rsync-list").parser == "rsync"
    assert reg.get("mongo-client").parser is None and reg.get("rsync-grab").parser is None
