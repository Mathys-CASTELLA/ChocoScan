"""SNMP et NFS : ce qui est tiré des sorties, et les quêtes qui en découlent."""

import pytest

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


def test_a_damaged_line_does_not_lose_the_others():
    broken = "TCP-MIB::tcpConnState.0.0.0.0.\ufffd0.0.0.0.0.0 = INTEGER: listen(2)\n"
    res = get_parser("snmp")(None, broken + SYMBOLIC, _state())
    assert "Ports TCP en écoute : 80" in [f.title for f in res.findings]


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
    assert reg.get("mongo-client").parser is None
    assert reg.get("rsync-grab").parser == "gpp"         # les mots de passe des fichiers copiés, comme smb-grab


# ── Docker (docker -H) ───────────────────────────────────────────────────────

DOCKER_VERSION_EXPOSED = """\
Client: Docker Engine - Community
 Version:           24.0.7
 API version:       1.43
 OS/Arch:           linux/amd64

Server: Docker Engine - Community
 Engine:
  Version:          24.0.7
  API version:      1.43 (minimum version 1.12)
  OS/Arch:           linux/amd64
"""

DOCKER_VERSION_DENIED = """\
Client: Docker Engine - Community
 Version:           24.0.7
 OS/Arch:           linux/amd64

Cannot connect to the Docker daemon at tcp://10.10.11.5:2375. Is the docker daemon running?
"""

DOCKER_PS = """\
CONTAINER ID   IMAGE          COMMAND                  CREATED        STATUS                   PORTS                  NAMES
3f2a1b2c3d4e   nginx:latest   "nginx -g 'daemon of…"   2 hours ago    Up 2 hours               0.0.0.0:80->80/tcp     web
8b6e4f0a9c1d   redis:7        "docker-entrypoint.s…"   3 hours ago    Up 3 hours               6379/tcp               cache
"""

DOCKER_IMAGES = """\
REPOSITORY   TAG       IMAGE ID       CREATED        SIZE
nginx        latest    abcdef123456   2 weeks ago    142MB
redis        7         123456abcdef   3 weeks ago    117MB
"""


def test_docker_version_shows_an_open_api_but_not_a_refused_one():
    res = get_parser("docker")(None, DOCKER_VERSION_EXPOSED, _state())
    assert res.findings[0].title == "API Docker exposée sans authentification"
    assert not get_parser("docker")(None, DOCKER_VERSION_DENIED, _state()).findings


def test_docker_ps_and_images_list_their_rows():
    res = get_parser("docker")(None, DOCKER_PS, _state())
    assert "web" in res.findings[0].detail and "cache" in res.findings[0].detail
    res2 = get_parser("docker")(None, DOCKER_IMAGES, _state())
    assert "nginx" in res2.findings[0].detail and "redis" in res2.findings[0].detail


def test_docker_api_finding_becomes_a_root_shell_quest():
    st = _state()
    merge_results(st, findings=get_parser("docker")(None, DOCKER_VERSION_EXPOSED, st).findings)
    q = next(q for q in quests.build(st)["quests"] if q["id"].startswith("enum:docker:"))
    assert q["local"] is True
    assert q["command"] == "docker -H tcp://10.10.11.5:2375 run -v /:/mnt --rm -it alpine chroot /mnt sh"


# ── kubelet (kubeletctl) : tableaux go-pretty (box-drawing) ─────────────────

KUBELET_RCE = """\
          Node with pods vulnerable to RCE
┌───┬─────────────┬──────────┬─────────────┬────────────┬─────┐
│ # │   NODE IP   │   PODS   │  NAMESPACE  │ CONTAINERS │ RCE │
│   │             │          │             │            │ RUN │
├───┼─────────────┼──────────┼─────────────┼────────────┼─────┤
│ 1 │ 10.10.11.5  │ webapp   │ default     │ web        │ +   │
├───┼─────────────┼──────────┼─────────────┼────────────┼─────┤
│ 2 │             │ internal │ kube-system │ sidecar    │ -   │
└───┴─────────────┴──────────┴─────────────┴────────────┴─────┘
"""

KUBELET_PODS = """\
          Pods from Kubelet
┌───┬─────────┬─────────────┬────────────┐
│ # │   POD   │  NAMESPACE  │ CONTAINERS │
├───┼─────────┼─────────────┼────────────┤
│ 1 │ webapp  │ default     │ web        │
├───┼─────────┼─────────────┼────────────┤
│ 2 │ sidecar │ kube-system │ proxy      │
└───┴─────────┴─────────────┴────────────┘
"""


def test_kubelet_rce_scan_finds_the_vulnerable_container_only():
    res = get_parser("kubelet")(None, KUBELET_RCE, _state())
    assert len(res.findings) == 1
    f = res.findings[0]
    assert f.target == "default/webapp/web" and "web" in f.title and f.severity == "high"


def test_kubelet_pods_without_rce_scan_are_a_lower_severity_finding():
    res = get_parser("kubelet")(None, KUBELET_PODS, _state())
    assert {f.target for f in res.findings} == {"default/webapp", "kube-system/sidecar"}
    assert all(f.severity == "medium" for f in res.findings)


def test_kubelet_rce_finding_becomes_an_exec_quest():
    st = _state()
    merge_results(st, findings=get_parser("kubelet")(None, KUBELET_RCE, st).findings)
    q = next(q for q in quests.build(st)["quests"] if q["id"].startswith("enum:kubelet:"))
    assert q["local"] is True
    assert q["command"] == 'kubeletctl exec "id" -s 10.10.11.5 -p webapp -c web -n default -i'


# ── API Kubernetes (kubectl) ─────────────────────────────────────────────────

K8S_CANI_ADMIN = """\
Resources                                       Non-Resource URLs   Resource Names   Verbs
*.*                                              []                 []               [*]
"""

K8S_CANI_LIMITED = """\
Resources                                       Non-Resource URLs   Resource Names   Verbs
pods                                             []                 []               [get list watch]
configmaps                                       []                 []               [get list]
"""

K8S_SECRETS = """\
NAMESPACE     NAME                  TYPE                            DATA   AGE
default       mysql-pass            Opaque                          1      10d
kube-system   bootstrap-token-abc   bootstrap.kubernetes.io/token   6      30d
"""

K8S_PODS = """\
NAMESPACE     NAME        READY   STATUS    RESTARTS   AGE   IP          NODE
default       webapp-0    1/1     Running   0          2d    10.1.0.5    node1
kube-system   coredns-1   1/1     Running   0          10d   10.1.0.2    node1
"""


def test_k8s_admin_rights_are_flagged_but_limited_ones_are_not():
    res = get_parser("k8s")(None, K8S_CANI_ADMIN, _state())
    assert res.findings and res.findings[0].target == "cani"
    assert not get_parser("k8s")(None, K8S_CANI_LIMITED, _state()).findings


def test_k8s_secrets_and_pods_tables_are_counted():
    secrets = get_parser("k8s")(None, K8S_SECRETS, _state())
    assert secrets.findings[0].target == "secrets" and "default/mysql-pass" in secrets.findings[0].detail
    pods = get_parser("k8s")(None, K8S_PODS, _state())
    assert pods.findings[0].target == "pods" and "webapp-0" in pods.findings[0].detail


def test_k8s_admin_rights_become_a_privileged_pod_quest():
    st = _state()
    merge_results(st, findings=get_parser("k8s")(None, K8S_CANI_ADMIN, st).findings)
    q = next(q for q in quests.build(st)["quests"] if q["id"].startswith("enum:k8s:cani:"))
    assert q["local"] is True and "nsenter" in q["command"] and "hostPID" in q["command"]


@pytest.mark.parametrize("resource, verbs, wanted", [("secrets", "[get]", "get secrets -A"), ("pods", "[*]", "nsenter")])
def test_k8s_quest_uses_only_the_rights_found(resource, verbs, wanted):
    st = _state()
    console = K8S_CANI_LIMITED.splitlines()[0] + f"\n{resource}    []    []    {verbs}\n"
    merge_results(st, findings=get_parser("k8s")(None, console, st).findings)
    q = next(q for q in quests.build(st)["quests"] if q["id"].startswith("enum:k8s:cani:"))
    assert wanted in q["command"] and ("nsenter" in q["command"]) is (resource == "pods")


# ── etcd (etcdctl) ───────────────────────────────────────────────────────────

ETCD_KEYS = """\
/registry/secrets/default/mysql-pass
/registry/pods/default/webapp-0
/registry/services/endpoints/kube-system/kube-dns
"""

ETCD_DENIED = "Error: context deadline exceeded\n"


def test_etcd_lists_keys_and_flags_secrets():
    res = get_parser("etcd")(None, ETCD_KEYS, _state())
    assert res.findings[0].title == "etcd exposé sans authentification : 3 clé(s)"
    assert res.findings[0].target == "/registry/secrets/default/mysql-pass"
    assert not get_parser("etcd")(None, ETCD_DENIED, _state()).findings


def test_etcd_secret_key_becomes_a_get_quest():
    st = _state()
    merge_results(st, findings=get_parser("etcd")(None, ETCD_KEYS, st).findings)
    q = next(q for q in quests.build(st)["quests"] if q["id"].startswith("enum:etcd:"))
    assert q["local"] is True
    assert q["command"] == ("etcdctl --endpoints=http://10.10.11.5:2379 get "
                            "/registry/secrets/default/mysql-pass --print-value-only")


def test_the_cluster_tools_use_their_parsers():
    reg = load_registry()
    assert reg.get("docker-api").parser == "docker"
    assert reg.get("kubelet").parser == "kubelet"
    assert reg.get("k8s-api").parser == "k8s"
    assert reg.get("etcd").parser == "etcd"
    assert reg.get("registry-catalog").parser == "registry"
    assert reg.defaults.get("registry_port") == "5000"


REGISTRY_CATALOG = '{"repositories":["myapp","internal-tool"]}\n'
REGISTRY_EMPTY = '{"repositories":[]}\n'


def test_registry_catalog_lists_repositories():
    res = get_parser("registry")(None, REGISTRY_CATALOG, _state())
    assert res.findings[0].title == "Registre Docker exposé sans authentification : 2 dépôt(s)"
    assert res.findings[0].detail == "myapp, internal-tool"
    assert res.findings[0].target == "myapp"
    assert not get_parser("registry")(None, REGISTRY_EMPTY, _state()).findings
    assert not get_parser("registry")(None, "not json at all", _state()).findings


def test_registry_catalog_finding_becomes_a_tags_quest():
    st = _state()
    merge_results(st, findings=get_parser("registry")(None, REGISTRY_CATALOG, st).findings)
    q = next(q for q in quests.build(st)["quests"] if q["id"].startswith("enum:registry:"))
    assert q["local"] is True
    assert q["command"] == "curl -s http://10.10.11.5:5000/v2/myapp/tags/list"
