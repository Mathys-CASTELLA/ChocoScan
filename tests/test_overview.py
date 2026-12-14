"""Vue d'ensemble : toutes les cibles, rangées par mode et par réseau."""

from fastapi.testclient import TestClient

from chocoscan import journal, overview
from chocoscan.server import create_app
from chocoscan.workspace import Cred, Finding, Service, Workspace

H = {"X-Token": "t"}


def test_network_groups():
    assert overview.network_of("10.10.11.5") == "10.10.11.0/24"
    assert overview.network_of("10.10.11.0/24") == "10.10.11.0/24"
    assert overview.network_of("172.16.5.20") == "172.16.5.0/24"          # cible interne atteinte par pivot
    assert overview.network_of("shop.example.com") == "example.com"
    assert overview.network_of("api.shop.example.co.uk") == "example.co.uk"
    assert overview.network_of("10.10.11.5", "box.htb") == "10.10.11.0/24"   # une IP reste une IP


def make(name, target, mode="ctf", fn=None):
    ws = Workspace(name)
    ws.create(target, mode=mode)
    if fn:
        ws.update(fn)
    return ws


def test_overview_endpoint_stages_flags_and_bounty():
    make("vide", "10.10.11.9")

    def owned(st):
        st.services.append(Service(host="10.10.11.5", port=80, protocol="tcp", name="http"))
        st.findings.append(Finding(source="nuclei", title="[high] RCE", severity="high"))
        journal.add_entry(st, "flag", "user.txt", detail="abc")
    make("box", "10.10.11.5", fn=owned)

    def rooted(st):
        st.creds.append(Cred(id="c", user="root", secret="x", valid=True))
        journal.add_entry(st, "flag", "root.txt", detail="def")
    make("interne", "172.16.5.20", fn=rooted)

    def bounty(st):
        st.subdomains = ["a.shop.example.com", "b.shop.example.com"]
        st.ai_mode, st.ai_objective = True, "trouver un IDOR"
        st.submissions = [{"status": "payé", "bounty": 500}, {"status": "envoyé", "bounty": 0},
                          {"status": "brouillon", "bounty": 0}]
    make("prog", "shop.example.com", mode="bounty", fn=bounty)
    broken = Workspace("casse")
    broken.jobs_dir.mkdir(parents=True)
    broken.state_file.write_text("{pas du json")

    with TestClient(create_app("t")) as c:
        d = c.get("/api/overview", headers=H).json()
    items = {i["name"]: i for i in d["items"]}
    assert items["casse"]["error"].startswith("Illisible")
    assert items["vide"]["stage"] == "nouvelle"
    assert items["box"]["stage"] == "accès" and items["box"]["flags"]["user"] and not items["box"]["flags"]["root"]
    assert items["box"]["counts"]["high"] == 1 and items["box"]["network"] == "10.10.11.0/24"
    assert items["interne"]["stage"] == "root" and items["interne"]["network"] == "172.16.5.0/24"
    p = items["prog"]
    assert p["network"] == "example.com" and p["ai"] == {"on": True, "objective": "trouver un IDOR", "steps": 0}
    assert p["bounty"] == {"subdomains": 2, "live": 0, "leads": 0, "idor": 0, "sent": 2, "paid": 500.0, "pending": 1}
    assert [x["id"] for x in items["box"]["phases"]][:2] == ["recon", "enum"]
    t = d["totals"]
    assert t["targets"] == 4 and t["by_mode"] == {"ctf": 3, "reel": 0, "bounty": 1}
    assert t["user_flags"] == 1 and t["root_flags"] == 1 and t["paid"] == 500.0 and t["pending"] == 1
    assert t["by_stage"] == {"nouvelle": 1, "énumération": 1, "accès": 1, "root": 1}
