"""Une cible par machine : du scan d'un réseau aux fiches séparées, sans rien retaper."""
import uuid

from playwright.sync_api import expect

from .conftest import wait_js

SCAN = """$ nmap -sV 10.10.110.0/24
Nmap scan report for 10.10.110.10
PORT     STATE SERVICE VERSION
22/tcp   open  ssh     OpenSSH 8.2p1
80/tcp   open  http    Apache httpd 2.4.49

Nmap scan report for 10.10.110.20
PORT     STATE SERVICE VERSION
445/tcp  open  microsoft-ds

Nmap scan report for 10.10.110.35
PORT     STATE SERVICE VERSION
1433/tcp open  ms-sql-s
"""


def test_du_scan_de_reseau_aux_cibles(page, api, target):
    net = f"lab-{uuid.uuid4().hex[:6]}"
    api("POST", "/api/workspaces", {"name": net, "target": "10.10.110.0/24"})
    page.evaluate(f"loadWorkspaces('{net}')")
    wait_js(page, f"S.ws === '{net}' && !!S.state")
    page.get_by_role("button", name="📥 Importer").click()
    dlg = page.locator("#dlg-exploit")
    dlg.locator("textarea").fill(SCAN)
    dlg.get_by_role("button", name="Ranger dans la fiche").click()
    expect(dlg).to_be_hidden()

    page.evaluate("goTab('dashboard')")
    offer = page.locator(".actions li", has_text="Créer une cible par machine")
    expect(offer).to_contain_text("3 machines")
    offer.get_by_role("button", name="Go").click()
    expect(dlg.locator("input[type=checkbox]:checked")).to_have_count(3)
    expect(dlg).to_contain_text("2 port(s) ouvert(s)")

    dlg.locator("tr", has_text="10.10.110.35").locator("input[type=checkbox]").uncheck()
    dlg.get_by_role("button", name="Créer 2 cibles").click()
    expect(dlg.get_by_role("button", name="Ouvrir")).to_have_count(2)       # la liste montre ce qui vient d'être créé
    expect(dlg.locator("input[type=checkbox]")).to_have_count(1)            # la troisième attend toujours
    expect(page.locator("#ws-select")).to_have_value(net)                   # on reste sur le réseau
    expect(page.locator("#ws-select option", has_text=f"{net}-10")).to_have_count(1)

    dlg.locator("tr", has_text="10.10.110.10").get_by_role("button", name="Ouvrir").click()
    wait_js(page, f"S.ws === '{net}-10' && !!S.state")
    expect(dlg).to_be_hidden()
    expect(page.locator("#ws-info")).to_contain_text("10.10.110.10")
    assert [s["port"] for s in api("GET", f"/api/workspaces/{net}-10")["services"]] == [22, 80]
    assert api("GET", f"/api/workspaces/{net}-20")["mission"] == net


def test_hotes_vus_depuis_la_machine(page, api, target):
    api("POST", f"/api/workspaces/{target}/pivot/map", {"text":
        "eth1 UP 172.31.78.2/24\n172.31.78.5 dev eth1 lladdr 00:11:22:33:44:55 REACHABLE\n"
        "172.31.78.9 dev eth1 lladdr 00:11:22:33:44:66 REACHABLE\n"})
    page.evaluate("goTab('pivot')")
    page.get_by_role("button", name="Tout ajouter (2)").click()
    dlg = page.locator("#dlg-exploit")
    dlg.get_by_role("button", name="Créer 2 cibles").click()
    expect(page.locator("#ws-select option", has_text="interne-172-31-78-9")).to_have_count(1)
    assert api("GET", "/api/workspaces/interne-172-31-78-5")["via"] == target
