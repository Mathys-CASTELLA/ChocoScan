"""Masquer des jobs, et la fenêtre d'installation des outils absents."""
import json
import re

from playwright.sync_api import expect

from .conftest import wait_ready
from .test_direct import JOB_NMAP, wait_job
from .test_parcours import tab, unfold


def test_masquer_des_jobs(page, api, target):
    for _ in range(2):
        wait_job(api, target, api("POST", f"/api/workspaces/{target}/jobs", JOB_NMAP)["id"])
    rows = page.locator("#jobs li.job")
    expect(rows).to_have_count(2)
    rows.first.get_by_role("button", name=re.compile("^Masquer")).click()
    expect(rows).to_have_count(1)
    tools = page.locator("#jobs-tools")
    tools.get_by_role("button", name="Masquer les terminés (1)").click()
    expect(page.locator("#jobs")).to_contain_text("Tous les jobs sont masqués")

    page.reload()                                                    # le choix est gardé
    wait_ready(page)
    tools.get_by_role("button", name="Voir les masqués (2)").click()
    expect(rows).to_have_count(2)
    rows.first.get_by_role("button", name=re.compile("^Réafficher")).click()
    tools.get_by_role("button", name="Cacher les masqués").click()
    expect(rows).to_have_count(1)
    tools.get_by_role("button", name="Voir les masqués (1)").click()
    tools.get_by_role("button", name="Tout réafficher").click()
    expect(rows).to_have_count(2)
    expect(tools).not_to_contain_text("masqués")


def test_fenetre_d_installation(page, target):
    """Paquet apt inconnu : pas de commande à copier. pipx absent : on propose de l'installer."""
    def tools(route):
        reg = route.fetch().json()
        apt = {"kind": "apt", "label": "Paquet Debian / Kali (apt)", "package": "netexec", "command": "sudo apt install -y netexec",
               "sudo": True, "available": False, "run": False, "missing": "", "reason": "« netexec » n'existe pas dans les dépôts"}
        pipx = {"kind": "pipx", "label": "Paquet Python (pipx)", "package": "nxc", "command": "pipx install nxc", "sudo": False,
                "available": False, "run": False, "missing": "pipx", "reason": "pipx n'est pas installé"}
        for t in reg["tools"]:
            t["installed"] = t["needs"] != "nxc"
            t["install_methods"] = [pipx, apt] if t["needs"] == "nxc" else []
        reg["apt_batch"] = {"packages": ["pipx"], "skipped": ["netexec"], "command": "sudo apt install -y pipx", "run": False}
        reg["prereq"] = {"pipx": {"packages": ["pipx"], "skipped": [], "command": "sudo apt install -y pipx", "run": True}}
        route.fulfill(json=reg)
    page.route(re.compile(r"/api/tools(\?.*)?$"), tools)
    asked = []
    page.route("**/api/install/apt", lambda r: (asked.append(json.loads(r.request.post_data)), r.fulfill(status=400, json={"detail": "non"})))
    page.reload()
    wait_ready(page)
    tab(page, "Énumération")
    absent = unfold(page, "absent(s) de ta machine")
    absent.locator(".card", has_text="NetExec SMB").get_by_role("button", name="Installer").click()
    dlg = page.locator("#dlg-install")
    expect(dlg).to_contain_text("n'existe pas dans les dépôts")
    expect(dlg).not_to_contain_text("apt install -y netexec")
    block = dlg.locator(".inst-apt", has_text="D'abord pipx")
    expect(block).to_contain_text("sudo apt install -y pipx")
    block.get_by_role("button", name="Installer").click()
    expect(page.locator("#toast, .toast").first).to_contain_text("non")
    assert asked == [{"what": "pipx"}]
