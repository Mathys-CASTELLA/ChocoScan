"""L'IP de la box redirige vers un nom : ChocoScan demande quoi viser avant de lancer un exploit web."""
import json

import pytest
from playwright.sync_api import expect

from .conftest import wait_js
from .test_parcours import tab, unfold

NMAP = """$ nmap -sC 127.0.0.1
Nmap scan report for 127.0.0.1
PORT   STATE SERVICE VERSION
80/tcp open  http    Microsoft IIS httpd 10.0
|_http-title: Did not follow redirect to http://box.htb/
"""
POC = "import sys, urllib.request\nprint('vise', sys.argv[1:])\n"


@pytest.fixture
def redirecting(page, api, target):
    """nmap a vu la redirection, et un PoC web attend dans l'Atelier."""
    page.get_by_role("button", name="📥 Importer").click()
    page.locator("#dlg-exploit textarea").fill(NMAP)
    page.get_by_role("button", name="Ranger dans la fiche").click()
    expect(page.locator("#jobs li")).to_have_count(1)
    api("PUT", f"/api/workspaces/{target}/exploits/web.py", {"content": POC})
    return target


def test_le_nom_n_est_pas_encore_dans_le_fichier_hosts(page, redirecting):
    page.evaluate("showExploit({name: 'web.py', edb: '1', path: 'web.py'})")
    launch = page.locator("#dlg-exploit").get_by_role("button", name="▶ Lancer")
    ask = page.locator("#dlg-redirect")
    launch.click()
    expect(ask).to_contain_text("127.0.0.1 redirige vers box.htb")
    expect(ask).to_contain_text("box.htb n'est pas encore dans")
    expect(ask.get_by_role("button", name="Viser")).to_have_count(0)            # il ne mènerait nulle part
    ask.get_by_role("button", name="Annuler").click()
    expect(ask).to_be_hidden()
    expect(launch).to_be_enabled()

    launch.click()
    ask.get_by_role("button", name="Régler le fichier hosts").click()
    expect(page.locator("#dlg-hosts")).to_contain_text("box.htb")
    page.locator("#dlg-hosts").get_by_role("button", name="Fermer").click()
    expect(page.locator("#jobs li")).to_have_count(1)                           # toujours rien de lancé

    launch.click()
    ask.get_by_role("button", name="Garder l'IP").click()
    expect(page.locator("#console")).to_contain_text("vise ['127.0.0.1']")


def test_viser_le_nom_depuis_l_atelier(page, redirecting):
    sent = []

    def in_hosts(route):
        """Comme si box.htb était dans le /etc/hosts de cette machine."""
        body = route.request.post_data_json
        sent.append(body)
        if body.get("aim") == "name":
            return route.continue_(post_data=json.dumps({**body, "aim": "ip", "args": "-u http://box.htb/"}))
        answer = route.fetch()
        data = answer.json()
        data["redirect"].update(ready=True, hint="")
        route.fulfill(response=answer, json=data)
    page.route("**/exploits/web.py/run", in_hosts)

    tab(page, "Exploits")
    box = unfold(page, "Atelier Scripts / PoC")
    box.get_by_role("button", name="web.py", exact=True).click()
    args = box.get_by_label("Arguments")
    args.fill("-u {url}/")
    box.get_by_role("button", name="Enregistrer & Exécuter").click()
    aim = page.locator("#dlg-redirect").get_by_role("button", name="Viser box.htb")
    expect(aim).to_be_visible()
    page.evaluate("render({ keep: true })")                 # un job finit pendant la question : l'onglet est redessiné
    aim.click()
    expect(page.locator("#console")).to_contain_text("vise ['-u', 'http://box.htb/']")
    expect(args).to_have_value("-u http://box.htb/")                            # le prochain essai part du nom
    assert [b.get("aim", "") for b in sent] == ["", "name"]


def test_tenter_l_acces_et_poc_d_une_quete(page, redirecting):
    """Les deux autres lancements posent la même question, et ne disent pas « lancé » si on renonce."""
    alert = {"redirect": {"names": ["box.htb"], "ready": True, "hint": "", "args": "box.htb",
                          "message": "127.0.0.1 redirige vers box.htb."}}
    page.route("**/access/attempt", lambda r: r.fulfill(json=alert))
    page.route("**/quests/exploit", lambda r: r.fulfill(json=alert))
    ask = page.locator("#dlg-redirect")
    page.evaluate("() => { attemptAccess({cve: 'CVE-1'}, document.createElement('button')); }")
    ask.get_by_role("button", name="Annuler").click()
    expect(page.locator("#toast")).not_to_contain_text("lancé")
    page.evaluate("""() => { window.fini = false;
        launchScript(`/api/workspaces/${S.ws}/quests/exploit`, {path: 'x', args: '127.0.0.1'})
            .then((job) => { window.fini = job === null; }); }""")
    expect(ask).to_be_visible()
    page.keyboard.press("Escape")
    wait_js(page, "window.fini")
