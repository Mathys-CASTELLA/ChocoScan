"""Le carnet : une box déjà faite ressort sur une cible qui lui ressemble, avec ses commandes adaptées."""
import uuid

from playwright.sync_api import expect

PROBE = {"os": "linux", "text": "===SUDO===\nUser www-data may run the following commands on box:\n    (ALL) NOPASSWD: /usr/bin/nano\n"}


def open_box(page, name):
    page.evaluate(f"loadWorkspaces('{name}')")
    page.wait_for_function(f"S.ws === '{name}' && !!S.state")
    page.evaluate("goTab('dashboard')")
    expect(page.locator("#extra .dash-row")).to_be_visible()


def test_une_ancienne_box_ressort_sur_une_cible_qui_lui_ressemble(page, api, target):
    old = f"vieille-{uuid.uuid4().hex[:6]}"
    api("POST", "/api/workspaces", {"name": old, "target": "127.0.0.2", "lhost": "127.0.0.1"})
    api("POST", f"/api/workspaces/{old}/quests/probe", PROBE)
    api("POST", f"/api/workspaces/{old}/journal", {"kind": "foothold", "text": "Shell www-data", "detail": "curl http://127.0.0.2:8080/lancer.php"})
    api("POST", f"/api/workspaces/{old}/journal", {"kind": "privesc", "text": "root par nano", "detail": "sudo /usr/bin/nano /etc/hosts"})

    # Box rootée : une phrase à garder, et la saisie en cours survit à un redessin et à un autre onglet
    open_box(page, old)
    ask = page.locator(".carnet-ask")
    ask.locator("input").fill("Regarder sudo -l en premier")
    page.evaluate("render({ keep: true })")
    expect(ask.locator("input")).to_have_value("Regarder sudo -l en premier")
    expect(ask.locator("input")).to_be_focused()
    page.evaluate("goTab('journal')")
    expect(page.locator("#extra textarea").filter(visible=True).nth(1)).to_have_value("Regarder sudo -l en premier")
    page.evaluate("goTab('dashboard')")
    ask.get_by_role("button", name="Garder").click()
    expect(ask).to_have_count(0)
    assert api("GET", f"/api/workspaces/{old}")["lesson"] == "Regarder sudo -l en premier"

    # Une autre cible : rien tant qu'elle ne ressemble à rien, puis la piste commune fait ressortir l'ancienne
    seen = page.locator("#extra .carnet")
    open_box(page, target)
    page.wait_for_function(f"CARNET.ws === '{target}'")
    expect(seen).to_have_count(0)
    api("POST", f"/api/workspaces/{target}/quests/probe", PROBE)
    page.evaluate("refreshState()")
    expect(seen).to_contain_text(old)
    expect(seen).to_contain_text("En commun : sudo NOPASSWD")
    expect(seen).to_contain_text("Regarder sudo -l en premier")
    expect(seen).to_contain_text("curl http://127.0.0.1:8080/lancer.php")          # à l'adresse de cette cible
    expect(seen.locator("code").first).to_have_text("sudo /usr/bin/nano /etc/hosts")     # la piste commune d'abord
    page.evaluate("goTab('post')")
    expect(seen).to_contain_text(old)

    # Tout le carnet, depuis Ctrl+K
    page.keyboard.press("Control+k")
    page.locator("#find-q").fill("carnet")
    page.keyboard.press("Enter")
    book = page.locator("#dlg-carnet")
    book.locator("input").fill("zzz")
    expect(book).to_contain_text("Aucune page ne contient ces mots")
    book.locator("input").fill(f"NANO {old}")
    expect(book.locator(".carnet-card")).to_have_count(1)
    expect(book.locator(".carnet-card")).to_contain_text("curl http://127.0.0.2:8080/lancer.php")      # tel quel
    book.get_by_role("button", name="Ouvrir").click()
    page.wait_for_function(f"S.ws === '{old}' && !!S.state")
    expect(book).to_be_hidden()
    expect(page.locator("#ws-select")).to_have_value(old)


def test_la_question_d_une_box_rootee_se_ferme(page, api, target):
    api("POST", f"/api/workspaces/{target}/journal", {"kind": "privesc", "text": "root"})
    page.evaluate("refreshState()")
    ask = page.locator(".carnet-ask")
    ask.get_by_role("button", name="Fermer la question").click()
    expect(ask).to_have_count(0)
    page.reload()                                                                   # et elle ne revient pas
    page.wait_for_function(f"CARNET.ws === '{target}' && !!CARNET.data")
    expect(page.locator("#extra .dash-row")).to_be_visible()
    expect(ask).to_have_count(0)
