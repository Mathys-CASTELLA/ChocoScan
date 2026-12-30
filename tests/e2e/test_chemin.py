"""L'encart « Chemin d'attaque » : sur tous les onglets, affiché ou masqué d'un clic."""
import uuid

from playwright.sync_api import expect

from .conftest import wait_js


def test_encart_chemin_d_attaque(page, api, target):
    interne = f"interne-{uuid.uuid4().hex[:6]}"
    box = page.locator("#path")
    title = box.locator("summary")
    expect(box.locator(".path-body")).to_have_count(0)                      # masqué au départ
    title.click()
    expect(box).to_contain_text("Toi")
    expect(box).to_contain_text(target)
    expect(box).to_contain_text("Rien de connu derrière")

    api("POST", "/api/workspaces", {"name": interne, "target": "127.0.0.9", "via": target})
    api("POST", f"/api/workspaces/{target}/pivot/map", {"text":
        "eth1 UP 172.31.77.2/24\n172.31.77.9 dev eth1 lladdr 00:11:22:33:44:66 REACHABLE\n"})
    for tab in ("recon", "pivot", "journal"):                               # toujours là, quel que soit l'onglet
        page.evaluate(f"goTab('{tab}')")
        expect(box.locator(".path-body")).to_be_visible()
    page.evaluate("refreshState()")
    expect(box.locator(".chain-node")).to_have_count(4)                     # toi, la machine, la cible liée, l'hôte vu
    expect(box.locator(".chain-node.seen")).to_contain_text("172.31.77.9")
    expect(box.locator(".chain-edge.pivot")).to_have_count(1)

    title.click()                                                           # un second clic le masque
    expect(box.locator(".path-body")).to_be_hidden()
    title.click()
    box.get_by_role("button", name=interne).click()                         # ouvrir la machine derrière
    wait_js(page, f"S.ws === '{interne}' && !!S.state")
    expect(box.locator(".chain-node.current")).to_contain_text(interne)
    expect(box).to_contain_text(target)                                     # la machine de passage est au-dessus
