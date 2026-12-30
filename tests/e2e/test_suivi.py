"""« Suivre ailleurs » : une session suivie sur un PC donne à son tour un QR code au téléphone."""
import re

import pytest
from playwright.sync_api import expect

from .conftest import wait_js


@pytest.fixture
def partage(api):
    st = api("POST", "/api/remote/start", {"read_only": True})
    if not st["urls"]:
        api("POST", "/api/remote/stop")
        pytest.skip("aucune adresse réseau sur cette machine")
    yield st
    api("POST", "/api/remote/stop")


def test_qr_code_depuis_une_session_suivie(page, partage, target):
    url = partage["urls"][0]
    page.goto(f"{url['url']}&ws={target}")
    wait_js(page, "typeof S !== 'undefined' && !!S.state")
    assert page.evaluate("S.ws") == target
    button = page.locator("#remote-btn")
    expect(button).to_have_text("📱 QR code")
    button.click()
    dlg = page.locator("#dlg-remote")
    expect(dlg).to_contain_text(f"{url['ip']}:{partage['port']}")
    expect(dlg.get_by_role("button", name="Couper l'accès distant")).to_have_count(0)
    if partage["nat"]:
        expect(dlg).to_contain_text("ne peut pas ouvrir")
    else:
        expect(dlg.locator(".remote-qr")).to_have_attribute("alt", re.compile(re.escape(f"&ws={target}")))


def test_adresse_que_seul_ce_pc_voit_relais_windows(page, partage, target):
    """Page ouverte sur localhost (redirection de port d'une VM) : pas de QR inutile, mais le relais."""
    fragment = partage["urls"][0]["url"].partition("#")[2]
    page.goto(f"http://127.0.0.1:{partage['port']}/#{fragment}&ws={target}&qr")
    dlg = page.locator("#dlg-remote")
    expect(dlg).to_be_visible()                                       # &qr : la fenêtre s'ouvre toute seule
    expect(dlg).to_contain_text("connectaddress=127.0.0.1")
    expect(dlg.locator(".remote-qr")).to_have_count(0)
    dlg.get_by_text("J'ai déjà une adresse").click()
    dlg.get_by_label("Adresse à ouvrir sur le téléphone").fill("192.168.1.20:8001")
    dlg.get_by_role("button", name="Voir le QR code").click()
    expect(dlg.locator(".remote-qr")).to_have_attribute("alt", re.compile(r"http://192\.168\.1\.20:8001/#t="))


def test_sur_un_telephone_pas_de_bouton(page, partage):
    page.set_viewport_size({"width": 390, "height": 844})
    page.goto(partage["urls"][0]["url"])
    wait_js(page, "typeof REMOTE !== 'undefined' && !!REMOTE.data")
    expect(page.locator("#remote-btn")).to_be_hidden()
