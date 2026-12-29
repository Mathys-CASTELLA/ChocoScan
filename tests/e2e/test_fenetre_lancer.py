"""La fenêtre Lancer dit ce qui manque, et le bouton attend que ce soit rempli."""
from playwright.sync_api import expect

NT = "31d6cfe0d16ae931b73c59d7e0c089c0"


def test_le_bouton_attend_le_champ_indispensable(page, target):
    page.evaluate("runDialog(S.reg.tools.find((t) => t.id === 'evil-winrm-hash'))")
    dlg = page.locator("#dlg-run")
    expect(dlg.locator("#run-error")).to_contain_text("À remplir : Hash NTLM")
    expect(dlg.locator("#run-go")).to_be_disabled()
    dlg.locator("[name=hash]").fill(NT)
    expect(dlg.locator("#run-preview")).to_contain_text(NT)
    expect(dlg.locator("#run-error")).to_be_empty()
    expect(dlg.locator("#run-go")).to_be_enabled()


def test_l_interface_reseau_du_vpn_est_deja_choisie(page, api, target):
    api("PATCH", f"/api/workspaces/{target}", {"lhost": "10.10.14.7"})
    page.evaluate("refreshIp()")
    page.evaluate("runDialog(S.reg.tools.find((t) => t.id === 'responder'))")
    expect(page.locator("#dlg-run #run-preview")).to_contain_text("-I tun0")
