"""Ctrl+K pour retrouver un outil, et le détail de la commande avant de la lancer."""
from playwright.sync_api import expect


def test_ctrl_k_ouvre_la_fenetre_de_lancement(page, target):
    page.keyboard.press("Control+k")
    dlg = page.locator("#dlg-find")
    expect(dlg).to_be_visible()
    expect(dlg.locator(".find-item").first).to_contain_text("Tableau de bord")   # sans rien taper : les onglets
    page.locator("#find-q").fill("nmap rapide")
    expect(dlg.locator(".find-item").first).to_contain_text("Nmap rapide")
    page.keyboard.press("Enter")
    expect(page.locator("#dlg-run")).to_be_visible()
    expect(page.locator("#run-title")).to_have_text("Nmap rapide")
    assert api_jobs(page) == 0                                                   # rien n'est parti tout seul

    detail = page.locator("#run-explain")
    expect(detail).not_to_have_attribute("open", "")
    detail.locator("summary").click()
    expect(detail.locator("tr", has_text="-sV")).to_contain_text("version", ignore_case=True)
    expect(detail.locator("tr", has_text="-oX")).to_contain_text("XML")
    page.locator("#dlg-run").get_by_role("button", name="Annuler").click()
    page.keyboard.press("Control+k")                                             # le choix « déplié » est retenu
    page.locator("#find-q").fill("nmap rapide")
    page.keyboard.press("Enter")
    expect(detail).to_have_attribute("open", "")


def api_jobs(page):
    return page.evaluate("S.jobs.length")


def test_ctrl_k_cherche_un_onglet_et_ignore_les_accents(page, target):
    page.locator("#find-btn").click()
    page.locator("#find-q").fill("enumeration")
    expect(page.locator(".find-item").first).to_contain_text("Énumération")
    page.keyboard.press("ArrowDown")
    page.keyboard.press("ArrowUp")
    page.keyboard.press("Enter")
    assert page.evaluate("S.phase") == "enum"
