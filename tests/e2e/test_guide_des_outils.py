"""Le « ? » d'une carte et la fenêtre Lancer disent à quoi sert l'outil."""
from playwright.sync_api import expect


def test_le_guide_d_un_outil(page, target):
    page.evaluate("goTab('recon')")
    page.get_by_role("button", name="Guide : Nmap rapide").click()
    dlg = page.locator("#dlg-exploit")
    expect(dlg.locator("dt")).to_have_text(["À quoi ça sert", "Quand l'utiliser", "Quoi lire", "Et après"])
    expect(dlg).to_contain_text("Toujours en premier")
    page.keyboard.press("Escape")

    card = page.locator(".card.tool", has=page.locator("strong", has_text="Nmap rapide"))
    card.get_by_role("button", name="Lancer").click()
    guide = page.locator("#run-guide")
    expect(guide.locator("dl")).to_be_hidden()
    guide.locator("summary").click()
    expect(guide).to_contain_text("Toujours en premier")
