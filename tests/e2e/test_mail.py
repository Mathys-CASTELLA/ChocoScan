"""Écrire à une adresse du lab depuis la fenêtre Lancer, et relire toute la conversation dans la console."""
from playwright.sync_api import expect


def test_console_lignes_terminees_par_deux_retours(page, target):
    """swaks montre le message avec ses propres \\r\\n, et le terminal en ajoute un : le texte reste affiché."""
    text = " -> Subject: Bonjour\r\r\n -> ligne 1\r\r\n10%\r55%\r100%\r\nfin"
    lines = [" -> Subject: Bonjour", " -> ligne 1", "100%", "fin"]
    got = page.evaluate("""(text) => {
      const seen = [], plain = () => allLines().map((l) => l.plain);
      consoleReset(text); seen.push(plain());
      consoleReset(); for (const c of text) consoleFeed(c);           // un octet à la fois, comme un réseau lent
      seen.push(plain());
      consoleReset(); return seen;
    }""", text)
    assert got == [lines, lines]


def test_un_destinataire_hors_du_scope_est_refuse(page, api, target):
    page.evaluate("runDialog(S.reg.tools.find((t) => t.id === 'swaks-send'))")
    dlg = page.locator("#dlg-run")
    expect(dlg.locator("[name=mail_to]")).to_have_value("root@localhost")    # sans domaine connu, un compte de la machine
    expect(dlg.locator("#run-preview")).to_contain_text("--to root@localhost")
    dlg.locator("[name=mail_to]").fill("quelquun@example.org")
    expect(dlg).to_contain_text("example.org n'est pas dans le scope")
    expect(dlg.locator("#run-go")).to_be_disabled()
