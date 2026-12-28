"""Déposer un fichier de sa machine, puis l'analyser d'un clic."""
import re

from playwright.sync_api import expect

from tests.test_filescan import FTP, capture


def test_deposer_une_capture_et_l_analyser(page, api, target, tmp_path):
    page.evaluate("goTab('access')")
    panel = page.locator("#extra details", has=page.locator("summary", has_text="Rapatrier un fichier")).first
    panel.locator("summary").first.click()
    panel.locator("input[type=file]").set_input_files(capture(tmp_path / "0.pcap", FTP))
    row = panel.locator("tr", has_text="0.pcap")
    row.get_by_role("button", name="Analyser").click()
    expect(page.locator("#run-preview")).to_contain_text("file-scan")
    page.locator("#run-go").click()
    expect(panel).to_contain_text("Flag : HTB{par_ftp}", timeout=20_000)       # l'onglet se redessine tout seul
    expect(panel).to_contain_text("extraits/0.pcap/notes.txt")
    creds = api("GET", f"/api/workspaces/{target}")["creds"]
    assert [(c["user"], c["secret"]) for c in creds] == [("nathan", "Buck3t!")]
    page.evaluate("goTab('post')")
    expect(page.locator("#extra summary", has_text=re.compile("Rapatrier un fichier"))).to_have_count(1)
