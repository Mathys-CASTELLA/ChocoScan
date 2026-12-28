"""Déposer un fichier de sa machine, puis l'analyser d'un clic."""
import re
import zipfile

from playwright.sync_api import expect


def test_deposer_un_fichier_et_l_analyser(page, api, target, tmp_path):
    image = tmp_path / "chat.gif"                                # un GIF d'un pixel, avec une archive collée à la suite
    with zipfile.ZipFile(tmp_path / "suite.zip", "w") as z:
        z.writestr("note.txt", "username: nathan\npassword: Buck3t!\nHTB{colle_apres}\n")
    image.write_bytes(b"GIF89a\1\0\1\0\0\0\0,\0\0\0\0\1\0\1\0\0\2\2D\1\0;" + (tmp_path / "suite.zip").read_bytes())
    page.evaluate("goTab('access')")
    panel = page.locator("#extra details", has=page.locator("summary", has_text="Rapatrier un fichier")).first
    panel.locator("summary").first.click()
    panel.locator("input[type=file]").set_input_files(image)
    row = panel.locator("tr", has_text="chat.gif")
    row.get_by_role("button", name="Analyser").click()
    expect(page.locator("#run-preview")).to_contain_text("file-scan")
    page.locator("#run-go").click()
    expect(panel).to_contain_text("Flag : HTB{colle_apres}", timeout=20_000)       # l'onglet se redessine tout seul
    expect(panel).to_contain_text("extraits/chat.gif/chat-suite.zip")
    creds = api("GET", f"/api/workspaces/{target}")["creds"]
    assert [(c["user"], c["secret"]) for c in creds] == [("nathan", "Buck3t!")]
    page.evaluate("goTab('post')")
    expect(page.locator("#extra summary", has_text=re.compile("Rapatrier un fichier"))).to_have_count(1)
