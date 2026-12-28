"""Une commande lancée hors de ChocoScan : coller sa sortie ou déposer son fichier, relire, ranger."""
from playwright.sync_api import expect

NMAP = """$ nmap -sV 127.0.0.1
Nmap scan report for 127.0.0.1
PORT     STATE SERVICE VERSION
22/tcp   open  ssh     OpenSSH 9.6
8080/tcp open  http    nginx 1.24.0
"""


def test_coller_puis_deposer(page, api, target):
    page.get_by_role("button", name="📥 Importer").click()
    dlg = page.locator("#dlg-exploit")
    dlg.locator("textarea").fill("bonjour")
    expect(dlg).to_contain_text("Rien à ranger")
    expect(dlg.get_by_role("button", name="Ranger dans la fiche")).to_have_count(0)

    dlg.locator("textarea").fill(NMAP)
    expect(dlg).to_contain_text("Reconnu : nmap")
    expect(dlg).to_contain_text("2 services : 22/tcp ssh, 8080/tcp http")
    assert not api("GET", f"/api/workspaces/{target}")["services"]                  # rien avant la validation
    dlg.get_by_role("button", name="Ranger dans la fiche").click()
    expect(dlg).to_be_hidden()
    expect(page.locator("#jobs")).to_contain_text("Importé : nmap")
    expect(page.locator("#console")).to_contain_text("OpenSSH 9.6")
    assert {s["port"] for s in api("GET", f"/api/workspaces/{target}")["services"]} == {22, 8080}

    # un fichier, pour une machine qui n'est pas dans le scope de la cible
    page.get_by_role("button", name="📥 Importer").click()
    dlg.locator("input[type=file]").set_input_files(
        {"name": "autre.nmap", "mimeType": "text/plain", "buffer": NMAP.replace("127.0.0.1", "10.9.9.9").encode()})
    expect(dlg.locator(".hub-drop")).to_have_text("autre.nmap")
    expect(dlg).to_contain_text("hors du scope de cette cible : 10.9.9.9")
    expect(dlg.get_by_role("button", name="Ranger dans la fiche")).to_have_count(0)

    # un texte tapé ensuite remplace le fichier : son nom n'est plus affiché
    dlg.locator("textarea").fill(NMAP)
    expect(dlg.locator(".hub-drop")).to_contain_text("Glisse ici un fichier")
    expect(dlg).to_contain_text("2 services : 22/tcp ssh, 8080/tcp http")
