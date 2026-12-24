"""Le placard à CVE dans l'interface : chercher, ranger, lire puis copier un PoC GitHub."""
import json
from pathlib import Path

from playwright.sync_api import expect

from .test_parcours import panel, tab, unfold


def test_ranger_puis_copier_un_poc(page, api, target):
    # GitHub est injoignable ici : la recherche est simulée et le PoC posé dans le placard à l'ajout
    info = api("PUT", f"/api/workspaces/{target}/exploits/repere.py", {"content": ""})
    home = Path(info["path"]).parents[3]
    entry = {"id": "0123456789ab", "url": "https://github.com/alice/poc", "name": "alice/poc", "cves": ["CVE-2021-41773"],
             "note": "", "added": 1.0, "description": "", "stars": 3, "commit": "", "skipped": 0}
    hits = [{"name": "alice/poc", "url": entry["url"], "description": "<b>RCE</b>", "stars": 3, "updated": "2024-01-02",
             "fork": False, "saved": False}]
    page.route("**/api/placard/search?*", lambda r: r.fulfill(json={
        "query": "CVE-2021-41773", "cve": "CVE-2021-41773", "total": 1, "errors": [], "results": hits}))
    sent = []

    def add(route):
        if route.request.method != "POST":
            return route.continue_()
        sent.append(route.request.post_data_json)
        d = home / "placard" / entry["id"]
        (d / "files").mkdir(parents=True)
        (d / "files" / "exploit.py").write_text("print('choco')\n")
        (d / "meta.json").write_text(json.dumps(entry))
        route.fulfill(json={**entry, "files": [], "updated": False})
    page.route("**/api/placard", add)

    tab(page, "Recherche d'exploits")
    box = unfold(page, "Placard à CVE")
    expect(box).to_contain_text("Vide pour l'instant")
    box.get_by_label("Recherche GitHub").fill("CVE-2021-41773")
    box.get_by_role("button", name="Chercher sur GitHub").click()
    expect(box.locator(".placard-results")).to_contain_text("<b>RCE</b>")          # jamais interprété comme du HTML
    box.get_by_role("button", name="+ Ranger", exact=True).click()
    expect(box.get_by_role("button", name="✓ Rangé")).to_be_disabled()
    assert sent == [{"url": entry["url"], "cve": "CVE-2021-41773"}]

    box.locator(".placard-entry summary").click()
    box.get_by_role("button", name="Lire").click()
    dlg = page.locator("#dlg-exploit")
    expect(dlg).to_contain_text("print('choco')")
    expect(dlg).to_contain_text("lis-le en entier")
    dlg.get_by_role("button", name="Copier dans la cible").click()
    expect(page.locator("#xpl-title")).to_have_text("PoC GitHub : exploit.py")
    names = [f["name"] for f in api("GET", f"/api/workspaces/{target}/exploits")]
    assert "exploit.py" in names

    # Retiré depuis la fenêtre d'une CVE : le panneau de l'onglet suit
    page.evaluate("placardDialog({ cve: 'CVE-2021-41773' })")
    dlg.locator(".placard-entry summary").click()
    page.once("dialog", lambda d: d.accept())
    dlg.get_by_role("button", name="Retirer").click()
    expect(dlg).to_contain_text("Vide pour l'instant")
    expect(panel(page, "Placard à CVE")).to_contain_text("Vide pour l'instant")
