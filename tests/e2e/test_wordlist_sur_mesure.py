"""Une wordlist faite avec les mots du site et les utilisateurs trouvés, sans rien recopier."""
import json
import re

from playwright.sync_api import expect


def test_des_mots_du_site_a_la_wordlist(page, api, target, box, tmp_path_factory):
    state = next(tmp_path_factory.getbasetemp().glob(f"**/{target}/state.json"))        # comme après un scan
    state.write_text(json.dumps({**json.loads(state.read_text(encoding="utf-8")), "urls": [box]}), encoding="utf-8")
    api("POST", f"/api/workspaces/{target}/creds", {"user": "svc_mirabelle", "secret": "x", "kind": "mot de passe"})
    page.reload()
    expect(page.locator("#ws-info")).to_contain_text("127.0.0.1")
    page.evaluate("goTab('osint')")
    panel = page.locator("#extra .panel", has=page.locator("h3", has_text="Mots-clés → mots de passe"))
    panel.get_by_role("button", name="Lire les mots du site").click()
    expect(page.locator("#run-preview")).to_contain_text("site-words")
    page.locator("#run-go").click()
    panel.get_by_role("button", name=re.compile(r"Mettre les \d+ mots du site")).click(timeout=20_000)
    panel.get_by_role("button", name="Mettre les utilisateurs trouvés (1)").click()
    keywords = panel.locator("textarea").first
    expect(keywords).to_have_value(re.compile(rf"^{target}\n(?:.*\n)*choco\n(?:.*\n)*mirabelle$"))
    panel.get_by_role("button", name="Générer").click()
    expect(panel).to_contain_text("déjà générés")
    assert api("GET", f"/api/workspaces/{target}")["osint_password_count"] > 10
