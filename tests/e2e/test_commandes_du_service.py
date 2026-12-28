"""D'un port ouvert aux commandes de la checklist, en un clic."""
import json
import re

from playwright.sync_api import expect


def test_du_port_ouvert_a_ses_commandes(page, api, target, tmp_path_factory):
    state = next(tmp_path_factory.getbasetemp().glob(f"**/{target}/state.json"))        # comme après un scan
    saved = json.loads(state.read_text(encoding="utf-8"))
    saved["services"] = [{"host": "10.10.10.7", "port": 2525, "name": "smtp"}, {"host": "10.10.10.7", "port": 11211, "name": "memcached"}]
    state.write_text(json.dumps(saved), encoding="utf-8")
    page.reload()
    expect(page.locator("#ws-info")).to_contain_text("2 services")

    page.evaluate("goTab('dashboard')")
    page.locator(".port", has_text="11211").get_by_role("button", name="Commandes").click()
    notes = page.locator("#notes")
    expect(notes.locator(".n-focus")).to_contain_text("10.10.10.7 · 11211/tcp memcached")
    expect(notes.locator(".n-sec")).to_have_count(1)
    first = notes.locator(".n-items li").first                                         # la case du service, en tête
    expect(first).to_have_class(re.compile("hit"))
    expect(first).to_contain_text("Memcached")
    expect(first.locator("code")).to_contain_text("10.10.10.7")                        # l'IP du service, pas celle de la cible
    expect(first).to_be_in_viewport()                                                  # sous les onglets : la page y descend
    first.locator("input").check()
    expect(notes.locator(".n-items li.done")).to_have_count(1)
    expect(notes.locator(".n-focus")).to_be_visible()

    page.evaluate("goTab('workspace')")
    page.locator("tr", has_text="2525/tcp").get_by_role("button", name="Commandes").click()
    expect(notes.locator(".n-focus")).to_contain_text("remplace-le par 2525")
    expect(notes.locator(".n-sec")).to_contain_text("Mail")
    notes.get_by_role("button", name="Toute la checklist").click()
    expect(notes.locator(".n-focus")).to_have_count(0)
    assert notes.locator(".n-sec").count() > 5
