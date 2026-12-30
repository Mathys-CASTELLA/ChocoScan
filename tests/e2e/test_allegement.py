"""Ce qui garde l'interface légère : pistes groupées, outils absents repliés, menu « ⋯ », grands tableaux."""
import re

import pytest
from playwright.sync_api import expect

from .conftest import wait_js
from .test_parcours import tab, unfold

CVES = [f"CVE-2021-{41773 + i}" for i in range(12)]


def quest(qid, cat, title, **more):
    return {"id": qid, "line": "side", "cat": cat, "severity": "medium", "title": title, "status": "todo", "auto": False,
            "why": "", "command": "", "ref": "", **more}


def serve_quests(page, side):
    main = {**quest("main:foothold", "foothold", "Prendre pied sur la machine"), "line": "main", "auto": True, "current": True}
    page.route(re.compile(r"/quests$"), lambda r: r.fulfill(json={
        "quests": [main, *side], "main_done": 0, "main_total": 1, "current": main["title"], "probed": False, "os": "linux"}))


def add_findings(page, findings):
    """Résultats posés dans l'état de la page, comme s'ils venaient d'arriver du serveur."""
    page.evaluate("(found) => { S.state.findings = found; render(); }", findings)


@pytest.fixture
def cve_row(page, target):
    tab(page, "Recherche d'exploits")
    add_findings(page, [{"source": "cve", "title": f"{CVES[0]} Apache httpd 2.4.49", "cve": CVES[0], "confidence": "probable",
                         "checkable": True, "host": "127.0.0.1", "port": 80, "score": 9.8, "detail": "", "url": "", "cwes": ["CWE-22"]}])
    return page.locator("#extra tr", has_text=CVES[0])


def test_les_cve_d_un_service_tiennent_sur_une_piste(page, target):
    side = [quest(f"entry:{c}", "exploit", f"Exploiter {c}", cve=c, host="127.0.0.1", port=80, local=True,
                  command="searchsploit Apache httpd 2.4.49") for c in CVES]
    side += [quest(f"enum:{i}", "enum", f"Énumération {i}") for i in range(7)]
    serve_quests(page, side)
    tab(page, "Énumération")                                     # l'onglet ne garde que ce qui le concerne
    quests = page.locator(".quests")
    expect(quests).to_contain_text("Pistes (7)")
    expect(quests).to_contain_text("12 autre(s) piste(s) hors de cet onglet")
    expect(quests).not_to_contain_text(CVES[0])

    page.evaluate("S.state.services = [{ host: '127.0.0.1', port: 80 }]")
    quests.get_by_role("link", name="Voir dans le Tableau de bord").click()
    expect(quests).to_contain_text("Pistes (19)")
    expect(quests.locator(".quest", has_text="Exploiter CVE")).to_have_count(1)
    expect(quests).not_to_contain_text("Énumération 6")
    quests.get_by_text("+ 11 autre(s) CVE sur 127.0.0.1:80").click()
    expect(quests).to_contain_text(CVES[-1])
    expect(quests.locator("code", has_text="searchsploit Apache")).to_have_count(1)
    # Un job qui finit redessine l'onglet : ce qui était ouvert le reste
    page.evaluate("render({ keep: true })")
    expect(quests).to_contain_text(CVES[-1])
    quests.get_by_role("button", name="Voir tout (19 pistes)").click()
    expect(quests).to_contain_text("Énumération 6")
    expect(quests).not_to_contain_text("null")


def test_outils_absents_replies(page, target):
    tab(page, "Recon")
    # nikto est peut-être installé sur ce PC : le serveur ne donne alors aucune méthode d'installation
    page.evaluate("""() => { for (const t of S.reg.tools) t.installed = t.id !== "nikto";
      S.reg.tools.find((t) => t.id === "nikto").install_methods = [{ kind: "apt", command: "apt install nikto", available: true }]; render(); }""")
    expect(page.locator("#tool-grid .card", has_text="Nikto")).to_have_count(0)
    expect(page.locator("#tool-more")).to_contain_text("1 outil(s) absent(s) de ta machine")
    box = unfold(page, "absent(s) de ta machine")
    expect(box.locator(".card", has_text="Nikto").get_by_role("button", name="Installer")).to_be_visible()
    # Aucun outil installé : rien à replier, la liste est ouverte d'office
    tab(page, "Pivot")
    page.evaluate("""() => { for (const t of S.reg.tools) t.installed = false; render(); }""")
    expect(page.locator("#tool-more .card").first).to_be_visible()


def test_menu_des_actions_d_une_cve(page, cve_row):
    expect(cve_row.locator(".script-btns button")).to_have_text(["✔ Vérifier", "🎯 Adapter l'exploit", "⋯"])
    more = cve_row.get_by_role("button", name="Autres actions")
    more.click()
    menu = page.get_by_role("menu")
    expect(menu.get_by_role("menuitem")).to_have_text(["🗄️ PoC GitHub", "ⓘ Détails", "🔗 Preuve", "⬇ Vérification .sh"])
    expect(menu.get_by_role("menuitem").first).to_be_focused()
    page.keyboard.press("ArrowUp")
    expect(menu.get_by_role("menuitem").last).to_be_focused()
    page.keyboard.press("Escape")
    expect(menu).to_have_count(0)
    more.click()
    menu.get_by_role("menuitem", name="Détails").click()
    expect(page.locator("dialog[open]")).to_contain_text(CVES[0])
    expect(menu).to_have_count(0)


def test_menu_reste_dans_l_ecran_sur_telephone(page, cve_row):
    page.set_viewport_size({"width": 390, "height": 700})
    cve_row.get_by_role("button", name="Autres actions").click()
    box = page.get_by_role("menu").bounding_box()
    assert box["x"] >= 0 and box["y"] >= 0 and box["x"] + box["width"] <= 390 and box["y"] + box["height"] <= 700, box


def test_grand_tableau_affiche_par_tranches(page, target):
    tab(page, "Recon")
    add_findings(page, [{"source": "ffuf", "title": f"/page{i}", "url": f"http://127.0.0.1/page{i}", "status": 200,
                         "size": i, "detail": ""} for i in range(450)])
    rows = page.locator("#extra table.sortable tr:has(td)")
    expect(rows).to_have_count(200)
    expect(page.locator(".res-more")).to_contain_text("200 lignes affichées sur 450")
    page.get_by_role("button", name="Afficher 200 de plus").click()
    expect(rows).to_have_count(400)
    # Un redessin (nouveau résultat) ne ramène pas en haut de la liste
    page.locator(".res-wrap").evaluate("(el) => { el.scrollTop = 3000; }")
    wait_js(page, "R.top === 3000")
    page.evaluate("render({ keep: true })")
    expect(rows).to_have_count(400)
    assert page.locator(".res-wrap").evaluate("(el) => el.scrollTop") == 3000
    # Le filtre cherche dans tous les résultats, pas seulement les lignes affichées
    page.get_by_placeholder("Filtrer les résultats…").fill("page449")
    expect(rows).to_have_count(1)
    expect(page.locator(".res-more")).to_be_empty()


def test_panneau_ouvert_retenu(page, target):
    asked = []
    page.on("request", lambda r: asked.append(r.url) if r.url.endswith("/api/placard") else None)
    tab(page, "Recherche d'exploits")
    expect(page.locator(".fold", has_text="Placard à CVE")).to_be_visible()
    assert not asked                                             # fermé : aucune requête
    expect(unfold(page, "Placard à CVE")).to_contain_text("Vide pour l'instant")
    assert asked
    page.reload()
    wait_js(page, "typeof S !== 'undefined' && !!S.reg && !!S.state")
    tab(page, "Recherche d'exploits")
    expect(page.locator(".fold", has_text="Placard à CVE")).to_contain_text("Vide pour l'instant")


def test_searchsploit_propose_les_logiciels_trouves(page, target):
    """Le champ était rempli avec le nom de nmap (« Samba smbd 3.0.20-Debian ») : aucun résultat dans Exploit-DB."""
    page.route(re.compile(r"/exploit-queries$"), lambda r: r.fulfill(json={"queries": ["Samba 3.0.20", "vsftpd 2.3.4"]}))
    page.evaluate("runDialog(S.reg.tools.find((t) => t.id === 'searchsploit'))")
    field = page.locator("#run-fields input[name=query]")
    expect(field).to_have_value("Samba 3.0.20")
    expect(page.locator("#run-preview")).to_contain_text("'Samba 3.0.20'")
    assert page.locator("#dl-query option").evaluate_all("(o) => o.map((x) => x.value)") == ["Samba 3.0.20", "vsftpd 2.3.4"]
    page.keyboard.press("Escape")
    page.evaluate("runDialog(S.reg.tools.find((t) => t.id === 'searchsploit'), { query: 'nginx' })")
    expect(page.locator("#dl-query option")).to_have_count(2)
    expect(field).to_have_value("nginx")                          # ce qui est demandé reste en place
