"""L'affichage en direct : changement de cible, saisie en cours et coupure de connexion."""
import re
import time
import urllib.request
import uuid

import pytest
from playwright.sync_api import expect

from .conftest import free_port, wait_ready
from .test_parcours import panel, tab

JOB_NMAP = {"tool": "nmap-quick", "values": {"target": "127.0.0.1"}}


def field(page, label):
    return page.locator("#extra label", has_text=label).locator("input, textarea").first


def wait_job(api, ws, job_id):
    for _ in range(100):
        job = next(j for j in api("GET", f"/api/workspaces/{ws}/jobs") if j["id"] == job_id)
        if job["status"] != "running":
            return job
        time.sleep(0.1)
    raise AssertionError("le job ne se termine pas")


def scan(page, api, ws):
    """Un scan lancé ailleurs (autre onglet, playbook) se termine pendant qu'on est sur la page."""
    job = api("POST", f"/api/workspaces/{ws}/jobs", JOB_NMAP)
    wait_job(api, ws, job["id"])
    expect(page.locator("#ws-info")).to_contain_text("2 services")
    expect(page.locator("#jobs li.done")).to_have_count(1)


@pytest.fixture
def two(api, page):
    """Deux cibles aux scopes différents ; la première est ouverte sur l'onglet Workspace."""
    names = [f"{x}-{uuid.uuid4().hex[:8]}" for x in ("alpha", "beta")]
    for name in names:
        api("POST", "/api/workspaces", {"name": name, "target": "127.0.0.1", "scope": ["127.0.0.1", f"{name}.test"]})
    page.reload()
    wait_ready(page)
    page.locator("#ws-select").select_option(names[0])
    tab(page, "Workspace")
    expect(field(page, "Scope")).to_have_value(re.compile(names[0]))
    return names


class Gate:
    """Retient les réponses de la fiche d'une cible jusqu'à open()."""
    def __init__(self, page, name):
        self.page, self.held, self.closed = page, [], True
        page.route(re.compile(rf"/api/workspaces/{name}$"), self.handle)

    def handle(self, route):
        if self.closed and route.request.method == "GET":
            self.held.append((route, route.fetch()))
        else:
            route.continue_()

    def wait(self):
        for _ in range(100):
            if self.held:
                return
            self.page.wait_for_timeout(50)
        raise AssertionError("la fiche n'a pas été demandée")

    def open(self):
        self.closed = False
        for route, response in self.held:
            route.fulfill(response=response)
        self.held = []


# ── Changer de cible pendant un chargement ───────────────────────────────────
def test_pendant_le_chargement_l_ancienne_fiche_n_est_plus_la(page, two, api):
    a, b = two
    gate = Gate(page, b)
    page.locator("#ws-select").select_option(b)
    gate.wait()
    # Sinon « Enregistrer » écrit le scope de A dans B
    save = page.locator("#extra").get_by_role("button", name="Enregistrer", exact=True)
    if save.count():
        save.first.click()
        page.wait_for_timeout(500)
    assert f"{a}.test" not in api("GET", f"/api/workspaces/{b}")["scope"]
    expect(page.locator("#extra")).to_be_empty()
    expect(page.locator("#ws-info")).to_contain_text("Chargement")
    gate.open()
    expect(field(page, "Scope")).to_have_value(re.compile(b))


def test_une_reponse_en_retard_ne_remplace_pas_la_nouvelle_cible(page, two):
    a, b = two
    page.locator("#ws-select").select_option(b)
    expect(field(page, "Scope")).to_have_value(re.compile(b))
    gate = Gate(page, a)
    page.locator("#ws-select").select_option(a)
    gate.wait()
    with page.expect_response(re.compile(rf"/api/workspaces/{b}$")):
        page.locator("#ws-select").select_option(b)
    expect(field(page, "Scope")).to_have_value(re.compile(b))
    gate.open()
    page.wait_for_timeout(500)
    expect(page.locator("#ws-select")).to_have_value(b)
    expect(field(page, "Scope")).to_have_value(re.compile(b))
    assert page.evaluate("[S.ws, S.state.name]") == [b, b]


def test_un_chargement_rate_se_dit_et_l_autre_cible_reste_ouvrable(page, two):
    a, b = two
    page.route(re.compile(rf"/api/workspaces/{b}$"), lambda r: r.fulfill(status=404, json={"detail": "panne simulée"}))
    page.locator("#ws-select").select_option(b)
    expect(page.locator("#ws-info")).to_contain_text("Chargement impossible")
    page.locator("#ws-select").select_option(a)
    expect(field(page, "Scope")).to_have_value(re.compile(a))


# ── Un job se termine pendant une saisie ─────────────────────────────────────
def test_un_job_qui_finit_garde_la_saisie_et_le_curseur(page, target, api):
    tab(page, "Workspace")
    header = field(page, "En-tête ajouté")
    header.fill("X-Bug-Bounty: mathys")
    header.evaluate("(el) => el.setSelectionRange(3, 3)")
    scan(page, api, target)
    expect(page.locator("#extra")).to_contain_text("OpenSSH")       # l'onglet s'est bien redessiné
    expect(header).to_have_value("X-Bug-Bounty: mathys")
    expect(header).to_be_focused()
    assert header.evaluate("(el) => el.selectionStart") == 3
    # La saisie restaurée s'enregistre, et l'enregistrement la solde
    page.locator("#extra").get_by_role("button", name="Enregistrer", exact=True).first.click()
    expect(page.locator("#toast")).to_contain_text("Workspace mis à jour")
    assert api("GET", f"/api/workspaces/{target}")["header"] == "X-Bug-Bounty: mathys"


def test_la_saisie_reste_dans_un_panneau_charge_apres_coup(page, target, api):
    tab(page, "OSINT")
    scope = page.locator("#extra textarea").first
    scope.fill("contoso.com")
    scan(page, api, target)
    expect(scope).to_have_value("contoso.com")


def test_type_et_cle_ssh_restent_ensemble(page, target, api):
    """Le type choisi change le champ du secret : les lignes de la clé ne doivent pas être recollées."""
    tab(page, "Identifiants")
    form = page.locator("#extra .cred-form").first
    form.locator("select").select_option("clé SSH")
    form.locator("textarea").fill("-----BEGIN KEY-----\nabc\n-----END KEY-----")
    scan(page, api, target)
    expect(form.locator("select")).to_have_value("clé SSH")
    expect(form.locator("textarea")).to_have_value("-----BEGIN KEY-----\nabc\n-----END KEY-----")


def test_un_ajout_valide_vide_toujours_le_champ(page, target, api):
    tab(page, "Active Directory")
    tab(page, "Identifiants")
    add = page.get_by_placeholder("Ajouter : jdoe, asmith…")
    add.fill("jdoe")
    add.press("Enter")
    expect(page.locator("#extra .chip", has_text="jdoe")).to_have_count(1)
    expect(add).to_have_value("")
    scan(page, api, target)
    expect(add).to_have_value("")


def test_la_saisie_ne_passe_pas_d_une_cible_a_l_autre(page, two):
    _, b = two
    field(page, "En-tête ajouté").fill("X-Secret: alpha")
    page.evaluate("refreshState({ keep: true })")
    page.locator("#ws-select").select_option(b)
    expect(field(page, "Scope")).to_have_value(re.compile(b))
    page.evaluate("refreshState({ keep: true })")
    expect(field(page, "En-tête ajouté")).to_have_value("")


# ── Coupure de la connexion temps réel ───────────────────────────────────────
def test_apres_une_coupure_les_jobs_et_la_console_se_rattrapent(page, target, api):
    net = {"cut": False, "socks": []}

    def relay(ws):
        if net["cut"]:
            ws.close()
            return
        ws.connect_to_server()
        net["socks"].append(ws)
    page.route_web_socket(re.compile(r"/ws\?"), relay)
    page.reload()
    wait_ready(page)
    expect(page.locator("#ws-info")).to_contain_text("127.0.0.1")
    tab(page, "Workspace")

    port = free_port()
    job = api("POST", f"/api/workspaces/{target}/jobs", {"tool": "ssrf-listener", "values": {"ssrf_port": str(port), "ws_dir": ""}})
    row = page.locator("#jobs li", has_text=re.compile("SSRF", re.I))
    expect(row).to_have_class(re.compile("running"))
    row.click()
    field(page, "En-tête ajouté").fill("X-Bug-Bounty: mathys")

    net["cut"] = True
    net["socks"][-1].close()
    page.wait_for_function("sock.readyState !== 1")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for _ in range(100):
        try:
            opener.open(f"http://127.0.0.1:{port}/pendant-la-coupure", timeout=5).read()
            break
        except OSError:
            time.sleep(0.1)
    api("DELETE", f"/api/workspaces/{target}/jobs/{job['id']}")
    wait_job(api, target, job["id"])
    expect(row).to_have_class(re.compile("running"))              # la page ne peut pas encore le savoir

    net["cut"] = False
    page.wait_for_function("sock.readyState === 1")
    expect(row).to_have_class(re.compile("cancelled"))
    expect(page.locator("#console")).to_contain_text("/pendant-la-coupure")
    expect(page.locator("#console-stop")).to_be_hidden()
    expect(field(page, "En-tête ajouté")).to_have_value("X-Bug-Bounty: mathys")


def test_une_installation_finie_sans_message_se_termine_a_l_ecran(page, target, api):
    """La fin est passée pendant une coupure : la reconnexion la rattrape, avec la sortie de l'échec."""
    page.evaluate("""() => { const vrai = finishInstall; window.perdu = 0;
      window.finishInstall = (j) => { if (window.perdu++ === 0) return; return vrai(j); }; }""")
    page.evaluate("wordlistDialog()")
    page.locator("#inst-body button", has_text="Télécharger").last.click()      # le proxy du test ne mène nulle part
    expect(page.locator("#inst-status")).to_contain_text("Téléchargement")
    page.wait_for_function("window.perdu > 0")
    expect(page.locator("#inst-status")).to_contain_text("Téléchargement")
    page.evaluate("resync()")
    expect(page.locator("#inst-status")).to_contain_text("Échec (code 1)")
    expect(page.locator("#inst-log")).to_contain_text("✗")
