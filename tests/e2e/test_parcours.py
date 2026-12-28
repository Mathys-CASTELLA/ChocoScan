"""Le parcours d'une box, clic par clic : cible, recon, reverse shell, flag, Repeater, writeup."""
import getpass
import re
import subprocess
import time
import urllib.request

import pytest
from playwright.sync_api import TimeoutError as PlaywrightTimeout, expect

from .conftest import free_port, needs_nc


def tab(page, label):
    page.locator("#tabs button", has_text=label).click()


def panel(page, title):
    return page.locator(".panel", has=page.locator("h3", has_text=title)).first


def unfold(page, title):
    """Ouvre un panneau replié et le renvoie."""
    box = page.locator("details.fold", has=page.locator("summary strong", has_text=title)).first
    if box.get_attribute("open") is None:
        box.locator("summary").first.click()
    return box


def test_creer_une_cible_depuis_la_fenetre(page):
    page.locator("#ws-new, #ws-new-2").locator("visible=true").first.click()
    form = page.locator("#form-ws")
    form.locator("[name=name]").fill("creee-a-la-main")
    form.locator("[name=target]").fill("127.0.0.1")
    form.get_by_role("button", name="Créer").click()
    expect(page.locator("#ws-select")).to_have_value("creee-a-la-main")
    expect(page.locator("#ws-info")).to_contain_text("127.0.0.1")


def run_nmap(page):
    tab(page, "Recon")
    page.locator("#tool-grid .card", has_text="Nmap rapide").get_by_role("button", name="Lancer").click()
    expect(page.locator("#run-preview")).to_contain_text("-oX")
    page.locator("#run-go").click()
    expect(page.locator("#ws-info")).to_contain_text("2 services")


def test_recon_remplit_la_fiche(page, target):
    run_nmap(page)
    tab(page, "Workspace")
    expect(page.locator("#extra")).to_contain_text("OpenSSH")
    expect(page.locator("#extra")).to_contain_text("nginx")


@pytest.mark.parametrize("width", [1440, 390], ids=["bureau", "mobile"])
def test_tous_les_onglets_s_ouvrent(page, target, width):
    run_nmap(page)
    page.set_viewport_size({"width": width, "height": 900})
    tabs = page.locator("#tabs button")
    assert tabs.count() >= 15
    too_wide = []
    for i in range(tabs.count()):
        tabs.nth(i).click()
        expect(tabs.nth(i)).to_have_class(re.compile("active"))
        # Un onglet vide = un rendu qui a planté en route
        page.wait_for_function("document.querySelector('#extra').childElementCount"
                               " + document.querySelector('#tool-grid').childElementCount > 0")
        try:                                    # la mise en page finit de se poser après le rendu
            page.wait_for_function("document.documentElement.scrollWidth <= innerWidth", timeout=2000)
        except PlaywrightTimeout:
            too_wide.append(tabs.nth(i).inner_text())
    assert not too_wide, f"débordement horizontal à {width} px : {too_wide}"


# Une valeur affichée telle quelle (les commandes, elles, contiennent « /dev/null »)
STRAY = re.compile(r"(?<!/)\b(?:null)+\b|\bundefined\b|\bNaN\b|\[object ")


def test_tout_deplier_n_affiche_aucune_valeur_brute(page, target, api):
    api("POST", f"/api/workspaces/{target}/journal", {"kind": "foothold", "text": "shell www"})
    page.evaluate("refreshState()")
    tabs = page.locator("#tabs button")
    for i in range(tabs.count()):
        tabs.nth(i).click()
        page.wait_for_timeout(200)              # les panneaux se remplissent après leur requête
        page.evaluate("document.querySelectorAll('section.left details:not([open]) > summary').forEach((s) => s.click())")
        page.wait_for_timeout(200)
        found = STRAY.search(page.locator("section.left").inner_text())
        assert not found, f"« {found[0]} » affiché dans l'onglet {tabs.nth(i).inner_text()}"
    # Une quête sur une ligne se déplie sur son explication
    tab(page, "Post-exploitation")
    expect(page.locator(".quest.mini", has_text="Élever les privilèges").locator("p").first).to_be_visible()


@pytest.mark.parametrize("text, shown", [("DB_PASSWORD=Sup3r!", "DB_PASSWORD"), ("Docker version 24.0.7", "Docker Engine")])
def test_chercher_les_secrets_dans_un_texte_colle(page, target, text, shown):
    tab(page, "Accès initial")
    secrets = unfold(page, "Secrets de l'environnement")
    secrets.locator("textarea").fill(text)
    secrets.get_by_role("button", name="Chercher les secrets").click()
    expect(secrets.locator("table")).to_contain_text(shown)
    assert not STRAY.search(secrets.inner_text())


def test_un_port_mal_tape_est_nomme(page, target):
    refused = "(port) => api(`/api/revshells?lhost=10.10.14.7&lport=${port}`).catch((e) => e.message)"
    assert page.evaluate(refused, "44a4") == page.evaluate(refused, "") == "Valeur refusée : lport"
    assert "Port" in page.evaluate(refused, "99999")


@pytest.mark.parametrize("button, dialog", [
    ("#overview-btn", "#dlg-overview"), ("#sessions-btn", "#dlg-sessions"), ("#repeater-btn", "#dlg-repeater"),
    ("#codec-btn", "#dlg-codec"), ("#prefs-btn", "#dlg-prefs"), ("#remote-btn", "#dlg-remote")])
def test_les_fenetres_du_haut_s_ouvrent_et_se_ferment(page, target, button, dialog):
    page.locator(button).click()
    expect(page.locator(dialog)).to_be_visible()
    page.keyboard.press("Escape")
    expect(page.locator(dialog)).to_be_hidden()


@needs_nc
def test_reverse_shell_puis_flag_puis_writeup(page, target, api, tmp_path):
    flag = "3f9a1c7be2d84056a1b2c3d4e5f60718"
    (tmp_path / "user.txt").write_text(flag + "\n")
    tab(page, "Accès initial")
    block = panel(page, "Reverse shells")
    block.locator("input").first.fill("127.0.0.1")
    port = api("GET", f"/api/workspaces/{target}/shells")["next_port"]
    block.locator("input").nth(1).fill(str(port))
    block.get_by_role("button", name="Tout préparer").click()
    expect(block).to_contain_text("Payload servi")
    expect(page.locator("#console")).to_contain_text(re.compile("listening", re.I))
    # L'onglet se redessine (un job qui finit, par exemple) : la saisie et la commande restent
    page.evaluate("render()")
    expect(block).to_contain_text("Payload servi")
    expect(block.locator("input").first).to_have_value("127.0.0.1")
    # Deuxième clic : rien de plus n'est lancé
    block.get_by_role("button", name="Tout préparer").click()
    expect(block).to_contain_text("réutilisé")
    assert sorted(j["tool"] for j in api("GET", f"/api/workspaces/{target}/jobs")) == ["listener", "serve-peas"]

    # La « cible » exécute exactement la commande affichée
    cmd = block.locator(".shell pre").first.inner_text()
    page.locator("#path summary").click()
    victim = subprocess.Popen(["bash", "-c", cmd], cwd=tmp_path, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        page.wait_for_function("SH.list.some((s) => s.connected)")
        expect(page.locator("#path")).to_contain_text("shell ouvert")          # l'encart suit sans rien redessiner
        page.locator("#stdin").fill("id")
        page.locator("#stdin").press("Enter")
        expect(page.locator("#path")).to_contain_text(f"shell ouvert ({getpass.getuser()})")   # et dit qui tu es
        page.locator("#stdin").fill("echo choco$((40+2))")
        page.locator("#stdin").press("Enter")
        expect(page.locator("#console")).to_contain_text("choco42")
        page.locator("#stdin").fill("cat user.txt")
        page.locator("#stdin").press("Enter")
        banner = page.locator("#flag-banner")
        expect(banner).to_contain_text("user.txt noté dans le journal")
        expect(banner).to_contain_text(flag)
        expect(banner.get_by_role("button", name="Enregistrer le flag")).to_have_count(0)
    finally:
        victim.kill()

    tab(page, "Journal")
    # L'accès et le flag sont déjà là, sans un clic
    expect(page.locator("#extra .k-foothold")).to_contain_text("Reverse shell reçu")
    expect(page.locator("#extra .k-foothold")).to_contain_text("nc -lvnp")
    expect(page.locator("#extra .k-flag")).to_have_count(1)
    page.locator("#extra label", has_text="Inclure les flags en clair").locator("input").check()
    page.locator("#extra").get_by_role("button", name="Aperçu").click()
    expect(page.locator(".j-preview")).to_contain_text(flag)


def test_repeater_preuve_liee_jusqu_au_rapport_et_scope(page, target, box):
    page.locator("#repeater-btn").click()
    dlg = page.locator("#dlg-repeater")
    dlg.locator(".rep-urlin").fill(f"{box}/?id=choco")
    dlg.get_by_role("button", name="Envoyer").click()
    expect(dlg.locator(".rep-out")).to_contain_text("chemin=/?id=choco")
    dlg.get_by_role("button", name="Lier à un résultat").click()
    link = page.locator("#dlg-exploit")
    link.locator(".proof-new").fill("Injection SQL sur id")
    link.get_by_role("button", name="Noter et lier").click()
    expect(page.locator("#toast")).to_contain_text("preuve liée")

    dlg.locator(".rep-urlin").fill("http://hors-scope.example/")
    dlg.get_by_role("button", name="Envoyer").click()
    expect(page.locator("#toast")).to_contain_text(re.compile("scope", re.I))

    page.keyboard.press("Escape")
    tab(page, "Journal")
    expect(page.locator("#extra")).to_contain_text("Injection SQL sur id")

    # Le résultat garde la requête exacte, et le brouillon de rapport la reprend
    tab(page, "Exploits")
    row = page.locator("#extra tr", has_text="Injection SQL sur id")
    row.get_by_role("button", name="Preuve").click()
    expect(link.locator(".proof-text").first).to_contain_text("GET /?id=choco HTTP/1.1")
    link.get_by_role("button", name="Fermer").click()
    row.get_by_role("button", name="Rapport").click()
    expect(link.locator(".report-md")).to_contain_text("GET /?id=choco HTTP/1.1")
    expect(link.locator(".report-md")).to_contain_text("chemin=/?id=choco")


def test_la_sortie_recue_pendant_le_chargement_du_log_reste(page, target):
    """Log lu avant la première ligne mais affiché après la fin du job : rien ne se perd, rien ne se double."""
    def slow(route):
        res = route.fetch()
        time.sleep(1.5)
        route.fulfill(response=res)
    page.route("**/log?raw=1", slow)
    run_nmap(page)
    console = page.locator("#console")
    expect(console).to_contain_text("22/tcp open ssh")
    assert console.inner_text().count("22/tcp open ssh") == 1
    assert console.inner_text().count("$ ") == 1


def test_extrait_de_console_lie_a_un_resultat(page, target):
    run_nmap(page)
    expect(page.locator("#console")).to_contain_text("22/tcp open ssh")
    page.locator("#flt").fill("22/tcp")
    page.locator("#flt-proof").click()
    link = page.locator("#dlg-exploit")
    link.locator(".proof-new").fill("SSH exposé")
    link.get_by_role("button", name="Noter et lier").click()
    expect(page.locator("#toast")).to_contain_text("preuve liée")
    tab(page, "Exploits")
    page.locator("#extra tr", has_text="SSH exposé").get_by_role("button", name="Preuve").click()
    expect(link).to_contain_text("Extrait de la sortie")
    expect(link.locator(".proof-text").last).to_have_text("22/tcp open ssh")


def test_mission_coffre_partage_et_chemin_d_attaque(page, target, api):
    """Un identifiant trouvé sur une cible sert sur la suivante, et la carte relie les deux."""
    api("POST", f"/api/workspaces/{target}/creds", {"user": "svc_choco", "secret": "Noctali!42", "source": "config.php"})
    inner = f"{target}-dc"
    page.locator("#ws-new").click()
    form = page.locator("#form-ws")
    form.locator("[name=name]").fill(inner)
    form.locator("[name=target]").fill("172.16.1.10")
    form.locator("[name=via]").fill(target)
    form.get_by_role("button", name="Créer").click()
    expect(page.locator("#ws-select")).to_have_value(inner)

    tab(page, "Identifiants")
    vault = panel(page, "Coffre de la mission")
    expect(vault).to_contain_text("svc_choco")
    expect(vault).not_to_contain_text("Noctali!42")            # masqué tant qu'on ne clique pas
    vault.get_by_role("button", name="Utiliser ici").click()
    expect(panel(page, "Coffre de la mission")).to_contain_text("déjà ici")
    page.locator("#extra select.valid").select_option("true")
    expect(panel(page, "Coffre de la mission").locator(".badge.ok")).to_have_text(inner)

    tab(page, "Workspace")
    expect(page.locator(".chain-node")).to_have_count(3)        # toi, la première cible, le DC
    expect(page.locator(".chain-edge.pivot")).to_contain_text("svc_choco")
    page.locator("#overview-btn").click()
    page.locator("#dlg-overview .chain-node", has_text=target).first.click()
    expect(page.locator("#ws-select")).to_have_value(target)


def test_quetes_apres_acces(page, target, api):
    """Le journal de quêtes suit le parcours : sonde (via l'API) puis validation d'une quête principale."""
    # On alimente l'état comme après un accès : un pied-à-terre et une sonde PrivEsc.
    api("POST", f"/api/workspaces/{target}/journal", {"kind": "foothold", "text": "shell www"})
    api("POST", f"/api/workspaces/{target}/quests/probe", {"os": "linux", "text":
        "uid=1000(www) gid=1000(www) groups=1000(www),999(docker)\n"
        "==SUDO==\n(root) NOPASSWD: /usr/bin/find\n==SUID==\n/usr/bin/bash\n"})
    tab(page, "Post-exploitation")
    quests = panel(page, "Quêtes")
    expect(quests).to_contain_text("Prendre pied sur la machine")
    expect(quests).to_contain_text("Élever les privilèges")
    # Une piste d'élévation apparaît avec sa commande prête
    find = quests.locator(".quest", has_text="sudo NOPASSWD: find")
    expect(find).to_contain_text("-exec /bin/sh")
    # Cocher une piste la marque faite sans recharger la page
    find.get_by_role("checkbox").check()
    expect(find).to_have_class(re.compile("done"))
    # La quête principale « flag utilisateur » n'a pas de case à cocher (validée toute seule)
    user = quests.locator(".quest", has_text="flag utilisateur")
    expect(user.get_by_role("checkbox")).to_have_count(0)


def test_console_affichage_progressif_identique_au_complet(page):
    """Ajouter les lignes au fil de l'eau donne exactement la même console que tout redessiner."""
    out = page.evaluate(r"""() => {
      const c = document.querySelector("#console"), count = document.querySelector("#flt-count");
      const flt = document.querySelector("#flt"), imp = document.querySelector("#flt-imp");
      const peas = ["linpeas\n", "\x1b[1;31;103mSUID vim\x1b[0m\n", "\x1b[1;31mpiste\x1b[0m\n", "banal\n"];
      const cases = {
        simple: [["un\ndeux\n", "trois\nqua", "tre\n", "$ "], "", false],
        couleurs: [["\x1b[31mrouge\n", "encore rouge\x1b[0m\n", "CVE-2021-41773 password=x\n"], "", false],
        filtre: [["22/tcp open\nbruit\n", "80/tcp open\n", "443/tcp"], "tcp", false],
        importants: [["banal\n", "[+] trouvé\n", "banal\n", "[+] fin"], "", true],
        linpeas: [["\x1b[1;31mavant\x1b[0m\n", ...peas, ...peas], "", false],
        linpeas_tri: [[...peas, ...peas], "", true],
        progression: [["debut\n", "1%\r", "2%\r", "3%", "\r4%\r", "fin\n"], "", false],
        longue: [Array.from({ length: 13 }, (_, i) => Array.from({ length: 499 }, (_, j) => `l${i}-${j}\n`).join("")), "", false],
      };
      const bad = [];
      for (const [name, [chunks, q, only]] of Object.entries(cases)) {
        flt.value = q; imp.checked = only;
        C.imp = jobImportant(null);
        consoleReset();
        for (const x of chunks) { consoleFeed(x); renderConsole(); }
        const live = [c.innerHTML, count.textContent];
        consoleReset(chunks.join("")); renderConsole();
        if (live[0] !== c.innerHTML || live[1] !== count.textContent) bad.push([name, live[1], count.textContent]);
        if (name === "longue" && c.children.length !== 5000) bad.push([name, c.children.length]);
        if (name === "progression" && c.textContent !== "debutfin") bad.push([name, c.textContent]);
      }
      flt.value = ""; imp.checked = false; consoleReset(); renderConsole();
      return bad;
    }""")
    assert out == []


def test_adapter_un_exploit(page, target, api):
    api("PUT", f"/api/workspaces/{target}/exploits/poc.py", {"content": 'RHOST = "127.0.0.1"\nlport = 4444\n'})
    page.evaluate("() => showExploit({name: 'poc.py', edb: '1', path: 'poc.py'})")
    expect(page.locator("#xpl-body pre")).to_contain_text("RHOST")
    assert not STRAY.search(page.locator("#xpl-body").inner_text())
    page.get_by_role("button", name="🎯 Adapter à la cible").click()
    expect(page.locator(".adapt-table tr")).to_have_count(3)
    advice = {"target": "127.0.0.1:21", "kev": True, "candidates": [{"kind": "edb", "ref": "1", "label": "EDB-1", "url": ""}],
              "msf": [{"module": "exploit/a/b", "resource": "use exploit/a/b\nrun\n"}]}
    page.route("**/access/advice*", lambda route: route.fulfill(json=advice))
    page.evaluate("() => accessDialog({cve: 'CVE-1', host: '127.0.0.1', port: 21})")
    expect(page.locator("#xpl-body")).to_contain_text("use exploit/a/b")


def test_ouvrir_msfconsole_depuis_un_module(page, target, api):
    """Le bouton « Ouvrir msfconsole » pose les mêmes options que le bloc à copier."""
    advice = {"target": "127.0.0.1:21", "host": "127.0.0.1", "port": 21, "kev": False,
              "candidates": [], "msf": [{"module": "exploit/a/b", "resource": "use exploit/a/b\nrun\n"}]}
    page.route("**/access/advice*", lambda route: route.fulfill(json=advice))
    page.evaluate("() => accessDialog({cve: 'CVE-1', host: '127.0.0.1', port: 21})")
    expect(page.get_by_role("button", name="▶ Ouvrir msfconsole")).to_be_visible()

    sent = []

    def record(route):
        sent.append(route.request.post_data_json)
        route.fulfill(status=400, json={"detail": "msfconsole n'est pas installé (paquet metasploit-framework)"})

    page.route("**/access/msf/launch", record)
    page.get_by_role("button", name="▶ Ouvrir msfconsole").click()
    expect(page.locator("#toast")).to_contain_text("msfconsole")
    assert sent == [{"module": "exploit/a/b", "rhost": "127.0.0.1", "rport": 21}]


def test_lancer_un_exploit_edb_depuis_sa_fiche(page, target, api):
    """Un exploit récupéré se lance depuis sa fiche, comme dans l'Atelier Scripts."""
    api("PUT", f"/api/workspaces/{target}/exploits/hello.py",
        {"content": "import sys\nprint('cible', sys.argv[1:])\n"})
    page.evaluate("() => showExploit({name: 'hello.py', edb: '1', path: 'hello.py'})")
    page.get_by_role("button", name="▶ Lancer").click()
    expect(page.locator("#jobs li.done")).to_have_count(1)
    expect(page.locator("#console-title")).to_contain_text("hello.py")


def test_tenter_lacces_depuis_le_plan(page, target, api):
    """« ▶ Tenter l'accès » prend le meilleur candidat de la cible et le lance direct."""
    plan = {"targets": [{"cve": "CVE-2011-2523", "host": "127.0.0.1", "port": 21, "target": "127.0.0.1:21",
                         "confidence": "probable", "kev": True}]}
    page.route("**/access/plan", lambda route: route.fulfill(json=plan))
    tab(page, "Exploits")
    expect(page.locator("#extra")).to_contain_text("Par où commencer")

    sent = []

    def attempt(route):
        sent.append(route.request.post_data_json)
        route.fulfill(json={"id": "job-attempt", "kind": "metasploit", "module": "exploit/unix/ftp/vsftpd_234_backdoor",
                            "status": "running", "command": "msfconsole -q -x use exploit/..."})
    page.route("**/access/attempt", attempt)
    page.route(re.compile(r"/api/workspaces/.*/jobs$"),
              lambda route: route.fulfill(json=[{"id": "job-attempt", "status": "running",
                                                 "command": "msfconsole -q -x use exploit/unix/ftp/vsftpd_234_backdoor"}]))
    page.get_by_role("button", name="▶ Tenter l'accès").click()
    expect(page.locator("#toast")).to_contain_text("msfconsole")
    assert sent == [{"cve": "CVE-2011-2523", "host": "127.0.0.1", "port": 21}]
    expect(page.locator("#console-title")).to_contain_text("vsftpd_234_backdoor")


@needs_nc
def test_tenter_lelevation_envoie_la_meilleure_piste(page, target, api, tmp_path):
    """« ▶ Tenter l'élévation » envoie la meilleure piste de privesc dans le shell actif."""
    tab(page, "Accès initial")
    block = panel(page, "Reverse shells")
    block.locator("input").first.fill("127.0.0.1")
    port = api("GET", f"/api/workspaces/{target}/shells")["next_port"]
    block.locator("input").nth(1).fill(str(port))
    block.get_by_role("button", name="Tout préparer").click()
    expect(block).to_contain_text("Payload servi")
    expect(page.locator("#console")).to_contain_text(re.compile("listening", re.I))   # écoute avant de connecter
    cmd = block.locator(".shell pre").first.inner_text()
    victim = subprocess.Popen(["bash", "-c", cmd], cwd=tmp_path, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        page.wait_for_function("SH.list.some((s) => s.connected)")
        api("POST", f"/api/workspaces/{target}/quests/probe", {"os": "linux", "text":
            "uid=1000(www) gid=1000(www) groups=1000(www)\n"
            "==SUDO==\n(root) NOPASSWD: /usr/bin/find\n==SUID==\n/usr/bin/bash\n"})
        tab(page, "Post-exploitation")
        page.get_by_role("button", name="▶ Tenter l'élévation").click()
        expect(page.locator("#console")).to_contain_text("-exec /bin/sh")
    finally:
        victim.kill()


def test_par_ou_commencer(page, target):
    plan = {"targets": [{"cve": "CVE-2011-2523", "host": "127.0.0.1", "port": 21, "target": "127.0.0.1:21",
                         "confidence": "probable", "kev": True}]}
    page.route("**/access/plan", lambda route: route.fulfill(json=plan))
    page.locator('#tabs [data-phase="exploits"]').click()
    expect(page.locator("#extra")).to_contain_text("Par où commencer")
    expect(page.locator("#extra")).to_contain_text("CVE-2011-2523")


def test_mode_quete_se_coupe(page, target):
    page.locator('#tabs [data-phase="enum"]').click()
    expect(page.locator(".quests")).to_contain_text("Prendre pied sur la machine")
    page.locator("#quest-toggle").click()
    expect(page.locator("#quest-toggle")).to_contain_text("coupées")
    expect(page.locator(".quests")).to_have_count(0)
    page.locator("#quest-toggle").click()
    expect(page.locator(".quests")).to_contain_text("Prendre pied sur la machine")


def test_ecoute_ssrf_visible_sans_l_arreter(page, target, api):
    port = free_port()
    job = api("POST", f"/api/workspaces/{target}/jobs",
              {"tool": "ssrf-listener", "values": {"ssrf_port": str(port), "ws_dir": ""}})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        for path in ("premiere", "seconde"):       # la seconde arrive pendant la pause entre deux lectures
            for _ in range(100):                   # l'écoute met un instant à s'ouvrir
                try:
                    opener.open(f"http://127.0.0.1:{port}/{path}", timeout=5).read()
                    break
                except OSError:
                    time.sleep(0.1)
        tab(page, "Workspace")
        expect(page.locator("#extra")).to_contain_text("/premiere")
        expect(page.locator("#extra")).to_contain_text("/seconde")
        assert [j["status"] for j in api("GET", f"/api/workspaces/{target}/jobs") if j["id"] == job["id"]] == ["running"]
    finally:
        api("DELETE", f"/api/workspaces/{target}/jobs/{job['id']}")
