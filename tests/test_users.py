"""Utilisateurs récoltés automatiquement -> users.txt de la cible."""
from pathlib import Path

from fastapi.testclient import TestClient

from chocoscan.parsers import get_parser
from chocoscan.server import create_app
from chocoscan.workspace import Cred, DomUser, State, Workspace, all_users, merge_users

H = {"X-Token": "t"}

KERBRUTE = """2024/05/01 10:00:00 >  Using KDC(s):
2024/05/01 10:00:01 >  [+] VALID USERNAME:\t administrator@htb.local
2024/05/01 10:00:01 >  [+] VALID USERNAME:\t svc-alfresco@htb.local
"""
RPC = """user:[Administrator] rid:[0x1f4]
user:[sebastien] rid:[0x479]
index: 0x1 RID: 0x47a acb: 0x210 Account: lucinda\tName: Lucinda Berger\tDesc: (null)
index: 0x2 RID: 0x47b acb: 0x210 Account: marko\tName: Marko Novak\tDesc: Account created. Password set to Welcome123!
"""
NXC = """SMB  10.10.10.161  445  FOREST  [+] htb.local\\: 
SMB  10.10.10.161  445  FOREST  -Username-   -Last PW Set-   -BadPW-  -Description-
SMB  10.10.10.161  445  FOREST  andy         2019-09-22 22:44:16 0  
SMB  10.10.10.161  445  FOREST  mark         <never>             0        Temp password Summer2019
SMB  10.10.10.161  445  FOREST  1103: HTB\\santi (SidTypeUser)
SMB  10.10.10.161  445  FOREST  498: HTB\\Enterprise Read-only Domain Controllers (SidTypeGroup)
SMB  10.10.10.161  445  FOREST  1000: HTB\\FOREST$ (SidTypeUser)
"""
E4L = """  '1105':
    username: mike
    name: Mike
    description: (null)
  '1106':
    username: helpdesk
    description: helpdesk default pw
"""


def test_users_parser_formats(tmp_path):
    st = State(name="b", target="x")
    r = get_parser("users")(tmp_path / "j", KERBRUTE + RPC + NXC + E4L, st)
    names = {u.name: u for u in r.users}
    assert set(names) >= {"administrator", "svc-alfresco", "sebastien", "lucinda", "marko",
                          "andy", "mark", "santi", "mike", "helpdesk", "FOREST$"}
    assert "Enterprise" not in " ".join(names)                    # les groupes ne sont pas des comptes
    assert names["marko"].desc.startswith("Account created") and names["lucinda"].desc == ""
    assert names["mark"].desc == "Temp password Summer2019" and names["helpdesk"].desc == "helpdesk default pw"
    assert len([u for u in r.users if u.name.lower() == "administrator"]) == 1   # dédoublonné
    assert merge_users(st, r.users) == len(r.users)
    assert merge_users(st, r.users) == 0


def test_all_users_and_file(isolated_home):
    ws = Workspace("box")
    ws.create("10.10.10.161")
    ws.update(lambda st: (merge_users(st, [DomUser("svc"), DomUser("DC01$")]),
                          st.creds.append(Cred(id="aaaaaaaa", user="HTB\\bob", secret="x"))))
    st = ws.load()
    assert all_users(st) == ["svc", "bob"]                        # pas de compte machine, domaine retiré
    assert ws.users_file.read_text() == "svc\nbob\n"


def test_users_api_and_default_wordlist(isolated_home):
    with TestClient(create_app("t")) as c:
        c.post("/api/workspaces", headers=H, json={"name": "box", "target": "10.10.10.161", "domain": "htb.local"})
        prev = lambda tool: c.post("/api/workspaces/box/jobs", headers=H, json={"tool": tool, "preview": True}).json()["command"]
        assert "xato-net" in prev("asrep-roast")                  # rien trouvé : wordlist SecLists
        r = c.post("/api/workspaces/box/users", headers=H, json={"names": ["svc-alfresco", "andy", " ", "a b"]}).json()
        assert r["added"] == 2
        st = c.get("/api/workspaces/box", headers=H).json()
        assert st["user_count"] == 2 and st["users_file"].endswith("users.txt")
        assert st["users_file"] in prev("asrep-roast")              # la liste de la cible
        assert "xato-net" in prev("kerbrute-users")                 # kerbrute garde la grosse wordlist
        assert c.get("/api/workspaces/box/creds/userlist.txt", headers=H).text == "svc-alfresco\nandy\n"
        c.delete("/api/workspaces/box/users/ANDY", headers=H)
        assert [u.name for u in Workspace("box").load().users] == ["svc-alfresco"]
        dash = c.get("/api/workspaces/box/dashboard", headers=H).json()
        assert dash["counts"]["users"] == 1
