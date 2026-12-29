"""Formats de secrets courants (PHP, Unattend, lignes de commande) et groupes Windows."""

import base64

import pytest

from chocoscan import postexploit


def _pairs(text):
    return {(f.get("user"), f["value"]) for f in postexploit.scan_secrets(text)}


@pytest.mark.parametrize("text, expected", [
    ("define( 'DB_USER', 'wpuser' );\ndefine( 'DB_PASSWORD', 'Sup3rWp!' );", ("wpuser", "Sup3rWp!")),
    ("'db' => ['username' => 'app', 'password' => 'Arr4yPass!'],", ("app", "Arr4yPass!")),
    ("sshpass -p 'Sh4Pass!' ssh bob@10.0.0.2", ("bob", "Sh4Pass!")),
    ("mysql -u root -pR00tDb!pw app", ("root", "R00tDb!pw")),
    ("curl -u admin:Curl!Pass9 http://127.0.0.1:8080/api", ("admin", "Curl!Pass9")),
    ("net user svc_web N3tUser!pw /add", ("svc_web", "N3tUser!pw")),
    ("$s = ConvertTo-SecureString 'P5Sec!ure' -AsPlainText -Force", (None, "P5Sec!ure")),
    ("DATABASE_URL=postgres://app:Url%21Pass7@db:5432/app", ("app", "Url!Pass7")),
    ("<Password><Value>Un4ttend!</Value><PlainText>true</PlainText></Password>\n<Username>svc</Username>",
     ("svc", "Un4ttend!")),
])
def test_password_is_read_with_its_login(text, expected):
    assert expected in _pairs(text)
    cred = next(c for c in postexploit.findings_to_creds(postexploit.scan_secrets(text))
                if c["secret"] == expected[1])
    assert cred["kind"] == "mot de passe"


def _passwords(text):
    return [(c["user"], c["secret"]) for c in postexploit.findings_to_creds(postexploit.scan_secrets(text))
            if c["kind"] == "mot de passe"]


NEW_CRED = "New-Object System.Management.Automation.PSCredential"


@pytest.mark.parametrize("text, expected", [
    # formulaire et URL : un champ s'arrête au « & »
    ("username=bob&password=Summer2024%21&submit=Login", ("bob", "Summer2024!")),
    ("password=Summer2024!&login=bob%40box.htb", ("bob@box.htb", "Summer2024!")),
    ("csrf_token=0a1b2c3d&user=bob&password=Summer2024!", ("bob", "Summer2024!")),
    ('"GET /login?user=bob&password=Summer2024! HTTP/1.1" 200 512', ("bob", "Summer2024!")),
    # page web : caractères échappés
    ("/login?user=bob&amp;password=Summer2024!&amp;next=/", ("bob", "Summer2024!")),
    ("<div data-db='{&quot;user&quot;:&quot;bob&quot;,&quot;password&quot;:&quot;Summer2024!&quot;}'>", ("bob", "Summer2024!")),
    ("{&#34;user&#34;: &#34;bob&#34;, &#34;password&#34;: &#34;Summer2024!&#34;}", ("bob", "Summer2024!")),
    # plusieurs champs sur une ligne
    ("auth=ok user=bob password=Summer2024! ip=10.0.0.1", ("bob", "Summer2024!")),
    ("Server=db;Uid=bob;Database=app;Password=Summer2024!;", ("bob", "Summer2024!")),
    ("Password=Summer2024!;Server=db;Login=bob", ("bob", "Summer2024!")),
    # PowerShell
    (f"$username = \"bob\"\n$password = ConvertTo-SecureString \"Summer2024!\" -AsPlainText -Force\n"
     f"$cred = {NEW_CRED} ($username, $password)", ("bob", "Summer2024!")),
    (f"$user = 'other'\n$p = ConvertTo-SecureString 'Summer2024!' -AsPlainText -Force\n{NEW_CRED}('CORP\\bob', $p)",
     ("CORP\\bob", "Summer2024!")),
    (f"{NEW_CRED} -ArgumentList \"bob\", (ConvertTo-SecureString \"Summer2024!\" -AsPlainText -Force)", ("bob", "Summer2024!")),
    # mot de passe comparé ou affecté dans un programme
    ("if user == 'bob' and password == 'Summer2024!':", ("bob", "Summer2024!")),
    ('username := "bob"\npassword := "Summer2024!"', ("bob", "Summer2024!")),
    # le login de la ligne de commande n'est pas remplacé par celui d'un autre fichier
    ("mysql -u bob -pSummer2024! app\nuser=other\npassword=Summer2024!", ("bob", "Summer2024!")),
    ("sshpass -p 'Summer2024!' ssh srv\nuser=bob\npassword=Summer2024!", ("bob", "Summer2024!")),
    ("bob_user=bob\nbob_passwd=Summer2024!", ("bob", "Summer2024!")),
    # commentaire en fin de ligne, reste de la commande
    ("DB_USER=bob\nDB_PASSWORD=Summer2024!   # production", ("bob", "Summer2024!")),
    ("user: bob\npassword: Summer2024! # production", ("bob", "Summer2024!")),
    ("PGPASSWORD=Summer2024! psql -h 127.0.0.1 -U bob app", ("bob", "Summer2024!")),
    ("export APP_USER=bob; export APP_PASSWORD=Summer2024!; ./run.sh", ("bob", "Summer2024!")),
    ("docker run -e MYSQL_USER=bob -e MYSQL_PASSWORD=Summer2024! mysql", ("bob", "Summer2024!")),
    ("mysql --user=bob --password=Summer2024! app", ("bob", "Summer2024!")),
    ("mount -t cifs -o username=bob,password=Summer2024!,vers=3.0 //srv/x /mnt", ("bob", "Summer2024!")),
    ("user = 'bob'\nif token == saved and password == 'Summer2024!':", ("bob", "Summer2024!")),
    # fichiers que « Secrets du $HOME » affiche, et fichiers de configuration en XML
    ("machine box.htb login bob password Summer2024!", ("bob", "Summer2024!")),
    ("machine box.htb\n  login bob\n  password Summer2024!\n", ("bob", "Summer2024!")),
    ("localhost:5432:app:bob:Summer2024!", ("bob", "Summer2024!")),
    ('<add key="DbUser" value="bob"/>\n<add key="DbPassword" value="Summer2024!"/>', ("bob", "Summer2024!")),
    ('<property name="password" value="Summer2024!"/>\n<property name="username" value="bob"/>', ("bob", "Summer2024!")),
    # historique des commandes
    ("smbclient //10.0.0.5/x -U 'bob%Summer2024!'", ("bob", "Summer2024!")),
    ("echo 'Summer2024!' | su - bob", ("bob", "Summer2024!")),
    ("echo 'bob:Summer2024!' | sudo chpasswd", ("bob", "Summer2024!")),
    ("ldapsearch -x -H ldap://dc -D 'bob@box.htb' -w Summer2024! -b dc=box,dc=htb", ("bob@box.htb", "Summer2024!")),
    ("net use Z: \\\\srv\\x Summer2024! /user:CORP\\bob", ("CORP\\bob", "Summer2024!")),
    ("net use \\\\srv\\x /user:CORP\\bob Summer2024!", ("CORP\\bob", "Summer2024!")),
    # dans un fichier de configuration, « & » et « = » font partie du mot de passe
    ("DB_USER=bob\nDB_PASSWORD=Summer&w=2024!", ("bob", "Summer&w=2024!")),
])
def test_value_and_login_stop_where_they_should(text, expected):
    assert _passwords(text) == [expected]


@pytest.mark.parametrize("text", ["echo 'Summer2024!' | sudo -S id", "requirepass Summer2024!"])
def test_password_without_login(text):
    assert _passwords(text) == [("password", "Summer2024!")]


def test_password_with_spaces_is_kept():
    assert _passwords("user = bob\npassword = correct horse battery") == [("bob", "correct horse battery")]


def test_whole_cookie_header_is_kept():
    [cookie, session] = postexploit.scan_secrets("Cookie: lang=fr; session=0a1b2c3d; theme=dark")
    assert (cookie["value"], session["value"]) == ("lang=fr; session=0a1b2c3d; theme=dark", "0a1b2c3d")


def test_line_of_a_decoded_value():
    assert postexploit.scan_secrets("a=1\nb=2\nuser=bob&password=Summer2024%21")[0]["line"] == 3


def test_unattend_encoded_password_is_decoded():
    blob = base64.b64encode("S3tupPw!AdministratorPassword".encode("utf-16-le")).decode()
    text = f"<AdministratorPassword><Value>{blob}</Value><PlainText>false</PlainText></AdministratorPassword>"
    assert ("Administrator", "S3tupPw!") in _pairs(text)


@pytest.mark.parametrize("text", [
    "fields = ['username', 'password', 'email']",
    "define('DB_PASSWORD', getenv('DB_PASSWORD'));",
    "net user bob /domain",
    "net user bob * /add",
    "mysql -u root -p app",
    "mysql -h db -P 3306 --protocol=tcp",
    "sshpass -p \"$PASS\" ssh bob@host",
    "curl -u $USER:$PASS http://host",
    "'password' => env('DB_PASSWORD'),",
    "password = os.environ['DB_PASSWORD']",
    "const password = process.env.DB_PASSWORD;",
    "$password = $_POST['password'];",
    "$password = $env:DB_PASSWORD",
    "password = getpass.getpass()",
    "password: ${DB_PASSWORD}",
    "password: '{{ vault_password }}'",
    '<add key="DbPassword" value="{password}"/>',
    "DB_PASSWORD=<your password>",
    "DB_PASSWORD=$APP_PASSWORD",
    "set DB_PASSWORD=%APP_PASSWORD%",
    "if password == stored_password:",
    "The machine asks for your login and password before each session",
    "root:x:0:0:root:/root:/bin/bash",
    "10.10.11.5:8080:app:prod:latest",
    "net use * /delete",
    "password: string;",
    "$password = Get-Content cred.txt | ConvertTo-SecureString",
])
def test_no_password_invented(text):
    assert not [c for c in postexploit.findings_to_creds(postexploit.scan_secrets(text))
                if c["kind"] == "mot de passe"]


def test_windows_groups_are_reported():
    who = ("BUILTIN\\Backup Operators      Alias  S-1-5-32-551 Mandatory group, Enabled group\n"
           "CORP\\DnsAdmins                Alias  S-1-5-21-1-2-3-1101 Enabled group\n"
           "Local Group Memberships      *Server Operators     *Users\n"
           "Global Group memberships     *AD Recycle Bin       *Domain Users\n")
    titles = [c["title"] for c in postexploit.analyze_windows_priv(who)["checks"]]
    assert titles == ["Groupe Backup Operators", "Groupe Server Operators", "Groupe DnsAdmins",
                      "Groupe AD Recycle Bin"]


def test_ordinary_windows_groups_raise_nothing():
    who = "BUILTIN\\Users  Alias  S-1-5-32-545 Enabled group\nCORP\\Domain Users  Group  Enabled group\n"
    assert postexploit.analyze_windows_priv(who)["checks"] == []
