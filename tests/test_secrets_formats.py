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
