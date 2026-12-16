# ─────────────────────────────────────────────────────────────────────────────
# ChocoScan sous Windows : Python, pipx, ChocoScan et nmap, puis (option) Kali
# dans WSL2 pour les outils qui n'ont pas de version Windows.
#
#   powershell -ExecutionPolicy Bypass -File .\install-windows.ps1
#   powershell -ExecutionPolicy Bypass -File .\install-windows.ps1 -Kali   (en administrateur)
#   powershell -ExecutionPolicy Bypass -File .\install-windows.ps1 -Wordlists   (+ wordlists par défaut, ~190 Mo)
#
# Rien n'est désactivé (antivirus, pare-feu) : voir la section Windows du README.
# ─────────────────────────────────────────────────────────────────────────────
param([switch]$Kali, [switch]$Wordlists)
$ErrorActionPreference = "Stop"

function Have($cmd) { [bool](Get-Command $cmd -ErrorAction SilentlyContinue) }
function Refresh-Path {
    $env:Path = [Environment]::GetEnvironmentVariable("Path", "Machine") + ";" +
                [Environment]::GetEnvironmentVariable("Path", "User")
}
function Step($text) { Write-Host "`n== $text" -ForegroundColor Cyan }

if (-not (Have winget)) {
    throw "winget est introuvable : installe « App Installer » depuis le Microsoft Store, puis relance ce script."
}
$agree = @("--accept-source-agreements", "--accept-package-agreements")

# 1. Python (le lanceur « py » : jamais l'alias python3 du Microsoft Store)
Step "Python"
if (-not (Have py)) {
    winget install -e --id Python.Python.3.12 @agree
    Refresh-Path
}
py --version

# 2. pipx, qui installe ChocoScan et les outils Python à part
Step "pipx"
py -m pip install --user --upgrade pipx
py -m pipx ensurepath
Refresh-Path

# 3. ChocoScan (archive GitHub : git n'est pas nécessaire)
Step "ChocoScan"
py -m pipx install --force "https://github.com/Mathys-CASTELLA/ChocoScan/archive/refs/heads/main.zip"

# 4. nmap (avec ncat et le pilote Npcap) : la base de presque tous les scans
Step "nmap"
if (-not (Have nmap)) {
    winget install -e --id Insecure.Nmap @agree
}

# 5. Option -Wordlists : raft-medium, subdomains-5000, xato (utilisateurs) et rockyou
#    dans %USERPROFILE%\.chocoscan\wordlists, utilisées toutes seules par les outils
if ($Wordlists) {
    Step "Wordlists par défaut"
    Refresh-Path
    if (Have chocoscan) {
        chocoscan wordlists --download defaut
    } else {
        Write-Host "chocoscan n'est pas encore dans le PATH : ouvre un nouveau terminal et lance « chocoscan wordlists --download defaut »."
    }
}

# 6. Option -Kali : Kali Linux dans WSL2, pour smbclient, impacket, hydra, searchsploit…
if ($Kali) {
    Step "Kali Linux dans WSL2"
    $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
             ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $admin) {
        throw "Relance PowerShell en administrateur pour installer WSL2 et Kali."
    }
    wsl --install -d kali-linux
    Write-Host "Redémarre Windows si c'est demandé, puis ouvre « Kali Linux » une fois pour créer ton utilisateur."
}

Step "Terminé"
Write-Host "Ouvre un NOUVEAU terminal, puis :"
Write-Host "  chocoscan          lance l'interface dans le navigateur"
Write-Host "  chocoscan tools    liste les outils installés et comment installer les autres"
if (-not $Wordlists) {
    Write-Host "  chocoscan wordlists --download defaut    télécharge les wordlists par défaut (rockyou…)"
}
if (-not $Kali) {
    Write-Host "Pour les outils sans version Windows : relance ce script avec -Kali (en administrateur)."
}
