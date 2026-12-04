"""Contrôles de persistance : ce qui se relance tout seul au démarrage ou à heure fixe.

Un logiciel malveillant qui veut survivre à un redémarrage doit s'inscrire
quelque part : clé Run, dossier Démarrage, tâche planifiée, service (Windows) ;
unité systemd, cron, rc.local, ld.so.preload (Linux). Ces contrôles relisent ces
emplacements, en lecture seule, et signalent ce qui ressemble à une technique
d'attaque connue.

Pour ne pas crier au loup sur un PC ordinaire (lanceurs de jeux, pilotes de
périphériques, logiciels de capture installés dans AppData), une entrée n'est
pas jugée sur son nom mais sur des faits vérifiables : la signature numérique
de l'éditeur, l'emplacement du programme, et la forme de la commande.

- ÉCHEC : forme typique d'une attaque (PowerShell encodé, téléchargement au
  lancement, programme non signé dans un dossier temporaire, fichier signé puis
  modifié, Winlogon détourné, ld.so.preload, script modifiable par tous lancé
  par root…).
- ATTENTION : programme non signé dans un dossier que n'importe quel programme
  de l'utilisateur peut modifier (AppData, ProgramData), script lancé depuis ces
  dossiers, chemin de service sans guillemets.
- Programme introuvable : listé « à examiner », sans pénalité.
"""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from .core import FAIL, PASS, REVIEW_MARK, SKIP, WARN, Verdict

SUSPECT, CHECK, ORPHAN, OK, OFF = "suspect", "a_verifier", "introuvable", "ok", "desactive"


@dataclass(frozen=True)
class Entry:
    """Une inscription au démarrage ou une tâche, avec ce qu'on sait de son programme."""

    source: str          # clé de registre, dossier, chemin de tâche, fichier cron…
    name: str
    command: str
    path: str = ""       # programme lancé, résolu
    signature: str = ""  # Windows : Valid, NotSigned, HashMismatch, Absent, Systeme… (vide sous Linux)
    signer: str = ""
    disabled: bool = False
    writable: bool = False   # Windows : le fichier est modifiable par tous les utilisateurs (droits NTFS)


def _short(text: str, limit: int = 90) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit - 1] + "…"


def judge_entries(items: list[tuple[Entry, str, str]], inventory: str) -> Verdict:
    """items : (entrée, niveau, raison) ; `inventory` résume ce qui a été passé en revue."""
    by_level: dict[str, list[str]] = {}
    for entry, level, reason in items:
        label = f"{entry.name} ({reason})" if reason else entry.name
        by_level.setdefault(level, []).append(label)

    def listing(level: str, limit: int = 6) -> str:
        labels = by_level.get(level, [])
        more = f" ; et {len(labels) - limit} autre(s)" if len(labels) > limit else ""
        return " ; ".join(labels[:limit]) + more

    review = f" {REVIEW_MARK}, faible priorité (programme introuvable, entrée sans effet) : {listing(ORPHAN)}." \
        if by_level.get(ORPHAN) else ""
    if by_level.get(SUSPECT):
        extra = f" À vérifier aussi : {listing(CHECK)}." if by_level.get(CHECK) else ""
        return FAIL, f"Entrées suspectes : {listing(SUSPECT)}.{extra}{review} {inventory}"
    if by_level.get(CHECK):
        return WARN, f"À vérifier : {listing(CHECK)}.{review} {inventory}"
    return PASS, f"Rien de suspect.{review} {inventory}"


# ==========================================================================
# Windows
# ==========================================================================

# Dossiers où l'on télécharge ou décompresse, jamais où l'on installe.
_WIN_SUSPECT_DIR = re.compile(
    r"(?i)\\(AppData\\Local\\Temp|Windows\\Temp|Temp|Tmp|Downloads|Users\\Public|\$Recycle\.Bin|INetCache"
    r"|Temporary Internet Files)\\")
# Profil de l'utilisateur : tout programme lancé dans sa session peut y écrire, sans droits administrateur.
# Ailleurs (Program Files, ProgramData…), on lit les vrais droits NTFS du fichier (champ writable) :
# un programme installé dans ProgramData par un administrateur n'est en général pas modifiable.
_WIN_USER_DIR = re.compile(r"(?i)\\(AppData|Users\\Public)\\")
# Script ou bibliothèque lancé depuis un de ces dossiers (par wscript, rundll32, powershell…).
_WIN_SCRIPT_IN_USER_DIR = re.compile(
    r"(?i)[a-z]:\\([^\"]*?\\)?(AppData|Users\\Public)\\[^\"]*?\.(vbs|vbe|js|jse|wsf|hta|ps1|bat|cmd|dll|scr)\b")
# Formes de commande typiques des attaques (« living off the land »).
_WIN_ATTACK_PATTERNS = [
    (re.compile(r"(?i)\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{16,}"), "commande PowerShell encodée"),
    (re.compile(r"(?i)(downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|net\.webclient"
                r"|start-bitstransfer|invoke-restmethod|\birm\b)"), "téléchargement au lancement"),
    (re.compile(r"(?i)\b(iex|invoke-expression)\b"), "exécution de code construit à la volée"),
    (re.compile(r"(?i)\bmshta(\.exe)?\b.*\b(https?|javascript|vbscript):"), "mshta qui exécute du code distant"),
    (re.compile(r"(?i)\bregsvr32(\.exe)?\b.*/i:\s*https?"), "regsvr32 qui charge un script distant"),
    (re.compile(r"(?i)\brundll32(\.exe)?\b.*javascript:"), "rundll32 qui exécute du JavaScript"),
    (re.compile(r"(?i)\bcertutil(\.exe)?\b.*-urlcache"), "certutil utilisé pour télécharger"),
    (re.compile(r"(?i)\bbitsadmin(\.exe)?\b.*/transfer"), "bitsadmin utilisé pour télécharger"),
]
_TRUSTED = ("Valid", "Systeme")
_SIGNATURE_LABEL = {"NotSigned": "non signé", "NotSupportedFileFormat": "non signé",
                    "NotTrusted": "signature d'un éditeur non reconnu"}


def _unsigned(e: Entry) -> str:
    return _SIGNATURE_LABEL.get(e.signature, "signature non vérifiable")


def classify_windows(e: Entry) -> tuple[str, str]:
    """(niveau, raison) d'une entrée Windows."""
    if e.disabled:
        return OFF, ""
    for pattern, label in _WIN_ATTACK_PATTERNS:
        if pattern.search(e.command):
            return SUSPECT, label
    if e.signature == "HashMismatch":
        return SUSPECT, f"signature invalide : {e.path} a été modifié après sa signature"
    if _WIN_SUSPECT_DIR.search(e.command) or _WIN_SUSPECT_DIR.search(e.path):
        if e.signature == "Valid":
            return CHECK, f"lancé depuis un dossier temporaire ou de téléchargement, signé {e.signer or 'par un éditeur'}"
        return SUSPECT, f"{_unsigned(e)}, lancé depuis un dossier temporaire ou de téléchargement : {_short(e.path or e.command, 70)}"
    if e.signature == "Absent":
        return ORPHAN, _short(e.path, 70)
    if e.signature not in _TRUSTED:
        if e.writable:
            return CHECK, f"{_unsigned(e)}, modifiable par tous les utilisateurs (droits NTFS) : {_short(e.path, 70)}"
        if _WIN_USER_DIR.search(e.path):
            return CHECK, f"{_unsigned(e)}, dans le profil utilisateur (modifiable sans droits administrateur) : {_short(e.path, 70)}"
    script = _WIN_SCRIPT_IN_USER_DIR.search(e.command)
    if script:
        return CHECK, f"script lancé depuis un dossier modifiable sans droits administrateur : {_short(script.group(0), 70)}"
    return OK, ""


def unquoted_service_path(command: str) -> bool:
    """Chemin de service sans guillemets avec un espace avant le .exe : Windows essaie
    C:\\Program.exe, puis C:\\Program Files\\Mon.exe… Un programme déposé à l'un de ces
    endroits serait lancé avec les droits du service."""
    command = command.strip()
    if command.startswith('"'):
        return False
    m = re.match(r"(?i)^(.+?\.exe)\b", command)
    return bool(m and " " in m.group(1) and not re.match(r"(?i)^[a-z]:\\windows\\", m.group(1)))


def parse_windows_entries(out: str, marker: str) -> list[Entry] | None:
    """Lignes « source⇥nom⇥commande⇥chemin⇥signature⇥éditeur⇥désactivé⇥modifiable » après un marqueur."""
    lines = out.splitlines()
    if not lines or lines[0].strip() != marker:
        return None
    entries = []
    for line in lines[1:]:
        f = line.rstrip("\r").split("\t")
        if len(f) < 3 or not f[1].strip():
            continue
        f += [""] * (8 - len(f))
        entries.append(Entry(f[0], f[1].strip(), f[2].strip(), f[3].strip(), f[4].strip(), f[5].strip(),
                             f[6].strip().lower() in ("off", "true", "1"), f[7].strip().lower() == "w"))
    return entries


def _signed_by(entries: list[Entry]) -> str:
    signers = sorted({e.signer for e in entries if e.signature == "Valid" and e.signer})
    if not signers:
        return ""
    more = f" et {len(signers) - 6} autre(s)" if len(signers) > 6 else ""
    return f" Éditeurs : {', '.join(signers[:6])}{more}".rstrip(".") + "."


_WINLOGON = {"Shell": "explorer.exe", "Userinit": "userinit.exe"}


def judge_startup_windows(out: str) -> Verdict:
    entries = parse_windows_entries(out, "#demarrage")
    if entries is None:
        return SKIP, "Liste des programmes au démarrage illisible"
    items = []
    for e in entries:
        if e.source == "winlogon":
            # Winlogon lance l'interface (Shell) et l'ouverture de session (Userinit) :
            # y ajouter un programme le lance à chaque connexion, avant tout le reste.
            parts = [p.strip() for p in e.command.split(",") if p.strip()]
            expected = _WINLOGON.get(e.name, "")
            if any(re.split(r"[\\/]", p.strip('"'))[-1].lower() != expected for p in parts):
                items.append((e, SUSPECT, f"Winlogon {e.name} détourné : {_short(e.command, 70)}"))
            continue
        items.append((e, *classify_windows(e)))
    active = [(e, lvl, why) for e, lvl, why in items if lvl != OFF]
    programs = [e for e, _, _ in active if e.source != "winlogon"]
    off = len(items) - len(active)
    inventory = (f"{len(programs)} programme(s) lancé(s) au démarrage (clés Run, dossiers Démarrage)"
                 + (f", plus {off} désactivé(s)" if off else "") + "." + _signed_by(programs))
    return judge_entries(active, inventory)


def judge_tasks_windows(out: str) -> Verdict:
    entries = parse_windows_entries(out, "#taches")
    if entries is None:
        return SKIP, "Liste des tâches planifiées illisible"
    items = [(e, *classify_windows(e)) for e in entries]
    active = [i for i in items if i[1] != OFF]
    third = [e for e, _, _ in active if not e.source.lower().startswith("\\microsoft\\")]
    # Le nom affiché garde le dossier de la tâche : \Microsoft\Windows\… ne se lit pas comme \MaTâche.
    named = [(Entry(e.source, e.source.lstrip("\\") + e.name, e.command, e.path, e.signature, e.signer), lvl, why)
             for e, lvl, why in active]
    inventory = (f"{len(active)} tâche(s) planifiée(s) active(s), dont {len(third)} hors Microsoft."
                 + _signed_by(third))
    return judge_entries(named, inventory)


def judge_services_windows(out: str) -> Verdict:
    entries = parse_windows_entries(out, "#services")
    if entries is None:
        return SKIP, "Liste des services illisible"
    items = []
    for e in entries:
        level, why = classify_windows(e)
        if level in (OK, ORPHAN) and unquoted_service_path(e.command):
            level, why = CHECK, f"chemin sans guillemets : {_short(e.command, 70)}"
        items.append((e, level, why))
    outside = [e for e in entries if e.signature != "Systeme"]
    inventory = (f"{len(entries)} service(s) en démarrage automatique, dont {len(outside)} hors du dossier Windows."
                 + _signed_by(outside))
    return judge_entries(items, inventory)


# --- Questions PowerShell (lecture seule) -------------------------------------

# Fonctions communes : chemin du programme d'une commande, signature (mise en cache),
# et une ligne par entrée séparée par des tabulations.
_PS_FUNCS = (
    "$cache = @{}; "
    "function Chemin([string]$c) { try { $c = [Environment]::ExpandEnvironmentVariables($c).Trim(); $p = ''; "
    "if ($c -match '^\"([^\"]+)\"') { $p = $matches[1] } "
    "elseif ($c -match '^(.+?\\.(exe|com|bat|cmd|vbs|vbe|js|jse|wsf|ps1|scr|hta|dll|lnk))(\\s|,|$)') { $p = $matches[1] } "
    "else { $p = ($c -split '\\s+')[0] }; "
    "if ($p -and -not [IO.Path]::IsPathRooted($p)) { $w = Get-Command $p -CommandType Application "
    "-ErrorAction SilentlyContinue | Select-Object -First 1; if ($w) { $p = $w.Source } }; $p } catch { '' } }; "
    "function Sig([string]$p) { if (-not $p) { return \"`t\" }; "
    "if ($cache.ContainsKey($p)) { return $cache[$p] }; try { "
    "if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { $r = \"Absent`t\" } "
    "elseif ($p -like \"$env:windir\\*\" -and $p -notlike \"$env:windir\\Temp\\*\") { $r = \"Systeme`t\" } "
    "else { $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction SilentlyContinue; $n = ''; "
    "if ($s.SignerCertificate) { $n = $s.SignerCertificate.GetNameInfo('SimpleName', $false) }; "
    "$r = [string]$s.Status + \"`t\" + $n } } catch { $r = \"Illisible`t\" }; $cache[$p] = $r; $r }; "
    # Fichier modifiable par Tout le monde, Utilisateurs authentifiés ou Utilisateurs (SID, indépendants de la
    # langue) : écriture des données (0x2), changement des droits (0x40000) ou appropriation (0x80000).
    "$ecrit = @{}; function Ecrit([string]$p) { if (-not $p -or $p -like \"$env:windir\\*\") { return '' }; "
    "if ($ecrit.ContainsKey($p)) { return $ecrit[$p] }; $r = ''; try { "
    "foreach ($a in (Get-Acl -LiteralPath $p -ErrorAction Stop).Access) { "
    "if ($a.AccessControlType -ne 'Allow' -or ([int]$a.FileSystemRights -band 0xC0002) -eq 0) { continue }; "
    "try { $sid = $a.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { continue }; "
    "if ('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545' -contains $sid) { $r = 'w'; break } } } catch { }; $ecrit[$p] = $r; $r }; "
    "function Ligne($src, $nom, [string]$cmd, $off) { $cmd = $cmd -replace \"[`t`r`n]\", ' '; $p = Chemin $cmd; "
    "($src, $nom, $cmd, $p, (Sig $p), [string]$off, (Ecrit $p)) -join \"`t\" }; "
)

_RUN = "\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion"
_APPROVED = f"{_RUN}\\Explorer\\StartupApproved"

STARTUP_PS = (
    "'#demarrage'; " + _PS_FUNCS +
    # Une entrée désactivée dans le Gestionnaire des tâches reste dans Run, marquée dans StartupApproved.
    "function Off($cle, $nom) { $b = (Get-ItemProperty -Path $cle -Name $nom -ErrorAction SilentlyContinue).$nom; "
    "if ($b -and ($b[0] % 2) -eq 1) { 'off' } else { '' } }; "
    "$cles = @("
    f"@('HKLM:{_RUN}\\Run', 'HKLM:{_APPROVED}\\Run'), @('HKLM:{_RUN}\\RunOnce', ''), "
    f"@('HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run', 'HKLM:{_APPROVED}\\Run32'), "
    f"@('HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce', ''), "
    f"@('HKCU:{_RUN}\\Run', 'HKCU:{_APPROVED}\\Run'), @('HKCU:{_RUN}\\RunOnce', '')); "
    "foreach ($k in $cles) { $i = Get-ItemProperty -Path $k[0] -ErrorAction SilentlyContinue; if ($i) { "
    "$i.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' } "
    "| ForEach-Object { $o = ''; if ($k[1]) { $o = Off $k[1] $_.Name }; Ligne $k[0] $_.Name ([string]$_.Value) $o } } }; "
    "$sh = New-Object -ComObject WScript.Shell; "
    "foreach ($d in @(@([Environment]::GetFolderPath('Startup'), 'HKCU:'), @([Environment]::GetFolderPath('CommonStartup'), 'HKLM:'))) { "
    "if ($d[0] -and (Test-Path -LiteralPath $d[0])) { Get-ChildItem -LiteralPath $d[0] -File -ErrorAction SilentlyContinue "
    "| Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object { $c = '\"' + $_.FullName + '\"'; "
    "if ($_.Extension -eq '.lnk') { $l = $sh.CreateShortcut($_.FullName); $c = '\"' + $l.TargetPath + '\" ' + $l.Arguments }; "
    f"Ligne $d[0] $_.Name $c (Off ($d[1] + '{_APPROVED}\\StartupFolder') $_.Name) }} }} }}; "
    "$w = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' -ErrorAction SilentlyContinue; "
    "foreach ($n in 'Shell', 'Userinit') { if ($w.$n) { 'winlogon' + \"`t\" + $n + \"`t\" + $w.$n } }; "
    # Dernière instruction : une simple chaîne, pour qu'une erreur isolée ne fasse pas échouer toute la question.
    "'#fin'"
)

TASKS_PS = (
    "'#taches'; " + _PS_FUNCS +
    "Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.State -ne 'Disabled' } | ForEach-Object { $t = $_; "
    "foreach ($a in @($t.Actions)) { if ($a.Execute) { try { "
    "Ligne $t.TaskPath $t.TaskName ('\"' + ([string]$a.Execute).Trim('\"') + '\" ' + $a.Arguments) '' } catch { } } } }; "
    "'#fin'"
)

SERVICES_PS = (
    "'#services'; " + _PS_FUNCS +
    "Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { $_.StartMode -eq 'Auto' -and $_.PathName } "
    "| ForEach-Object { Ligne 'service' $_.Name $_.PathName '' }; '#fin'"
)


# ==========================================================================
# Linux
# ==========================================================================

_LINUX_SUSPECT_DIR = re.compile(r"(^|[\s'\"=;|&(])/(tmp|var/tmp|dev/shm)/")
_LINUX_ATTACK_PATTERNS = [
    (re.compile(r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b"), "téléchargement exécuté directement"),
    (re.compile(r"\bbase64\s+(-d|--decode)\b"), "commande décodée depuis du base64"),
    (re.compile(r"/dev/(tcp|udp)/"), "connexion réseau ouverte par le shell (reverse shell)"),
    (re.compile(r"\b(nc|ncat|netcat)\b[^;|&]*\s-[a-z]*[ec]\b"), "netcat qui lance un shell"),
    (re.compile(r"\bsocat\b[^;|&]*\bexec:"), "socat qui lance un programme"),
    (re.compile(r"\bpython[0-9.]*\s+-c\s+.*\bsocket\b"), "script Python réseau en ligne"),
]


def _first_path(command: str) -> str:
    """Premier chemin absolu exécuté par une commande (après un éventuel préfixe - ou @ de systemd)."""
    for token in command.split():
        token = token.lstrip("-@:+!").strip("'\"")
        if token.startswith("/"):
            return token
        if "=" in token or token in ("sudo", "nice", "ionice", "env", "exec", "sh", "bash", "-c"):
            continue
        return ""
    return ""


def _world_writable(mode: int) -> bool:
    # Sous Windows (audit d'un disque Linux monté, tests), os.stat n'a pas de droits Unix réels.
    return os.name != "nt" and stat.S_ISREG(mode) and bool(mode & stat.S_IWOTH)


def classify_linux(root: Path, command: str, as_root: bool = True) -> tuple[str, str]:
    for pattern, label in _LINUX_ATTACK_PATTERNS:
        if pattern.search(command):
            return SUSPECT, label
    if _LINUX_SUSPECT_DIR.search(" " + command):
        return SUSPECT, "programme lancé depuis /tmp, /var/tmp ou /dev/shm"
    path = _first_path(command)
    if not path:
        return OK, ""
    target = root / path.lstrip("/")
    try:
        mode = target.stat().st_mode
    except OSError:
        return ORPHAN, path
    if _world_writable(mode):
        return SUSPECT, f"{path} est modifiable par tous : n'importe quel compte peut changer ce qui est lancé"
    if as_root and path.startswith("/home/"):
        return CHECK, f"lancé avec les droits root depuis un dossier personnel : {path}"
    return OK, ""


def _read_lines(path: Path) -> list[str]:
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return []
    return [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]


def _files(directory: Path, pattern: str = "*") -> list[Path]:
    try:
        return sorted(p for p in directory.glob(pattern) if p.is_file())
    except OSError:
        return []


def _homes(root: Path) -> list[Path]:
    try:
        return sorted(p for p in (root / "home").iterdir() if p.is_dir())
    except OSError:
        return []


def _unit_commands(path: Path) -> tuple[list[str], bool]:
    """(commandes Exec* d'une unité systemd, lancée en root ?)."""
    commands, user = [], ""
    for line in _read_lines(path):
        key, _, value = line.partition("=")
        key = key.strip()
        if key in ("ExecStart", "ExecStartPre", "ExecStartPost", "ExecReload", "ExecStop") and value.strip():
            commands.append(value.strip())
        elif key == "User":
            user = value.strip()
    return commands, user in ("", "root", "0")


def startup_linux(root: Path) -> Verdict:
    items: list[tuple[Entry, str, str]] = []
    preload = _read_lines(root / "etc/ld.so.preload")
    for lib in preload:
        # Rare et presque toujours malveillant : la bibliothèque est chargée dans tous les programmes.
        items.append((Entry("/etc/ld.so.preload", lib, lib), SUSPECT,
                      "bibliothèque préchargée dans tous les programmes (technique de rootkit)"))
    units = 0
    for directory, as_root in ((root / "etc/systemd/system", True), (root / "etc/systemd/user", False)):
        for unit in _files(directory, "*.service"):
            if unit.is_symlink():
                continue
            units += 1
            commands, root_unit = _unit_commands(unit)
            for cmd in commands:
                level, why = classify_linux(root, cmd, as_root and root_unit)
                items.append((Entry(str(directory), unit.name, cmd), level, why))
    for home in _homes(root):
        for unit in _files(home / ".config/systemd/user", "*.service"):
            units += 1
            for cmd in _unit_commands(unit)[0]:
                level, why = classify_linux(root, cmd, False)
                items.append((Entry(str(home), f"{home.name}/{unit.name}", cmd), level, why))
    rc = root / "etc/rc.local"
    rc_lines = [line for line in _read_lines(rc) if line not in ("exit 0",)]
    for line in rc_lines:
        level, why = classify_linux(root, line)
        items.append((Entry("/etc/rc.local", f"rc.local : {_short(line, 50)}", line), level, why))
    autostart = 0
    for home in _homes(root):
        for desktop in _files(home / ".config/autostart", "*.desktop"):
            autostart += 1
            for line in _read_lines(desktop):
                if line.startswith("Exec="):
                    level, why = classify_linux(root, line[5:], False)
                    items.append((Entry(str(home), f"{home.name}/{desktop.name}", line[5:]), level, why))
    inventory = (f"{units} unité(s) systemd créée(s) par l'administrateur ou les utilisateurs, "
                 f"{len(rc_lines)} ligne(s) dans rc.local, {autostart} lancement(s) automatique(s) de session"
                 + (f", {len(preload)} bibliothèque(s) préchargée(s)" if preload else "") + ".")
    return judge_entries(items, inventory)


_CRON_TIME = re.compile(r"^(@\w+|(\S+\s+){4}\S+)\s+")


def _cron_command(line: str, has_user: bool) -> tuple[str, str] | None:
    """(compte, commande) d'une ligne de crontab ; None pour une affectation de variable."""
    if re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", line):
        return None
    m = _CRON_TIME.match(line)
    if not m:
        return None
    rest = line[m.end():]
    if has_user:
        user, _, rest = rest.partition(" ")
        return user, rest.strip()
    return "", rest.strip()


def scheduled_linux(root: Path) -> Verdict:
    items: list[tuple[Entry, str, str]] = []
    jobs = 0
    system_tabs = [root / "etc/crontab"] + _files(root / "etc/cron.d")
    for tab in system_tabs:
        for line in _read_lines(tab):
            parsed = _cron_command(line, has_user=True)
            if parsed:
                jobs += 1
                user, cmd = parsed
                level, why = classify_linux(root, cmd, user in ("root", ""))
                items.append((Entry(str(tab), f"{tab.name} ({user})", cmd), level, why))
    for spool in (root / "var/spool/cron/crontabs", root / "var/spool/cron"):
        for tab in _files(spool):
            for line in _read_lines(tab):
                parsed = _cron_command(line, has_user=False)
                if parsed:
                    jobs += 1
                    level, why = classify_linux(root, parsed[1], tab.name == "root")
                    items.append((Entry(str(tab), f"crontab de {tab.name}", parsed[1]), level, why))
    scripts = 0
    for period in ("hourly", "daily", "weekly", "monthly"):
        for script in _files(root / f"etc/cron.{period}"):
            scripts += 1
            if _world_writable(script.stat().st_mode):
                items.append((Entry(str(script.parent), f"cron.{period}/{script.name}", str(script)), SUSPECT,
                              "script lancé par root et modifiable par tous"))
                continue
            for line in _read_lines(script):
                level, why = classify_linux(root, line)
                if level == SUSPECT:
                    items.append((Entry(str(script.parent), f"cron.{period}/{script.name}", line), level, why))
                    break
    at_jobs = len([p for p in _files(root / "var/spool/cron/atjobs") if not p.name.startswith(".")])
    if at_jobs:
        items.append((Entry("/var/spool/cron/atjobs", f"{at_jobs} tâche(s) at en attente", ""), OK, ""))
    timers = len(_files(root / "etc/systemd/system", "*.timer"))
    inventory = (f"{jobs} tâche(s) cron, {scripts} script(s) cron.hourly/daily/weekly/monthly, "
                 f"{timers} minuteur(s) systemd créé(s) par l'administrateur"
                 + (f", {at_jobs} tâche(s) at en attente" if at_jobs else "") + ".")
    return judge_entries(items, inventory)
