"""Contrôles de durcissement Windows.

Chaque contrôle pose une question à Windows via PowerShell (lecture seule) et
interprète la réponse. Si la question ne peut pas être posée (droits
insuffisants, commande absente sur cette édition), le contrôle est ignoré
plutôt que compté comme un échec.
"""

from __future__ import annotations

import re
import subprocess
from functools import partial
from typing import Callable

from . import software
from .common import describe_program, judge_inactive, judge_listeners, split_command_line
from .core import FAIL, PASS, SKIP, WARN, Check, Spec, Verdict
from .firewall import WINDOWS_PS, Owner, WindowsFirewall
from .persistence import (SERVICES_PS, STARTUP_PS, TASKS_PS, judge_services_windows, judge_startup_windows,
                          judge_tasks_windows)


def _ps(command: str) -> str | None:
    """Exécute une commande PowerShell. None si elle échoue, sinon sa sortie."""
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True, text=True, errors="replace", timeout=45,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout.strip() if proc.returncode == 0 else None


# --------------------------------------------------------------------------
# Interprétation des réponses. Chaque fonction reçoit la sortie PowerShell
# (jamais None) et rend (statut, preuve).
# --------------------------------------------------------------------------

def _is_true(out: str) -> bool:
    return out.strip().lower() in ("true", "1", "on")


def expect_true(label: str, bad: str = FAIL) -> Callable[[str], Verdict]:
    def judge(out: str) -> Verdict:
        if out == "":
            return SKIP, f"{label} : valeur illisible"
        return (PASS if _is_true(out) else bad), f"{label} = {out}"
    return judge


def expect_false(label: str, bad: str = FAIL) -> Callable[[str], Verdict]:
    def judge(out: str) -> Verdict:
        if out == "":
            return SKIP, f"{label} : valeur illisible"
        return (bad if _is_true(out) else PASS), f"{label} = {out}"
    return judge


def expect_empty(ok: str, bad_label: str) -> Callable[[str], Verdict]:
    def judge(out: str) -> Verdict:
        return (PASS, ok) if out == "" else (FAIL, f"{bad_label} : {out}")
    return judge


def policy_value(label: str, good: set[str], unset: str) -> Callable[[str], Verdict]:
    """Valeur de registre de type stratégie : absente = réglage par défaut de Windows."""
    def judge(out: str) -> Verdict:
        if out == "":
            return WARN, unset
        return (PASS if out in good else WARN), f"{label} = {out}"
    return judge


def max_days(label: str, ok: int, warn: int) -> Callable[[str], Verdict]:
    def judge(out: str) -> Verdict:
        if not out.lstrip("-").isdigit():
            return SKIP, f"{label} : valeur illisible"
        days = int(out)
        status = PASS if days <= ok else WARN if days <= warn else FAIL
        return status, f"{label} : {days} jour(s)"
    return judge


_EXCLUSION_KIND = {"dossier": "dossier", "processus": "processus", "extension": "extension", "ip": "adresse IP"}
# Extensions de fichiers exécutables : les exclure rend l'antivirus aveugle partout sur le disque.
_RUNNABLE = {"exe", "dll", "sys", "scr", "com", "msi", "ps1", "bat", "cmd", "vbs", "js", "jse", "vbe", "wsf", "hta",
             "lnk", "jar", "py", "*"}
# Programmes de Windows et interpréteurs qui servent à lancer n'importe quoi.
_LAUNCHERS = {"powershell", "pwsh", "cmd", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "explorer",
              "svchost", "msbuild", "python", "pythonw", "node", "java", "javaw", "*"}
# Disque entier, racine des profils, dossiers temporaires ou de téléchargement, dossiers système.
_BROAD_FOLDER = re.compile(
    r"(?i)^(\*|[a-z]:|%systemdrive%)?$|^[a-z]:\\(users|windows|windows\\system32|programdata|program files( \(x86\))?)$"
    r"|^[a-z]:\\users\\[^\\]+(\\appdata(\\(local|roaming))?)?$|\\(temp|tmp|downloads|téléchargements)$"
    r"|^%(temp|tmp|userprofile|appdata|localappdata|public|programdata|windir|systemroot)%$")


def _dangerous_exclusion(kind: str, value: str) -> bool:
    if kind == "extension":
        return value.strip().lstrip("*").lstrip(".").lower() in _RUNNABLE | {""}
    if kind == "processus":
        return re.sub(r"\.exe$", "", re.split(r"[\\/]", value.strip().lower())[-1]) in _LAUNCHERS
    if kind == "dossier":
        return bool(_BROAD_FOLDER.search(re.sub(r"[\\/*]+$", "", value.strip())))
    return False


def judge_exclusions(out: str) -> Verdict:
    lines = out.splitlines()
    if not lines or lines[0].strip() != "#exclusions":
        return SKIP, "Lecture des exclusions impossible"
    found = [(kind, value.strip()) for kind, sep, value in (line.partition("\t") for line in lines[1:])
             if sep and value.strip()]
    # Sans droits administrateur, Defender répond par une phrase « N/A: … » à la place de la liste.
    if any(value.upper().startswith("N/A") for _, value in found):
        return SKIP, "Exclusions masquées par Defender : relancer en administrateur"
    if not found:
        return PASS, "Aucune exclusion (dossiers, processus, extensions, adresses IP)"

    def shown(items: list[tuple[str, str]], limit: int = 8) -> str:
        more = f" et {len(items) - limit} autre(s)" if len(items) > limit else ""
        return ", ".join(f"{_EXCLUSION_KIND.get(k, k)} {v}" for k, v in items[:limit]) + more
    bad = [item for item in found if _dangerous_exclusion(*item)]
    rest = [item for item in found if item not in bad]
    if bad:
        return FAIL, (f"Exclusions trop larges, l'antivirus n'y voit rien : {shown(bad)}"
                      + (f". Autres exclusions à justifier : {shown(rest)}" if rest else ""))
    return WARN, f"{len(found)} exclusion(s) à justifier : {shown(rest)}"


def judge_rdp(out: str) -> Verdict:
    # Sortie attendue : « <fDenyTSConnections>;<UserAuthentication> »
    deny, _, nla = out.partition(";")
    if deny == "":
        return SKIP, "Configuration du Bureau à distance illisible"
    if deny == "1":
        return PASS, "Bureau à distance désactivé"
    return (PASS, "Bureau à distance activé avec NLA") if nla == "1" else (FAIL, "Bureau à distance activé sans NLA")


def judge_bitlocker(out: str) -> Verdict:
    if out == "":
        return SKIP, "État BitLocker illisible"
    return (PASS if out in ("On", "1") else FAIL), f"ProtectionStatus = {out}"


def _net_accounts_values(out: str) -> list[str]:
    """Valeurs de `net accounts` dans l'ordre. Les libellés dépendent de la langue
    de Windows, l'ordre des lignes non : on ne lit donc que ce qui suit le « : »."""
    return [line.rsplit(":", 1)[1].strip() for line in out.splitlines() if ":" in line]


def judge_min_password_length(out: str) -> Verdict:
    values = _net_accounts_values(out)
    if len(values) < 6 or not values[3].isdigit():
        return SKIP, "Sortie de net accounts illisible"
    n = int(values[3])
    status = PASS if n >= 12 else WARN if n >= 8 else FAIL
    return status, f"Longueur minimale exigée : {n} caractère(s)"


def judge_lockout(out: str) -> Verdict:
    values = _net_accounts_values(out)
    if len(values) < 6:
        return SKIP, "Sortie de net accounts illisible"
    value = values[5]
    if value.isdigit() and 0 < int(value) <= 10:
        return PASS, f"Verrouillage après {value} échecs"
    return FAIL, f"Seuil de verrouillage : {value} (aucun verrouillage ou seuil trop haut)"


def judge_admin_count(out: str) -> Verdict:
    if not out.isdigit():
        return SKIP, "Liste des administrateurs illisible"
    n = int(out)
    return (PASS if n <= 2 else WARN), f"{n} compte(s) actif(s) dans le groupe Administrateurs"


def judge_service_start(out: str) -> Verdict:
    if out == "":
        return SKIP, "Service Windows Update illisible"
    return (FAIL if out.lower() == "disabled" else PASS), f"Démarrage du service : {out}"


def judge_feature_disabled(out: str) -> Verdict:
    if out in ("", "NoAdmin"):
        return SKIP, "Droits administrateur requis pour lire l'état de la fonctionnalité"
    if out == "Absent":
        return PASS, "Fonctionnalité absente de cette version de Windows"
    return (FAIL if out.lower().startswith("enabled") else PASS), f"État : {out}"


def judge_smartscreen(out: str) -> Verdict:
    if out.lower() == "off":
        return FAIL, "SmartScreenEnabled = Off"
    return PASS, f"SmartScreenEnabled = {out or 'valeur par défaut (activé)'}"


def judge_inactivity(out: str) -> Verdict:
    if out.isdigit() and 0 < int(out) <= 900:
        return PASS, f"Verrouillage après {int(out) // 60} min d'inactivité"
    return WARN, "Aucun verrouillage automatique imposé par stratégie (vérifier l'écran de veille)"


def _rows(out: str, marker: str) -> list[list[str]] | None:
    """Lignes « a;b;c » qui suivent un marqueur. None si le marqueur manque :
    la commande n'a pas pu lister, ce qui n'est pas la même chose qu'une liste vide."""
    lines = out.splitlines()
    if not lines or lines[0].strip() != marker:
        return None
    return [line.strip().split(";") for line in lines[1:] if line.strip()]


# Socle de tout Windows (RPC, partage de fichiers) : présents même sur un PC qui ne
# partage rien, et couverts par WIN-NET-02 et WIN-NET-07. On ne les signale pas ici.
_WINDOWS_BASE_PORTS = {("tcp", 135), ("tcp", 139), ("tcp", 445), ("udp", 137), ("udp", 138)}

# Ports ouverts par Windows lui-même sur un PC ordinaire.
_WINDOWS_USUAL_PORTS = {
    ("tcp", 5040),   # Service de la plateforme des appareils connectés (CDPSvc)
    ("udp", 5050),   # idem
    ("tcp", 7680),   # Optimisation de la distribution (Windows Update entre PC)
    ("tcp", 2869), ("tcp", 5357), ("tcp", 5358),   # UPnP / WSD via http.sys (System)
    ("udp", 500), ("udp", 4500),   # IPsec (IKEEXT)
    ("udp", 123),    # horloge (W32Time)
}
# Processus système qui ouvrent les ports RPC dynamiques (49152-65535).
_WINDOWS_RPC_OWNERS = {"system", "lsass.exe", "wininit.exe", "services.exe", "spoolsv.exe", "svchost.exe"}


def _usual_windows_port(proto: str, port: int, program: str) -> bool:
    if (proto, port) in _WINDOWS_USUAL_PORTS:
        return True
    if port < 49152:
        return False
    if proto == "udp":       # port UDP dynamique : en général un socket client, pas un service
        return True
    return program.split(" ", 1)[0].lower() in _WINDOWS_RPC_OWNERS


# --- http.sys -----------------------------------------------------------------
# Beaucoup de programmes (Medal, Teams, serveurs .NET…) ne se mettent pas eux-mêmes
# en écoute : ils inscrivent une adresse auprès de http.sys, le serveur HTTP du noyau.
# Le port appartient alors au processus System (PID 4). `netsh http show servicestate`
# (lecture seule) dit quel programme a inscrit quelle adresse.

_URL = re.compile(r"(?i)\bhttps?://(\[[^\]]+\]|[^:/\s]+):(\d+)")
_EXE = re.compile(r"(?i)([^\\/:]+\.exe)\s*$")


def _local_host(host: str) -> bool:
    host = host.strip("[]").lower()
    return host in ("localhost", "::1") or host.startswith("127.")


def parse_httpsys(lines: list[str]) -> dict[int, tuple[list[str], bool]]:
    """Sortie de `netsh http show servicestate view=requestq` -> {port: (programmes, local seulement)}.

    Les libellés de netsh sont traduits selon la langue de Windows : on ne lit donc que
    ce qui ne dépend pas de la langue, les adresses (http://hôte:port/) et les chemins
    d'exécutables. Chaque file de requêtes commence par une ligne non indentée ; ses
    processus sont listés avant ses adresses.
    """
    blocks: list[tuple[list[str], list[tuple[str, int]]]] = []
    images: list[str] = []
    urls: list[tuple[str, int]] = []

    def flush() -> None:
        nonlocal images, urls
        if urls:
            blocks.append((images, urls))
        images, urls = [], []

    for line in lines:
        if not line.strip():
            continue
        url = _URL.search(line)
        exe = None if url else _EXE.search(line)
        if url:
            urls.append((url.group(1), int(url.group(2))))
        elif exe and any(c.isdigit() for c in line):
            if urls:                      # processus après des adresses : nouvelle file
                flush()
            name = exe.group(1).strip()
            if name not in images:
                images.append(name)
        elif not line[0].isspace():       # en-tête d'une nouvelle file
            flush()
    flush()

    ports: dict[int, tuple[list[str], bool]] = {}
    for imgs, block_urls in blocks:
        for host, port in block_urls:
            names, local = ports.get(port, ([], True))
            ports[port] = (names + [i for i in imgs if i not in names], local and _local_host(host))
    return ports


def _sections(out: str) -> dict[str, list[str]]:
    """Découpe la sortie en sections « #nom »."""
    sections: dict[str, list[str]] = {}
    current = None
    for line in out.splitlines():
        if line.strip().startswith("#") and line.strip()[1:].isalpha():
            current = line.strip()[1:]
            sections[current] = []
        elif current is not None:
            sections[current].append(line)
    return sections


def _parse_listeners(out: str) -> tuple[dict[tuple[str, int], str], set[tuple[str, int]]] | None:
    """-> ({(proto, port): programme}, ports limités à localhost via http.sys)."""
    if not out.splitlines() or out.splitlines()[0].strip() != "#ports":
        return None
    sections = _sections(out)
    httpsys = parse_httpsys(sections.get("httpsys", []))
    found: dict[tuple[str, int], str] = {}
    local_only: set[tuple[str, int]] = set()
    for line in sections.get("ports", []):
        r = line.strip().split(";", 5)
        if len(r) < 2 or not r[1].isdigit():
            continue
        key = (r[0].lower(), int(r[1]))
        name = r[3] if len(r) > 3 else ""
        services = r[4].split(",") if len(r) > 4 and r[4] else []
        args = split_command_line(r[5]) if len(r) > 5 else []
        program = describe_program(name, args, services)
        if len(r) > 2 and r[2] == "4" and key[0] == "tcp" and key[1] in httpsys:
            images, local = httpsys[key[1]]
            program = f"{', '.join(images) or name or 'System'} (via http.sys)"
            if local:
                local_only.add(key)
        if program or key not in found:   # IPv4 et IPv6 : garder la ligne la plus parlante
            found[key] = program
    return found, local_only


def parse_listeners_win(out: str) -> dict[tuple[str, int], str] | None:
    """Lignes « proto;port[;pid;nom;services;ligne de commande] » -> {(proto, port): programme}."""
    parsed = _parse_listeners(out)
    return None if parsed is None else parsed[0]


def _port_owners(sections: dict[str, list[str]]) -> dict[tuple[str, int], list[Owner]]:
    """(proto, port) -> processus qui le tiennent, avec le chemin complet que citent les règles du pare-feu."""
    paths = {pid: path.strip() for pid, sep, path in (line.partition("\t") for line in sections.get("chemins", [])) if sep}
    owners: dict[tuple[str, int], list[Owner]] = {}
    for line in sections.get("ports", []):
        r = line.strip().split(";", 5)
        if len(r) < 2 or not r[1].isdigit():
            continue
        pid = r[2] if len(r) > 2 else ""
        services = tuple(r[4].split(",")) if len(r) > 4 and r[4] else ()
        owners.setdefault((r[0].lower(), int(r[1])), []).append(
            Owner("System" if pid == "4" else paths.get(pid, ""), services))
    return owners


def judge_listeners_win(out: str, accepted: dict | None = None) -> Verdict:
    parsed = _parse_listeners(out)
    if parsed is None:
        return SKIP, "Liste des ports en écoute illisible"
    listeners, local_only = parsed
    sections = _sections(out)
    fw, owners = WindowsFirewall.parse(sections), _port_owners(sections)
    return judge_listeners(listeners, ignore=_WINDOWS_BASE_PORTS, note=" (hors socle Windows 135/139/445)",
                           routine=_usual_windows_port, accepted=accepted,
                           exposure=(lambda p: fw.exposure(p, owners.get(p, []))) if fw else None,
                           hint="Lancer en administrateur pour identifier tous les programmes.",
                           low_priority=local_only,
                           low_note="inscription http.sys limitée à localhost : filtrée sur le nom demandé, "
                                    "pas sur la provenance, donc risque réduit mais pas nul")


def judge_inactive_win(out: str) -> Verdict:
    rows = _rows(out, "#comptes")
    if rows is None:
        return SKIP, "Liste des comptes locaux illisible"

    def days(value: str) -> int | None:
        return int(value) if value.lstrip("-").isdigit() else None
    return judge_inactive([(r[0], days(r[1]), days(r[2])) for r in rows if len(r) >= 3])


# Comptes qui désignent « n'importe qui », repérés par SID (les noms dépendent de la langue)
_OPEN_SIDS = {"S-1-1-0": "Tout le monde", "S-1-5-7": "Anonyme", "S-1-5-32-546": "Invités"}


def judge_shares(out: str) -> Verdict:
    rows = _rows(out, "#partages")
    if rows is None:
        return SKIP, "Liste des partages illisible (droits administrateur requis)"
    shares = {r[0] for r in rows if r}
    write, read = [], []
    for row in rows:
        if len(row) < 3 or row[2] not in _OPEN_SIDS:
            continue
        name, right, sid = row[0], row[1].lower(), row[2]
        entry = f"{name} ({_OPEN_SIDS[sid]} : {row[1]})"
        (write if right in ("full", "change") else read).append(entry)
    if write:
        return FAIL, "Partages modifiables par tous : " + ", ".join(write)
    if read:
        return WARN, "Partages lisibles par tous (vérifier les droits NTFS) : " + ", ".join(read)
    if not shares:
        return PASS, "Aucun partage de dossier (hors partages administratifs)"
    return PASS, f"{len(shares)} partage(s), tous restreints à des comptes précis"


# --------------------------------------------------------------------------
# Catalogue : fiche + question PowerShell + interprétation
# --------------------------------------------------------------------------

_POL = "HKLM:\\SOFTWARE\\Policies\\Microsoft"

# Ports en écoute hors boucle locale, avec le programme : PID, nom, services hébergés
# (svchost) et ligne de commande (lisible pour les autres comptes en administrateur seulement).
_LISTENERS_PS = (
    "'#ports'; $procs = @{}; "
    "Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object { $procs[[int]$_.ProcessId] = $_ }; "
    "$svcs = @{}; Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.State -eq 'Running' } "
    "| ForEach-Object { $k = [int]$_.ProcessId; $svcs[$k] = @($svcs[$k]) + $_.Name }; "
    "function Who($id) { $p = $procs[[int]$id]; $n = ''; $c = ''; if ($p) { $n = $p.Name; "
    "if ($p.CommandLine) { $c = $p.CommandLine } }; $s = @($svcs[[int]$id] | Where-Object { $_ }) -join ','; "
    "[string]$id + ';' + $n + ';' + $s + ';' + $c }; "
    "Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object { $_.LocalAddress -notmatch '^(127\\.|::1$)' } "
    "| ForEach-Object { 'tcp;' + $_.LocalPort + ';' + (Who $_.OwningProcess) }; "
    "Get-NetUDPEndpoint -ErrorAction Stop | Where-Object { $_.LocalAddress -notmatch '^(127\\.|::1$)' } "
    "| ForEach-Object { 'udp;' + $_.LocalPort + ';' + (Who $_.OwningProcess) }; "
    # Chemin complet des programmes, que citent les règles du pare-feu.
    "'#chemins'; $procs.Values | Where-Object { $_.ExecutablePath } "
    "| ForEach-Object { [string]$_.ProcessId + [string][char]9 + $_.ExecutablePath }; "
    + WINDOWS_PS +
    # Ports tenus par System (PID 4) : quels programmes ont inscrit quelles adresses auprès de http.sys.
    # La dernière ligne est une simple chaîne, pour que l'échec éventuel de netsh ne fasse pas
    # échouer tout le contrôle.
    "'#httpsys'; netsh http show servicestate view=requestq verbose=no; '#fin'"
)
_EXCLUSIONS_PS = (
    "$p = Get-MpPreference -ErrorAction Stop; '#exclusions'; $t = [string][char]9; "
    "$p.ExclusionPath | Where-Object { $_ } | ForEach-Object { 'dossier' + $t + $_ }; "
    "$p.ExclusionProcess | Where-Object { $_ } | ForEach-Object { 'processus' + $t + $_ }; "
    "$p.ExclusionExtension | Where-Object { $_ } | ForEach-Object { 'extension' + $t + $_ }; "
    "$p.ExclusionIpAddress | Where-Object { $_ } | ForEach-Object { 'ip' + $t + $_ }"
)
_TS = "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server"
S = Spec

_CHECKS: list[tuple[Spec, str, Callable[[str], Verdict]]] = [
    # --- Réseau -----------------------------------------------------------
    (S("WIN-NET-01", "Pare-feu Windows actif sur les trois profils", "Réseau", "elevee",
       "Le pare-feu bloque les connexions entrantes non sollicitées. Windows a trois profils (domaine, privé, public) : "
       "un seul désactivé suffit à exposer le PC sur le type de réseau correspondant, par exemple un Wi-Fi public.",
       "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True",
       "ISO 27001 A.13.1 ; baseline Microsoft"),
     "(Get-NetFirewallProfile | Where-Object {$_.Enabled -ne 'True' -and $_.Enabled -ne 1}).Name -join ','",
     expect_empty("Domain, Private et Public activés", "Profils désactivés")),
    (S("WIN-NET-02", "SMBv1 désactivé", "Réseau", "elevee",
       "SMBv1 est la vieille version du partage de fichiers Windows. Elle contient des failles graves, dont celle utilisée par le rançongiciel WannaCry en 2017 pour se propager seul de PC en PC.",
       "Set-SmbServerConfiguration -EnableSMB1Protocol $false",
       "Protocole obsolète (cours RIA)"),
     "(Get-SmbServerConfiguration).EnableSMB1Protocol", expect_false("EnableSMB1Protocol")),
    (S("WIN-NET-03", "Bureau à distance désactivé ou protégé par NLA", "Accès distant", "moyenne",
       "Le Bureau à distance (RDP) permet de piloter le PC par le réseau : c'est une cible très prisée. "
       "NLA oblige à s'authentifier avant même que l'écran de connexion s'affiche, ce qui bloque une partie des attaques.",
       "Désactiver le Bureau à distance s'il est inutile, sinon exiger l'authentification au niveau du réseau.",
       "CIS Windows 18.9"),
     f"$d=(Get-ItemProperty '{_TS}').fDenyTSConnections; "
     f"$n=(Get-ItemProperty '{_TS}\\WinStations\\RDP-Tcp').UserAuthentication; [string]$d+';'+[string]$n",
     judge_rdp),
    (S("WIN-NET-04", "Résolution de noms LLMNR désactivée", "Réseau", "moyenne",
       "Quand le DNS ne connaît pas un nom, Windows demande à tout le réseau local « qui est ce nom ? » via LLMNR. "
       "N'importe quelle machine peut répondre « c'est moi » et recevoir ainsi des tentatives de connexion qui ne lui étaient pas destinées.",
       "Stratégie : Configuration ordinateur > Modèles d'administration > Réseau > Client DNS > Désactiver la résolution de noms multidiffusion.",
       "Protocole à risque (cours RIA)"),
     f"(Get-ItemProperty '{_POL}\\Windows NT\\DNSClient' -ErrorAction SilentlyContinue).EnableMulticast",
     policy_value("EnableMulticast", {"0"}, "LLMNR actif (réglage par défaut de Windows)")),
    (S("WIN-NET-05", "Pare-feu : connexions entrantes bloquées par défaut", "Réseau", "elevee",
       "Un pare-feu actif mais réglé sur « tout autoriser en entrée » ne filtre rien. Le bon réglage refuse tout ce qui n'a pas de règle explicite.",
       "Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultInboundAction Block",
       "Baseline Microsoft"),
     "(Get-NetFirewallProfile | Where-Object {$_.DefaultInboundAction -eq 'Allow'}).Name -join ','",
     expect_empty("Entrée bloquée par défaut sur tous les profils", "Profils qui autorisent tout en entrée")),
    (S("WIN-NET-06", "Aucun service à risque en écoute sur le réseau", "Réseau", "elevee",
       "Chaque service qui écoute sur le réseau est une porte que d'autres machines peuvent frapper. "
       "Un serveur Telnet, FTP, une base de données ou un accès VNC ouvert au réseau sur un poste de travail est rarement voulu : "
       "c'est souvent un logiciel installé pour un essai puis oublié.",
       "Le constat nomme le programme derrière chaque port inhabituel. S'il est inutile, le désinstaller "
       "ou arrêter son service ; s'il sert uniquement sur ce PC, le faire écouter sur 127.0.0.1.",
       "CIS Windows 5 ; ISO 27001 A.13.1"),
     _LISTENERS_PS,
     judge_listeners_win),
    (S("WIN-NET-07", "Aucun dossier partagé ouvert à tous", "Réseau", "elevee",
       "Un dossier partagé avec « Tout le monde » en modification permet à n'importe quel utilisateur du réseau d'y déposer, "
       "modifier ou chiffrer des fichiers : c'est ainsi que les rançongiciels s'étendent d'un poste à tout un service.",
       "Retirer « Tout le monde », « Anonyme » et « Invités » des autorisations du partage "
       "(Revoke-SmbShareAccess) et n'accorder l'accès qu'aux comptes ou groupes qui en ont besoin.",
       "CIS Windows 2.3.10 ; ISO 27001 A.9.4"),
     "'#partages'; "
     "Get-SmbShare -ErrorAction Stop | Where-Object { -not $_.Special } | ForEach-Object { $n = $_.Name; "
     "Get-SmbShareAccess -Name $n -ErrorAction Stop | Where-Object { $_.AccessControlType -eq 'Allow' } | ForEach-Object { $a = $_; "
     "try { $sid = (New-Object Security.Principal.NTAccount($a.AccountName)).Translate([Security.Principal.SecurityIdentifier]).Value } "
     "catch { $sid = $a.AccountName }; $n + ';' + $a.AccessRight + ';' + $sid } }",
     judge_shares),
    # --- Anti-malware -----------------------------------------------------
    (S("WIN-AV-01", "Protection antivirus en temps réel active", "Anti-malware", "critique",
       "La protection en temps réel analyse chaque fichier au moment où il est ouvert ou téléchargé. Sans elle, l'antivirus ne voit un fichier malveillant qu'au prochain scan manuel, donc trop tard.",
       "Réactiver la protection en temps réel dans Sécurité Windows (ou vérifier l'antivirus tiers).",
       "ISO 27001 A.12.2"),
     "(Get-MpComputerStatus).RealTimeProtectionEnabled", expect_true("RealTimeProtectionEnabled")),
    (S("WIN-AV-02", "Aucune exclusion antivirus injustifiée", "Anti-malware", "moyenne",
       "Ce qui est exclu n'est jamais analysé : c'est un angle mort. Les logiciels malveillants cherchent justement à s'y installer ou à en créer un. "
       "Un dossier n'est qu'un cas parmi d'autres : exclure un processus ignore tous les fichiers qu'il ouvre, et exclure "
       "une extension comme .exe aveugle l'antivirus sur tout le disque.",
       "Passer en revue chaque exclusion nommée dans le constat et supprimer celles qui ne sont pas justifiées.",
       "Baseline Microsoft ; MITRE ATT&CK T1562.001"),
     _EXCLUSIONS_PS, judge_exclusions),
    (S("WIN-AV-03", "Signatures antivirus récentes", "Anti-malware", "elevee",
       "L'antivirus reconnaît les menaces grâce à une base de signatures mise à jour plusieurs fois par jour. Une base vieille d'une semaine ne connaît pas les menaces sorties depuis.",
       "Lancer Windows Update ou Update-MpSignature, et vérifier que les mises à jour ne sont pas bloquées.",
       "ISO 27001 A.12.2"),
     "(Get-MpComputerStatus).AntivirusSignatureAge", max_days("Âge des signatures", 3, 7)),
    (S("WIN-AV-04", "Protection contre les falsifications active", "Anti-malware", "elevee",
       "Cette protection empêche un programme, même lancé en administrateur, de couper l'antivirus ou de modifier ses réglages en douce.",
       "Sécurité Windows > Protection contre les virus et menaces > Gérer les paramètres > Protection contre les falsifications.",
       "Baseline Microsoft"),
     "(Get-MpComputerStatus).IsTamperProtected", expect_true("IsTamperProtected")),
    (S("WIN-AV-05", "Filtre SmartScreen actif", "Anti-malware", "moyenne",
       "SmartScreen vérifie la réputation des programmes téléchargés et prévient avant de lancer un exécutable inconnu ou signalé.",
       "Sécurité Windows > Contrôle des applications et du navigateur > Protection fondée sur la réputation.",
       "Baseline Microsoft"),
     "(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer' -ErrorAction SilentlyContinue).SmartScreenEnabled",
     judge_smartscreen),
    # --- Comptes ----------------------------------------------------------
    (S("WIN-AUTH-01", "UAC activé", "Comptes", "elevee",
       "L'UAC est la fenêtre « Voulez-vous autoriser cette application à apporter des modifications ? ». "
       "Sans elle, tout programme lancé par un administrateur obtient les pleins pouvoirs sans rien demander.",
       "Remettre EnableLUA à 1 (Paramètres de contrôle de compte d'utilisateur).",
       "Baseline Microsoft"),
     "(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System').EnableLUA",
     expect_true("EnableLUA")),
    (S("WIN-AUTH-02", "Compte Invité désactivé", "Comptes", "moyenne",
       "Le compte Invité permet d'ouvrir une session sans mot de passe. Désactivé par défaut, il ne doit pas être réactivé.",
       "Disable-LocalUser sur le compte invité.",
       "CIS Windows 2.3.1"),
     "(Get-LocalUser | Where-Object {$_.SID -like '*-501'}).Enabled", expect_false("Compte Invité activé")),
    (S("WIN-AUTH-03", "Longueur minimale des mots de passe", "Comptes", "moyenne",
       "Si Windows accepte un mot de passe vide ou de 4 caractères, quelqu'un finira par en choisir un. Imposer une longueur minimale est la règle la plus efficace contre le devinage.",
       "net accounts /minpwlen:12",
       "CIS Windows 1.1 ; ISO 27001 A.9.4"),
     "net accounts", judge_min_password_length),
    (S("WIN-AUTH-04", "Verrouillage du compte après plusieurs échecs", "Comptes", "moyenne",
       "Sans verrouillage, on peut essayer des milliers de mots de passe à la suite sur un compte. Un blocage temporaire après quelques échecs rend ce devinage impraticable.",
       "net accounts /lockoutthreshold:10",
       "CIS Windows 1.2"),
     "net accounts", judge_lockout),
    (S("WIN-AUTH-05", "Peu de comptes administrateurs", "Comptes", "moyenne",
       "Chaque compte administrateur est une porte vers le contrôle total du PC. Moins il y en a, moins il y a de mots de passe critiques à protéger : c'est le principe du moindre privilège.",
       "Retirer du groupe Administrateurs les comptes qui n'en ont pas besoin au quotidien.",
       "Principe du moindre privilège (LAA module 1)"),
     "@(Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object { $u = Get-LocalUser -SID $_.SID "
     "-ErrorAction SilentlyContinue; -not $u -or $u.Enabled }).Count", judge_admin_count),
    (S("WIN-AUTH-06", "Verrouillage automatique de la session", "Comptes", "faible",
       "Un PC laissé ouvert et sans surveillance donne accès à tout ce que la session peut faire. Le verrouillage automatique limite cette fenêtre à quelques minutes.",
       "Stratégie « Ouverture de session interactive : limite d'inactivité de l'ordinateur » à 900 secondes ou moins.",
       "CIS Windows 2.3.7"),
     "(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System').InactivityTimeoutSecs",
     judge_inactivity),
    (S("WIN-AUTH-07", "Aucun compte local inactif", "Comptes", "moyenne",
       "Un compte qui ne sert plus (ancien utilisateur, compte de test, Administrateur intégré réactivé) garde ses droits et son mot de passe. "
       "Personne ne remarquerait qu'il est utilisé par quelqu'un d'autre : c'est une porte d'entrée discrète.",
       "Désactiver les comptes inutilisés (Disable-LocalUser -Name <compte>) ou les supprimer.",
       "CIS Windows 1.1 ; ISO 27001 A.9.2.6"),
     "'#comptes'; $now = Get-Date; "
     "Get-LocalUser -ErrorAction Stop | Where-Object { $_.Enabled -and $_.Name -ne $env:USERNAME -and $_.SID -notmatch '-(501|503|504)$' } "
     "| ForEach-Object { $l = if ($_.LastLogon) { [int]($now - $_.LastLogon).TotalDays } else { '' }; "
     "$p = if ($_.PasswordLastSet) { [int]($now - $_.PasswordLastSet).TotalDays } else { '' }; "
     "$_.Name + ';' + $l + ';' + $p }",
     judge_inactive_win),
    # --- Correctifs -------------------------------------------------------
    (S("WIN-PATCH-01", "Correctifs Windows récents", "Correctifs", "elevee",
       "Microsoft publie des correctifs de sécurité chaque mois. Un PC qui n'en a pas reçu depuis trois mois est vulnérable à des failles publiques et documentées.",
       "Paramètres > Windows Update > Rechercher des mises à jour.",
       "ISO 27001 A.12.6"),
     "((Get-Date) - (Get-HotFix | Where-Object {$_.InstalledOn} | Sort-Object InstalledOn -Descending | Select-Object -First 1).InstalledOn).Days",
     max_days("Dernier correctif installé il y a", 45, 90)),
    (S("WIN-PATCH-02", "Service Windows Update non désactivé", "Correctifs", "elevee",
       "Si le service Windows Update est désactivé, le PC ne recevra plus aucun correctif, même en cliquant sur « Rechercher des mises à jour ».",
       "Set-Service wuauserv -StartupType Manual",
       "ISO 27001 A.12.6"),
     "(Get-Service wuauserv).StartType", judge_service_start),
    # --- Protection du système -------------------------------------------
    (S("WIN-SYS-01", "Démarrage sécurisé (Secure Boot) actif", "Protection du système", "moyenne",
       "Le Secure Boot vérifie que ce qui démarre avant Windows est signé et n'a pas été modifié. Il bloque les logiciels malveillants qui s'installent sous le système pour être invisibles.",
       "Activer le Secure Boot dans le BIOS/UEFI de la carte mère.",
       "Baseline Microsoft"),
     "Confirm-SecureBootUEFI", expect_true("Secure Boot")),
    (S("WIN-SYS-02", "Protection du processus d'authentification (LSA)", "Protection du système", "moyenne",
       "Le processus LSASS garde en mémoire les secrets de connexion des sessions ouvertes. La protection LSA interdit aux autres programmes de lire sa mémoire.",
       "Sécurité Windows > Sécurité de l'appareil > Isolation du noyau > Protection de l'autorité de sécurité locale.",
       "Baseline Microsoft"),
     "(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa').RunAsPPL",
     policy_value("RunAsPPL", {"1", "2"}, "Protection LSA non configurée")),
    (S("WIN-SYS-03", "PowerShell 2.0 désinstallé", "Protection du système", "moyenne",
       "PowerShell 2.0 est une ancienne version sans les protections modernes (journalisation, analyse antivirus des scripts). Tant qu'elle est installée, un script peut la demander pour passer sous les radars.",
       "Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root",
       "CIS Windows 18.9"),
     "if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent())"
     ".IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { 'NoAdmin' } "
     "else { $f = Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root "
     "-ErrorAction SilentlyContinue; if ($f) { [string]$f.State } else { 'Absent' } }",
     judge_feature_disabled),
    (S("WIN-SYS-04", "Exécution automatique des supports amovibles désactivée", "Protection du système", "faible",
       "Avec l'exécution automatique, brancher une clé USB peut suffire à lancer un programme. La désactiver oblige à ouvrir le contenu volontairement.",
       "Stratégie « Désactiver l'exécution automatique » sur tous les lecteurs (NoDriveTypeAutoRun = 255).",
       "CIS Windows 18.9"),
     "(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer' -ErrorAction SilentlyContinue).NoDriveTypeAutoRun",
     policy_value("NoDriveTypeAutoRun", {"255"}, "Exécution automatique non restreinte par stratégie")),
    # --- Persistance -----------------------------------------------------
    (S("WIN-PERS-01", "Rien de suspect lancé au démarrage", "Persistance", "elevee",
       "Un logiciel malveillant qui veut survivre au redémarrage s'inscrit au démarrage : clés Run du registre, "
       "dossier Démarrage, ou détournement de Winlogon. HardAudit ne juge pas une entrée sur son nom mais sur des faits : "
       "signature de l'éditeur, emplacement du programme (un dossier temporaire ou Téléchargements n'est pas un lieu "
       "d'installation) et forme de la commande (PowerShell encodé, téléchargement au lancement). Les lanceurs de jeux et "
       "pilotes signés installés dans AppData ne sont donc pas signalés.",
       "Pour chaque entrée signalée : vérifier l'éditeur et l'emplacement du fichier, chercher son nom en ligne, "
       "puis la désactiver (Gestionnaire des tâches > Démarrage) et lancer une analyse antivirus complète.",
       "MITRE ATT&CK T1547.001, T1547.004 ; ISO 27001 A.12.2"),
     STARTUP_PS, judge_startup_windows),
    (S("WIN-PERS-02", "Aucune tâche planifiée suspecte", "Persistance", "elevee",
       "Une tâche planifiée peut relancer un programme à chaque connexion ou toutes les cinq minutes, discrètement : "
       "c'est l'un des moyens de persistance préférés des attaquants, car on ne regarde presque jamais la liste. "
       "Les mêmes règles qu'au démarrage s'appliquent, sur toutes les tâches actives, y compris celles rangées "
       "sous \\Microsoft\\ où l'on cherche à se fondre.",
       "Examiner la tâche signalée (Planificateur de tâches > son dossier), la désactiver si elle n'est pas reconnue "
       "(Disable-ScheduledTask, réversible) et lancer une analyse antivirus complète.",
       "MITRE ATT&CK T1053.005 ; ISO 27001 A.12.2"),
     TASKS_PS, judge_tasks_windows),
    (S("WIN-PERS-03", "Services automatiques sains", "Persistance", "moyenne",
       "Un service démarre avec le système, souvent avec les pleins droits. Deux faiblesses classiques : un service "
       "dont le programme n'est pas signé et se trouve dans un dossier modifiable sans droits administrateur "
       "(n'importe quel programme peut le remplacer), et un chemin sans guillemets contenant un espace, qui permet "
       "à un programme déposé au bon endroit (C:\\Program.exe) d'être lancé à sa place.",
       "Chemin sans guillemets : ajouter les guillemets dans la valeur ImagePath du service (registre, "
       "HKLM\\SYSTEM\\CurrentControlSet\\Services\\<service>). Service non signé inconnu : le désactiver et chercher d'où il vient.",
       "MITRE ATT&CK T1543.003, T1574.009 ; CIS Windows 5"),
     SERVICES_PS, judge_services_windows),
    # --- Données et journalisation ---------------------------------------
    (S("WIN-DATA-01", "Disque système chiffré (BitLocker)", "Données au repos", "moyenne",
       "Sans chiffrement, il suffit de démonter le disque ou de démarrer sur une clé USB pour lire tous les fichiers, mot de passe Windows ou pas. BitLocker rend le disque illisible hors du PC.",
       "Activer BitLocker (ou le chiffrement de l'appareil) sur le lecteur système.",
       "ISO 27001 A.10 ; donnée au repos (LAA module 2)"),
     "(Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus", judge_bitlocker),
    (S("WIN-LOG-01", "Journalisation des scripts PowerShell", "Journalisation", "faible",
       "Cette option enregistre dans le journal Windows le contenu des scripts PowerShell exécutés. Après un incident, c'est souvent la seule trace de ce qui a réellement été lancé.",
       "Stratégie : Composants Windows > Windows PowerShell > Activer la journalisation de blocs de scripts.",
       "ISO 27001 A.12.4"),
     f"(Get-ItemProperty '{_POL}\\Windows\\PowerShell\\ScriptBlockLogging' -ErrorAction SilentlyContinue).EnableScriptBlockLogging",
     policy_value("EnableScriptBlockLogging", {"1"}, "Journalisation des scripts non activée")),
]


def _run(command: str, judge: Callable[[str], Verdict]) -> Verdict:
    out = _ps(command)
    if out is None:
        return SKIP, "Question impossible à poser (droits administrateur requis ou commande absente de cette édition de Windows)"
    return judge(out)


_SOFTWARE = S(
    "WIN-PATCH-03", "Logiciels installés à jour", "Correctifs", "elevee",
    "Windows Update ne s'occupe pas de la plupart des logiciels tiers : navigateur, lecteur PDF, archiveur ou VPN en retard "
    "gardent des failles publiques, parfois déjà exploitées. Ce contrôle liste ceux que winget sait mettre à jour et fait "
    "remonter les produits présents au catalogue CISA KEV des failles réellement exploitées. Il utilise le réseau, donc "
    "il ne tourne qu'avec --logiciels.",
    "Mettre à jour les logiciels nommés, en commençant par ceux du catalogue CISA (winget upgrade --id <identifiant>), "
    "et désinstaller ceux qui ne servent plus.",
    "CISA KEV ; CIS Controls 7 ; ISO 27001 A.12.6")


def catalog() -> list[Spec]:
    return [spec for spec, _, _ in _CHECKS] + [_SOFTWARE]


def checks(with_software: bool = False, accepted_ports: dict | None = None) -> list[Check]:
    def bound(judge: Callable[[str], Verdict]) -> Callable[[str], Verdict]:
        return partial(judge, accepted=accepted_ports) if judge is judge_listeners_win else judge
    return ([Check(spec, partial(_run, command, bound(judge))) for spec, command, judge in _CHECKS]
            + [Check(_SOFTWARE, software.check_windows if with_software else software.not_asked)])
