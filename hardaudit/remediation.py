"""Script de correction généré à partir d'un audit.

HardAudit reste en lecture seule : il n'exécute jamais une correction. Il écrit
un script (PowerShell sous Windows, shell sous Linux) que l'utilisateur relit
puis lance lui-même. Dans ce script :

- les mesures sûres et réversibles sont prêtes, mais chacune demande une
  confirmation (o/N) avant de s'appliquer ;
- les mesures qui peuvent couper un accès ou faire perdre des données (désactiver
  le mot de passe SSH, retirer un administrateur, chiffrer le disque…) sont
  seulement écrites en commentaire, avec ce qu'il faut vérifier avant ;
- le mode simulation (-Simulation ou --simulation) affiche tout sans rien changer.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import __version__
from .core import FAIL, Report

_SEV = {"critique": "critique", "elevee": "élevée", "moyenne": "moyenne", "faible": "faible"}


@dataclass(frozen=True)
class Fix:
    """Correction d'un contrôle. `auto` : prête à appliquer après confirmation ;
    sinon les commandes sont écrites en commentaire, à adapter et lancer à la main."""

    commands: tuple[str, ...]
    auto: bool
    note: str = ""


def _auto(*commands: str, note: str = "") -> Fix:
    return Fix(tuple(commands), True, note)


def _manual(note: str, *commands: str) -> Fix:
    return Fix(tuple(commands), False, note)


_POL = r"HKLM:\SOFTWARE\Policies\Microsoft"
_SYS = r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"


def _reg(path: str, name: str, value: int) -> tuple[str, str]:
    # Test-Path d'abord : New-Item -Force sur une clé existante effacerait ses autres valeurs.
    return (f"if (-not (Test-Path '{path}')) {{ New-Item -Path '{path}' -Force | Out-Null }}",
            f"New-ItemProperty -Path '{path}' -Name '{name}' -Value {value} -PropertyType DWord -Force | Out-Null")


_RESTART = "Prend effet au prochain redémarrage."

WINDOWS: dict[str, Fix] = {
    "WIN-NET-01": _auto("Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True"),
    "WIN-NET-02": _auto("Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force",
                        "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart | Out-Null"),
    "WIN-NET-03": _auto(r"Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'"
                        " -Name UserAuthentication -Value 1",
                        note="Exige NLA. Pour couper complètement le Bureau à distance : Paramètres > Système > Bureau à distance."),
    "WIN-NET-04": _auto(*_reg(rf"{_POL}\Windows NT\DNSClient", "EnableMulticast", 0)),
    "WIN-NET-05": _auto("Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultInboundAction Block",
                        note="Les programmes qui ont une règle d'autorisation continuent de fonctionner."),
    "WIN-NET-06": _manual("",
                          "Get-Service | Where-Object Status -eq Running | Sort-Object DisplayName | Format-Table Name, DisplayName",
                          "Stop-Service -Name <service>; Set-Service -Name <service> -StartupType Disabled"),
    "WIN-NET-07": _manual("Vérifier d'abord qui a besoin du partage.",
                          "$tous = ([Security.Principal.SecurityIdentifier]'S-1-1-0').Translate([Security.Principal.NTAccount]).Value",
                          "Revoke-SmbShareAccess -Name <partage> -AccountName $tous -Force",
                          "Grant-SmbShareAccess -Name <partage> -AccountName <compte> -AccessRight Change -Force"),
    "WIN-AV-01": _auto("Set-MpPreference -DisableRealtimeMonitoring $false",
                       note="Sans effet si un antivirus tiers remplace Microsoft Defender."),
    "WIN-AV-02": _manual("Retirer seulement les exclusions qu'aucun logiciel ne justifie.",
                         "Get-MpPreference | Format-List Exclusion*",
                         "Remove-MpPreference -ExclusionPath '<dossier>'",
                         "Remove-MpPreference -ExclusionProcess '<processus>'",
                         "Remove-MpPreference -ExclusionExtension '<extension>'"),
    "WIN-PATCH-03": _manual("Fermer le logiciel avant de le mettre à jour. Commencer par ceux du catalogue CISA.",
                            "winget upgrade --source winget",
                            "winget upgrade --id <identifiant> --exact"),
    "WIN-AV-03": _auto("Update-MpSignature"),
    "WIN-AV-04": _auto("Start-Process 'windowsdefender://threatsettings'",
                       note="Windows interdit de l'activer par script : ouvre la page où cocher la protection."),
    "WIN-AV-05": _auto("Start-Process 'windowsdefender://appbrowser'",
                       note="Ouvre la page Protection fondée sur la réputation, à activer à la main."),
    "WIN-AUTH-01": _auto(f"Set-ItemProperty -Path '{_SYS}' -Name EnableLUA -Value 1", note=_RESTART),
    "WIN-AUTH-02": _auto("Get-LocalUser | Where-Object { $_.SID -like '*-501' } | Disable-LocalUser"),
    "WIN-AUTH-03": _auto("net accounts /minpwlen:12",
                         note="S'applique au prochain changement de mot de passe d'un compte local "
                              "(pas à un compte Microsoft ni à Windows Hello)."),
    "WIN-AUTH-04": _auto("net accounts /lockoutthreshold:10 /lockoutduration:15 /lockoutwindow:15"),
    "WIN-AUTH-05": _manual("Garder au moins un compte administrateur qui fonctionne, et s'en servir pour tester avant.",
                           "Get-LocalGroupMember -SID 'S-1-5-32-544'",
                           "Remove-LocalGroupMember -SID 'S-1-5-32-544' -Member <compte>"),
    "WIN-AUTH-06": _auto(f"New-ItemProperty -Path '{_SYS}' -Name InactivityTimeoutSecs -Value 900 -PropertyType DWord -Force | Out-Null"),
    "WIN-AUTH-07": _manual("Le constat liste les comptes concernés. Désactiver est réversible, supprimer ne l'est pas.",
                           "Disable-LocalUser -Name <compte>"),
    "WIN-PATCH-01": _auto("Start-Process 'ms-settings:windowsupdate-action'",
                          note="Ouvre Windows Update et lance la recherche de mises à jour."),
    "WIN-PATCH-02": _auto("Set-Service -Name wuauserv -StartupType Manual"),
    "WIN-SYS-01": _manual("Se règle dans le BIOS/UEFI de la carte mère (souvent touche Suppr ou F2 au démarrage), "
                          "rubrique Boot ou Security > Secure Boot. Ne rien changer d'autre."),
    "WIN-SYS-02": _auto(r"New-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name RunAsPPL"
                        " -Value 1 -PropertyType DWord -Force | Out-Null",
                        note=_RESTART + " Si un ancien pilote ou module de connexion refuse de charger, remettre 0."),
    "WIN-SYS-03": _auto("Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -NoRestart | Out-Null"),
    "WIN-SYS-04": _auto(*_reg(r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun", 255)),
    "WIN-DATA-01": _manual("Avant de chiffrer : noter la clé de récupération hors du PC (compte Microsoft, papier). "
                           "Sans elle, une panne peut rendre le disque illisible. Windows Famille propose "
                           "« Chiffrement de l'appareil » dans Paramètres > Confidentialité et sécurité.",
                           "Enable-BitLocker -MountPoint $env:SystemDrive -EncryptionMethod XtsAes256 -RecoveryPasswordProtector",
                           "(Get-BitLockerVolume -MountPoint $env:SystemDrive).KeyProtector"),
    "WIN-PERS-01": _manual("Désactiver plutôt que supprimer : c'est réversible si l'entrée était légitime.",
                           "Get-CimInstance Win32_StartupCommand | Format-List Name, Command, Location",
                           "Get-AuthenticodeSignature -LiteralPath '<chemin du programme>' | Format-List Status, SignerCertificate",
                           "Remove-ItemProperty -Path '<clé Run>' -Name '<nom>'",
                           "Start-MpScan -ScanType FullScan"),
    "WIN-PERS-02": _manual("Désactiver plutôt que supprimer : c'est réversible si la tâche était légitime.",
                           "Get-ScheduledTask -TaskPath '<dossier>' -TaskName '<nom>' | Select-Object -ExpandProperty Actions",
                           "Disable-ScheduledTask -TaskPath '<dossier>' -TaskName '<nom>'",
                           "Start-MpScan -ScanType FullScan"),
    "WIN-PERS-03": _manual("Exporter la clé du service avant de la modifier (reg export).",
                           "reg export 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\<service>' service-avant.reg",
                           "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\<service>' -Name ImagePath "
                           "-Value '\"<chemin complet du .exe>\" <arguments>'",
                           "Set-Service -Name <service> -StartupType Disabled"),
    "WIN-LOG-01": _auto(*_reg(rf"{_POL}\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging", 1)),
}

LINUX: dict[str, Fix] = {
    "SSH-01": _auto("regler_sshd PermitRootLogin no",
                    note="Vérifier d'abord qu'un compte nominatif peut se connecter et utiliser sudo."),
    "SSH-02": _manual("Tester d'abord une connexion par clé dans un second terminal, sinon on se ferme la porte.",
                      "ssh-copy-id <compte>@<machine>",
                      "regler_sshd PasswordAuthentication no"),
    "SSH-03": _auto("regler_sshd MaxAuthTries 4"),
    "AUTH-01": _auto("regler_fichier /etc/login.defs PASS_MAX_DAYS 365",
                     note="Ne concerne que les comptes créés ensuite ; chage -M 365 <compte> pour les autres."),
    "AUTH-02": _manual("",
                       "awk -F: '$3 == 0' /etc/passwd",
                       "usermod -L <compte>"),
    "AUTH-03": _manual("Le constat liste les comptes concernés.", "passwd -l <compte>"),
    "AUTH-04": _manual("Toujours modifier sudoers avec visudo, qui refuse un fichier invalide.",
                       "grep -rn NOPASSWD /etc/sudoers /etc/sudoers.d/",
                       "visudo -f <fichier>"),
    "AUTH-05": _auto("regler_fichier /etc/login.defs UMASK 027"),
    "AUTH-06": _manual("Le constat liste les comptes concernés. Verrouiller est réversible (usermod -U).",
                       "usermod -L <compte>"),
    "FILE-01": _auto("chmod o-rwx /etc/shadow"),
    "FILE-02": _auto("find /etc -xdev -type f -perm -0002 -exec chmod o-w {} +"),
    "FILE-03": _manual("Monter /tmp en tmpfs utilise de la mémoire vive ; prévoir un redémarrage.",
                       "systemctl enable tmp.mount",
                       "echo 'tmpfs /tmp tmpfs defaults,nosuid,nodev,noexec 0 0' >> /etc/fstab"),
    "PATCH-01": _auto("if command -v apt-get >/dev/null; then apt-get install -y unattended-upgrades "
                      "&& dpkg-reconfigure -f noninteractive unattended-upgrades; "
                      "elif command -v dnf >/dev/null; then dnf install -y dnf-automatic "
                      "&& systemctl enable --now dnf-automatic-install.timer; "
                      "else echo 'Gestionnaire de paquets non reconnu'; false; fi"),
    "LOG-01": _auto("if command -v apt-get >/dev/null; then apt-get install -y auditd; "
                    "elif command -v dnf >/dev/null; then dnf install -y audit; fi",
                    "systemctl enable --now auditd"),
    "KERN-01": _auto("regler_sysctl kernel.randomize_va_space 2"),
    "KERN-02": _auto("regler_sysctl kernel.dmesg_restrict 1"),
    "KERN-03": _auto("regler_sysctl fs.suid_dumpable 0"),
    "NET-01": _manual("Le routage est normal sur un hôte Docker, un VPN ou un routeur : ne le couper que s'il ne sert pas.",
                      "regler_sysctl net.ipv4.ip_forward 0"),
    "NET-02": _auto("if command -v ufw >/dev/null; then ufw allow OpenSSH 2>/dev/null || ufw allow 22/tcp; ufw --force enable; "
                    "elif command -v firewall-cmd >/dev/null; then systemctl enable --now firewalld; "
                    "else echo 'Installer ufw ou firewalld'; false; fi",
                    note="SSH reste autorisé, pour ne pas couper une session à distance."),
    "NET-03": _auto("regler_sysctl net.ipv4.conf.all.accept_redirects 0",
                    "regler_sysctl net.ipv4.conf.default.accept_redirects 0"),
    "NET-04": _auto("regler_sysctl net.ipv4.tcp_syncookies 1"),
    "NET-05": _manual("",
                      "ss -tulpn",
                      "systemctl disable --now <service>"),
    "PERS-01": _manual("Désactiver plutôt que supprimer, et chercher comment l'entrée est arrivée là (journaux, comptes).",
                       "systemctl cat <unité>",
                       "systemctl disable --now <unité>",
                       "cat /etc/ld.so.preload"),
    "PATCH-02": _manual("Sur un serveur, prévoir une sauvegarde et une fenêtre de redémarrage.",
                        "apt update && apt list --upgradable",
                        "apt upgrade",
                        "dnf upgrade --security"),
    "PERS-02": _manual("Le constat nomme la crontab ou le script concerné.",
                       "crontab -l -u <compte>",
                       "crontab -e -u <compte>",
                       "chmod o-w <script>"),
    "NET-06": _manual("Prévenir les utilisateurs du partage avant de restreindre l'accès.",
                      "testparm -s 2>/dev/null | grep -i -B5 'guest ok'",
                      "exportfs -v"),
}


def fix_for(check_id: str) -> Fix | None:
    return WINDOWS.get(check_id) or LINUX.get(check_id)


def describe(check_id: str) -> str:
    """Une ligne pour --explain et le guide : ce que fait le script de correction."""
    fix = fix_for(check_id)
    if fix is None:
        return "pas de commande, voir la correction ci-dessus"
    return "appliquée après confirmation" if fix.auto else "commande en commentaire, à adapter et lancer à la main"


def _one_line(text: str) -> str:
    return " ".join(text.split())


def _wrap(text: str, width: int = 96) -> list[str]:
    words, lines, line = _one_line(text).split(" "), [], ""
    for w in words:
        if line and len(line) + 1 + len(w) > width:
            lines.append(line)
            line = w
        else:
            line = f"{line} {w}" if line else w
    return lines + [line] if line else lines


def _comment(label: str, text: str) -> list[str]:
    lines = _wrap(text)
    if not lines:
        return []
    pad = " " * len(label)
    return [f"# {label}{lines[0]}"] + [f"# {pad}{line}" for line in lines[1:]]


def _header(report: Report, run: list[str]) -> list[str]:
    return [
        f"# Script de correction HardAudit pour {report.hostname}",
        f"# Généré le {report.date} par hardaudit {__version__} (profil {report.profile}, score {report.score}/100).",
        "#",
        "# HardAudit n'a rien modifié sur cette machine : ce script ne fait rien tant qu'on ne le lance pas.",
        "# Relire chaque mesure avant de lancer. Chaque mesure prête demande une confirmation (o/N) ;",
        "# les mesures qui peuvent couper un accès ou faire perdre des données sont seulement en commentaire.",
        "#",
        *[f"#   {line}" for line in run],
        "#",
        "# Après correction, relancer hardaudit pour mesurer la progression.",
    ]


def _entries(report: Report, fixes: dict[str, Fix]):
    """(résultat, correction) des écarts, dans l'ordre du plan d'action."""
    for r in report.findings:
        yield r, fixes.get(r.id)


def _block_comment(r, fix: Fix | None) -> list[str]:
    out = ["", "# " + "-" * 94, f"# {r.id} : {r.title}",
           f"# {'Échec' if r.status == FAIL else 'À surveiller'}, gravité {_SEV[r.severity]}, à traiter en {r.horizon}."]
    out += _comment("Constat : ", r.evidence)
    out += _comment("Pourquoi : ", r.spec.why)
    if fix and fix.note:
        out += _comment("Note : ", fix.note)
    return out


def _manual_lines(r, fix: Fix | None) -> list[str]:
    """Mesure à faire à la main : la recommandation, puis les commandes en commentaire."""
    out = ["# À faire à la main, après vérification."] + _comment("Mesure : ", r.spec.fix)
    if fix and fix.commands:
        out.append("# Commandes à adapter (remplacer <...>), puis lancer une par une :")
        out += [f"#     {c}" for c in fix.commands]
    return out


def _counts(report: Report, fixes: dict[str, Fix]) -> tuple[int, int]:
    auto = sum(1 for r, f in _entries(report, fixes) if f and f.auto)
    return auto, len(report.findings) - auto


# ------------------------------------------------------------------ PowerShell

def _ps_quote(text: str) -> str:
    return "'" + _one_line(text).replace("'", "''") + "'"


_PS_PRELUDE = r"""
param([switch]$Simulation)

$ErrorActionPreference = 'Stop'
$script:faites = @(); $script:sautees = @(); $script:ratees = @()

if ($Simulation) {
    Write-Host 'Mode simulation : rien ne sera modifié.' -ForegroundColor Cyan
} else {
    $identite = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $identite.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Host 'Lancer PowerShell en administrateur (clic droit > Exécuter en tant qu''administrateur), ou ajouter -Simulation.' -ForegroundColor Red
        exit 1
    }
}

function Appliquer([string]$Ref, [string]$Titre, [scriptblock]$Commandes) {
    Write-Host ''
    Write-Host "$Ref : $Titre" -ForegroundColor Yellow
    if ($Simulation) {
        Write-Host ('    ' + $Commandes.ToString().Trim())
        return
    }
    $reponse = Read-Host 'Appliquer cette mesure ? (o/N)'
    if ($reponse -notmatch '^(o|oui|y|yes)$') { $script:sautees += $Ref; Write-Host 'Mesure sautée.'; return }
    try {
        $global:LASTEXITCODE = 0
        & $Commandes
        if ($LASTEXITCODE) { throw "code de sortie $LASTEXITCODE" }
        $script:faites += $Ref
        Write-Host 'Fait.' -ForegroundColor Green
    } catch {
        $script:ratees += $Ref
        Write-Host "Échec : $($_.Exception.Message)" -ForegroundColor Red
    }
}
""".strip("\n")

_PS_END = r"""
Write-Host ''
if ($Simulation) {
    Write-Host 'Simulation terminée : rien n''a été modifié.' -ForegroundColor Cyan
} else {
    Write-Host ("Appliquées : {0}   Sautées : {1}   En échec : {2}" -f $script:faites.Count, $script:sautees.Count, $script:ratees.Count)
    if ($script:ratees) { Write-Host ('En échec : ' + ($script:ratees -join ', ')) -ForegroundColor Red }
    Write-Host 'Relancer hardaudit pour mesurer la progression. Certaines mesures demandent un redémarrage.'
}
""".strip("\n")


def to_powershell(report: Report) -> str:
    auto, manual = _counts(report, WINDOWS)
    lines = _header(report, [
        "Lancement, dans PowerShell ouvert en administrateur :",
        "  powershell -ExecutionPolicy Bypass -File .\\corrections.ps1 -Simulation   (affiche, ne change rien)",
        "  powershell -ExecutionPolicy Bypass -File .\\corrections.ps1               (demande pour chaque mesure)",
    ])
    lines += [f"# {auto} mesure(s) prête(s), {manual} à faire à la main.", "", _PS_PRELUDE]
    if not report.findings:
        lines += ["", "Write-Host 'Aucun écart relevé : rien à corriger.' -ForegroundColor Green"]
    for r, fix in _entries(report, WINDOWS):
        lines += _block_comment(r, fix)
        if fix and fix.auto:
            lines.append(f"Appliquer {_ps_quote(r.id)} {_ps_quote(r.title)} {{")
            lines += [f"    {c}" for c in fix.commands]
            lines.append("}")
        else:
            lines += _manual_lines(r, fix)
            lines.append(f"Write-Host ''; Write-Host {_ps_quote(f'{r.id} : {r.title}. À faire à la main, voir le commentaire dans le script.')}")
    lines += ["", _PS_END]
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------ Shell (Linux)

def _sh_quote(text: str) -> str:
    return "'" + _one_line(text).replace("'", "'\\''") + "'"


_SH_PRELUDE = r"""
set -u
SIMULATION=0
[ "${1:-}" = "--simulation" ] && SIMULATION=1
FAITES=0; SAUTEES=0; RATEES=""

if [ "$SIMULATION" = 0 ] && [ "$(id -u)" != 0 ]; then
    echo "Lancer avec sudo, ou ajouter --simulation." >&2
    exit 1
fi
[ "$SIMULATION" = 1 ] && echo "Mode simulation : rien ne sera modifié."

# Outils utilisés par les mesures ci-dessous.
regler_fichier() {   # regler_fichier FICHIER CLE VALEUR : remplace ou ajoute « CLE VALEUR »
    [ -e "$1.avant-hardaudit" ] || cp -p "$1" "$1.avant-hardaudit" 2>/dev/null || true
    if grep -Eq "^[#[:space:]]*$2[[:space:]]" "$1"; then
        sed -i -E "s|^[#[:space:]]*$2[[:space:]].*|$2 $3|" "$1"
    else
        echo "$2 $3" >> "$1"
    fi
}
regler_sshd() {      # regler_sshd CLE VALEUR, puis vérification et rechargement de sshd
    if [ -d /etc/ssh/sshd_config.d ] && grep -Eqi '^Include[[:space:]]+/etc/ssh/sshd_config.d' /etc/ssh/sshd_config; then
        f=/etc/ssh/sshd_config.d/00-hardaudit.conf; touch "$f"; regler_fichier "$f" "$1" "$2"
    else
        regler_fichier /etc/ssh/sshd_config "$1" "$2"
    fi
    sshd -t && { systemctl reload ssh 2>/dev/null || systemctl reload sshd; }
}
regler_sysctl() {    # regler_sysctl CLE VALEUR : immédiat et permanent
    sysctl -w "$1=$2" && { touch /etc/sysctl.d/60-hardaudit.conf; regler_fichier /etc/sysctl.d/60-hardaudit.conf "$1" "= $2"; }
}

appliquer() {        # appliquer REF TITRE, commandes sur l'entrée standard
    commandes=$(cat)
    echo
    echo "$1 : $2"
    if [ "$SIMULATION" = 1 ]; then
        printf '%s\n' "$commandes" | sed 's/^/    /'
        return
    fi
    printf 'Appliquer cette mesure ? (o/N) '
    { read -r reponse < /dev/tty; } 2>/dev/null || reponse=""
    case "$reponse" in
        o|O|oui|y|yes) ;;
        *) SAUTEES=$((SAUTEES + 1)); echo "Mesure sautée."; return ;;
    esac
    if ( set -e; eval "$commandes" ); then
        FAITES=$((FAITES + 1)); echo "Fait."
    else
        RATEES="$RATEES $1"; echo "Échec."
    fi
}
""".strip("\n")

_SH_END = r"""
echo
if [ "$SIMULATION" = 1 ]; then
    echo "Simulation terminée : rien n'a été modifié."
else
    echo "Appliquées : $FAITES   Sautées : $SAUTEES   En échec :${RATEES:- aucune}"
    echo "Relancer hardaudit pour mesurer la progression. Les fichiers modifiés sont sauvegardés en .avant-hardaudit."
fi
""".strip("\n")


def to_shell(report: Report) -> str:
    auto, manual = _counts(report, LINUX)
    lines = ["#!/bin/sh"] + _header(report, [
        "Lancement :",
        "  sh corrections.sh --simulation   (affiche, ne change rien)",
        "  sudo sh corrections.sh           (demande pour chaque mesure)",
    ])
    lines += [f"# {auto} mesure(s) prête(s), {manual} à faire à la main.", "", _SH_PRELUDE]
    if not report.findings:
        lines += ["", "echo 'Aucun écart relevé : rien à corriger.'"]
    for r, fix in _entries(report, LINUX):
        lines += _block_comment(r, fix)
        if fix and fix.auto:
            lines.append(f"appliquer {_sh_quote(r.id)} {_sh_quote(r.title)} <<'FIN'")
            lines += list(fix.commands)
            lines.append("FIN")
        else:
            lines += _manual_lines(r, fix)
            lines.append(f"echo; echo {_sh_quote(f'{r.id} : {r.title}. À faire à la main, voir le commentaire dans le script.')}")
    lines += ["", _SH_END]
    return "\n".join(lines) + "\n"


def for_report(report: Report, kind: str | None = None) -> tuple[str, str]:
    """(texte du script, extension) adaptés au système audité, ou au type demandé."""
    if kind is None:
        kind = "ps1" if report.system.lower().startswith("windows") else "sh"
    return (to_powershell(report), "ps1") if kind == "ps1" else (to_shell(report), "sh")
