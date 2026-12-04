"""Contrôles de durcissement Linux.

Chaque contrôle lit des fichiers de configuration sous `root` (par défaut « / »),
ce qui permet de les tester sur une arborescence factice ou d'auditer un disque
monté ailleurs.
"""

from __future__ import annotations

import shutil
import stat
import subprocess
from functools import partial
from pathlib import Path
from typing import Callable

from .core import FAIL, PASS, SKIP, WARN, Check, Spec, Verdict

# --------------------------------------------------------------------------
# Outils de lecture
# --------------------------------------------------------------------------

def _read(root: Path, rel: str) -> str | None:
    try:
        return (root / rel.lstrip("/")).read_text(errors="replace")
    except OSError:
        return None


def _clean_lines(text: str) -> list[str]:
    """Lignes utiles : sans commentaires ni lignes vides."""
    lines = (line.split("#", 1)[0].strip() for line in text.splitlines())
    return [line for line in lines if line]


def _directive(text: str, key: str, first: bool = False) -> str | None:
    """Valeur d'une directive « clé valeur ». Par défaut la dernière occurrence gagne."""
    value = None
    for line in _clean_lines(text):
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0].lower() == key.lower():
            value = parts[1].strip()
            if first:
                return value
    return value


def _sshd(root: Path) -> str | None:
    """Configuration sshd effective : les fichiers sshd_config.d passent en premier."""
    main = _read(root, "/etc/ssh/sshd_config")
    if main is None:
        return None
    extra = []
    dropin = root / "etc/ssh/sshd_config.d"
    if dropin.is_dir():
        for f in sorted(dropin.glob("*.conf")):
            try:
                extra.append(f.read_text(errors="replace"))
            except OSError:
                pass
    return "\n".join(extra + [main])


def _sysctl(root: Path, key: str) -> str | None:
    text = _read(root, "/proc/sys/" + key.replace(".", "/"))
    return text.strip() if text is not None else None


# --------------------------------------------------------------------------
# Contrôles
# --------------------------------------------------------------------------

def ssh_root_login(root: Path) -> Verdict:
    cfg = _sshd(root)
    if cfg is None:
        return SKIP, "sshd_config absent ou illisible (serveur SSH non installé ?)"
    value = (_directive(cfg, "PermitRootLogin", first=True) or "prohibit-password").lower()
    if value == "no":
        return PASS, "PermitRootLogin no"
    if value in ("prohibit-password", "without-password", "forced-commands-only"):
        return WARN, f"PermitRootLogin {value} : root peut encore se connecter avec une clé"
    return FAIL, f"PermitRootLogin {value}"


def ssh_password_auth(root: Path) -> Verdict:
    cfg = _sshd(root)
    if cfg is None:
        return SKIP, "sshd_config absent ou illisible"
    value = (_directive(cfg, "PasswordAuthentication", first=True) or "yes").lower()
    return (PASS, "PasswordAuthentication no") if value == "no" else (FAIL, f"PasswordAuthentication {value}")


def ssh_max_auth_tries(root: Path) -> Verdict:
    cfg = _sshd(root)
    if cfg is None:
        return SKIP, "sshd_config absent ou illisible"
    value = _directive(cfg, "MaxAuthTries", first=True) or "6"
    if value.isdigit() and int(value) <= 4:
        return PASS, f"MaxAuthTries {value}"
    return WARN, f"MaxAuthTries {value} (6 par défaut)"


def password_aging(root: Path) -> Verdict:
    text = _read(root, "/etc/login.defs")
    if text is None:
        return SKIP, "/etc/login.defs illisible"
    value = _directive(text, "PASS_MAX_DAYS")
    if value and value.isdigit() and int(value) <= 365:
        return PASS, f"PASS_MAX_DAYS {value}"
    return WARN, f"PASS_MAX_DAYS {value or 'non défini'} : les mots de passe n'expirent jamais"


def default_umask(root: Path) -> Verdict:
    text = _read(root, "/etc/login.defs")
    if text is None:
        return SKIP, "/etc/login.defs illisible"
    value = _directive(text, "UMASK") or "022"
    try:
        mask = int(value, 8)
    except ValueError:
        return SKIP, f"UMASK illisible : {value}"
    if mask & 0o007 == 0o007:
        return PASS, f"UMASK {value}"
    return WARN, f"UMASK {value} : les nouveaux fichiers sont lisibles par tous les utilisateurs"


def uid0_accounts(root: Path) -> Verdict:
    text = _read(root, "/etc/passwd")
    if text is None:
        return SKIP, "/etc/passwd illisible"
    names = [f[0] for f in (line.split(":") for line in text.splitlines()) if len(f) > 2 and f[2] == "0"]
    if names == ["root"]:
        return PASS, "Seul root a l'UID 0"
    return FAIL, "Comptes avec l'UID 0 : " + ", ".join(names or ["aucun"])


def empty_passwords(root: Path) -> Verdict:
    text = _read(root, "/etc/shadow")
    if text is None:
        return SKIP, "/etc/shadow illisible (relancer avec sudo)"
    names = [f[0] for f in (line.split(":") for line in text.splitlines()) if len(f) > 1 and f[1] == ""]
    if names:
        return FAIL, "Comptes sans mot de passe : " + ", ".join(names)
    return PASS, "Aucun compte sans mot de passe"


def sudo_nopasswd(root: Path) -> Verdict:
    files = [root / "etc/sudoers"]
    dropin = root / "etc/sudoers.d"
    if dropin.is_dir():
        files += sorted(p for p in dropin.iterdir() if p.is_file())
    readable = False
    hits = []
    for f in files:
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        readable = True
        hits += [f"{f.name} : {line}" for line in _clean_lines(text) if "NOPASSWD" in line]
    if not readable:
        return SKIP, "sudoers illisible (relancer avec sudo)"
    if hits:
        return WARN, "Règles sans mot de passe : " + " | ".join(hits[:5])
    return PASS, "Aucune règle NOPASSWD"


def shadow_permissions(root: Path) -> Verdict:
    try:
        mode = stat.S_IMODE((root / "etc/shadow").stat().st_mode)
    except OSError:
        return SKIP, "/etc/shadow introuvable"
    if mode & 0o007:
        return FAIL, f"Mode {mode:o} : accessible aux autres utilisateurs"
    return PASS, f"Mode {mode:o}"


def world_writable_etc(root: Path) -> Verdict:
    etc = root / "etc"
    if not etc.is_dir():
        return SKIP, "/etc introuvable"
    found = []
    for p in etc.rglob("*"):
        try:
            st = p.lstat()
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode) and st.st_mode & 0o002:
            found.append("/" + str(p.relative_to(root)))
            if len(found) >= 10:
                break
    return (FAIL, "Exemples : " + ", ".join(found)) if found else (PASS, "Aucun fichier concerné")


def tmp_mount_options(root: Path) -> Verdict:
    mounts = _read(root, "/proc/mounts")
    if mounts is None:
        return SKIP, "/proc/mounts illisible"
    for line in mounts.splitlines():
        fields = line.split()
        if len(fields) >= 4 and fields[1] == "/tmp":
            opts = set(fields[3].split(","))
            missing = [o for o in ("nosuid", "nodev") if o not in opts]
            if missing:
                return WARN, "/tmp monté sans " + ", ".join(missing)
            return PASS, "/tmp monté avec nosuid et nodev"
    return WARN, "/tmp n'est pas une partition séparée"


def auto_updates(root: Path) -> Verdict:
    apt = _read(root, "/etc/apt/apt.conf.d/20auto-upgrades")
    if apt is not None:
        ok = 'Unattended-Upgrade "1"' in apt
        return (PASS, "unattended-upgrades activé") if ok else (FAIL, "20auto-upgrades présent mais désactivé")
    if (root / "etc/dnf/automatic.conf").exists():
        return PASS, "dnf-automatic configuré"
    return FAIL, "Aucun mécanisme de mise à jour automatique trouvé"


def audit_daemon(root: Path) -> Verdict:
    if (root / "etc/audit/auditd.conf").exists():
        return PASS, "auditd installé"
    return WARN, "auditd non installé : pas de journal d'audit système"


def _sysctl_check(key: str, expected: set[str], bad: str, root: Path) -> Verdict:
    value = _sysctl(root, key)
    if value is None:
        return SKIP, f"{key} illisible"
    return (PASS if value in expected else bad), f"{key} = {value}"


def firewall() -> Verdict:
    if not shutil.which("systemctl"):
        return SKIP, "systemctl absent : état du pare-feu non vérifiable"
    for unit in ("ufw", "firewalld", "nftables"):
        try:
            out = subprocess.run(["systemctl", "is-active", unit], capture_output=True,
                                 text=True, timeout=5).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            continue
        if out == "active":
            return PASS, f"Service {unit} actif"
    return FAIL, "Ni ufw, ni firewalld, ni nftables actif"


# --------------------------------------------------------------------------
# Catalogue : fiche + fonction
# --------------------------------------------------------------------------

S = Spec
_FILE_CHECKS: list[tuple[Spec, Callable[[Path], Verdict]]] = [
    (S("SSH-01", "Connexion SSH directe en root désactivée", "Accès distant", "elevee",
       "Root existe sur toutes les machines Linux : c'est le premier compte que les robots essaient de deviner. "
       "L'interdire oblige à passer par un compte nominatif puis sudo, ce qui laisse une trace de qui a fait quoi.",
       "Dans /etc/ssh/sshd_config : PermitRootLogin no, puis recharger sshd.",
       "CIS Linux 5.2 ; ISO 27001 A.9"), ssh_root_login),
    (S("SSH-02", "Authentification SSH par clé plutôt que par mot de passe", "Accès distant", "moyenne",
       "Un mot de passe peut être deviné par essais successifs, une clé SSH non. "
       "Couper l'authentification par mot de passe rend ces attaques par force brute inutiles.",
       "Déployer des clés SSH, vérifier qu'elles fonctionnent, puis PasswordAuthentication no.",
       "CIS Linux 5.2"), ssh_password_auth),
    (S("SSH-03", "Nombre d'essais SSH limité", "Accès distant", "faible",
       "Limiter les tentatives par connexion ralentit le devinage de mots de passe et rend les essais plus visibles dans les journaux.",
       "Dans /etc/ssh/sshd_config : MaxAuthTries 4.",
       "CIS Linux 5.2"), ssh_max_auth_tries),
    (S("AUTH-01", "Expiration des mots de passe définie", "Comptes", "faible",
       "Un mot de passe qui n'expire jamais reste valable des années après une fuite. "
       "Une durée de vie maximale limite le temps pendant lequel un mot de passe volé est utilisable.",
       "Dans /etc/login.defs : PASS_MAX_DAYS 365 (ou moins selon la politique).",
       "ISO 27001 A.9.4"), password_aging),
    (S("AUTH-02", "Un seul compte avec l'UID 0", "Comptes", "critique",
       "L'UID 0 donne tous les droits, quel que soit le nom du compte. "
       "Un deuxième compte UID 0 est un administrateur caché : c'est un signe classique de compromission.",
       "Supprimer ou renuméroter tout compte UID 0 autre que root, et chercher d'où il vient.",
       "CIS Linux 6.2"), uid0_accounts),
    (S("AUTH-03", "Aucun compte sans mot de passe", "Comptes", "critique",
       "Un compte dont le champ mot de passe est vide permet de se connecter sans rien taper.",
       "Verrouiller le compte (passwd -l <compte>) ou lui définir un mot de passe.",
       "CIS Linux 6.2"), empty_passwords),
    (S("AUTH-04", "Pas de sudo sans mot de passe", "Comptes", "moyenne",
       "Avec NOPASSWD, quiconque prend la main sur la session de l'utilisateur devient administrateur sans obstacle. "
       "Redemander le mot de passe garde une barrière entre le compte et les droits root.",
       "Retirer NOPASSWD des règles sudoers qui n'en ont pas un besoin justifié.",
       "Principe du moindre privilège (LAA module 1)"), sudo_nopasswd),
    (S("AUTH-05", "Masque de création de fichiers restrictif", "Comptes", "faible",
       "Le umask fixe les droits par défaut des nouveaux fichiers. Avec 022, tout ce qu'un utilisateur crée est lisible par les autres comptes de la machine.",
       "Dans /etc/login.defs : UMASK 027.",
       "CIS Linux 5.4"), default_umask),
    (S("FILE-01", "/etc/shadow non lisible par tous", "Fichiers sensibles", "critique",
       "/etc/shadow contient les empreintes des mots de passe. S'il est lisible par tous, n'importe quel compte peut les copier et tenter de les casser hors ligne.",
       "chmod 640 /etc/shadow, propriétaire root:shadow.",
       "CIS Linux 6.1"), shadow_permissions),
    (S("FILE-02", "Aucun fichier de /etc modifiable par tous", "Fichiers sensibles", "elevee",
       "/etc contient la configuration du système. Un fichier modifiable par tous permet à un simple utilisateur de changer le comportement de la machine.",
       "Retirer le droit d'écriture « autres » : chmod o-w <fichier>.",
       "CIS Linux 6.1"), world_writable_etc),
    (S("FILE-03", "/tmp isolé avec nosuid et nodev", "Fichiers sensibles", "faible",
       "/tmp est le dossier où tout le monde peut écrire. Les options nosuid et nodev empêchent d'y déposer un programme qui s'exécuterait avec des droits élevés.",
       "Monter /tmp sur une partition ou un tmpfs avec les options nosuid,nodev.",
       "CIS Linux 1.1"), tmp_mount_options),
    (S("PATCH-01", "Mises à jour de sécurité automatiques", "Correctifs", "elevee",
       "La plupart des intrusions exploitent des failles déjà corrigées par l'éditeur. Installer les correctifs automatiquement réduit la fenêtre pendant laquelle la machine est vulnérable.",
       "Debian/Ubuntu : installer unattended-upgrades. RHEL/Fedora : dnf-automatic.",
       "ISO 27001 A.12.6"), auto_updates),
    (S("LOG-01", "Journal d'audit système (auditd)", "Journalisation", "faible",
       "Sans journal d'audit, impossible de reconstituer après coup qui a modifié quoi. C'est la base de la détection et de l'analyse d'incident.",
       "Installer et activer auditd.",
       "ISO 27001 A.12.4"), audit_daemon),
    (S("KERN-01", "ASLR activé au niveau maximal", "Noyau", "moyenne",
       "L'ASLR place les programmes à des adresses mémoire aléatoires, ce qui fait échouer une grande partie des exploitations de bugs mémoire.",
       "sysctl -w kernel.randomize_va_space=2 et le fixer dans /etc/sysctl.d/.",
       "CIS Linux 1.5"), partial(_sysctl_check, "kernel.randomize_va_space", {"2"}, FAIL)),
    (S("KERN-02", "Journal du noyau réservé aux administrateurs", "Noyau", "faible",
       "Le journal du noyau (dmesg) révèle des adresses mémoire et des détails matériels utiles pour préparer une attaque.",
       "sysctl -w kernel.dmesg_restrict=1.",
       "CIS Linux 1.5"), partial(_sysctl_check, "kernel.dmesg_restrict", {"1"}, WARN)),
    (S("KERN-03", "Pas de core dump pour les programmes privilégiés", "Noyau", "faible",
       "Un core dump est une copie de la mémoire d'un programme planté. Celui d'un programme privilégié peut contenir des mots de passe ou des clés.",
       "sysctl -w fs.suid_dumpable=0.",
       "CIS Linux 1.5"), partial(_sysctl_check, "fs.suid_dumpable", {"0"}, WARN)),
    (S("NET-01", "Routage IP désactivé", "Réseau", "faible",
       "Un poste qui route les paquets peut servir de passerelle entre deux réseaux censés être séparés. Normal sur un routeur, un hôte Docker ou un VPN, pas ailleurs.",
       "sysctl -w net.ipv4.ip_forward=0 (sauf besoin justifié).",
       "CIS Linux 3.1"), partial(_sysctl_check, "net.ipv4.ip_forward", {"0"}, WARN)),
    (S("NET-03", "Redirections ICMP refusées", "Réseau", "moyenne",
       "Une redirection ICMP dit à la machine « passe plutôt par ce routeur ». Un attaquant sur le réseau local peut s'en servir pour détourner le trafic vers lui.",
       "sysctl -w net.ipv4.conf.all.accept_redirects=0.",
       "CIS Linux 3.2"), partial(_sysctl_check, "net.ipv4.conf.all.accept_redirects", {"0"}, FAIL)),
    (S("NET-04", "Protection SYN cookies active", "Réseau", "moyenne",
       "Les SYN cookies permettent de continuer à accepter des connexions pendant une inondation de demandes de connexion (SYN flood), une attaque par déni de service classique.",
       "sysctl -w net.ipv4.tcp_syncookies=1.",
       "CIS Linux 3.2"), partial(_sysctl_check, "net.ipv4.tcp_syncookies", {"1"}, FAIL)),
]

_FIREWALL = S("NET-02", "Pare-feu local actif", "Réseau", "elevee",
              "Le pare-feu local bloque les connexions entrantes non prévues. Sans lui, chaque service qui écoute est directement joignable depuis le réseau.",
              "Activer ufw (ufw enable) ou firewalld, avec une politique d'entrée restrictive.",
              "ISO 27001 A.13.1")


def catalog() -> list[Spec]:
    return [spec for spec, _ in _FILE_CHECKS] + [_FIREWALL]


def checks(root: str | Path = "/") -> list[Check]:
    """Contrôles Linux liés à la racine donnée. Le pare-feu n'est testé que sur le système réel."""
    root = Path(root)
    out = [Check(spec, partial(fn, root)) for spec, fn in _FILE_CHECKS]
    if root == Path("/"):
        out.append(Check(_FIREWALL, firewall))
    return out
