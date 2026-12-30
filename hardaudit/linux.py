"""Contrôles de durcissement Linux.

Chaque contrôle lit des fichiers de configuration sous `root` (par défaut « / »),
ce qui permet de les tester sur une arborescence factice ou d'auditer un disque
monté ailleurs.
"""

from __future__ import annotations

import ipaddress
import os
import shutil
import sqlite3
import stat
import struct
import subprocess
import time
from functools import partial
from pathlib import Path
from typing import Callable

from . import software
from .common import describe_program, judge_inactive, judge_listeners
from .core import FAIL, PASS, SKIP, WARN, Check, Spec, Verdict
from .firewall import UfwFirewall
from .persistence import scheduled_linux, startup_linux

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


# --- Services en écoute ----------------------------------------------------

def _proc_net_addr(hex_addr: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Adresse de /proc/net/{tcp,udp}[6] : mots de 32 bits en ordre de la machine (petit-boutiste)."""
    raw = bytes.fromhex(hex_addr)
    raw = b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))
    addr = ipaddress.ip_address(raw)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        return addr.ipv4_mapped
    return addr


def _listening_sockets(root: Path) -> dict[tuple[str, int], set[str]] | None:
    """Ports en écoute hors boucle locale, lus dans /proc/net, avec les inodes de leurs
    sockets (pour retrouver le programme). None si rien n'est lisible."""
    found: dict[tuple[str, int], set[str]] = {}
    readable = False
    for name, proto, state in (("tcp", "tcp", "0A"), ("tcp6", "tcp", "0A"),
                               ("udp", "udp", "07"), ("udp6", "udp", "07")):
        text = _read(root, f"/proc/net/{name}")
        if text is None:
            continue
        readable = True
        for line in text.splitlines()[1:]:
            fields = line.split()
            if len(fields) < 4 or fields[3] != state:
                continue
            try:
                local, port = fields[1].split(":")
                remote_port = int(fields[2].split(":")[1], 16)
                addr = _proc_net_addr(local)
            except (ValueError, IndexError):
                continue
            # UDP : un socket « connecté » vers un pair n'attend pas de nouveaux clients
            if proto == "udp" and remote_port != 0:
                continue
            if not addr.is_loopback:
                inodes = found.setdefault((proto, int(port, 16)), set())
                if len(fields) > 9 and fields[9] != "0":
                    inodes.add(fields[9])
    return found if readable else None


def socket_programs(root: Path, inodes: set[str]) -> dict[str, str]:
    """Inode de socket -> programme, en parcourant /proc/<pid>/fd. Sans sudo, seuls les
    processus de l'utilisateur courant sont lisibles : les autres restent inconnus."""
    owners: dict[str, str] = {}
    try:
        pids = [d for d in (root / "proc").iterdir() if d.name.isdigit()]
    except OSError:
        return owners
    for pid in pids:
        try:
            fds = list((pid / "fd").iterdir())
        except OSError:
            continue
        mine = set()
        for fd in fds:
            try:
                target = os.readlink(fd)
            except OSError:
                continue
            if target.startswith("socket:[") and target[8:-1] in inodes:
                mine.add(target[8:-1])
        if not mine:
            continue
        try:
            args = [a.decode(errors="replace") for a in (pid / "cmdline").read_bytes().split(b"\0") if a]
        except OSError:
            args = []
        comm = (_read(root, f"/proc/{pid.name}/comm") or "").strip()
        program = describe_program(Path(args[0]).name if args else comm, args)
        for inode in mine:
            owners.setdefault(inode, program)
    return owners


def network_listeners(root: Path) -> dict[tuple[str, int], str] | None:
    """Ports en écoute hors boucle locale -> programme qui écoute ("" si inconnu)."""
    sockets = _listening_sockets(root)
    if sockets is None:
        return None
    owners = socket_programs(root, set().union(*sockets.values())) if sockets else {}
    return {port: next((owners[i] for i in sorted(inodes) if i in owners), "")
            for port, inodes in sockets.items()}


def _usual_linux_port(proto: str, port: int, program: str) -> bool:
    # Port UDP de la plage dynamique : en général un socket client (navigateur, DNS), pas un service
    return proto == "udp" and port >= 32768


def listening_services(root: Path, accepted: dict | None = None) -> Verdict:
    listeners = network_listeners(root)
    if listeners is None:
        return SKIP, "/proc/net illisible (système non démarré ou disque monté ailleurs)"
    ufw = UfwFirewall.read(root)
    return judge_listeners(listeners, routine=_usual_linux_port,
                           exposure=(lambda p: ufw.exposure(p, listeners.get(p, ""))) if ufw else None,
                           accepted=accepted,
                           hint="Lancer avec sudo pour identifier tous les programmes.")


# --- Comptes inactifs ------------------------------------------------------

_LASTLOG_RECORD = struct.Struct("=i32s256s")   # struct lastlog de glibc : 292 octets par UID


def _lastlog_times(root: Path, users: dict[str, int]) -> dict[str, int] | None:
    """Date de dernière connexion (horodatage Unix, 0 = jamais) par compte.

    Lit lastlog2 (base SQLite des distributions récentes) puis l'ancien fichier
    binaire /var/log/lastlog. Ouverture en lecture seule stricte. None si aucun
    des deux n'existe.
    """
    db = root / "var/lib/lastlog/lastlog2.db"
    if db.is_file():
        try:
            con = sqlite3.connect(f"{db.resolve().as_uri()}?mode=ro&immutable=1", uri=True)
            try:
                rows = dict(con.execute("SELECT Name, Time FROM Lastlog2").fetchall())
            finally:
                con.close()
            return {name: int(rows.get(name) or 0) for name in users}
        except sqlite3.Error:
            pass
    try:
        with open(root / "var/log/lastlog", "rb") as f:
            times = {}
            for name, uid in users.items():
                f.seek(uid * _LASTLOG_RECORD.size)
                chunk = f.read(_LASTLOG_RECORD.size)
                times[name] = _LASTLOG_RECORD.unpack(chunk)[0] if len(chunk) == _LASTLOG_RECORD.size else 0
            return times
    except OSError:
        return None


def inactive_accounts(root: Path, now: float | None = None) -> Verdict:
    passwd = _read(root, "/etc/passwd")
    if passwd is None:
        return SKIP, "/etc/passwd illisible"
    defs = _read(root, "/etc/login.defs") or ""
    uid_min = _directive(defs, "UID_MIN") or "1000"
    uid_min = int(uid_min) if uid_min.isdigit() else 1000
    shadow = {}
    for f in (line.split(":") for line in (_read(root, "/etc/shadow") or "").splitlines()):
        if len(f) > 7:
            shadow[f[0]] = f
    today = int((now if now is not None else time.time()) // 86400)

    users = {}
    for f in (line.split(":") for line in passwd.splitlines()):
        if len(f) < 7 or not f[2].isdigit() or int(f[2]) < uid_min or int(f[2]) >= 65534:
            continue
        if f[6].strip().endswith(("nologin", "false")):
            continue   # compte de service : pas de session possible
        sh = shadow.get(f[0])
        if sh and (sh[1].startswith(("!", "*")) or (sh[7].isdigit() and int(sh[7]) <= today)):
            continue   # verrouillé ou expiré : déjà neutralisé
        users[f[0]] = int(f[2])

    times = _lastlog_times(root, users)
    if times is None:
        return SKIP, "Aucun historique de connexion lisible (lastlog ou lastlog2)"
    accounts = []
    for name in users:
        last = (today - times[name] // 86400) if times[name] > 0 else None
        changed = shadow.get(name, ["", "", ""])[2]
        age = (today - int(changed)) if changed.isdigit() else None
        accounts.append((name, last, age))
    return judge_inactive(accounts)


# --- Partages réseau -------------------------------------------------------

_YES = ("yes", "true", "1")


def _samba_open_shares(text: str) -> tuple[list[str], list[str]]:
    """Partages Samba accessibles sans compte : (en écriture, en lecture seule)."""
    shares: dict[str, dict[str, str]] = {}
    current = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip()
            shares.setdefault(current, {})
        elif current and "=" in line:
            key, value = line.split("=", 1)
            shares[current][" ".join(key.lower().split())] = value.strip().lower()
    rw, ro = [], []
    for name, opts in shares.items():
        if name.lower() == "global" or opts.get("printable") in _YES:
            continue   # imprimantes partagées : pas de fichiers exposés
        if not (opts.get("guest ok") in _YES or opts.get("public") in _YES):
            continue
        writable = (opts.get("writable") in _YES or opts.get("writeable") in _YES
                    or opts.get("write ok") in _YES or opts.get("read only") in ("no", "false", "0"))
        (rw if writable else ro).append(f"[{name}]")
    return rw, ro


def _nfs_exports(root: Path) -> list[str]:
    texts = [_read(root, "/etc/exports")]
    dropin = root / "etc/exports.d"
    if dropin.is_dir():
        texts += [_read(root, "/" + str(p.relative_to(root))) for p in sorted(dropin.glob("*.exports"))]
    return [line for text in texts if text for line in _clean_lines(text)]


def _nfs_open_exports(lines: list[str]) -> tuple[list[str], list[str]]:
    """Exports NFS : (ouverts à tous en écriture ou sans root_squash, autres ouverts à tous)."""
    bad, open_ro = [], []
    for line in lines:
        path, *clients = line.split()
        if not clients:
            clients = ["*"]                       # chemin seul : exporté à tout le monde
        for client in clients:
            host, _, opts = client.partition("(")
            options = set(opts.rstrip(")").split(","))
            world = host in ("", "*")             # « /dossier (rw) » vaut aussi pour tout le monde
            if "no_root_squash" in options:
                bad.append(f"{path} -> {host or '*'} (no_root_squash)")
            elif world and "rw" in options:
                bad.append(f"{path} -> * (rw)")
            elif world:
                open_ro.append(f"{path} -> *")
    return bad, open_ro


def open_shares(root: Path) -> Verdict:
    smb = _read(root, "/etc/samba/smb.conf")
    exports = _nfs_exports(root)
    if smb is None and not exports:
        return PASS, "Ni partage Samba ni export NFS configuré"
    smb_rw, smb_ro = _samba_open_shares(smb or "")
    nfs_bad, nfs_ro = _nfs_open_exports(exports)
    if smb_rw or nfs_bad:
        items = [f"Samba invité en écriture {s}" for s in smb_rw] + [f"NFS {e}" for e in nfs_bad]
        return FAIL, "Partages ouverts à tous : " + ", ".join(items)
    if smb_ro or nfs_ro:
        items = [f"Samba invité en lecture {s}" for s in smb_ro] + [f"NFS {e}" for e in nfs_ro]
        return WARN, "Partages lisibles sans authentification : " + ", ".join(items)
    return PASS, "Partages configurés, tous restreints à des comptes ou des machines précises"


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
    (S("AUTH-06", "Aucun compte utilisateur inactif", "Comptes", "moyenne",
       "Un compte qui ne sert plus (stagiaire parti, compte de test oublié) garde ses droits et son mot de passe. "
       "Personne ne remarquerait qu'il est utilisé par quelqu'un d'autre : c'est une porte d'entrée discrète.",
       "Verrouiller les comptes inutilisés (usermod -L <compte>) ou les supprimer, et fixer INACTIVE dans /etc/default/useradd.",
       "CIS Linux 5.4.1 ; ISO 27001 A.9.2.6"), inactive_accounts),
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
    (S("NET-05", "Aucun service à risque en écoute sur le réseau", "Réseau", "elevee",
       "Chaque service qui écoute sur le réseau est une porte que d'autres machines peuvent frapper. "
       "Les protocoles en clair (Telnet, FTP) laissent passer les mots de passe lisibles, et certaines bases (Redis, Memcached) "
       "répondent à n'importe qui sans authentification.",
       "Le constat nomme le programme derrière chaque port inhabituel. Arrêter et désactiver les services inutiles "
       "(systemctl disable --now <service>), ou les faire écouter sur 127.0.0.1 seulement. Remplacer Telnet/FTP par SSH/SFTP.",
       "CIS Linux 2.2 ; ISO 27001 A.13.1"), listening_services),
    (S("NET-06", "Aucun partage réseau ouvert à tous", "Réseau", "elevee",
       "Un partage Samba accessible en invité ou un export NFS ouvert à « * » laisse n'importe quelle machine du réseau "
       "lire, voire modifier, les fichiers partagés. Avec no_root_squash, le root d'un poste client devient root sur le partage.",
       "Samba : guest ok = no et valid users = <comptes>. NFS : limiter chaque export à des adresses précises, "
       "en lecture seule si possible, sans no_root_squash.",
       "CIS Linux 2.2 ; ISO 27001 A.13.1"), open_shares),
    (S("PERS-01", "Rien de suspect lancé au démarrage", "Persistance", "elevee",
       "Pour survivre au redémarrage, un logiciel malveillant s'inscrit au démarrage : unité systemd, /etc/rc.local, "
       "lancement automatique de session, ou /etc/ld.so.preload (bibliothèque injectée dans tous les programmes, "
       "technique de rootkit). HardAudit signale les commandes typiques d'une attaque (téléchargement exécuté "
       "directement, base64, reverse shell, programme dans /tmp ou /dev/shm) et les programmes modifiables par tous.",
       "Examiner l'unité signalée (systemctl cat <unité>), la désactiver si elle n'est pas reconnue "
       "(systemctl disable --now <unité>) et chercher comment elle est arrivée là. Vider /etc/ld.so.preload "
       "seulement après avoir identifié la bibliothèque.",
       "MITRE ATT&CK T1543.002, T1037.004, T1574.006"), startup_linux),
    (S("PERS-02", "Aucune tâche planifiée suspecte", "Persistance", "elevee",
       "cron relance des commandes à heure fixe, souvent en root. Une tâche ajoutée par un attaquant, ou un script "
       "lancé par root mais modifiable par tous, donne un accès qui revient tout seul même après nettoyage.",
       "Examiner la tâche (crontab -l -u <compte>, /etc/cron.d), la retirer si elle n'est pas reconnue, et retirer le "
       "droit d'écriture « autres » sur les scripts lancés par root (chmod o-w <script>).",
       "MITRE ATT&CK T1053.003 ; CIS Linux 5.1"), scheduled_linux),
]

_FIREWALL = S("NET-02", "Pare-feu local actif", "Réseau", "elevee",
              "Le pare-feu local bloque les connexions entrantes non prévues. Sans lui, chaque service qui écoute est directement joignable depuis le réseau.",
              "Activer ufw (ufw enable) ou firewalld, avec une politique d'entrée restrictive.",
              "ISO 27001 A.13.1")


_SOFTWARE = S("PATCH-02", "Logiciels installés à jour", "Correctifs", "elevee",
              "Une mise à jour de sécurité en attente est une faille publique que n'importe qui peut lire et utiliser. "
              "Ce contrôle liste les paquets en retard et fait remonter les produits présents au catalogue CISA KEV des failles "
              "réellement exploitées. Il utilise le réseau, donc il ne tourne qu'avec --logiciels. Avec apt, la fraîcheur "
              "de la liste dépend du dernier apt update.",
              "apt update puis apt upgrade, ou dnf upgrade --security, en commençant par les paquets de sécurité.",
              "CISA KEV ; CIS Controls 7 ; ISO 27001 A.12.6")


def catalog() -> list[Spec]:
    return [spec for spec, _ in _FILE_CHECKS] + [_FIREWALL, _SOFTWARE]


def checks(root: str | Path = "/", with_software: bool = False,
           accepted_ports: dict | None = None) -> list[Check]:
    """Contrôles Linux liés à la racine donnée. Le pare-feu et les logiciels ne sont testés
    que sur le système réel."""
    root = Path(root)
    out = [Check(spec, partial(fn, root, accepted=accepted_ports) if fn is listening_services else partial(fn, root))
           for spec, fn in _FILE_CHECKS]
    if root == Path("/"):
        out.append(Check(_FIREWALL, firewall))
        out.append(Check(_SOFTWARE, software.check_linux if with_software else software.not_asked))
    return out
