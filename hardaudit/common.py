"""Règles d'interprétation partagées entre Linux et Windows.

Les deux systèmes lisent leurs données différemment (fichiers sous Linux,
PowerShell sous Windows), mais jugent de la même façon les ports en écoute et
les comptes inactifs. Ces règles vivent ici pour rester identiques des deux côtés.
"""

from __future__ import annotations

import re
from typing import Callable

from .core import FAIL, PASS, REVIEW_MARK, WARN, Verdict

# --------------------------------------------------------------------------
# Services en écoute
# --------------------------------------------------------------------------

# Protocoles en clair ou sans authentification par défaut : les exposer est une faute.
CLEARTEXT_PORTS = {
    ("tcp", 21): "FTP",
    ("tcp", 23): "Telnet",
    ("udp", 69): "TFTP",
    ("tcp", 512): "rexec",
    ("tcp", 513): "rlogin",
    ("tcp", 514): "rsh",
    ("tcp", 2375): "API Docker sans TLS",
    ("tcp", 6379): "Redis",
    ("tcp", 11211): "Memcached",
    ("udp", 11211): "Memcached",
}

# Services légitimes mais sensibles : à ne pas ouvrir au réseau sans raison.
SENSITIVE_PORTS = {
    ("tcp", 111): "rpcbind", ("udp", 111): "rpcbind",
    ("tcp", 135): "RPC Windows",
    ("tcp", 139): "NetBIOS/SMB", ("tcp", 445): "SMB",
    ("udp", 161): "SNMP",
    ("tcp", 1433): "SQL Server",
    ("tcp", 2049): "NFS", ("udp", 2049): "NFS",
    ("tcp", 3306): "MySQL/MariaDB",
    ("tcp", 3389): "Bureau à distance",
    ("tcp", 5432): "PostgreSQL",
    ("tcp", 5900): "VNC", ("tcp", 5901): "VNC",
    ("tcp", 5985): "WinRM", ("tcp", 5986): "WinRM",
    ("tcp", 6000): "X11",
    ("tcp", 9200): "Elasticsearch",
    ("tcp", 27017): "MongoDB",
}


# Ports de découverte réseau présents sur presque toutes les machines (mDNS, LLMNR,
# SSDP, WS-Discovery, client DHCP) : ouverts, mais attendus. LLMNR a son propre contrôle.
DISCOVERY_PORTS = {("udp", 5353), ("udp", 5355), ("udp", 1900), ("udp", 3702),
                   ("udp", 68), ("udp", 546)}

# Programmes qui exécutent un script : le nom du script dit plus que celui de l'interpréteur.
_INTERPRETERS = {"python", "pythonw", "py", "node", "java", "javaw", "ruby", "perl", "php", "php-cgi",
                 "dotnet", "pwsh", "powershell", "bash", "sh", "deno", "bun", "wscript", "cscript"}
_TAKES_VALUE = {"-cp", "-classpath", "-X", "-W", "--require", "-r"}

# Écrit dans le constat quand chaque service à risque est couvert par une exception.
PORT_RISK_ACCEPTED = "Tous les services à risque sont acceptés"

Listeners = dict[tuple[str, int], str]   # (protocole, port) -> programme ("" si inconnu)


def _basename(path: str) -> str:
    return re.split(r"[\\/]", path.strip().strip('"'))[-1]


def split_command_line(command: str) -> list[str]:
    """Découpe une ligne de commande Windows (guillemets autour des chemins avec espaces)."""
    return [quoted or bare for quoted, bare in re.findall(r'"([^"]*)"|(\S+)', command)]


def describe_program(name: str, args: list[str] | tuple[str, ...] = (), services: list[str] | tuple[str, ...] = ()) -> str:
    """Nom lisible du programme derrière un port : « pythonw.exe (serveur.py) »,
    « svchost.exe (TermService) », « sshd ». Chaîne vide si rien n'est connu."""
    shown = name or (_basename(args[0]) if args else "")
    if not shown:
        return ""
    detail = ""
    services = sorted(s for s in services if s)
    stem = re.sub(r"[\d.]+$", "", re.sub(r"\.exe$", "", shown.lower()))   # python3.11.exe -> python
    if services:
        detail = ", ".join(services[:3]) + (f" +{len(services) - 3}" if len(services) > 3 else "")
    elif stem in _INTERPRETERS:
        rest = iter(args[1:])
        for arg in rest:
            if arg in ("-m", "-jar"):          # module Python, archive Java
                detail = _basename(next(rest, ""))
                break
            if arg in ("-c", "-e", "-Command"):  # code en ligne : pas de nom à montrer
                break
            if arg in _TAKES_VALUE:
                next(rest, None)
                continue
            if arg.startswith("-"):
                continue
            detail = _basename(arg)
            break
    return f"{shown} ({detail})" if detail else shown


def _port_label(p: tuple[str, int]) -> str:
    name = CLEARTEXT_PORTS.get(p) or SENSITIVE_PORTS.get(p)
    return f"{p[1]}/{p[0]}" + (f" ({name})" if name else "")


def _by_program(ports: list[tuple[str, int]], listeners: Listeners, limit: int = 8) -> str:
    """« pythonw.exe (serveur.py) sur 8080/tcp, 8443/tcp ; 3306/tcp (MySQL/MariaDB), programme non identifié »."""
    groups: dict[str, list[str]] = {}
    for p in ports:
        groups.setdefault(listeners.get(p, ""), []).append(_port_label(p))
    items = [f"{prog} sur {', '.join(labels)}" if prog else f"{', '.join(labels)}, programme non identifié"
             for prog, labels in groups.items()]
    more = f" ; et {len(items) - limit} autre(s)" if len(items) > limit else ""
    return " ; ".join(items[:limit]) + more


def judge_listeners(listeners: Listeners | set[tuple[str, int]], ignore: set[tuple[str, int]] = frozenset(),
                    note: str = "", routine: Callable[[str, int, str], bool] | None = None,
                    hint: str = "", low_priority: set[tuple[str, int]] = frozenset(),
                    low_note: str = "", exposure: Callable[[tuple[str, int]], str | None] | None = None,
                    accepted: dict[tuple[str, int], tuple[str, str]] | None = None) -> Verdict:
    """Juge les ports ouverts au réseau (hors boucle locale).

    `listeners` associe (proto, port) au programme qui écoute (ou "" s'il est inconnu).
    `routine(proto, port, programme)` reconnaît les ports habituels du système, comptés
    mais pas détaillés, pour que les ports inhabituels ressortent au lieu d'être noyés.
    `hint` s'ajoute quand des programmes n'ont pas pu être identifiés (droits).
    `low_priority` : ports inhabituels dont l'exposition est réduite (par exemple une
    inscription http.sys limitée à localhost). Ils restent listés, à part, avec `low_note`.
    `exposure(port)` : ce qu'en dit le pare-feu (module firewall). Un port bloqué n'est plus
    « à examiner » ; un service à risque bloqué baisse d'un cran, car il suffit d'une règle
    ajoutée par erreur pour l'exposer. Sans réponse (None), rien ne change.
    `accepted` : port -> (programme attendu, motif), les exceptions de l'utilisateur. Si un autre
    programme occupe le port, l'exception ne vaut pas.
    """
    if not isinstance(listeners, dict):
        listeners = dict.fromkeys(listeners, "")
    ports = sorted(set(listeners) - set(ignore), key=lambda p: (p[1], p[0]))
    if not ports:
        return PASS, "Aucun service en écoute sur le réseau" + note

    reach = {p: exposure(p) if exposure else None for p in ports}
    cleartext = [p for p in ports if p in CLEARTEXT_PORTS and reach[p] != ""]
    sensitive = [p for p in ports if p in SENSITIVE_PORTS and reach[p] != ""]
    shielded = [p for p in ports if (p in CLEARTEXT_PORTS or p in SENSITIVE_PORTS) and reach[p] == ""]
    usual = [p for p in ports if p not in CLEARTEXT_PORTS and p not in SENSITIVE_PORTS
             and (p in DISCOVERY_PORTS or (routine is not None and routine(p[0], p[1], listeners.get(p, ""))))]
    unusual_all = [p for p in ports if p not in CLEARTEXT_PORTS and p not in SENSITIVE_PORTS and p not in usual]
    blocked = shielded + [p for p in unusual_all if reach[p] == ""]
    unusual_all = [p for p in unusual_all if reach[p] != ""]
    accepted = accepted or {}
    waived = [p for p in ports if p in accepted and p not in usual
              and accepted[p][0].lower() in listeners.get(p, "").lower()]
    usurped = [p for p in ports if p in accepted and p not in usual and p not in waived]
    unusual_all = [p for p in unusual_all if p not in waived]
    risky = cleartext or sensitive or [p for p in shielded if p in CLEARTEXT_PORTS]
    blocked = [p for p in blocked if p not in waived]
    unusual = [p for p in unusual_all if p not in low_priority]
    low = [p for p in unusual_all if p in low_priority]

    inventory = f"{len(ports)} port(s) ouvert(s) au réseau" + note
    if usual:
        inventory += f", dont {len(usual)} habituel(s) du système (découverte réseau, RPC, ports dynamiques)"
    if any(not listeners.get(p) for p in cleartext + sensitive + unusual_all + blocked) and hint:
        inventory += f". {hint}"
    to_review = ""
    for why in sorted({reach[p] or "" for p in unusual}, reverse=True):   # joignables d'abord, inconnus ensuite
        label = f"{REVIEW_MARK}, joignable à travers le pare-feu ({why})" if why else REVIEW_MARK
        to_review += f"{label} : {_by_program([p for p in unusual if (reach[p] or '') == why], listeners)}. "
    if low:
        detail = f" ({low_note})" if low_note else ""
        to_review += f"{REVIEW_MARK}, faible priorité{detail} : {_by_program(low, listeners)}. "

    if blocked:
        to_review += f"Bloqué par le pare-feu : {_by_program(blocked, listeners)}. "

    if usurped:
        to_review += ("Exception non appliquée, un autre programme que prévu tient le port : "
                      f"{', '.join(_port_label(p) for p in usurped)}. ")
    if waived:
        to_review += "Accepté : " + " ; ".join(
            f"{_by_program(group, listeners)} ({why})" for why in dict.fromkeys(accepted[p][1] for p in waived)
            for group in [[p for p in waived if accepted[p][1] == why]]) + ". "
        if risky and set(cleartext + sensitive) <= set(waived) and set(risky) <= set(waived):
            to_review += PORT_RISK_ACCEPTED + ". "

    if cleartext:
        return FAIL, (f"Service en clair ou sans authentification : {_by_program(cleartext, listeners)}. "
                      f"{to_review}{inventory}")
    if sensitive:
        return WARN, f"Service sensible exposé : {_by_program(sensitive, listeners)}. {to_review}{inventory}"
    if any(p in CLEARTEXT_PORTS for p in shielded):
        return WARN, ("Service en clair ou sans authentification, protégé seulement par le pare-feu. "
                      f"{to_review}{inventory}")
    if unusual_all or blocked or waived:
        return PASS, f"Aucun service à risque {'exposé' if shielded else 'connu'}. {to_review}{inventory}"
    return PASS, f"Aucun service à risque connu, rien d'inhabituel. {inventory}"


# --------------------------------------------------------------------------
# Comptes inactifs
# --------------------------------------------------------------------------

INACTIVE_DAYS = 90


def judge_inactive(accounts: list[tuple[str, int | None, int | None]]) -> Verdict:
    """Juge des comptes actifs (non verrouillés) : (nom, jours depuis la dernière
    connexion ou None si jamais, âge du compte en jours ou None si inconnu).

    Un compte jamais utilisé n'est signalé que si on sait qu'il existe depuis plus
    de INACTIVE_DAYS jours : un compte créé hier n'est pas un compte oublié.
    """
    stale = []
    for name, last, age in accounts:
        if last is not None and last > INACTIVE_DAYS:
            stale.append(f"{name} (dernière connexion il y a {last} j)")
        elif last is None and age is not None and age > INACTIVE_DAYS:
            stale.append(f"{name} (jamais connecté, compte de {age} j)")
    if not accounts:
        return PASS, "Aucun compte utilisateur actif à vérifier"
    if stale:
        return WARN, f"Comptes inutilisés depuis plus de {INACTIVE_DAYS} jours : " + ", ".join(stale)
    return PASS, f"{len(accounts)} compte(s) actif(s), tous utilisés depuis moins de {INACTIVE_DAYS} jours"
