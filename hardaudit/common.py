"""Règles d'interprétation partagées entre Linux et Windows.

Les deux systèmes lisent leurs données différemment (fichiers sous Linux,
PowerShell sous Windows), mais jugent de la même façon les ports en écoute et
les comptes inactifs. Ces règles vivent ici pour rester identiques des deux côtés.
"""

from __future__ import annotations

from .core import FAIL, PASS, WARN, Verdict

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


def judge_listeners(listeners: set[tuple[str, int]], ignore: set[tuple[str, int]] = frozenset(),
                    note: str = "") -> Verdict:
    """Juge les ports ouverts au réseau (hors boucle locale), sous forme {(proto, port)}."""
    ports = sorted(listeners - set(ignore), key=lambda p: (p[1], p[0]))
    if not ports:
        return PASS, "Aucun service en écoute sur le réseau" + note

    def label(p: tuple[str, int]) -> str:
        name = CLEARTEXT_PORTS.get(p) or SENSITIVE_PORTS.get(p)
        return f"{p[1]}/{p[0]}" + (f" ({name})" if name else "")

    cleartext = [label(p) for p in ports if p in CLEARTEXT_PORTS]
    sensitive = [label(p) for p in ports if p in SENSITIVE_PORTS]
    others = [label(p) for p in ports if p not in CLEARTEXT_PORTS and p not in SENSITIVE_PORTS]
    inventory = f"{len(ports)} port(s) ouvert(s) au réseau" + note
    if cleartext:
        return FAIL, f"Service en clair ou sans authentification : {', '.join(cleartext)}. {inventory}"
    if sensitive:
        return WARN, f"Service sensible exposé : {', '.join(sensitive)}. {inventory}"
    return PASS, f"Aucun service à risque connu. {inventory} : {', '.join(others[:10])}"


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
