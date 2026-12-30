"""Logiciels qui ont une mise à jour en attente, croisés avec le catalogue CISA KEV.

Seul contrôle de l'outil qui utilise le réseau, donc seulement sur demande (--logiciels) :
- Windows : `winget upgrade` (rien n'est installé) ;
- Linux : simulation d'apt-get (index déjà présents sur la machine) ou dnf check-update ;
- le catalogue public des failles réellement exploitées (KEV) est téléchargé en entier et
  comparé sur place : la liste des logiciels installés n'est jamais envoyée à la CISA.

Le catalogue KEV cite des produits, pas des numéros de version. Une correspondance veut
donc dire « ce produit a déjà servi à de vraies attaques et le tien n'est pas à jour »,
pas « ta version est vulnérable ».
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
import urllib.request
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from .core import FAIL, PASS, SKIP, WARN, Verdict

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_KEV_MAX_BYTES = 50_000_000
NOT_ASKED = "Non demandé : ce contrôle utilise le réseau, l'activer avec --logiciels"


@dataclass(frozen=True)
class Update:
    """Un logiciel installé dont une version plus récente existe."""

    name: str
    package: str          # identifiant winget (« Mozilla.Firefox ») ou nom du paquet
    current: str
    available: str
    security: bool = False   # publiée comme mise à jour de sécurité par la distribution

    @property
    def label(self) -> str:
        versions = f"{self.current} -> {self.available}" if self.current else self.available
        return f"{self.name} ({versions})"


# --------------------------------------------------------------------------
# Lecture des gestionnaires de paquets
# --------------------------------------------------------------------------

def _run(command: list[str], timeout: int = 120) -> tuple[int, str] | None:
    """(code de sortie, sortie standard), ou None si la commande n'a pas pu tourner."""
    try:
        proc = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=timeout, stdin=subprocess.DEVNULL,
                              env=None if command[0] == "winget" else _c_locale())
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.returncode, proc.stdout


def _c_locale() -> dict[str, str]:
    return {**os.environ, "LC_ALL": "C"}


def parse_winget(out: str) -> list[Update] | None:
    """Tableaux de `winget upgrade`. None si un tableau est présent mais illisible.

    Les titres de colonnes dépendent de la langue de Windows : on se repère à la ligne de
    tirets, et la ligne juste au-dessus donne la position des colonnes, toujours dans
    l'ordre nom, identifiant, version, version disponible (puis source).
    """
    lines = [line.split("\r")[-1].rstrip() for line in out.replace("\r\n", "\n").split("\n")]
    found: list[Update] = []
    tables = 0
    for i, line in enumerate(lines):
        if i == 0 or not re.fullmatch(r"-{10,}", line.strip()):
            continue
        starts = [m.start() for m in re.finditer(r"\S+", lines[i - 1])]
        if len(starts) < 4:
            continue
        tables += 1
        for row in lines[i + 1:]:
            cells = [row[a:b].strip() for a, b in zip(starts, starts[1:] + [None])]
            aligned = all(row[s - 1:s] == " " for s in starts[1:4])
            # Ligne de résumé (« 3 mises à niveau disponibles ») ou vide : fin du tableau.
            if not aligned or not cells[0] or not re.fullmatch(r"\S+", cells[1]) or not re.search(r"\d", cells[3]):
                break
            found.append(Update(cells[0], cells[1], cells[2], cells[3]))
    return None if tables and not found else found


# winget rend ce code quand aucun paquet ne correspond : ici, rien à mettre à jour.
_WINGET_NOTHING = 0x8A150014


def windows_updates() -> list[Update] | str:
    """Mises à jour connues de winget, ou un message si la question n'a pas pu être posée.
    La source « winget » seule : celle du Microsoft Store demande d'accepter un contrat."""
    ran = _run(["winget", "upgrade", "--source", "winget", "--disable-interactivity"])
    if ran is None:
        return "winget absent ou sans réponse (il est fourni avec « Programme d'installation d'application »)"
    code, out = ran
    if code & 0xFFFFFFFF == _WINGET_NOTHING:
        return []
    updates = parse_winget(out)
    if code != 0 and not updates:
        return f"winget a échoué (code 0x{code & 0xFFFFFFFF:08X})"
    return "Réponse de winget illisible" if updates is None else updates


_APT = re.compile(r"^Inst (\S+)(?: \[([^\]]+)\])? \((\S+) ([^)]*)\)", re.M)


def parse_apt(out: str) -> list[Update]:
    """Lignes « Inst paquet [ancienne] (nouvelle origine…) » d'une simulation d'apt-get.
    Un paquet sans ancienne version est une nouvelle dépendance, pas un logiciel en retard."""
    return [Update(name, name, old, new, security="security" in origin.lower())
            for name, old, new, origin in _APT.findall(out) if old]


def parse_dnf(out: str, security: set[str] = frozenset()) -> list[Update]:
    """Lignes « paquet.arch  version  dépôt » de dnf check-update."""
    found = []
    for line in out.splitlines():
        if line.startswith("Obsoleting"):
            break
        parts = line.split()
        if len(parts) == 3 and "." in parts[0] and re.search(r"\d", parts[1]) and not line[0].isspace():
            name = parts[0].rsplit(".", 1)[0]
            found.append(Update(name, name, "", parts[1], security=name in security))
    return found


APT_LISTS = Path("/var/lib/apt/lists")
_APT_MAX_DAYS = 7


def apt_index_age(directory: Path = APT_LISTS) -> int | None:
    """Âge en jours de la liste des paquets connue d'apt, None si elle est absente."""
    try:
        times = [p.stat().st_mtime for p in directory.iterdir() if p.is_file() and "_" in p.name]
    except OSError:
        return None
    return max(0, int((time.time() - max(times)) // 86400)) if times else None   # horloges décalées : jamais négatif


def linux_updates() -> list[Update] | str:
    if shutil.which("apt-get"):
        ran = _run(["apt-get", "-s", "-o", "Debug::NoLocking=true", "dist-upgrade"])
        if ran is None or ran[0] != 0:
            return "Simulation apt-get impossible"
        updates = parse_apt(ran[1])
        age = apt_index_age()
        # Une vieille liste ne connaît pas les mises à jour récentes : « rien à faire » n'y prouve rien.
        if not updates and (age is None or age > _APT_MAX_DAYS):
            known = "absente" if age is None else f"vieille de {age} jours"
            return f"Liste des paquets apt {known} : lancer apt update puis relancer l'audit"
        return updates
    if shutil.which("dnf"):
        everything = _run(["dnf", "-q", "check-update"])     # 100 : mises à jour disponibles, 0 : aucune
        if everything is None or everything[0] not in (0, 100):
            return "dnf check-update impossible"
        urgent = _run(["dnf", "-q", "check-update", "--security"])
        names = {u.package for u in parse_dnf(urgent[1])} if urgent and urgent[0] == 100 else set()
        return parse_dnf(everything[1], names)
    return "Ni apt-get ni dnf sur ce système"


# --------------------------------------------------------------------------
# Catalogue KEV
# --------------------------------------------------------------------------

def fetch_kev(url: str = KEV_URL, timeout: int = 20) -> list[dict] | None:
    """Failles du catalogue KEV, ou None s'il est injoignable ou illisible."""
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "hardaudit"})
        with urllib.request.urlopen(request, timeout=timeout) as answer:
            data = json.loads(answer.read(_KEV_MAX_BYTES))
        entries = data["vulnerabilities"]
        return [e for e in entries if isinstance(e, dict)] or None
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _runs(text: str) -> set[str]:
    """Suites de un à quatre mots collés : « 7-Zip 23.01 » contient « 7zip »."""
    words = re.findall(r"[a-z0-9]+", text.lower())
    return {"".join(words[i:i + n]) for n in range(1, 5) for i in range(len(words) - n + 1)}


def _condensed(text: str) -> str:
    return "".join(re.findall(r"[a-z0-9]+", text.lower()))


# Produits trop vagues pour désigner un logiciel, ou Windows lui-même (couvert par WIN-PATCH-01).
_VAGUE = {"", "windows", "multipleproducts", "products", "kernel"}
# Le catalogue parle de « Chromium » pour une faille qui touche tous ces navigateurs.
_CHROMIUM = {"chrome", "chromium", "edge", "brave", "vivaldi", "opera"}


# Composants qui portent le nom d'un produit sans être ce produit (« ODBC Driver for SQL Server »).
_COMPONENT = {"driver", "runtime", "redistributable", "sdk", "webview2"}
# Une faille plus vieille ne dit rien d'un logiciel en retard de quelques versions : sans cette
# limite, OpenSSL 3.6 serait signalé à cause de Heartbleed (2014). Un logiciel vraiment ancien
# reste repéré, puisque le produit seul est comparé : une faille récente le concerne aussi.
_RECENT_YEARS = 2


def _recent(entry: dict, today: date) -> bool:
    year = re.match(r"CVE-(\d{4})-", str(entry.get("cveID", "")))
    return bool(year) and int(year.group(1)) >= today.year - _RECENT_YEARS


def _concerns(entry: dict, update: Update) -> bool:
    have = _runs(update.name) | _runs(update.package)
    if have & _COMPONENT:
        return False
    vendor = _condensed(str(entry.get("vendorProject", "")))
    products = [_condensed(p) for p in re.split(r",| and |/", str(entry.get("product", "")))]
    if any(p.startswith("chromium") for p in products):
        return bool(have & _CHROMIUM)
    return bool(vendor) and vendor in have and any(p in have for p in products if p not in _VAGUE)


def exploited(updates: list[Update], kev: list[dict], today: date | None = None) -> dict[Update, list[str]]:
    """Logiciels en retard dont le produit a une faille récente au catalogue -> CVE, la plus récente d'abord."""
    today = today or date.today()
    recent = sorted((e for e in kev if _recent(e, today)), key=lambda e: str(e.get("dateAdded", "")), reverse=True)
    hits = {u: [str(e.get("cveID", "?")) for e in recent if _concerns(e, u)] for u in updates}
    return {u: cves for u, cves in hits.items() if cves}


# --------------------------------------------------------------------------
# Verdict
# --------------------------------------------------------------------------

def _listed(items: list[str], limit: int = 10) -> str:
    return ", ".join(items[:limit]) + (f" et {len(items) - limit} autre(s)" if len(items) > limit else "")


def judge(updates: list[Update] | str, kev: list[dict] | None) -> Verdict:
    if isinstance(updates, str):
        return SKIP, updates
    if not updates:
        return PASS, "Aucune mise à jour en attente"
    hits = exploited(updates, kev) if kev else {}
    urgent = [u for u in updates if u.security and u not in hits]
    others = [u for u in updates if u not in hits and u not in urgent]
    parts = []
    if hits:
        parts.append("Produits déjà visés par de vraies attaques (catalogue CISA KEV) : " + _listed(
            [f"{u.label}, {cves[0]}" + (f" et {len(cves) - 1} autre(s) CVE" if len(cves) > 1 else "")
             for u, cves in hits.items()]))
    if urgent:
        parts.append("Mises à jour de sécurité en attente : " + _listed([u.label for u in urgent]))
    if others:
        parts.append(("Autres mises à jour : " if parts else "Mises à jour en attente : ")
                     + _listed([u.label for u in others]))
    if kev is None:
        parts.append("Catalogue CISA injoignable : priorités non calculées")
    return (FAIL if hits or urgent else WARN), ". ".join(parts)


def _check(updates: list[Update] | str) -> Verdict:
    return judge(updates, fetch_kev() if updates and not isinstance(updates, str) else None)


def check_windows() -> Verdict:
    return _check(windows_updates())


def check_linux() -> Verdict:
    return _check(linux_updates())


def not_asked() -> Verdict:
    return SKIP, NOT_ASKED
