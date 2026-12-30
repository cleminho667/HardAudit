"""Exceptions justifiées : les écarts que l'utilisateur connaît et accepte.

Un risque accepté reste dans le rapport, avec son motif et une date de fin obligatoire.
Il sort du plan d'action et ne fait plus échouer la commande, mais le score ne change pas :
accepter un risque ne le corrige pas.

Une exception ne doit jamais cacher autre chose que ce qui a été accepté :
- pour les ports en écoute, elle vise des ports précis, et le programme qui les tient ;
- pour les autres contrôles, elle vise le constat exact. S'il change (une deuxième exclusion
  antivirus, une nouvelle tâche planifiée), l'écart revient.

Le fichier est du JSON, lu dans le dossier de données de l'utilisateur ou donné par --exceptions.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from . import history
from .common import PORT_RISK_ACCEPTED
from .core import FAIL, REVIEW_MARK, WARN, Report

ENV = "HARDAUDIT_EXCEPTIONS"
PORT_CHECKS = ("NET-05", "WIN-NET-06")
_PORT = re.compile(r"^(\d{1,5})/(tcp|udp)$")


def default_path() -> Path:
    if os.environ.get(ENV):
        return Path(os.environ[ENV])
    return history.data_dir() / "exceptions.json"


@dataclass(frozen=True)
class Waiver:
    check: str
    reason: str
    until: date
    evidence: str = ""
    ports: tuple[tuple[str, int], ...] = ()
    program: str = ""

    def expired(self, today: date) -> bool:
        return today > self.until

    @property
    def label(self) -> str:
        return f"{self.reason}, jusqu'au {self.until:%d/%m/%Y}"


def _parse(item: object, known: set[str]) -> Waiver | str:
    """Une exception valide, ou la raison de l'ignorer."""
    if not isinstance(item, dict):
        return "entrée qui n'est pas un objet JSON"
    check = str(item.get("controle", "")).upper()
    if check not in known:
        return f"contrôle inconnu {check or '(vide)'}"
    reason = " ".join(str(item.get("motif") or "").split())
    if not reason:
        return f"{check} : motif manquant"
    try:
        until = date.fromisoformat(str(item.get("expire") or ""))
    except ValueError:
        return f"{check} : date « expire » manquante ou illisible (attendu : AAAA-MM-JJ)"
    if check in PORT_CHECKS:
        raw = item.get("ports")
        found = [_PORT.match(str(p).strip().lower()) for p in raw] if isinstance(raw, list) else []
        if not found or None in found:
            return f"{check} : « ports » doit lister des ports précis, par exemple [\"8080/tcp\"]"
        return Waiver(check, reason, until, ports=tuple((m.group(2), int(m.group(1))) for m in found),
                      program=str(item.get("programme") or "").strip())
    evidence = str(item.get("constat") or "").strip()
    if not evidence:
        return f"{check} : « constat » manquant (le recopier du rapport, ou partir de --modele-exceptions)"
    return Waiver(check, reason, until, evidence=evidence)


def load(path: Path, known: set[str]) -> tuple[list[Waiver], list[str]]:
    """(exceptions valides, problèmes à signaler). OSError ou ValueError si le fichier est illisible."""
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    items = data.get("exceptions") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise ValueError("clé « exceptions » absente")
    parsed = [_parse(item, known) for item in items]
    return [p for p in parsed if isinstance(p, Waiver)], [p for p in parsed if isinstance(p, str)]


def accepted_ports(waivers: list[Waiver], today: date) -> dict[tuple[str, int], tuple[str, str]]:
    """Port -> (programme attendu, libellé), pour les contrôles de ports en écoute."""
    return {port: (w.program, w.label) for w in waivers if not w.expired(today) for port in w.ports}


def _same(a: str, b: str) -> bool:
    """Même constat, sans tenir compte des durées qui avancent chaque jour (« il y a 120 j »)."""
    def fixed(text: str) -> str:
        return re.sub(r"\d+ j(ours?|our\(s\))?(?!\w)", "N j", " ".join(text.split()))
    return fixed(a) == fixed(b)


def apply(report: Report, waivers: list[Waiver], today: date) -> None:
    """Marque les écarts acceptés, et explique pourquoi une exception ne s'applique plus."""
    for r in report.results:
        mine = [w for w in waivers if w.check == r.id]
        if not mine or (r.status not in (FAIL, WARN) and not r.to_review):
            continue
        expired = [w for w in mine if w.expired(today)]
        valid = [w for w in mine if not w.expired(today)]
        if r.id in PORT_CHECKS:
            if PORT_RISK_ACCEPTED in r.evidence and r.status in (FAIL, WARN):
                r.accepted = " ; ".join(w.label for w in valid)
        else:
            match = next((w for w in valid if _same(w.evidence, r.evidence)), None)
            if match:
                r.accepted = match.label
            elif valid:
                r.note = "Une exception existe, mais le constat a changé depuis : à revoir"
        if expired and not r.accepted:
            r.note = "Exception expirée le " + ", ".join(f"{w.until:%d/%m/%Y} ({w.reason})" for w in expired)


# --------------------------------------------------------------------------
# Modèle à remplir
# --------------------------------------------------------------------------

_PORTS_LIST = r"\d+/(?:tcp|udp)(?: \([^)]*\))?(?:, \d+/(?:tcp|udp)(?: \([^)]*\))?)*"
_GROUP = re.compile(rf"[:;] (?:([^:;]+?) sur )?({_PORTS_LIST})")


def _port_entries(evidence: str) -> list[tuple[str, list[str]]]:
    """(programme, ports) des ports à risque ou à examiner cités par un constat."""
    exposed = re.split(r"Accepté : ", evidence)[0]
    head = exposed.split("Bloqué par le pare-feu : ")[0]
    return [(program or "", re.findall(r"\d+/(?:tcp|udp)", ports))
            for program, ports in _GROUP.findall(head) or _GROUP.findall(exposed)]


def template(report: Report) -> str:
    """Fichier d'exceptions prérempli depuis un audit : il reste à garder les lignes voulues et à
    écrire le motif et la date. Une entrée laissée sans motif est ignorée."""
    items: list[dict] = []
    for r in report.findings + report.to_review:
        blank = {"motif": "", "expire": ""}
        if r.id in PORT_CHECKS:
            items += [{"controle": r.id, "ports": ports, "programme": program, **blank}
                      for program, ports in _port_entries(r.evidence)]
        else:
            items.append({"controle": r.id, "constat": r.evidence, **blank})
    return json.dumps({"aide": "Garder les entrées acceptées, remplir motif et expire (AAAA-MM-JJ), supprimer le reste.",
                       "exceptions": items}, ensure_ascii=False, indent=2) + "\n"
