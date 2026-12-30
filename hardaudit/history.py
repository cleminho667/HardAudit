"""Historique des audits : chaque audit est gardé en JSON pour suivre le score dans le temps.

Le dossier d'historique appartient à l'utilisateur (pas au système audité) :
- Windows : %LOCALAPPDATA%\\hardaudit\\historique
- Linux : $XDG_DATA_HOME/hardaudit/historique, sinon ~/.local/share/hardaudit/historique
La variable HARDAUDIT_HISTORIQUE ou l'option --historique-dossier le remplacent,
--sans-historique désactive tout.

Seuls les audits de la même machine et du même profil sont comparés : un score
en profil perso et un score en profil entreprise ne se lisent pas sur la même échelle.
"""

from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from . import __version__
from .core import Report

ENV = "HARDAUDIT_HISTORIQUE"


def data_dir() -> Path:
    """Dossier de données de l'utilisateur : historique et exceptions."""
    if sys.platform == "win32" and os.environ.get("LOCALAPPDATA"):
        return Path(os.environ["LOCALAPPDATA"]) / "hardaudit"
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "hardaudit"


def default_dir() -> Path:
    if os.environ.get(ENV):
        return Path(os.environ[ENV])
    return data_dir() / "historique"


@dataclass(frozen=True)
class Point:
    """Un audit passé, réduit à ce qu'il faut pour tracer l'évolution."""

    when: datetime
    score: int
    failures: int
    warnings: int
    version: str = ""

    @property
    def label(self) -> str:
        # Un rapport écrit avec -o avant la 0.11.0 n'a pas d'heure.
        return self.when.strftime("%d/%m/%Y" if (self.when.hour, self.when.minute) == (0, 0) else "%d/%m/%Y %H:%M")


def _safe(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]+", "-", text).strip("-") or "machine"


def save(report: Report, directory: Path, when: datetime) -> Path:
    """Enregistre l'audit ; rend le chemin du fichier."""
    directory.mkdir(parents=True, exist_ok=True)
    data = report.to_dict()
    data.update(time=when.isoformat(timespec="seconds"), version=__version__)
    stem = f"{when:%Y-%m-%d_%H%M%S}_{_safe(report.hostname)}_{_safe(report.profile)}"
    path = directory / f"{stem}.json"
    n = 1
    while path.exists():
        n += 1
        path = directory / f"{stem}_{n}.json"
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def _when(data: dict) -> datetime | None:
    for value in (data.get("time"), data.get("date")):
        if not value:
            continue
        try:
            return datetime.fromisoformat(value)
        except (TypeError, ValueError):
            continue
    return None


def load(directory: Path, hostname: str, profile: str) -> list[dict]:
    """Audits enregistrés de cette machine et de ce profil, du plus ancien au plus récent.
    Un fichier illisible est ignoré : l'historique ne doit jamais faire échouer l'audit."""
    found = []
    try:
        files = sorted(directory.glob("*.json"))
    except OSError:
        return []
    for path in files:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict) or data.get("hostname") != hostname:
            continue
        if data.get("profile", "entreprise") != profile or not isinstance(data.get("score"), int):
            continue
        when = _when(data)
        if when is not None:
            found.append((when, data))
    found.sort(key=lambda item: item[0])
    return [data for _, data in found]


def point(data: dict) -> Point:
    counts = data.get("counts", {})
    return Point(_when(data) or datetime.min, int(data["score"]), int(counts.get("ECHEC", 0)),
                 int(counts.get("ATTENTION", 0)), str(data.get("version", "")))


def current_point(report: Report, when: datetime) -> Point:
    c = report.counts
    return Point(when, report.score, c["ECHEC"], c["ATTENTION"], __version__)


def points(entries: list[dict]) -> list[Point]:
    return [point(d) for d in entries]


def evolution_text(history: list[Point], profile_label: str, limit: int = 10, current: bool = True) -> str:
    """Tableau de l'évolution du score pour le terminal. `current` : le dernier point est
    l'audit qui vient d'être fait (il faut alors au moins un audit précédent)."""
    if len(history) < (2 if current else 1):
        return ""
    shown = history[-limit:]
    first, last = history[0], history[-1]
    delta = last.score - first.score
    trend = f"{'+' if delta > 0 else ''}{delta} points" if delta else "stable"
    lines = ["", f"Historique du score (profil {profile_label}, {len(history)} audits, "
                 f"{trend} depuis le {first.when:%d/%m/%Y}) :"]
    if len(history) > limit:
        lines.append(f"  ({len(history) - limit} audit(s) plus ancien(s) non affiché(s))")
    for p in shown:
        bar = "█" * round(p.score / 5)
        mark = "  (cet audit)" if current and p is last else ""
        lines.append(f"  {p.label}  {p.score:>3}/100  {bar:<20}  {p.failures} échec(s), {p.warnings} à surveiller{mark}")
    return "\n".join(lines)
