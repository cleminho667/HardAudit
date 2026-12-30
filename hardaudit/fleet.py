"""Vue de parc : les rapports JSON de plusieurs machines réunis sur une page.

Chaque machine lance son audit (`-o poste.json`, ou son dossier d'historique), les fichiers sont
rassemblés dans un dossier, et `--parc DOSSIER` les lit. Rien n'est lancé à distance.
Les machines les moins bien notées viennent en premier, puis les échecs les plus répandus.
"""

from __future__ import annotations

import html
import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from .core import FAIL, SEVERITY, SEVERITY_ORDER, WARN
from .history import Point, _when, point
from .profiles import PROFILES
from .report import _CSS, SEV_LABEL, grade

STALE_DAYS = 30   # au-delà, l'audit d'une machine ne dit plus grand-chose de son état


@dataclass
class Machine:
    hostname: str
    system: str
    profile: str
    points: list[Point]                               # audits du même profil, du plus ancien au plus récent
    findings: list[dict] = field(default_factory=list)   # écarts du dernier audit, hors risques acceptés
    accepted: int = 0

    @property
    def last(self) -> Point:
        return self.points[-1]

    @property
    def delta(self) -> int | None:
        return self.last.score - self.points[-2].score if len(self.points) > 1 else None

    @property
    def failures(self) -> list[dict]:
        return [f for f in self.findings if f["status"] == FAIL]

    def age(self, now: datetime) -> int:
        return (now - self.last.when.replace(tzinfo=None)).days


def _valid(data: object) -> bool:
    return (isinstance(data, dict) and isinstance(data.get("hostname"), str) and isinstance(data.get("score"), int)
            and isinstance(data.get("counts", {}), dict) and isinstance(data.get("results"), list)
            and all(isinstance(r, dict) and isinstance(r.get("id"), str) and r.get("severity") in SEVERITY
                    and "status" in r for r in data["results"]) and _when(data) is not None)


def load(directory: Path) -> tuple[list[Machine], list[str]]:
    """(machines, de la moins bien notée à la mieux notée ; fichiers ignorés)."""
    audits: dict[str, list[dict]] = {}
    ignored = []
    for path in sorted(directory.rglob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            data = None
        if _valid(data):
            audits.setdefault(data["hostname"], []).append(data)
        else:
            ignored.append(path.name)
    machines = []
    for hostname, found in audits.items():
        found.sort(key=lambda d: _when(d).replace(tzinfo=None))
        last = found[-1]
        profile = last.get("profile", "entreprise")
        same = [d for d in found if d.get("profile", "entreprise") == profile]
        bad = [r for r in last["results"] if r["status"] in (FAIL, WARN)]
        open_ = [r for r in bad if not r.get("accepted")]
        open_.sort(key=lambda r: (r["status"] != FAIL, SEVERITY_ORDER.index(r["severity"]), r["id"]))
        machines.append(Machine(hostname, str(last.get("system", "")), profile, [point(d) for d in same],
                                open_, len(bad) - len(open_)))
    machines.sort(key=lambda m: (m.last.score, -len(m.failures), m.hostname))
    return machines, ignored


@dataclass
class Shared:
    """Un même échec, et les machines où il est présent."""

    id: str
    title: str
    severity: str
    hosts: list[str]


def shared_failures(machines: list[Machine]) -> list[Shared]:
    """Échecs du parc, du plus répandu au moins répandu, puis par gravité (la plus forte constatée)."""
    found: dict[str, Shared] = {}
    for m in machines:
        for f in m.failures:
            s = found.setdefault(f["id"], Shared(f["id"], str(f.get("title", "")), f["severity"], []))
            s.hosts.append(m.hostname)
            s.severity = min(s.severity, f["severity"], key=SEVERITY_ORDER.index)
    return sorted(found.values(), key=lambda s: (-len(s.hosts), SEVERITY_ORDER.index(s.severity), s.id))


def _signed(delta: int | None) -> str:
    return "" if delta is None else f"{delta:+d}" if delta else "="


def _profile(name: str) -> str:
    return PROFILES[name].label if name in PROFILES else name


def _average(machines: list[Machine]) -> int:
    return round(sum(m.last.score for m in machines) / len(machines))


_MIXED = "Plusieurs profils dans ce parc : deux scores de profils différents ne se comparent pas directement."


def to_text(machines: list[Machine], now: datetime) -> str:
    width = max(len(m.hostname) for m in machines)
    lines = [f"Parc : {len(machines)} machine(s), score moyen {_average(machines)}/100", ""]
    for m in machines:
        old = f", audit vieux de {m.age(now)} jours" if m.age(now) > STALE_DAYS else ""
        lines.append(f"  {m.hostname:<{width}}  {m.last.score:>3}/100 {_signed(m.delta):>4}  {len(m.failures)} échec(s), "
                     f"{len(m.findings) - len(m.failures)} à surveiller  ({_profile(m.profile)}, {m.last.label}{old})")
    common = shared_failures(machines)
    if common:
        lines += ["", "Échecs les plus répandus :"]
        lines += [f"  {len(s.hosts)}/{len(machines)}  {s.id} : {s.title} (gravité {SEV_LABEL[s.severity].lower()}) : "
                  + ", ".join(s.hosts) for s in common[:15]]
    if len({m.profile for m in machines}) > 1:
        lines += ["", _MIXED]
    return "\n".join(lines)


def _spark(points: list[Point]) -> str:
    """Petite courbe du score, échelle 0 à 100 commune à toutes les machines."""
    shown = points[-12:]
    if len(shown) < 2:
        return "<span class=\"meta\">un seul audit</span>"
    xy = [(4 + 92 * i / (len(shown) - 1), 26 - 22 * p.score / 100) for i, p in enumerate(shown)]
    line = " ".join(f"{x:.1f},{y:.1f}" for x, y in xy)
    label = " puis ".join(str(p.score) for p in shown)
    return (f"<svg viewBox=\"0 0 100 30\" width=\"100\" height=\"30\" role=\"img\" aria-label=\"Scores : {label}\">"
            f"<title>{label}</title><polyline points=\"{line}\" class=\"hl\"/>"
            f"<circle cx=\"{xy[-1][0]:.1f}\" cy=\"{xy[-1][1]:.1f}\" r=\"3\" class=\"hd\"/></svg>")


def _tone(score: int) -> str:
    return "ok" if score >= 75 else "warn" if score >= 50 else "fail"


def to_html(machines: list[Machine], now: datetime) -> str:
    e = html.escape
    failing = sum(1 for m in machines if m.failures)
    stale = sum(1 for m in machines if m.age(now) > STALE_DAYS)
    average = _average(machines)
    parts = [
        f"<!DOCTYPE html><html lang=\"fr\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" "
        f"content=\"width=device-width, initial-scale=1\"><title>Vue de parc HardAudit</title><style>{_CSS}"
        "main{max-width:1040px}td.n{font-variant-numeric:tabular-nums;white-space:nowrap}</style></head><body><main>"
        f"<header><h1>Vue de parc</h1><p class=\"meta\">{len(machines)} machine(s) · générée le {now:%d/%m/%Y %H:%M} "
        "· dernier audit de chaque machine</p></header>",
        f"<section class=\"top\"><div class=\"gauge\" style=\"--p:{average};--g:var(--{_tone(average)})\"><div><span>"
        f"<b>{average}</b><small>score moyen</small></span></div></div><div class=\"tiles\">"
        f"<div class=\"tile t-ok\"><b>{len(machines) - failing}</b>sans échec</div>"
        f"<div class=\"tile t-fail\"><b>{failing}</b>avec au moins un échec</div>"
        f"<div class=\"tile t-warn\"><b>{stale}</b>audit de plus de {STALE_DAYS} jours</div>"
        f"<div class=\"tile t-skip\"><b>{sum(m.accepted for m in machines)}</b>risques acceptés</div></div></section>"]
    if len({m.profile for m in machines}) > 1:
        parts.append(f"<p class=\"meta\">{_MIXED}</p>")

    parts.append("<section><h2>Machines, de la moins bien notée à la mieux notée</h2></section><div class=\"scroll\"><table>"
                 "<tr><th>Machine</th><th>Score</th><th>Depuis le précédent</th><th>Évolution</th><th>Échecs</th>"
                 "<th>À surveiller</th><th>Dernier audit</th></tr>")
    for m in machines:
        tone = _tone(m.last.score)
        old = (f"<br><span class=\"pill\" style=\"--c:var(--warn);--b:var(--warn-bg)\">il y a {m.age(now)} jours</span>"
               if m.age(now) > STALE_DAYS else "")
        parts.append(
            f"<tr><td><b>{e(m.hostname)}</b><br><span class=\"meta\">{e(m.system)} · {e(_profile(m.profile))}</span></td>"
            f"<td class=\"n\"><span class=\"pill\" style=\"--c:var(--{tone});--b:var(--{tone}-bg)\">{m.last.score}/100 "
            f"{grade(m.last.score)}</span></td><td class=\"n\">{_signed(m.delta) or 'premier audit'}</td>"
            f"<td>{_spark(m.points)}</td><td class=\"n\">{len(m.failures)}</td>"
            f"<td class=\"n\">{len(m.findings) - len(m.failures)}</td><td class=\"n\">{m.last.label}{old}</td></tr>")
    parts.append("</table></div>")

    parts.append("<section><h2>Échecs les plus répandus</h2><p class=\"meta\">Corriger le haut de cette liste améliore "
                 "le plus de machines d'un coup.</p></section>")
    common = shared_failures(machines)
    if common:
        parts.append("<div class=\"scroll\"><table><tr><th>Machines</th><th>Contrôle</th><th>Gravité</th><th>Où</th></tr>")
        parts += [f"<tr><td class=\"n\">{len(s.hosts)} sur {len(machines)}</td><td><span class=\"ref\">{e(s.id)}</span><br>"
                  f"{e(s.title)}</td><td>{SEV_LABEL[s.severity]}</td><td>{e(', '.join(s.hosts))}</td></tr>" for s in common]
        parts.append("</table></div>")
    else:
        parts.append("<p>Aucun échec sur le parc.</p>")

    parts.append("<section><h2>Détail par machine</h2></section>")
    for m in machines:
        items = "".join(
            f"<li><span class=\"pill\" style=\"--c:var(--{t});--b:var(--{t}-bg)\">{label}</span> "
            f"{e(f['id'])} : {e(str(f.get('title', '')))}. <span class=\"meta\">{e(str(f.get('evidence', '')))}</span></li>"
            for f in m.findings for t, label in [("fail", "Échec") if f["status"] == FAIL else ("warn", "À surveiller")])
        parts.append(f"<details class=\"col\"><summary>{e(m.hostname)} : {len(m.findings)} écart(s)"
                     + (f", {m.accepted} risque(s) accepté(s)" if m.accepted else "")
                     + f"</summary><ul>{items or '<li>Aucun écart.</li>'}</ul></details>")
    parts.append("<footer>Généré par hardaudit depuis les rapports JSON de chaque machine. Cette page contient les "
                 "faiblesses du parc : à ne pas diffuser.</footer></main></body></html>")
    return "".join(parts)
