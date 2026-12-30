"""Modèle de données et moteur d'exécution des contrôles.

Un contrôle = une fiche (Spec) qui décrit quoi vérifier et pourquoi, plus une
fonction qui lit la configuration du système et rend un verdict. Rien n'est
jamais modifié sur la machine : l'outil audite et recommande.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from typing import Callable

from . import frameworks

PASS, FAIL, WARN, SKIP = "OK", "ECHEC", "ATTENTION", "IGNORE"
NA = "HORS_PROFIL"   # contrôle sans objet pour le profil choisi (--profil)
STATUSES = (PASS, FAIL, WARN, SKIP, NA)
# Un contrôle conforme peut quand même signaler quelque chose d'inhabituel à regarder
# (ex. un programme inconnu en écoute) : sa preuve contient alors ce marqueur.
REVIEW_MARK = "À examiner"

# Gravité -> (poids dans le score, horizon du plan d'action)
SEVERITY = {
    "critique": (10, "0-6 mois"),
    "elevee": (6, "0-6 mois"),
    "moyenne": (3, "6-12 mois"),
    "faible": (1, "12+ mois"),
}
SEVERITY_ORDER = ["critique", "elevee", "moyenne", "faible"]
HORIZONS = ("0-6 mois", "6-12 mois", "12+ mois")


def horizon_for(severity: str, status: str) -> str:
    """Horizon du plan d'action. Un échec est toujours à traiter dans les six mois,
    quelle que soit sa gravité (même abaissée par un profil) : un réglage franchement
    mauvais passe avant un point simplement à surveiller. La gravité ne fixe l'horizon
    que des points à surveiller."""
    return HORIZONS[0] if status == FAIL else SEVERITY[severity][1]


@dataclass(frozen=True)
class Spec:
    """Fiche d'un contrôle : ce qu'on vérifie, pourquoi, et comment corriger."""

    id: str
    title: str
    category: str
    severity: str
    why: str
    fix: str
    reference: str = ""

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY:
            raise ValueError(f"{self.id} : gravité inconnue {self.severity!r}")

    @property
    def horizon(self) -> str:
        """Horizon d'un point à surveiller ; un échec va toujours en 0-6 mois (horizon_for)."""
        return SEVERITY[self.severity][1]


@dataclass
class Result:
    spec: Spec
    status: str
    evidence: str = ""
    accepted: str = ""   # motif et échéance d'un risque accepté (module exceptions)
    note: str = ""       # exception expirée, ou qui ne correspond plus au constat

    # Raccourcis de lecture
    @property
    def id(self) -> str: return self.spec.id
    @property
    def title(self) -> str: return self.spec.title
    @property
    def category(self) -> str: return self.spec.category
    @property
    def severity(self) -> str: return self.spec.severity
    @property
    def horizon(self) -> str: return horizon_for(self.severity, self.status)
    @property
    def to_review(self) -> bool: return self.status == PASS and REVIEW_MARK in self.evidence

    def to_dict(self) -> dict:
        d = asdict(self.spec)
        d.update(status=self.status, evidence=self.evidence, horizon=self.horizon)
        d["frameworks"] = {"cyberfundamentals": list(frameworks.requirements_for(self.id)),
                           "nis2": [f"21.2.{letter}" for letter in frameworks.nis2_for(self.id)]}
        if self.accepted:
            d["accepted"] = self.accepted
        if self.note:
            d["note"] = self.note
        return d


# Un contrôle exécutable : sa fiche + une fonction sans argument -> (statut, preuve)
Verdict = tuple[str, str]


@dataclass(frozen=True)
class Check:
    spec: Spec
    run: Callable[[], Verdict]


@dataclass
class Report:
    system: str
    hostname: str
    date: str = ""
    results: list[Result] = field(default_factory=list)
    profile: str = "entreprise"
    time: str = ""   # date et heure ISO, pour ordonner deux audits du même jour

    def by_status(self, status: str) -> list[Result]:
        return [r for r in self.results if r.status == status]

    @property
    def findings(self) -> list[Result]:
        """Écarts à traiter, dans l'ordre du plan d'action : horizon, puis échecs
        avant points à surveiller, puis gravité. Les risques acceptés n'y sont pas."""
        items = [r for r in self.results if r.status in (FAIL, WARN) and not r.accepted]
        return sorted(items, key=lambda r: (HORIZONS.index(r.horizon), r.status != FAIL,
                                            SEVERITY_ORDER.index(r.severity), r.id))

    @property
    def accepted(self) -> list[Result]:
        """Écarts couverts par une exception justifiée : ils comptent toujours dans le score."""
        return [r for r in self.results if r.accepted]

    @property
    def to_review(self) -> list[Result]:
        """Contrôles conformes qui signalent quand même quelque chose à regarder."""
        return [r for r in self.results if r.to_review]

    @property
    def score(self) -> int:
        """Score sur 100 pondéré par la gravité.

        Les contrôles ignorés ou hors profil ne comptent pas ; un ATTENTION compte pour moitié.
        100 veut dire « aucun écart » : l'arrondi ne peut pas y mener tant qu'il en reste un,
        même accepté.
        """
        total = earned = 0.0
        for r in self.results:
            if r.status in (SKIP, NA):
                continue
            weight = SEVERITY[r.severity][0]
            total += weight
            earned += weight if r.status == PASS else weight / 2 if r.status == WARN else 0
        if not total:
            return 0
        score = round(100 * earned / total)
        return min(score, 99) if earned < total else score

    @property
    def counts(self) -> dict[str, int]:
        return {s: len(self.by_status(s)) for s in STATUSES}

    def to_dict(self) -> dict:
        return {
            "system": self.system,
            "hostname": self.hostname,
            "date": self.date,
            **({"time": self.time} if self.time else {}),
            "profile": self.profile,
            "score": self.score,
            "counts": self.counts,
            "results": [r.to_dict() for r in self.results],
        }


def _run_one(check: Check) -> Result:
    try:
        status, evidence = check.run()
    except Exception as exc:  # un contrôle cassé ne doit jamais arrêter l'audit
        status, evidence = SKIP, f"Contrôle impossible : {exc}"
    return Result(check.spec, status, evidence)


def run_checks(checks: list[Check], system: str, hostname: str, date: str = "",
               workers: int = 1, profile: str = "entreprise") -> Report:
    """Exécute les contrôles (en parallèle si workers > 1) en gardant leur ordre."""
    if workers > 1:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(_run_one, checks))
    else:
        results = [_run_one(c) for c in checks]
    return Report(system=system, hostname=hostname, date=date, results=results, profile=profile)


@dataclass
class Comparison:
    """Différence entre un ancien audit (JSON) et l'audit courant."""

    old_score: int
    new_score: int
    fixed: list[str] = field(default_factory=list)       # étaient en écart, maintenant OK
    regressed: list[str] = field(default_factory=list)   # étaient OK, maintenant en écart
    still_open: list[str] = field(default_factory=list)
    new_checks: list[str] = field(default_factory=list)
    old_profile: str = "entreprise"
    new_profile: str = "entreprise"
    old_when: str = ""   # date (et heure) de l'audit précédent, si elle est connue

    @property
    def delta(self) -> int:
        return self.new_score - self.old_score


def _when_label(data: dict) -> str:
    """« 04/12/2026 18:10 » depuis le champ time (historique) ou date (tout rapport JSON)."""
    from datetime import datetime
    for key, fmt in (("time", "%d/%m/%Y %H:%M"), ("date", "%d/%m/%Y")):
        try:
            return datetime.fromisoformat(data[key]).strftime(fmt)
        except (KeyError, TypeError, ValueError):
            continue
    return ""


def compare(old: dict, new: Report) -> Comparison:
    before = {r["id"]: r["status"] for r in old.get("results", [])}
    cmp = Comparison(old_score=int(old.get("score", 0)), new_score=new.score,
                     old_profile=old.get("profile", "entreprise"), new_profile=new.profile,
                     old_when=_when_label(old))
    bad = (FAIL, WARN)
    for r in new.results:
        label = f"{r.id} : {r.title}"
        prev = before.get(r.id)
        if prev is None:
            cmp.new_checks.append(label)
        elif prev in bad and r.status == PASS:
            cmp.fixed.append(label)
        elif prev == PASS and r.status in bad:
            cmp.regressed.append(label)
        elif prev in bad and r.status in bad:
            cmp.still_open.append(label)
    return cmp
