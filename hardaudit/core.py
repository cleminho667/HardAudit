"""Modèle de données et moteur d'exécution des contrôles.

Un contrôle = une fiche (Spec) qui décrit quoi vérifier et pourquoi, plus une
fonction qui lit la configuration du système et rend un verdict. Rien n'est
jamais modifié sur la machine : l'outil audite et recommande.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from typing import Callable

PASS, FAIL, WARN, SKIP = "OK", "ECHEC", "ATTENTION", "IGNORE"

# Gravité -> (poids dans le score, horizon du plan d'action)
SEVERITY = {
    "critique": (10, "0-6 mois"),
    "elevee": (6, "0-6 mois"),
    "moyenne": (3, "6-12 mois"),
    "faible": (1, "12+ mois"),
}
SEVERITY_ORDER = ["critique", "elevee", "moyenne", "faible"]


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
        return SEVERITY[self.severity][1]


@dataclass
class Result:
    spec: Spec
    status: str
    evidence: str = ""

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
    def horizon(self) -> str: return self.spec.horizon

    def to_dict(self) -> dict:
        d = asdict(self.spec)
        d.update(status=self.status, evidence=self.evidence, horizon=self.horizon)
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

    def by_status(self, status: str) -> list[Result]:
        return [r for r in self.results if r.status == status]

    @property
    def findings(self) -> list[Result]:
        """Écarts à traiter, du plus grave au moins grave."""
        items = [r for r in self.results if r.status in (FAIL, WARN)]
        return sorted(items, key=lambda r: (SEVERITY_ORDER.index(r.severity), r.status != FAIL, r.id))

    @property
    def score(self) -> int:
        """Score sur 100 pondéré par la gravité.

        Les contrôles ignorés ne comptent pas ; un ATTENTION compte pour moitié.
        """
        total = earned = 0.0
        for r in self.results:
            if r.status == SKIP:
                continue
            weight = SEVERITY[r.severity][0]
            total += weight
            earned += weight if r.status == PASS else weight / 2 if r.status == WARN else 0
        return round(100 * earned / total) if total else 0

    @property
    def counts(self) -> dict[str, int]:
        return {s: len(self.by_status(s)) for s in (PASS, FAIL, WARN, SKIP)}

    def to_dict(self) -> dict:
        return {
            "system": self.system,
            "hostname": self.hostname,
            "date": self.date,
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
               workers: int = 1) -> Report:
    """Exécute les contrôles (en parallèle si workers > 1) en gardant leur ordre."""
    if workers > 1:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(_run_one, checks))
    else:
        results = [_run_one(c) for c in checks]
    return Report(system=system, hostname=hostname, date=date, results=results)


@dataclass
class Comparison:
    """Différence entre un ancien audit (JSON) et l'audit courant."""

    old_score: int
    new_score: int
    fixed: list[str] = field(default_factory=list)       # étaient en écart, maintenant OK
    regressed: list[str] = field(default_factory=list)   # étaient OK, maintenant en écart
    still_open: list[str] = field(default_factory=list)
    new_checks: list[str] = field(default_factory=list)

    @property
    def delta(self) -> int:
        return self.new_score - self.old_score


def compare(old: dict, new: Report) -> Comparison:
    before = {r["id"]: r["status"] for r in old.get("results", [])}
    cmp = Comparison(old_score=int(old.get("score", 0)), new_score=new.score)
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
