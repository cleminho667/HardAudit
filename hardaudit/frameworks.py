"""Correspondance des contrôles avec CyberFundamentals 2025 (CCB) et l'article 21 de NIS2.

Les identifiants CyberFundamentals viennent du livret officiel du CCB ; les sujets sont
reformulés, pas recopiés. Le rattachement des contrôles aux exigences est celui de HardAudit :
il n'a été validé ni par le CCB ni par un organisme d'évaluation.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Iterable

NAME = "CyberFundamentals 2025"
URL = "https://cyfun.eu/en/cyberfundamentals-framework-2025"
NIS2_URL = "https://eur-lex.europa.eu/eli/dir/2022/2555/oj"
SOURCE = ("CyberFundamentals 2025, Centre pour la Cybersécurité Belgique (CCB) ; FAQ NIS2 du CCB, version 2.1.4, "
          "section 3.2 (mesures de l'article 30 de la loi belge, qui transpose l'article 21 de la directive)")
NOTICE = ("Correspondance établie par HardAudit, non validée par le CCB. Elle porte sur la configuration technique de "
          "cette machine : elle ne prouve pas la conformité d'une organisation à CyberFundamentals ni à NIS2.")

CHECKED, PARTIAL, NOT_CHECKED = "verifiee", "partielle", "non_verifiee"
COVERAGE = {CHECKED: "Vérifiée", PARTIAL: "Vérifiée en partie", NOT_CHECKED: "Non vérifiée"}


@dataclass(frozen=True)
class Requirement:
    id: str
    level: str          # Basic, Important ou Essential : premier niveau où elle s'applique
    title: str
    key: bool = False   # mesure clé du CCB
    coverage: str = NOT_CHECKED
    note: str = ""

    @property
    def label(self) -> str:
        return self.level + (", mesure clé" if self.key else "")

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Nis2Point:
    letter: str
    title: str
    coverage: str
    note: str


# Libellés résumés de l'article 21, paragraphe 2, points a) à j).
NIS2 = (
    Nis2Point("a", "Politiques d'analyse des risques et de sécurité des systèmes d'information", NOT_CHECKED,
              "Demande des politiques écrites et une analyse de risques. Le registre des risques acceptés y contribue, sans la remplacer."),
    Nis2Point("b", "Gestion des incidents", PARTIAL,
              "Seule la présence de certains journaux est vérifiée. Ni leur surveillance, ni la réaction, ni la notification ne le sont."),
    Nis2Point("c", "Continuité des activités, sauvegardes et gestion des crises", NOT_CHECKED,
              "HardAudit ne vérifie ni les sauvegardes ni leur restauration."),
    Nis2Point("d", "Sécurité de la chaîne d'approvisionnement", NOT_CHECKED,
              "Les fournisseurs et leurs contrats sont hors de portée d'un audit de machine."),
    Nis2Point("e", "Sécurité de l'acquisition, du développement et de la maintenance, vulnérabilités comprises", PARTIAL,
              "Les correctifs et la configuration sont vérifiés, les logiciels en retard avec --logiciels. Le développement, "
              "les achats et la divulgation des vulnérabilités ne le sont pas."),
    Nis2Point("f", "Évaluation de l'efficacité des mesures", PARTIAL,
              "Aucun contrôle dédié : l'historique, la comparaison et la vue de parc donnent des éléments de suivi technique. "
              "La procédure d'évaluation reste à écrire."),
    Nis2Point("g", "Cyberhygiène de base et formation à la cybersécurité", PARTIAL,
              "L'hygiène technique de la machine est vérifiée. La formation du personnel ne l'est pas."),
    Nis2Point("h", "Cryptographie et chiffrement", PARTIAL,
              "Seul le chiffrement du disque système Windows (BitLocker) est vérifié."),
    Nis2Point("i", "Ressources humaines, contrôle d'accès et gestion des actifs", PARTIAL,
              "Les comptes, les droits et les accès locaux sont vérifiés. Les arrivées et départs, l'annuaire central et "
              "l'inventaire du matériel ne le sont pas."),
    Nis2Point("j", "Authentification à plusieurs facteurs et communications sécurisées", NOT_CHECKED,
              "HardAudit ne vérifie pas l'authentification à plusieurs facteurs. Une clé SSH seule n'en est pas une."),
)

# Contrôle -> points de l'article 21, paragraphe 2
_NIS2_CHECKS = {
    "SSH-01": "gi", "SSH-02": "gi", "SSH-03": "gi",
    "AUTH-01": "gi", "AUTH-02": "gi", "AUTH-03": "gi", "AUTH-04": "gi", "AUTH-05": "gi", "AUTH-06": "gi",
    "PATCH-01": "eg", "PATCH-02": "eg", "FILE-01": "gi", "FILE-02": "gi", "FILE-03": "eg", "LOG-01": "b",
    "KERN-01": "eg", "KERN-02": "eg", "KERN-03": "eg", "PERS-01": "g", "PERS-02": "g",
    "NET-01": "eg", "NET-02": "g", "NET-03": "eg", "NET-04": "eg", "NET-05": "eg", "NET-06": "gi",
    "WIN-AV-01": "g", "WIN-AV-02": "g", "WIN-AV-03": "g", "WIN-AV-04": "g", "WIN-AV-05": "g",
    "WIN-AUTH-01": "gi", "WIN-AUTH-02": "gi", "WIN-AUTH-03": "gi", "WIN-AUTH-04": "gi", "WIN-AUTH-05": "gi",
    "WIN-AUTH-06": "gi", "WIN-AUTH-07": "gi", "WIN-PATCH-01": "eg", "WIN-PATCH-02": "eg", "WIN-PATCH-03": "eg",
    "WIN-DATA-01": "h", "WIN-LOG-01": "b", "WIN-PERS-01": "g", "WIN-PERS-02": "g", "WIN-PERS-03": "eg",
    "WIN-SYS-01": "eg", "WIN-SYS-02": "eg", "WIN-SYS-03": "eg", "WIN-SYS-04": "eg",
    "WIN-NET-01": "g", "WIN-NET-02": "eg", "WIN-NET-03": "gi", "WIN-NET-04": "eg", "WIN-NET-05": "g",
    "WIN-NET-06": "eg", "WIN-NET-07": "gi",
}

# À REMPLIR depuis le livret officiel du CCB : rien ne doit y entrer d'une autre source.
REQUIREMENTS: tuple[Requirement, ...] = ()
_CYFUN_CHECKS: dict[str, tuple[str, ...]] = {}


def requirements_for(check_id: str) -> tuple[str, ...]:
    return _CYFUN_CHECKS.get(check_id, ())


def nis2_for(check_id: str) -> str:
    return _NIS2_CHECKS.get(check_id, "")


def checks_for(requirement_id: str) -> list[str]:
    return [check for check, reqs in _CYFUN_CHECKS.items() if requirement_id in reqs]


def nis2_label(check_ids: Iterable[str]) -> str:
    letters = sorted({letter for c in check_ids for letter in nis2_for(c)})
    return "NIS2 art. 21.2 " + ", ".join(f"{letter})" for letter in letters) if letters else "NIS2 : aucun point"


def label(check_id: str) -> str:
    reqs = requirements_for(check_id)
    return (f"CyFun {', '.join(reqs)} ; " if reqs else "") + nis2_label([check_id])


def coverage_counts() -> dict[str, int]:
    return {s: sum(r.coverage == s for r in REQUIREMENTS) for s in COVERAGE}
