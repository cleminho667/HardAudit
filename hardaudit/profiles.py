"""Profils de machine : adapter la gravité des contrôles au contexte.

Les référentiels (CIS, baselines Microsoft) pensent d'abord au poste d'entreprise.
Sur un PC personnel, certaines stratégies de groupe n'ont pas de sens ; sur un
serveur, d'autres deviennent plus graves. Un profil change la gravité d'un
contrôle, ou le déclare hors profil (il n'est alors ni exécuté ni compté).
Les fiches restent la référence : le profil ne fait que les ajuster.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from functools import partial

from .core import NA, Check, Spec, Verdict

DEFAULT = "entreprise"


@dataclass(frozen=True)
class Adjustment:
    severity: str | None   # nouvelle gravité, ou None : hors profil
    reason: str


@dataclass(frozen=True)
class Profile:
    name: str
    label: str
    description: str
    adjustments: dict[str, Adjustment] = field(default_factory=dict)


def _a(severity: str | None, reason: str) -> Adjustment:
    return Adjustment(severity, reason)


_GPO_ONLY = "réglage de stratégie de groupe pensé pour un parc géré"

PROFILES: dict[str, Profile] = {p.name: p for p in (
    Profile("entreprise", "poste d'entreprise",
            "Référentiel complet (CIS, baselines Microsoft) : toutes les gravités telles que définies dans les fiches."),
    Profile("perso", "PC personnel",
            "PC personnel hors domaine : les stratégies de groupe d'entreprise ne comptent plus, "
            "les réglages qui protègent surtout un réseau d'entreprise pèsent moins.", {
                "WIN-NET-04": _a("faible", "LLMNR sert surtout à un attaquant présent sur un réseau d'entreprise ; "
                                           "le risque demeure sur un Wi-Fi public, d'où une gravité faible plutôt que nulle"),
                "WIN-AUTH-03": _a("faible", "avec un compte Microsoft ou Windows Hello, la stratégie locale de longueur "
                                            "de mot de passe ne s'applique pas à la connexion"),
                "WIN-AUTH-06": _a(None, f"{_GPO_ONLY} ; sur un PC personnel le verrouillage se règle dans "
                                        "Paramètres > Comptes > Options de connexion, que ce contrôle ne lit pas"),
                "WIN-AUTH-07": _a("faible", "peu de comptes sur un PC personnel, et pas de départs de salariés à suivre"),
                "WIN-SYS-04": _a(None, f"{_GPO_ONLY} ; depuis Windows 7, l'exécution automatique ne lance plus "
                                       "de programme depuis une clé USB"),
                "WIN-LOG-01": _a(None, "ces journaux servent à une équipe qui les surveille ; sur un PC personnel personne ne les lit"),
                "LOG-01": _a(None, "un journal d'audit sert à une équipe qui le surveille ; sur un PC personnel personne ne le lit"),
                "AUTH-01": _a(None, "les recommandations actuelles (NIST SP 800-63B, ANSSI) déconseillent l'expiration "
                                    "forcée des mots de passe sans signe de compromission"),
                "AUTH-06": _a("faible", "peu de comptes sur un PC personnel, et pas de départs de salariés à suivre"),
            }),
    Profile("serveur", "serveur",
            "Machine qui rend des services à d'autres : l'accès distant, les comptes et la journalisation pèsent plus, "
            "la navigation web moins.", {
                "WIN-NET-03": _a("elevee", "sur un serveur, le Bureau à distance est la porte d'administration, donc la première visée"),
                "WIN-AUTH-07": _a("elevee", "un compte oublié sur un serveur donne accès aux services et aux données de tous"),
                "AUTH-06": _a("elevee", "un compte oublié sur un serveur donne accès aux services et aux données de tous"),
                "WIN-LOG-01": _a("moyenne", "sur un serveur, les journaux sont la base de l'analyse d'incident"),
                "LOG-01": _a("moyenne", "sur un serveur, les journaux sont la base de l'analyse d'incident"),
                "SSH-02": _a("elevee", "un serveur SSH joignable reçoit des milliers d'essais de mots de passe par jour"),
                "SSH-03": _a("moyenne", "un serveur SSH joignable reçoit des milliers d'essais de mots de passe par jour"),
                "WIN-AV-05": _a("faible", "on ne navigue pas et on ne télécharge pas de programmes depuis un serveur"),
                "WIN-SYS-04": _a(None, "on ne branche pas de clé USB sur un serveur au quotidien"),
            }),
)}


def get(name: str) -> Profile:
    return PROFILES[name]


def adjust_spec(spec: Spec, profile: Profile) -> Spec | None:
    """La fiche telle que le profil la voit ; None si le contrôle est hors profil."""
    adj = profile.adjustments.get(spec.id)
    if adj is None:
        return spec
    return None if adj.severity is None else replace(spec, severity=adj.severity)


def _out_of_profile(label: str, reason: str) -> Verdict:
    return NA, f"Hors profil {label} : {reason}"


def apply(checks: list[Check], profile: Profile) -> list[Check]:
    """Ajuste les contrôles au profil. Un contrôle hors profil n'est pas exécuté."""
    out = []
    for check in checks:
        adj = profile.adjustments.get(check.spec.id)
        if adj is None:
            out.append(check)
        elif adj.severity is None:
            out.append(Check(check.spec, partial(_out_of_profile, profile.label, adj.reason)))
        else:
            out.append(Check(replace(check.spec, severity=adj.severity), check.run))
    return out


def adjustments_for(spec_id: str) -> list[tuple[Profile, Adjustment]]:
    """Ce que chaque profil change pour un contrôle (pour --explain et le guide)."""
    return [(p, p.adjustments[spec_id]) for p in PROFILES.values() if spec_id in p.adjustments]
