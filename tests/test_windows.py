"""Tests des contrôles Windows avec des réponses PowerShell simulées.

Aucun PowerShell n'est lancé : on remplace `_ps` par un dictionnaire de réponses.
Ça permet de tester sous Linux, et surtout de vérifier les cas d'échec qu'on
ne peut pas provoquer sur un PC correctement configuré.
"""

import pytest

from hardaudit import windows
from hardaudit.core import FAIL, PASS, SKIP, WARN, run_checks

# `net accounts` sur un Windows en français. Seul l'ordre des lignes compte.
NET_ACCOUNTS_FR = """Durée après laquelle forcer la fermeture de session :  Jamais
Durée de vie minimale du mot de passe (jours) :         0
Durée de vie maximale du mot de passe (jours) :         42
Longueur minimale du mot de passe :                     {length}
Nombre de mots de passe antérieurs à conserver :        Aucun
Seuil de verrouillage :                                 {lockout}
Durée du verrouillage (min) :                           10
Fenêtre d'observation du verrouillage (min) :           10
Rôle de l'ordinateur :                                  STATION
La commande s'est terminée correctement."""

NET_ACCOUNTS_EN = """Force user logoff how long after time expires?:       Never
Minimum password age (days):                          0
Maximum password age (days):                          42
Minimum password length:                              14
Length of password history maintained:                None
Lockout threshold:                                    5
Lockout duration (minutes):                           30
Lockout observation window (minutes):                 30
Computer role:                                        WORKSTATION
The command completed successfully."""

GOOD = {
    "WIN-NET-01": "", "WIN-NET-02": "False", "WIN-NET-03": "1;1", "WIN-NET-04": "0", "WIN-NET-05": "",
    "WIN-AV-01": "True", "WIN-AV-02": "0", "WIN-AV-03": "0", "WIN-AV-04": "True", "WIN-AV-05": "RequireAdmin",
    "WIN-AUTH-01": "1", "WIN-AUTH-02": "False",
    "WIN-AUTH-03": NET_ACCOUNTS_FR.format(length=12, lockout=10),
    "WIN-AUTH-04": NET_ACCOUNTS_FR.format(length=12, lockout=10),
    "WIN-AUTH-05": "1", "WIN-AUTH-06": "600",
    "WIN-PATCH-01": "12", "WIN-PATCH-02": "Manual",
    "WIN-SYS-01": "True", "WIN-SYS-02": "1", "WIN-SYS-03": "Disabled", "WIN-SYS-04": "255",
    "WIN-DATA-01": "On", "WIN-LOG-01": "1",
}

BAD = {
    "WIN-NET-01": ("Public", FAIL), "WIN-NET-02": ("True", FAIL), "WIN-NET-03": ("0;0", FAIL),
    "WIN-NET-04": ("", WARN), "WIN-NET-05": ("Private,Public", FAIL),
    "WIN-AV-01": ("False", FAIL), "WIN-AV-02": ("3", WARN), "WIN-AV-03": ("30", FAIL),
    "WIN-AV-04": ("False", FAIL), "WIN-AV-05": ("Off", FAIL),
    "WIN-AUTH-01": ("0", FAIL), "WIN-AUTH-02": ("True", FAIL),
    "WIN-AUTH-03": (NET_ACCOUNTS_FR.format(length=0, lockout="Jamais"), FAIL),
    "WIN-AUTH-04": (NET_ACCOUNTS_FR.format(length=0, lockout="Jamais"), FAIL),
    "WIN-AUTH-05": ("4", WARN), "WIN-AUTH-06": ("", WARN),
    "WIN-PATCH-01": ("200", FAIL), "WIN-PATCH-02": ("Disabled", FAIL),
    "WIN-SYS-01": ("False", FAIL), "WIN-SYS-02": ("", WARN), "WIN-SYS-03": ("Enabled", FAIL),
    "WIN-SYS-04": ("", WARN), "WIN-DATA-01": ("Off", FAIL), "WIN-LOG-01": ("", WARN),
}


def fake_ps(answers: dict):
    """Fabrique un faux `_ps` qui répond selon la commande posée."""
    by_command = {command: answers[spec.id] for spec, command, _ in windows._CHECKS
                  if spec.id in answers and command != "net accounts"}
    net = next((v for k, v in answers.items() if k in ("WIN-AUTH-03", "WIN-AUTH-04")), None)

    def _ps(command):
        if command == "net accounts":
            return net
        return by_command.get(command)
    return _ps


def audit(monkeypatch, answers):
    monkeypatch.setattr(windows, "_ps", fake_ps(answers))
    report = run_checks(windows.checks(), "Windows test", "pc", workers=4)
    return report, {r.id: r.status for r in report.results}


def test_fixtures_cover_every_check():
    ids = {s.id for s in windows.catalog()}
    assert ids == set(GOOD) == set(BAD)


def test_well_configured_pc_scores_100(monkeypatch):
    report, status = audit(monkeypatch, GOOD)
    assert {k: v for k, v in status.items() if v != PASS} == {}
    assert report.score == 100


@pytest.mark.parametrize("ref", sorted(BAD))
def test_each_check_detects_its_problem(monkeypatch, ref):
    answer, expected = BAD[ref]
    _, status = audit(monkeypatch, {**GOOD, ref: answer} if not ref.startswith("WIN-AUTH-0")
                      or ref not in ("WIN-AUTH-03", "WIN-AUTH-04")
                      else {**GOOD, "WIN-AUTH-03": answer, "WIN-AUTH-04": answer})
    assert status[ref] == expected


def test_failed_powershell_is_skipped_not_failed(monkeypatch):
    monkeypatch.setattr(windows, "_ps", lambda command: None)
    report = run_checks(windows.checks(), "Windows test", "pc")
    assert {r.status for r in report.results} == {SKIP}
    assert report.score == 0 and report.counts[FAIL] == 0


def test_net_accounts_is_language_independent():
    assert windows.judge_min_password_length(NET_ACCOUNTS_EN)[0] == PASS
    assert windows.judge_lockout(NET_ACCOUNTS_EN)[0] == PASS
    assert windows.judge_min_password_length(NET_ACCOUNTS_FR.format(length=8, lockout=5))[0] == WARN
    assert windows.judge_min_password_length("n'importe quoi")[0] == SKIP


def test_rdp_cases():
    assert windows.judge_rdp("1;0")[0] == PASS      # désactivé
    assert windows.judge_rdp("0;1")[0] == PASS      # activé avec NLA
    assert windows.judge_rdp("0;0")[0] == FAIL      # activé sans NLA
    assert windows.judge_rdp(";")[0] == SKIP


def test_age_thresholds():
    judge = windows.max_days("Âge", 3, 7)
    assert [judge(v)[0] for v in ("0", "3", "5", "8", "")] == [PASS, PASS, WARN, FAIL, SKIP]


def test_catalog_ids_are_unique_and_documented():
    specs = windows.catalog()
    assert len({s.id for s in specs}) == len(specs)
    for s in specs:
        assert s.id.startswith("WIN-") and len(s.why) > 40 and s.fix and s.reference


def test_powershell_v2_feature_states():
    judge = windows.judge_feature_disabled
    assert judge("Absent")[0] == PASS       # retirée des Windows récents
    assert judge("Disabled")[0] == PASS
    assert judge("Enabled")[0] == FAIL
    assert judge("NoAdmin")[0] == SKIP and judge("")[0] == SKIP
