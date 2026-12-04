"""Tests des profils de machine (--profil)."""

import json

import pytest

from hardaudit import cli, linux, profiles, windows
from hardaudit.core import FAIL, NA, PASS, Check, Spec, compare, run_checks
from hardaudit.report import catalog_markdown, comparison_text, explain, to_html, to_json, to_markdown, to_text


def test_every_adjusted_check_exists():
    ids = {s.id for s in linux.catalog() + windows.catalog()}
    for p in profiles.PROFILES.values():
        assert set(p.adjustments) <= ids, p.name
    assert profiles.DEFAULT in profiles.PROFILES
    assert not profiles.get("entreprise").adjustments     # le référentiel complet, sans retouche


def test_out_of_profile_check_is_not_run_nor_scored():
    ran = []

    def run():
        ran.append(True)
        return FAIL, "stratégie absente"
    checks = [Check(Spec("WIN-AUTH-06", "Verrouillage", "Comptes", "faible", "w", "f"), run),
              Check(Spec("WIN-AUTH-03", "Longueur", "Comptes", "moyenne", "w", "f"), lambda: (FAIL, "0 caractère")),
              Check(Spec("WIN-AV-01", "Antivirus", "Anti-malware", "critique", "w", "f"), lambda: (PASS, "ok"))]
    perso = profiles.get("perso")
    report = run_checks(profiles.apply(checks, perso), "Windows 11", "pc", profile=perso.name)
    assert not ran
    by_id = {r.id: r for r in report.results}
    assert by_id["WIN-AUTH-06"].status == NA and "Hors profil PC personnel" in by_id["WIN-AUTH-06"].evidence
    assert by_id["WIN-AUTH-03"].severity == "faible"          # gravité abaissée
    assert report.score == round(100 * 10 / 11)               # NA exclu, échec faible = poids 1
    assert report.counts[NA] == 1
    data = json.loads(to_json(report))
    assert data["profile"] == "perso" and data["counts"][NA] == 1
    assert "Contrôles hors profil" in to_markdown(report)
    assert "profil PC personnel" in to_html(report) and "Profil : PC personnel" in to_text(report)


def test_serveur_raises_severity():
    spec = next(s for s in windows.catalog() if s.id == "WIN-NET-03")
    assert profiles.adjust_spec(spec, profiles.get("serveur")).severity == "elevee"
    assert profiles.adjust_spec(spec, profiles.get("entreprise")) is spec


def test_compare_warns_when_profiles_differ():
    checks = [Check(Spec("A-1", "A", "T", "moyenne", "w", "f"), lambda: (PASS, ""))]
    old = json.loads(to_json(run_checks(checks, "OS", "pc")))
    new = run_checks(checks, "OS", "pc", profile="perso")
    cmp = compare(old, new)
    assert "Profils différents" in comparison_text(cmp) and "profil différent" in to_html(new, cmp)
    del old["profile"]                       # audit enregistré avant la 0.4.0
    assert compare(old, new).old_profile == "entreprise"


def test_explain_and_doc_mention_profiles(capsys):
    spec = next(s for s in windows.catalog() if s.id == "WIN-NET-04")
    text = explain(spec)
    assert "Selon le profil" in text and "perso : gravité faible" in text
    doc = catalog_markdown({"Windows": windows.catalog()})
    assert "## Profils" in doc and "**Selon le profil**" in doc


@pytest.mark.parametrize("profile,expected", [("perso", "Hors prof."), ("entreprise", "Faible")])
def test_cli_list_with_profile(monkeypatch, capsys, profile, expected):
    monkeypatch.setattr(cli.platform, "system", lambda: "Windows")
    assert cli.main(["--list", "--profil", profile]) == 0
    line = next(l for l in capsys.readouterr().out.splitlines() if l.startswith("WIN-LOG-01"))
    assert expected in line


def test_cli_rejects_unknown_profile(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--profil", "fusee"])


def test_failure_lowered_by_profile_stays_in_first_period():
    # Rapport réel en profil perso : WIN-AUTH-03 en échec, abaissé en gravité faible,
    # laissait la colonne « 0-6 mois » vide.
    checks = [Check(Spec("WIN-AUTH-03", "Longueur", "Comptes", "moyenne", "w", "f"), lambda: (FAIL, "0 caractère"))]
    report = run_checks(profiles.apply(checks, profiles.get("perso")), "Windows 11", "pc", profile="perso")
    assert report.results[0].severity == "faible" and report.results[0].horizon == "0-6 mois"
    plan = to_markdown(report).split("### 0-6 mois")[1].split("### 6-12 mois")[0]
    assert "WIN-AUTH-03" in plan and "Rien à planifier" not in plan
