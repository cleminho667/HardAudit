"""Tests du score, des rapports, de la comparaison et de la ligne de commande."""

import json

import sys

import pytest

from hardaudit import cli, linux, windows
from hardaudit.core import FAIL, PASS, SKIP, WARN, Check, Spec, compare, run_checks
from hardaudit.report import (catalog_markdown, comparison_text, explain, grade,
                              to_html, to_json, to_markdown, to_text)


def spec(ref, severity="moyenne"):
    return Spec(ref, f"Contrôle {ref}", "Test", severity, "Parce que <c'est> important & utile.", "Corriger.", "Réf.")


def report_of(*items):
    """items : (réf, gravité, statut)"""
    checks = [Check(spec(ref, sev), lambda s=status, r=ref: (s, f"preuve {r}")) for ref, sev, status in items]
    return run_checks(checks, "Test OS", "machine", date="2026-11-13")


def test_score_weights_severity():
    # critique (10) raté, faible (1) réussi -> 1/11
    assert report_of(("A", "critique", FAIL), ("B", "faible", PASS)).score == 9
    # un ATTENTION compte pour moitié
    assert report_of(("A", "moyenne", WARN)).score == 50
    # les contrôles ignorés ne comptent pas
    assert report_of(("A", "elevee", PASS), ("B", "critique", SKIP)).score == 100
    assert report_of(("A", "elevee", SKIP)).score == 0


def test_100_means_no_gap_left():
    many = [(f"C{i}", "critique", PASS) for i in range(20)]
    # 200,5 points sur 201, soit 99,75 : l'arrondi donnait 100 avec un point encore à surveiller.
    r = report_of(*many, ("L", "faible", WARN))
    assert r.score == 99
    r.results[-1].accepted = "motif"
    assert r.score == 99
    assert report_of(*many, ("L", "faible", PASS), ("S", "faible", SKIP)).score == 100


def test_findings_sorted_failures_first_then_severity():
    # Tous en 0-6 mois : les échecs d'abord (du plus grave au moins grave), puis les points à surveiller
    r = report_of(("A", "faible", FAIL), ("B", "critique", WARN), ("C", "critique", FAIL), ("D", "moyenne", PASS))
    assert [f.id for f in r.findings] == ["C", "A", "B"]


def test_broken_check_does_not_stop_audit():
    def boom():
        raise RuntimeError("oups")
    r = run_checks([Check(spec("X"), boom), Check(spec("Y"), lambda: (PASS, "ok"))], "OS", "pc")
    assert [x.status for x in r.results] == [SKIP, PASS]
    assert "oups" in r.results[0].evidence


def test_unknown_severity_rejected():
    with pytest.raises(ValueError):
        spec("Z", "gigantesque")


@pytest.mark.parametrize("score,letter", [(100, "A"), (90, "A"), (89, "B"), (75, "B"), (60, "C"), (40, "D"), (39, "E")])
def test_grade(score, letter):
    assert grade(score) == letter


def test_all_formats_render():
    r = report_of(("A", "critique", FAIL), ("B", "moyenne", WARN), ("C", "faible", PASS), ("D", "faible", SKIP))
    assert "pourquoi" in to_text(r, verbose=True) and "pourquoi" not in to_text(r)
    md = to_markdown(r)
    for section in ("## 1. Introduction", "## 2. Risques", "## 3. Mesures", "## 4. Plan d'action",
                    "### 0-6 mois", "## 5. Conclusion", "## 6. Annexes"):
        assert section in md
    data = json.loads(to_json(r))
    assert data["score"] == r.score and data["date"] == "2026-11-13" and len(data["results"]) == 4
    assert data["results"][0]["why"]


def test_html_is_escaped_and_self_contained():
    r = report_of(("A", "critique", FAIL))
    page = to_html(r)
    assert page.startswith("<!DOCTYPE html>") and "</html>" in page
    assert "&lt;c&#x27;est&gt; important &amp; utile" in page   # le texte est échappé
    assert "http://" not in page and "https://" not in page       # aucune ressource externe


def test_compare_detects_fix_and_regression():
    before = report_of(("A", "elevee", FAIL), ("B", "elevee", PASS), ("C", "faible", WARN))
    after = report_of(("A", "elevee", PASS), ("B", "elevee", FAIL), ("C", "faible", WARN), ("D", "faible", PASS))
    cmp = compare(json.loads(to_json(before)), after)
    assert len(cmp.fixed) == 1 and cmp.fixed[0].startswith("A")
    assert len(cmp.regressed) == 1 and cmp.regressed[0].startswith("B")
    assert len(cmp.still_open) == 1 and len(cmp.new_checks) == 1
    assert cmp.delta == after.score - before.score
    assert "Régressions" in comparison_text(cmp)
    assert "Évolution" in to_html(after, cmp)


def test_catalog_doc_lists_every_check():
    doc = catalog_markdown({"Linux": linux.catalog(), "Windows": windows.catalog()})
    for s in linux.catalog() + windows.catalog():
        assert f"#### {s.id} :" in doc
    assert "Pourquoi c'est important" in explain(linux.catalog()[0])


def test_ids_do_not_collide_between_systems():
    ids = [s.id for s in linux.catalog() + windows.catalog()]
    assert len(ids) == len(set(ids))


# ---------------------------------------------------------------- CLI

def test_cli_explain_and_unknown(capsys):
    assert cli.main(["--explain", "win-net-02"]) == 0
    assert "WannaCry" in capsys.readouterr().out
    assert cli.main(["--explain", "NOPE-99"]) == 2


def test_cli_doc(tmp_path, capsys):
    out = tmp_path / "guide.md"
    assert cli.main(["--doc", "-o", str(out)]) == 0
    assert "# Guide des contrôles" in out.read_text(encoding="utf-8")


@pytest.mark.skipif(sys.platform == "win32", reason="permissions Unix (chmod) absentes sous Windows")
def test_cli_linux_audit_formats_and_compare(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli.platform, "system", lambda: "Linux")
    root = tmp_path / "root"
    (root / "etc").mkdir(parents=True)
    (root / "etc/passwd").write_text("root:x:0:0::/root:/bin/bash\n")
    (root / "etc/apt/apt.conf.d").mkdir(parents=True)
    (root / "etc/apt/apt.conf.d/20auto-upgrades").write_text('APT::Periodic::Unattended-Upgrade "1";\n')
    before = tmp_path / "avant.json"
    assert cli.main(["--root", str(root), "-o", str(before)]) == 0          # format déduit de .json
    assert json.loads(before.read_text(encoding="utf-8"))["counts"][PASS] >= 1

    (root / "etc/passwd").write_text("root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/:/bin/sh\n")
    page = tmp_path / "rapport.html"
    assert cli.main(["--root", str(root), "--compare", str(before), "-o", str(page)]) == 1   # un échec
    assert "Évolution" in page.read_text(encoding="utf-8")
    assert "Régressions" in capsys.readouterr().out
    assert cli.main(["--root", str(root), "--min-score", "0"]) == 0
    assert cli.main(["--root", str(root), "--min-score", "101"]) == 1
    assert cli.main(["--root", str(root), "--compare", str(tmp_path / "absent.json")]) == 2


def test_cli_list(monkeypatch, capsys):
    monkeypatch.setattr(cli.platform, "system", lambda: "Windows")
    assert cli.main(["--list"]) == 0
    out = capsys.readouterr().out
    assert "WIN-AV-01" in out and "SSH-01" not in out


# ---------------------------------------------------------------- Plan priorisé

def test_every_failure_goes_first_in_plan():
    # Le premier rapport réel : un seul échec, de gravité moyenne, tombait en « 6-12 mois »
    # alors que la colonne « 0-6 mois » restait vide.
    r = report_of(("WIN-AUTH-03", "moyenne", FAIL), ("WIN-NET-04", "moyenne", WARN), ("X", "faible", FAIL))
    by_id = {x.id: x for x in r.results}
    assert by_id["WIN-AUTH-03"].horizon == "0-6 mois"
    assert by_id["WIN-NET-04"].horizon == "6-12 mois"
    assert by_id["X"].horizon == "0-6 mois"              # même un échec de gravité faible
    assert [f.id for f in r.findings] == ["WIN-AUTH-03", "X", "WIN-NET-04"]   # échecs d'abord
    md = to_markdown(r)
    plan = md.split("## 4. Plan d'action priorisé")[1].split("## 5.")[0]
    first = plan.split("### 6-12 mois")[0]
    assert "WIN-AUTH-03" in first and "(échec, gravité moyenne)" in first
    assert "1 échec(s)" not in md and "2 échec(s) à corriger en priorité" in md
    assert "Plan d'action priorisé" in to_text(r)
    assert json.loads(to_json(r))["results"][0]["horizon"] == "0-6 mois"


def test_explain_shows_both_horizons():
    assert "6-12 mois, 0-6 mois en cas d'échec" in explain(spec("A", "moyenne"))
    assert "Horizon : 0-6 mois\n" in explain(spec("A", "critique")) + "\n"


def test_pass_evidence_shown_only_in_verbose():
    r = report_of(("A", "faible", PASS))
    assert "preuve A" in to_text(r, verbose=True) and "preuve A" not in to_text(r)
    assert "Constat : preuve A" in to_markdown(r)


# ---------------------------------------------------------------- SARIF

def test_sarif_structure():
    from hardaudit.report import to_sarif
    r = report_of(("A", "critique", FAIL), ("B", "moyenne", WARN), ("C", "faible", PASS), ("D", "faible", SKIP))
    data = json.loads(to_sarif(r))
    assert data["version"] == "2.1.0"
    run = data["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert run["tool"]["driver"]["name"] == "hardaudit" and len(rules) == 4
    assert [x["ruleId"] for x in run["results"]] == ["A", "B"]               # seuls les écarts
    assert [x["level"] for x in run["results"]] == ["error", "warning"]
    for res in run["results"]:
        assert rules[res["ruleIndex"]]["id"] == res["ruleId"]
        assert res["locations"][0]["logicalLocations"][0]["name"] == "machine"
    assert rules[0]["properties"]["security-severity"] == "9.5"
    assert run["properties"]["score"] == r.score and run["properties"]["profile"] == "entreprise"


@pytest.mark.skipif(sys.platform == "win32", reason="permissions Unix (chmod) absentes sous Windows")
def test_cli_sarif_from_extension(tmp_path, monkeypatch):
    monkeypatch.setattr(cli.platform, "system", lambda: "Linux")
    root = tmp_path / "root"
    (root / "etc").mkdir(parents=True)
    (root / "etc/passwd").write_text("root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/:/bin/sh\n")
    out = tmp_path / "audit.sarif"
    assert cli.main(["--root", str(root), "-o", str(out), "--profil", "serveur"]) == 1
    data = json.loads(out.read_text(encoding="utf-8"))
    assert "AUTH-02" in [x["ruleId"] for x in data["runs"][0]["results"]]
    assert data["runs"][0]["properties"]["profile"] == "serveur"


def test_points_to_review_are_visible_everywhere():
    from hardaudit.core import REVIEW_MARK
    r = run_checks([Check(spec("NET-05"), lambda: (PASS, f"Aucun service à risque connu. {REVIEW_MARK} "
                                                     "pythonw.exe (serveur.py) sur 8080/tcp."))], "OS", "pc")
    assert r.score == 100 and [x.id for x in r.to_review] == ["NET-05"]
    assert "pythonw.exe (serveur.py)" in to_text(r)                 # visible sans --verbose
    assert "### Points à examiner" in to_markdown(r)
    assert "À examiner</span>" in to_html(r)
