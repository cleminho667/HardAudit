"""Tests de l'historique des audits et de l'évolution du score."""

import json
import sys
from datetime import datetime

import pytest

from hardaudit import cli, history
from hardaudit.core import FAIL, PASS, Check, Spec, run_checks
from hardaudit.report import to_html, to_markdown


def report(score_ok=True, host="pc", profile="perso"):
    spec = Spec("T-01", "Contrôle", "Test", "elevee", "Pourquoi", "Corriger")
    return run_checks([Check(spec, lambda: (PASS if score_ok else FAIL, "preuve"))], "Test", host,
                      date="2026-12-04", profile=profile)


def test_save_and_load_filters_machine_and_profile(tmp_path):
    history.save(report(False), tmp_path, datetime(2026, 12, 1, 10, 0))
    history.save(report(True), tmp_path, datetime(2026, 12, 2, 10, 0))
    history.save(report(True, host="autre"), tmp_path, datetime(2026, 12, 2, 11, 0))
    history.save(report(True, profile="entreprise"), tmp_path, datetime(2026, 12, 2, 12, 0))
    (tmp_path / "abime.json").write_text("{pas du json")
    entries = history.load(tmp_path, "pc", "perso")
    assert [e["score"] for e in entries] == [0, 100]
    assert entries[0]["time"] == "2026-12-01T10:00:00" and entries[0]["version"]


def test_two_audits_in_the_same_second_are_both_kept(tmp_path):
    when = datetime(2026, 12, 4, 9, 0, 0)
    a, b = history.save(report(), tmp_path, when), history.save(report(False), tmp_path, when)
    assert a != b and len(history.load(tmp_path, "pc", "perso")) == 2


def test_date_alone_is_enough():
    # Un rapport écrit avec -o par une ancienne version n'a que la date.
    p = history.point({"date": "2026-12-04", "score": 90})
    assert p.label == "04/12/2026"


def test_missing_directory_gives_empty_history(tmp_path):
    assert history.load(tmp_path / "absent", "pc", "perso") == []


def test_default_dir(monkeypatch, tmp_path):
    monkeypatch.setenv(history.ENV, str(tmp_path))
    assert history.default_dir() == tmp_path
    monkeypatch.delenv(history.ENV)
    if sys.platform == "win32":
        monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
        assert history.default_dir() == tmp_path / "hardaudit" / "historique"
    else:
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
        assert history.default_dir() == tmp_path / "hardaudit" / "historique"


def _points(*scores):
    return [history.Point(datetime(2026, 12, i + 1, 18, 0), s, 1, 2, "0.7.0") for i, s in enumerate(scores)]


def test_evolution_text():
    text = history.evolution_text(_points(93, 98), "PC personnel")
    assert "2 audits, +5 points depuis le 01/12/2026" in text
    assert "93/100" in text and text.rstrip().endswith("(cet audit)")
    assert history.evolution_text(_points(98), "PC personnel") == ""            # rien à comparer
    assert "stable" in history.evolution_text(_points(98, 98), "PC personnel")
    listing = history.evolution_text(_points(98), "PC personnel", current=False)
    assert "98/100" in listing and "cet audit" not in listing
    many = history.evolution_text(_points(*range(80, 95)), "PC personnel")
    assert "5 audit(s) plus ancien(s) non affiché(s)" in many


def test_html_and_markdown_show_history():
    page = to_html(report(), history=_points(88, 93, 99))
    assert "Évolution du score" in page and "<svg" in page and "88 → 99" in page
    assert "<title>01/12/2026 18:00 : 88/100" in page
    assert "Évolution du score" not in to_html(report(), history=_points(99))   # un seul point : pas de courbe
    md = to_markdown(report(), history=_points(88, 99))
    assert "| 01/12/2026 18:00 | 88/100 | 1 | 2 |" in md


# ---------------------------------------------------------------- CLI

@pytest.mark.skipif(sys.platform == "win32", reason="permissions Unix (chmod) absentes sous Windows")
def test_cli_saves_compares_and_lists(tmp_path, monkeypatch, capsys):
    """Un audit de cette machine (--root par défaut) est enregistré, le suivant s'y compare."""
    monkeypatch.setattr(cli.platform, "system", lambda: "Linux")
    root = tmp_path / "root"
    (root / "etc").mkdir(parents=True)
    (root / "etc/passwd").write_text("root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/:/bin/sh\n")
    real_checks = cli.linux.checks
    monkeypatch.setattr(cli.linux, "checks", lambda _root, **_options: real_checks(root))   # audit « réel » sur un faux système
    hist = tmp_path / "hist"

    cli.main(["--historique-dossier", str(hist), "--profil", "perso"])
    out = capsys.readouterr()
    assert "Historique du score" not in out.out and "enregistré dans l'historique" in out.err
    assert len(list(hist.glob("*.json"))) == 1

    (root / "etc/passwd").write_text("root:x:0:0::/root:/bin/bash\n")   # correction
    cli.main(["--historique-dossier", str(hist), "--profil", "perso"])
    out = capsys.readouterr().out
    assert "Évolution depuis l'audit précédent (" in out and "Corrigés (1)" in out
    assert "Historique du score (profil PC personnel, 2 audits" in out

    page = tmp_path / "r.html"
    cli.main(["--historique-dossier", str(hist), "--profil", "perso", "-o", str(page)])
    assert "Évolution du score" in page.read_text(encoding="utf-8")
    capsys.readouterr()

    assert cli.main(["--historique-dossier", str(hist), "--profil", "perso", "--historique"]) == 0
    assert capsys.readouterr().out.count("/100") == 3
    assert cli.main(["--historique-dossier", str(hist), "--historique"]) == 0       # autre profil
    assert "Aucun audit enregistré" in capsys.readouterr().out


@pytest.mark.skipif(sys.platform == "win32", reason="permissions Unix (chmod) absentes sous Windows")
def test_cli_history_can_be_disabled_and_ignores_other_disks(tmp_path, monkeypatch):
    monkeypatch.setattr(cli.platform, "system", lambda: "Linux")
    root = tmp_path / "root"
    (root / "etc").mkdir(parents=True)
    hist = tmp_path / "hist"
    cli.main(["--root", str(root), "--historique-dossier", str(hist)])          # autre disque
    real_checks = cli.linux.checks
    monkeypatch.setattr(cli.linux, "checks", lambda _root, **_options: real_checks(root))
    cli.main(["--sans-historique", "--historique-dossier", str(hist)])
    assert not hist.exists()


def test_unwritable_history_does_not_break_the_audit(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli.platform, "system", lambda: "Windows")
    monkeypatch.setattr(cli.windows, "_ps", lambda command: None)
    blocker = tmp_path / "fichier"
    blocker.write_text("")
    assert cli.main(["--historique-dossier", str(blocker / "sous-dossier"), "--min-score", "0"]) == 0
    assert "Historique non enregistré" in capsys.readouterr().err


def test_history_entry_is_a_valid_compare_input(tmp_path):
    path = history.save(report(False), tmp_path, datetime(2026, 12, 1, 8, 5))
    from hardaudit.core import compare
    cmp = compare(json.loads(path.read_text(encoding="utf-8")), report(True))
    assert cmp.fixed == ["T-01 : Contrôle"] and cmp.old_when == "01/12/2026 08:05"
