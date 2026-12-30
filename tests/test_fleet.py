"""Tests de la vue de parc : plusieurs rapports JSON réunis."""

import json
from datetime import datetime

from hardaudit import cli, fleet

NOW = datetime(2026, 12, 30, 12, 0)


def audit(host, score, day, *findings, profile="entreprise", month=12):
    return {"hostname": host, "system": "Windows 11", "date": f"2026-{month:02}-{day:02}", "profile": profile, "score": score,
            "counts": {"ECHEC": sum(s == "ECHEC" for _, s, *_ in findings),
                       "ATTENTION": sum(s == "ATTENTION" for _, s, *_ in findings)},
            "results": [{"id": ref, "title": f"Titre {ref}", "severity": "elevee", "status": status, "evidence": "<preuve>",
                         **(extra[0] if extra else {})} for ref, status, *extra in findings]}


def folder(tmp_path, *audits):
    (tmp_path / "sous").mkdir(exist_ok=True)
    for i, a in enumerate(audits):
        (tmp_path / ("sous" if i % 2 else ".") / f"{i}.json").write_text(json.dumps(a), encoding="utf-8")
    return tmp_path


PARC = (
    audit("compta", 80, 1, ("A", "ECHEC"), ("B", "ECHEC")), audit("compta", 60, 20, ("A", "ECHEC"), ("C", "ATTENTION")),
    audit("accueil", 95, 21, ("A", "OK")), audit("vieux", 40, 1, ("A", "ECHEC"), ("B", "ECHEC"), month=9),
    audit("compta", 10, 2, profile="perso"),
)


def test_worst_first_latest_audit_and_same_profile(tmp_path):
    machines, ignored = fleet.load(folder(tmp_path, *PARC))
    assert [m.hostname for m in machines] == ["vieux", "compta", "accueil"] and not ignored
    compta = machines[1]
    assert [p.score for p in compta.points] == [80, 60] and compta.delta == -20      # l'audit perso n'est pas mêlé
    assert [f["id"] for f in compta.findings] == ["A", "C"]


def test_shared_failures_most_common_first(tmp_path):
    shared = fleet.shared_failures(fleet.load(folder(tmp_path, *PARC))[0])
    assert [(s.id, s.hosts) for s in shared] == [("A", ["vieux", "compta"]), ("B", ["vieux"])]


def test_accepted_risks_are_counted_apart(tmp_path):
    machines, _ = fleet.load(folder(tmp_path, audit("pc", 90, 1, ("A", "ECHEC", {"accepted": "motif"}))))
    assert machines[0].accepted == 1 and fleet.shared_failures(machines) == []


def test_bad_files_are_ignored_not_fatal(tmp_path):
    folder(tmp_path, PARC[2])
    (tmp_path / "x.json").write_text("{", encoding="utf-8")
    (tmp_path / "exceptions.json").write_text('{"exceptions": []}', encoding="utf-8")
    (tmp_path / "y.json").write_text('{"hostname": "h", "score": 1, "results": [{"id": 3}], "date": "2026-01-01"}')
    machines, ignored = fleet.load(tmp_path)
    assert len(machines) == 1 and sorted(ignored) == ["exceptions.json", "x.json", "y.json"]


def test_renderings(tmp_path):
    machines, _ = fleet.load(folder(tmp_path, *PARC, audit("<b>pc</b>", 70, 3, profile="perso")))
    page = fleet.to_html(machines, NOW)
    assert "<b>pc</b>" not in page.replace("<b>&lt;b&gt;pc&lt;/b&gt;</b>", "") and "&lt;preuve&gt;" in page
    assert "il y a 120 jours" in page and "2 sur 4" in page and "Plusieurs profils" in page
    assert "http" not in page                                      # page autonome
    text = fleet.to_text(machines, NOW)
    assert text.index("vieux") < text.index("compta") and "2/4  A : Titre A" in text and "-20" in text


def test_cli(tmp_path, capsys):
    data = tmp_path / "parc"
    data.mkdir()
    folder(data, *PARC)
    out = tmp_path / "parc.html"
    assert cli.main(["--parc", str(data), "-o", str(out)]) == 0
    assert out.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
    assert cli.main(["--parc", str(data)]) == 0
    assert "score moyen" in capsys.readouterr().out
    assert cli.main(["--parc", str(data), "-o", str(tmp_path / "parc.md")]) == 2
    assert cli.main(["--parc", str(tmp_path / "absent")]) == 2
    (tmp_path / "vide").mkdir()
    assert cli.main(["--parc", str(tmp_path / "vide")]) == 2
