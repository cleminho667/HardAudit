import json
import re

import pytest

from hardaudit import cli, framework_report, frameworks as fw, linux, windows
from hardaudit.core import FAIL, NA, PASS, SKIP, WARN, Report, Result
from hardaudit.report import explain, to_html, to_json, to_markdown, to_sarif

SPECS = {s.id: s for s in linux.catalog() + windows.catalog()}


def report(**statuses):
    return Report("Windows 11", "pc-test", "2026-12-30",
                  [Result(SPECS[i.replace("_", "-")], s, "constat <b>|") for i, s in statuses.items()])


def test_chaque_controle_a_une_exigence_et_un_point_nis2():
    known = {r.id for r in fw.REQUIREMENTS}
    letters = {p.letter for p in fw.NIS2}
    assert set(fw._CYFUN_CHECKS) == set(fw._NIS2_CHECKS) == set(SPECS)
    for check in SPECS:
        assert fw.requirements_for(check) and set(fw.requirements_for(check)) <= known
        assert fw.nis2_for(check) and set(fw.nis2_for(check)) <= letters


def test_referentiel_complet_comme_le_livret():
    ids = [r.id for r in fw.REQUIREMENTS]
    assert len(ids) == len(set(ids)) == 218
    assert all(re.fullmatch(r"(GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{2}\.\d+", i) for i in ids)
    assert [sum(r.key == level for r in fw.REQUIREMENTS) for level in ("Basic", "Important", "Essential")] == [13, 9, 7]
    assert set(fw._NOTES) <= set(ids)


def test_couverture_coherente_avec_les_controles():
    for r in fw.REQUIREMENTS:
        assert (r.coverage == fw.NOT_CHECKED) == (not fw.checks_for(r.id))
        if r.coverage != fw.NOT_CHECKED:
            assert r.note, f"{r.id} : dire ce qui n'est pas vérifié"
    assert sum(fw.coverage_counts().values()) == 218
    covered = {letter for c in SPECS for letter in fw.nis2_for(c)}
    # f) est couvert en partie par l'historique, sans contrôle dédié
    assert {p.letter for p in fw.NIS2 if p.coverage != fw.NOT_CHECKED} == covered | {"f"}


def test_groupes_et_etat():
    rep = report(WIN_AV_01=PASS, WIN_AV_02=PASS, WIN_AV_03=PASS, WIN_AV_04=FAIL)
    [(req, results)] = framework_report.groups(rep)
    assert req.id == "DE.CM-01.2"
    assert framework_report.tally(results) == "4 contrôle(s) : 3 OK, 1 en échec"
    assert framework_report.state(results) == FAIL


@pytest.mark.parametrize("statuses, expected", [
    ((PASS, WARN), WARN), ((PASS, SKIP), PASS), ((SKIP, NA), SKIP), ((NA,), NA)])
def test_etat_le_pire_l_emporte(statuses, expected):
    assert framework_report.state([Result(SPECS["SSH-01"], s) for s in statuses]) == expected


def test_references_dans_tous_les_rapports():
    rep = report(WIN_NET_01=FAIL)
    data = json.loads(to_json(rep))["results"][0]["frameworks"]
    assert data == {"cyberfundamentals": ["PR.IR-01.1", "DE.CM-01.1"], "nis2": ["21.2.g"]}
    for text in (to_html(rep), to_markdown(rep), explain(SPECS["WIN-NET-01"])):
        assert "PR.IR-01.1" in text and "NIS2 art. 21.2 g)" in text


def test_sarif_relations_vers_des_taxons_existants():
    run = json.loads(to_sarif(report(WIN_NET_01=FAIL, SSH_01=PASS)))["runs"][0]
    taxa = {t["name"]: {x["id"] for x in t["taxa"]} for t in run["taxonomies"]}
    for rule in run["tool"]["driver"]["rules"]:
        assert rule["relationships"]
        for rel in rule["relationships"]:
            assert rel["target"]["id"] in taxa[rel["target"]["toolComponent"]["name"]]


def test_rapports_par_exigence():
    rep = report(WIN_AV_01=FAIL, WIN_NET_01=PASS)
    rep.results[0].accepted = "motif accepté"
    page = framework_report.to_html(rep)
    assert "constat &lt;b&gt;" in page and "constat <b>" not in page
    for text in (page, framework_report.to_markdown(rep), framework_report.to_text(rep)):
        assert "DE.CM-01.2" in text and "motif accepté" in text and "ne prouve pas la conformité" in text.replace("&#x27;", "'")
    data = json.loads(framework_report.to_json(rep))["framework"]
    assert [r["id"] for r in data["requirements"]] == ["PR.IR-01.1", "DE.CM-01.1", "DE.CM-01.2"]
    assert data["requirements"][2]["state"] == FAIL and data["requirements"][2]["checks"] == ["WIN-AV-01"]


def test_couverture_en_ligne_de_commande(tmp_path, capsys):
    assert cli.main(["--couverture"]) == 0
    text = capsys.readouterr().out
    assert "PR.AT-01.1" in text and "Non vérifiée" in text
    for name in ("c.html", "c.md"):
        assert cli.main(["--couverture", "-o", str(tmp_path / name)]) == 0
        content = (tmp_path / name).read_text(encoding="utf-8")
        assert all(r.id in content for r in fw.REQUIREMENTS)
    assert cli.main(["--couverture", "-o", str(tmp_path / "c.sarif")]) == 2


def test_referentiel_en_ligne_de_commande(tmp_path):
    out = tmp_path / "r.html"
    cli.main(["--sans-historique", "--referentiel", "cyberfundamentals", "-o", str(out)])
    assert "Audit par exigence" in out.read_text(encoding="utf-8")
    assert cli.main(["--sans-historique", "--referentiel", "cyberfundamentals", "-o", str(tmp_path / "r.sarif")]) == 2
