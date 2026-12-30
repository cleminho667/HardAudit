"""Tests des exceptions justifiées : elles ne cachent que ce qui a été accepté, jusqu'à une date."""

import json
from datetime import date

import pytest

from hardaudit import cli, exceptions, windows
from hardaudit.common import PORT_RISK_ACCEPTED, judge_listeners
from hardaudit.core import FAIL, PASS, REVIEW_MARK, WARN, Check, Spec, run_checks
from hardaudit.report import to_html, to_markdown, to_sarif, to_text

TODAY = date(2026, 12, 30)
KNOWN = {s.id for s in windows.catalog()} | {"X-1"}


def load(tmp_path, *items):
    path = tmp_path / "e.json"
    path.write_text(json.dumps({"exceptions": items}), encoding="utf-8")
    return exceptions.load(path, KNOWN)


def entry(**changes):
    return {"controle": "X-1", "constat": "1 exclusion : D:\\a", "motif": "test", "expire": "2027-06-30", **changes}


def report(evidence, status=FAIL, ref="X-1"):
    spec = Spec(ref, "Titre", "Cat", "elevee", "pourquoi", "corriger", "réf")
    return run_checks([Check(spec, lambda: (status, evidence))], "OS", "pc", date="2026-12-30")


@pytest.mark.parametrize("changes,problem", [
    ({"motif": " "}, "motif"), ({"expire": ""}, "expire"), ({"expire": "juin"}, "expire"), ({"constat": ""}, "constat"),
    ({"controle": "NON-1"}, "inconnu"), ({"controle": "WIN-NET-06"}, "ports"),
    ({"controle": "WIN-NET-06", "ports": ["tous"]}, "ports"), ({"controle": "WIN-NET-06", "ports": "8080/tcp"}, "ports"),
])
def test_incomplete_entries_are_ignored_and_reported(tmp_path, changes, problem):
    waivers, problems = load(tmp_path, entry(**changes))
    assert waivers == [] and len(problems) == 1 and problem in problems[0]


def test_accepted_finding_stays_visible_but_leaves_the_plan(tmp_path):
    waivers, _ = load(tmp_path, entry(motif="logiciel <métier>"))
    r = report("1 exclusion : D:\\a")
    before = r.score
    exceptions.apply(r, waivers, TODAY)
    assert r.findings == [] and len(r.accepted) == 1
    assert r.score == before                                    # accepter n'est pas corriger
    text = to_text(r)
    assert "accepté  : logiciel <métier>, jusqu'au 30/06/2027" in text and "Plan d'action" not in text
    assert "### Risques acceptés" in to_markdown(r) and "Aucun échec" in to_markdown(r)
    assert "Risques acceptés" in to_html(r) and "logiciel &lt;métier&gt;" in to_html(r)
    result = json.loads(to_sarif(r))["runs"][0]["results"][0]
    assert result["suppressions"][0]["status"] == "accepted"


def test_new_evidence_brings_the_finding_back(tmp_path):
    waivers, _ = load(tmp_path, entry())
    r = report("2 exclusion : D:\\a, D:\\b")
    exceptions.apply(r, waivers, TODAY)
    assert len(r.findings) == 1 and "le constat a changé" in to_text(r)


def test_days_do_not_count_as_a_change(tmp_path):
    waivers, _ = load(tmp_path, entry(constat="ancien (dernière connexion il y a 120 j)"))
    r = report("ancien (dernière connexion il y a 134 j)")
    exceptions.apply(r, waivers, TODAY)
    assert r.accepted
    r = report("autre (dernière connexion il y a 134 j)")
    exceptions.apply(r, waivers, TODAY)
    assert not r.accepted


def test_expiry(tmp_path):
    waivers, _ = load(tmp_path, entry(expire="2026-12-30"))
    r = report("1 exclusion : D:\\a")
    exceptions.apply(r, waivers, TODAY)
    assert r.accepted                                           # valable jusqu'au jour dit inclus
    r = report("1 exclusion : D:\\a")
    exceptions.apply(r, waivers, date(2026, 12, 31))
    assert r.findings and "Exception expirée le 30/12/2026 (test)" in to_html(r)


SITE = {("tcp", 8080): "pythonw.exe (serveur.py)", ("tcp", 9000): "agent.exe"}


def ports(tmp_path, program="serveur.py", *numbers):
    waivers, problems = load(tmp_path, {"controle": "WIN-NET-06", "ports": list(numbers), "programme": program,
                                        "motif": "site Dojo Cyber", "expire": "2027-06-30"})
    assert not problems
    return waivers, exceptions.accepted_ports(waivers, TODAY)


def test_accepted_port_leaves_the_review_list(tmp_path):
    _, accepted = ports(tmp_path, "serveur.py", "8080/tcp")
    status, evidence = judge_listeners(SITE, accepted=accepted)
    review, _, rest = evidence.partition("Accepté : ")
    assert status == PASS and "9000/tcp" in review and "8080" not in review
    assert rest.startswith("pythonw.exe (serveur.py) sur 8080/tcp (site Dojo Cyber, jusqu'au 30/06/2027)")
    assert REVIEW_MARK not in judge_listeners({("tcp", 8080): SITE[("tcp", 8080)]}, accepted=accepted)[1]


def test_another_program_on_an_accepted_port_is_not_accepted(tmp_path):
    _, accepted = ports(tmp_path, "serveur.py", "8080/tcp")
    evidence = judge_listeners({("tcp", 8080): "inconnu.exe"}, accepted=accepted)[1]
    assert f"{REVIEW_MARK} : inconnu.exe sur 8080/tcp" in evidence and "Exception non appliquée" in evidence


def test_risky_ports_need_every_port_accepted(tmp_path):
    listeners = {("tcp", 3306): "mysqld.exe", ("tcp", 5432): "postgres.exe"}
    waivers, accepted = ports(tmp_path, "", "3306/tcp")
    assert PORT_RISK_ACCEPTED not in judge_listeners(listeners, accepted=accepted)[1]
    waivers, accepted = ports(tmp_path, "", "3306/tcp", "5432/tcp")
    status, evidence = judge_listeners(listeners, accepted=accepted)
    r = report(evidence, status, "WIN-NET-06")
    exceptions.apply(r, waivers, TODAY)
    assert status == WARN and r.accepted and r.findings == []


def test_template_round_trip(tmp_path):
    evidence = judge_listeners({**SITE, ("tcp", 7000): "", ("tcp", 3306): "mysqld.exe"})[1]
    r = report(evidence, WARN, "WIN-NET-06")
    r.results += report("1 exclusion : D:\\a").results
    data = json.loads(exceptions.template(r))
    found = {(e.get("programme"), *e.get("ports", [])) for e in data["exceptions"] if e["controle"] == "WIN-NET-06"}
    assert found == {("pythonw.exe (serveur.py)", "8080/tcp"), ("agent.exe", "9000/tcp"), ("", "7000/tcp"),
                     ("mysqld.exe", "3306/tcp")}
    assert load(tmp_path, *data["exceptions"])[0] == []          # rien n'est accepté tant que rien n'est rempli
    for e in data["exceptions"]:
        e.update(motif="connu", expire="2027-01-31")
    waivers, problems = load(tmp_path, *data["exceptions"])
    assert not problems and len(waivers) == 5
    exceptions.apply(r, waivers, TODAY)
    assert r.results[1].accepted


def test_cli(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli.platform, "system", lambda: "Windows")
    monkeypatch.setattr(windows, "_ps", lambda command: "#exclusions\nextension\texe" if "ExclusionPath" in command else None)
    model = tmp_path / "modele.json"
    assert cli.main(["--sans-historique", "--modele-exceptions", str(model)]) == 1
    assert cli.main(["--sans-historique", "--modele-exceptions", str(model)]) == 2     # jamais écrasé
    data = json.loads(model.read_text(encoding="utf-8"))
    data["exceptions"][0].update(motif="poste de compilation", expire="2999-01-01")
    model.write_text(json.dumps(data), encoding="utf-8")
    assert cli.main(["--sans-historique", "--exceptions", str(model)]) == 0
    assert "poste de compilation" in capsys.readouterr().out
    assert cli.main(["--exceptions", str(tmp_path / "absent.json")]) == 2
