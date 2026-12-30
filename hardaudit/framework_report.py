"""Rapport rangé par exigence CyberFundamentals (--referentiel) et page de couverture (--couverture)."""

from __future__ import annotations

import html
import json

from . import frameworks as fw
from .core import FAIL, NA, PASS, SKIP, WARN, Report, Result
from .report import _CSS, _TONE, MARK, STATUS_LABEL, _profile_label, grade

_COVER_TONE = {fw.CHECKED: "ok", fw.PARTIAL: "warn", fw.NOT_CHECKED: "skip"}
_SHORT = ((PASS, "OK"), (FAIL, "en échec"), (WARN, "à surveiller"), (SKIP, "non vérifiable(s)"), (NA, "hors profil"))


def _cap(text: str) -> str:
    return text[:1].upper() + text[1:]   # capitalize() mettrait « Basic » en minuscules


def groups(report: Report) -> list[tuple[fw.Requirement, list[Result]]]:
    """Exigences touchées par au moins un contrôle de cet audit, dans l'ordre du référentiel."""
    out = []
    for req in fw.REQUIREMENTS:
        results = [r for r in report.results if req.id in fw.requirements_for(r.id)]
        if results:
            out.append((req, results))
    return out


def state(results: list[Result]) -> str:
    """Le pire résultat l'emporte ; sans aucun contrôle exécuté, on ne peut rien dire."""
    seen = {r.status for r in results}
    return next((s for s in (FAIL, WARN, PASS, SKIP) if s in seen), NA)


def tally(results: list[Result]) -> str:
    parts = [(sum(r.status == status for r in results), label) for status, label in _SHORT]
    return f"{len(results)} contrôle(s) : " + ", ".join(f"{n} {label}" for n, label in parts if n)


def _headline(report: Report) -> str:
    states = [state(results) for _, results in groups(report)]
    return (f"{len(states)} exigences touchées par cet audit : {states.count(FAIL)} avec au moins un échec, "
            f"{states.count(WARN)} à surveiller, {states.count(PASS)} sans écart relevé, "
            f"{states.count(SKIP) + states.count(NA)} sans résultat")


def _coverage_line() -> str:
    n = fw.coverage_counts()
    return (f"Sur les {len(fw.REQUIREMENTS)} exigences de {fw.NAME}, HardAudit en vérifie {n[fw.CHECKED]} sur la machine, "
            f"en couvre {n[fw.PARTIAL]} en partie et n'en vérifie pas {n[fw.NOT_CHECKED]}.")


# ------------------------------------------------------------------ JSON

def to_json(report: Report) -> str:
    data = report.to_dict()
    data["framework"] = {
        "name": fw.NAME, "source": fw.SOURCE, "notice": fw.NOTICE,
        "requirements": [{**req.to_dict(), "state": state(results), "checks": [r.id for r in results]}
                         for req, results in groups(report)],
        "coverage": fw.coverage_counts(),
    }
    return json.dumps(data, ensure_ascii=False, indent=2)


# ------------------------------------------------------------------ Terminal

def to_text(report: Report) -> str:
    lines = [f"Audit par exigence {fw.NAME} : {report.hostname} ({report.system})",
             f"Profil : {_profile_label(report)}",
             f"Score : {report.score}/100 (niveau {grade(report.score)})", _headline(report)]
    for req, results in groups(report):
        lines += ["", f"== {req.id} : {req.title}{f' ({req.label})' if req.label else ''} ==",
                  f"{MARK[state(results)]} {tally(results)}   {fw.nis2_label(r.id for r in results)}"]
        for r in results:
            lines.append(f"    {MARK[r.status]} {r.id}  {r.title}")
            if r.status in (FAIL, WARN):
                lines.append(f"             constat : {r.evidence}")
                lines.append(f"             accepté : {r.accepted}" if r.accepted else f"             mesure  : {r.spec.fix}")
    return "\n".join(lines + ["", _coverage_line(), "Détail : --couverture", fw.NOTICE])


def coverage_text() -> str:
    lines = [f"Couverture de {fw.NAME} par HardAudit", _coverage_line(), fw.NOTICE]
    for status in fw.COVERAGE:
        lines += ["", f"== {fw.COVERAGE[status]} =="]
        for req in fw.REQUIREMENTS:
            if req.coverage == status:
                checks = fw.checks_for(req.id)
                lines.append(f"{req.id:<12} {req.title}" + (f" ({req.label})" if req.label else "")
                             + (f" [{', '.join(checks)}]" if checks else ""))
                if req.note:
                    lines.append(f"{'':<12} {req.note}")
    lines += ["", "== Article 21, paragraphe 2, de la directive NIS2 =="]
    for point in fw.NIS2:
        lines += [f"{point.letter}) {point.title} : {fw.COVERAGE[point.coverage].lower()}", f"   {point.note}"]
    return "\n".join(lines)


# ------------------------------------------------------------------ Markdown

def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def to_markdown(report: Report) -> str:
    out = [f"# Audit par exigence {fw.NAME} : {report.hostname}", "",
           f"- Système audité : {report.system}", f"- Date : {report.date}", f"- Profil : {_profile_label(report)}",
           f"- Score : **{report.score}/100 (niveau {grade(report.score)})**", f"- {_headline(report)}", "",
           f"> {fw.NOTICE}", ""]
    for req, results in groups(report):
        out += [f"## {req.id} : {req.title}", "",
                (f"{_cap(req.label)}. " if req.label else "") + f"{fw.nis2_label(r.id for r in results)}. **{tally(results)}.**", "",
                "| Contrôle | Résultat | Constat | Mesure |", "| --- | --- | --- | --- |"]
        out += [f"| {r.id} : {_cell(r.title)} | {STATUS_LABEL[r.status]}{' (accepté)' if r.accepted else ''} "
                f"| {_cell(r.evidence)} | {_cell(r.accepted or r.spec.fix) if r.status in (FAIL, WARN) else ''} |"
                for r in results] + [""]
    return "\n".join(out) + "\n" + coverage_markdown(level=2)


def coverage_markdown(level: int = 1) -> str:
    h = "#" * level
    out = [f"{h} Couverture de {fw.NAME} par HardAudit", "", _coverage_line(), "", f"> {fw.NOTICE}", "",
           f"Source : {fw.SOURCE}", ""]
    for status in fw.COVERAGE:
        out += [f"{h}# {fw.COVERAGE[status]}", "", "| Exigence | Mesure clé | Sujet | Contrôles | Ce qu'il faut savoir |",
                "| --- | --- | --- | --- | --- |"]
        out += [f"| {q.id} | {q.key} | {_cell(q.title)} | {', '.join(fw.checks_for(q.id))} | {_cell(q.note)} |"
                for q in fw.REQUIREMENTS if q.coverage == status] + [""]
    out += [f"{h}# Article 21, paragraphe 2, de la directive NIS2", "", "| Point | Mesure | Couverture | Ce qu'il faut savoir |",
            "| --- | --- | --- | --- |"]
    out += [f"| {p.letter}) | {_cell(p.title)} | {fw.COVERAGE[p.coverage]} | {_cell(p.note)} |" for p in fw.NIS2]
    return "\n".join(out) + "\n"


# ------------------------------------------------------------------ HTML

def _page(title: str, body: str) -> str:
    return (f"<!DOCTYPE html><html lang=\"fr\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" "
            f"content=\"width=device-width, initial-scale=1\"><title>{html.escape(title)}</title><style>{_CSS}"
            f"td.ref:first-child{{white-space:nowrap}}</style>"
            f"</head><body><main>{body}</main></body></html>")


def _pill(tone: str, label: str) -> str:
    return f"<span class=\"pill\" style=\"--c:var(--{tone});--b:var(--{tone}-bg)\">{html.escape(label)}</span>"


def _coverage_body() -> str:
    e = html.escape
    n = fw.coverage_counts()
    parts = ["<section class=\"top\"><div class=\"tiles\" style=\"grid-template-columns:repeat(3,minmax(0,1fr))\">"]
    parts += [f"<div class=\"tile t-{_COVER_TONE[s]}\"><b>{n[s]}</b>{e(label.lower())}</div>" for s, label in fw.COVERAGE.items()]
    parts.append(f"</div></section><p class=\"meta\">{e(fw.NOTICE)}</p>")
    for status, label in fw.COVERAGE.items():
        rows = "".join(
            f"<tr><td class=\"ref\">{q.id}</td><td>{e(q.key)}</td><td>{e(q.title)}"
            + (f"<br><span class=\"meta\">{e(q.note)}</span>" if q.note else "")
            + f"</td><td class=\"ref\">{e(', '.join(fw.checks_for(q.id))) or '-'}</td></tr>"
            for q in fw.REQUIREMENTS if q.coverage == status)
        parts.append(f"<section><h2>{e(label)}</h2></section><div class=\"scroll\"><table><tr><th>Exigence</th><th>Mesure clé</th>"
                     f"<th>Sujet</th><th>Contrôles</th></tr>{rows}</table></div>")
    rows = "".join(f"<tr><td class=\"ref\">{p.letter})</td><td>{e(p.title)}<br><span class=\"meta\">{e(p.note)}</span></td>"
                   f"<td>{_pill(_COVER_TONE[p.coverage], fw.COVERAGE[p.coverage])}</td></tr>" for p in fw.NIS2)
    parts.append("<section><h2>Article 21, paragraphe 2, de la directive NIS2</h2></section><div class=\"scroll\"><table>"
                 f"<tr><th>Point</th><th>Mesure</th><th>Couverture</th></tr>{rows}</table></div>"
                 f"<footer>Source : {e(fw.SOURCE)}</footer>")
    return "".join(parts)


def coverage_html() -> str:
    title = f"Couverture de {fw.NAME} par HardAudit"
    return _page(title, f"<header><h1>{html.escape(title)}</h1><p class=\"meta\">{html.escape(_coverage_line())}</p></header>"
                 + _coverage_body())


def to_html(report: Report) -> str:
    e = html.escape
    title = f"Audit par exigence {fw.NAME} : {report.hostname}"
    parts = [f"<header><h1>{e(title)}</h1><p class=\"meta\">{e(report.system)} · {e(report.date)} · profil "
             f"{e(_profile_label(report))} · score {report.score}/100 · contrôles en lecture seule</p></header>"
             f"<p>{e(_headline(report))}.</p>"]
    for req, results in groups(report):
        worst = state(results)
        rows = ""
        for r in results:
            detail = e(r.evidence)
            if r.accepted:
                detail += f"<br><b>Accepté :</b> {e(r.accepted)}"
            elif r.status in (FAIL, WARN):
                detail += f"<br><b>Mesure :</b> {e(r.spec.fix)}"
            rows += (f"<tr><td class=\"ref\">{e(r.id)}</td><td>{e(r.title)}</td>"
                     f"<td>{_pill(_TONE[r.status], STATUS_LABEL[r.status])}</td><td>{detail}</td></tr>")
        parts.append(
            f"<article class=\"item\" style=\"--c:var(--{_TONE[worst]})\"><div class=\"row\"><span class=\"ref\">{req.id}</span>"
            f"{_pill('skip', _cap(req.label)) if req.label else ''}{_pill('skip', fw.nis2_label(r.id for r in results))}</div><h3>{e(req.title)}</h3>"
            f"<p class=\"meta\">{e(tally(results))}</p><div class=\"scroll\"><table><tr><th>Réf.</th><th>Contrôle</th>"
            f"<th>Résultat</th><th>Constat</th></tr>{rows}</table></div></article>")
    parts.append("<section><h2>Ce que HardAudit vérifie, et ce qu'il ne vérifie pas</h2><p class=\"meta\">"
                 f"{e(_coverage_line())}</p></section>")
    return _page(title, "".join(parts) + _coverage_body())
