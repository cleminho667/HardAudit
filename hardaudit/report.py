"""Rendu des résultats : terminal, Markdown, JSON, HTML, et documentation du catalogue."""

from __future__ import annotations

import html
import json

from . import __version__, frameworks, profiles, remediation
from .core import (FAIL, HORIZONS, NA, PASS, SEVERITY, SEVERITY_ORDER, SKIP, WARN, Comparison, Report,
                   Spec, horizon_for)

MARK = {PASS: "[ OK ]", FAIL: "[FAIL]", WARN: "[WARN]", SKIP: "[ -- ]", NA: "[ NA ]"}
SEV_LABEL = {"critique": "Critique", "elevee": "Élevée", "moyenne": "Moyenne", "faible": "Faible"}
STATUS_LABEL = {PASS: "Conforme", FAIL: "Échec", WARN: "À surveiller", SKIP: "Non vérifiable", NA: "Hors profil"}
PLAN_NOTE = ("Tout échec est à traiter dans les six mois, quelle que soit sa gravité ; la gravité fixe "
             "la période des points à surveiller. Dans chaque période, les échecs viennent en premier.")

ACCEPTED_NOTE = ("Écarts connus et acceptés, avec un motif et une date de fin. Ils sortent du plan d'action "
                 "mais comptent toujours dans le score.")


def grade(score: int) -> str:
    """Appréciation en une lettre, pour lire le score d'un coup d'œil."""
    return "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "E"


def _summary(report: Report) -> str:
    c = report.counts
    text = f"{c[PASS]} conformes, {c[FAIL]} échecs, {c[WARN]} à surveiller, {c[SKIP]} non vérifiables"
    if report.accepted:
        text += f", dont {len(report.accepted)} risque(s) accepté(s)"
    return text + (f", {c[NA]} hors profil" if c.get(NA) else "")


def _profile_label(report: Report) -> str:
    p = profiles.PROFILES.get(report.profile)
    return p.label if p else report.profile


def _plan_entry(r) -> str:
    return f"{r.id} : {r.title} ({STATUS_LABEL[r.status].lower()}, gravité {SEV_LABEL[r.severity].lower()})"


# ------------------------------------------------------------------ JSON

def to_json(report: Report) -> str:
    return json.dumps(report.to_dict(), ensure_ascii=False, indent=2)


# ------------------------------------------------------------------ Terminal

def to_text(report: Report, verbose: bool = False) -> str:
    lines = [f"Audit de durcissement : {report.hostname} ({report.system})",
             f"Profil : {_profile_label(report)}",
             f"Score : {report.score}/100 (niveau {grade(report.score)})", ""]
    category = None
    for r in sorted(report.results, key=lambda r: r.category):
        if r.category != category:
            category = r.category
            lines.append(f"== {category} ==")
        lines.append(f"{MARK[r.status]} {r.id}  {r.title}")
        if r.evidence and (r.status != PASS or verbose or r.to_review):
            lines.append(f"         constat  : {r.evidence}")
        if r.note:
            lines.append(f"         note     : {r.note}")
        if r.accepted:
            lines.append(f"         accepté  : {r.accepted}")
        elif r.status in (FAIL, WARN):
            if verbose:
                lines.append(f"         pourquoi : {r.spec.why}")
            lines.append(f"         mesure   : {r.spec.fix}")
            if verbose:
                lines.append(f"         exigence : {frameworks.label(r.id)}")
    lines += ["", _summary(report)]
    if report.findings:
        lines += ["", "Plan d'action priorisé :"]
        for h in HORIZONS:
            items = [r for r in report.findings if r.horizon == h]
            if items:
                lines.append(f"  {h}")
                lines += [f"    - {_plan_entry(r)}" for r in items]
    if report.findings and not verbose:
        lines.append("Astuce : --verbose explique chaque écart, --explain <REF> détaille un contrôle, "
                     "--corrections corrections.ps1 (ou .sh) prépare un script de correction à relire.")
    return "\n".join(lines)


def comparison_text(cmp: Comparison, brief: bool = False) -> str:
    """`brief` (comparaison automatique au dernier audit) : seulement ce qui a changé."""
    sign = "+" if cmp.delta > 0 else ""
    when = f" ({cmp.old_when})" if cmp.old_when else ""
    lines = ["", f"Évolution depuis l'audit précédent{when} : {cmp.old_score} -> {cmp.new_score} ({sign}{cmp.delta})"]
    if cmp.old_profile != cmp.new_profile:
        lines.append(f"Profils différents ({cmp.old_profile} puis {cmp.new_profile}) : "
                     "les scores ne sont pas directement comparables.")
    for title, items in (("Corrigés", cmp.fixed), ("Régressions", cmp.regressed),
                         ("Toujours ouverts", cmp.still_open), ("Nouveaux contrôles", cmp.new_checks)):
        if items and brief and title == "Toujours ouverts":
            lines.append(f"Toujours ouverts : {len(items)} (détail dans le plan d'action ci-dessus)")
        elif items:
            lines.append(f"{title} ({len(items)}) :")
            lines += [f"  - {item}" for item in items]
    return "\n".join(lines)


def _horizons(spec: Spec) -> str:
    warn, fail = horizon_for(spec.severity, WARN), horizon_for(spec.severity, FAIL)
    return warn if warn == fail else f"{warn}, {fail} en cas d'échec"


def _profile_lines(spec: Spec) -> list[str]:
    out = []
    for p, adj in profiles.adjustments_for(spec.id):
        change = "hors profil" if adj.severity is None else f"gravité {SEV_LABEL[adj.severity].lower()}"
        out.append(f"{p.name} : {change} ({adj.reason})")
    return out


def explain(spec: Spec) -> str:
    lines = [
        f"{spec.id} : {spec.title}",
        f"Catégorie : {spec.category}   Gravité : {SEV_LABEL[spec.severity]}   Horizon : {_horizons(spec)}",
        "", "Pourquoi c'est important :", f"  {spec.why}",
        "", "Comment corriger :", f"  {spec.fix}",
        f"  Script de correction (--corrections) : {remediation.describe(spec.id)}",
        "", f"Référence : {spec.reference or 'aucune'}",
        f"{frameworks.NAME} et NIS2 : {frameworks.label(spec.id)}",
    ]
    adjusted = _profile_lines(spec)
    if adjusted:
        lines += ["", f"Selon le profil (--profil, {profiles.DEFAULT} par défaut) :"] + [f"  - {a}" for a in adjusted]
    return "\n".join(lines)


def catalog_text(specs: list[Spec], profile: profiles.Profile | None = None) -> str:
    lines = []
    for s in specs:
        seen = profiles.adjust_spec(s, profile) if profile else s
        sev = "Hors prof." if seen is None else SEV_LABEL[seen.severity]
        lines.append(f"{s.id:<13} {sev:<10} {s.title}")
    return "\n".join(lines)


# ------------------------------------------------------------------ Markdown

def to_markdown(report: Report, history: list | None = None) -> str:
    """Rapport suivant la structure d'un rapport d'audit :
    introduction, risques, mesures, plan priorisé, conclusion, annexes."""
    c = report.counts
    findings = report.findings
    out = [f"# Rapport d'audit de durcissement : {report.hostname}", "",
           "## 1. Introduction", "",
           f"- Système audité : {report.system}",
           f"- Date : {report.date}",
           f"- Profil : {_profile_label(report)} (gravités adaptées à ce type de machine, option --profil)",
           "- Méthode : contrôles automatiques en lecture seule (hardaudit), aucune modification du système.",
           f"- Résultat : **{report.score}/100 (niveau {grade(report.score)})**, soit {c[PASS]} contrôles conformes, "
           f"{c[FAIL]} échecs, {c[WARN]} points à surveiller, {c[SKIP]} contrôles non vérifiables"
           + (f", {c[NA]} hors profil." if c.get(NA) else "."), "",
           ]
    if history and len(history) >= 2:
        out += ["Évolution du score sur les derniers audits (même machine, même profil) :", "",
                "| Date | Score | Échecs | À surveiller |", "| --- | --- | --- | --- |"]
        out += [f"| {p.label} | {p.score}/100 | {p.failures} | {p.warnings} |" for p in history[-15:]] + [""]
    out += ["## 2. Risques identifiés", ""]
    if findings:
        for r in findings:
            out += [f"### {r.id} : {r.title}", "",
                    f"- Gravité : {SEV_LABEL[r.severity]} ({STATUS_LABEL[r.status].lower()})",
                    f"- Constat : {r.evidence}",
                    f"- Risque : {r.spec.why}"] + ([f"- Note : {r.note}"] if r.note else []) + [""]
    else:
        out += ["Aucun écart relevé sur les contrôles exécutés.", ""]
    if report.accepted:
        out += ["### Risques acceptés", "", ACCEPTED_NOTE, ""]
        out += [f"- {r.id} : {r.title} ({STATUS_LABEL[r.status].lower()}, gravité {SEV_LABEL[r.severity].lower()}). "
                f"Constat : {r.evidence}. Motif : {r.accepted}" for r in report.accepted] + [""]
    if report.to_review:
        out += ["### Points à examiner (sans risque connu)", ""]
        out += [f"- {r.id} : {r.evidence}" for r in report.to_review] + [""]
    out += ["## 3. Mesures recommandées", ""]
    if findings:
        out += [f"| Réf. | Mesure | Référence | {frameworks.NAME} et NIS2 |", "| --- | --- | --- | --- |"]
        out += [f"| {r.id} | {r.spec.fix} | {r.spec.reference} | {frameworks.label(r.id)} |" for r in findings]
        out += ["", frameworks.NOTICE]
    else:
        out.append("Aucune mesure nécessaire.")
    out += ["", "## 4. Plan d'action priorisé", "", PLAN_NOTE, ""]
    for h in HORIZONS:
        out.append(f"### {h}")
        out += [f"- [ ] {_plan_entry(r)}" for r in findings if r.horizon == h] or ["- Rien à planifier."]
        out.append("")
    fails = [r for r in findings if r.status == FAIL]
    serious = any(r.severity in ("critique", "elevee") for r in findings)
    if fails:
        verdict = (f"{len(fails)} échec(s) à corriger en priorité, en commençant par la période 0-6 mois du plan. ")
    elif serious:
        verdict = "Les points à surveiller de gravité critique ou élevée sont à traiter en priorité. "
    else:
        verdict = "Aucun échec ni écart critique ou élevé n'a été relevé. "
    out += ["## 5. Conclusion", "",
            verdict
            + "L'option --corrections produit un script qui reprend ces mesures, à relire puis à lancer soi-même. "
            + "Un nouvel audit après correction (option --compare) permet de mesurer la progression.", "",
            "## 6. Annexes", "", "### Contrôles non vérifiables", ""]
    out += [f"- {r.id} : {r.evidence}" for r in report.by_status(SKIP)] or ["- Aucun."]
    if report.by_status(NA):
        out += ["", "### Contrôles hors profil", ""]
        out += [f"- {r.id} : {r.title}. {r.evidence}" for r in report.by_status(NA)]
    out += ["", "### Contrôles conformes", ""]
    out += [f"- {r.id} : {r.title}" + (f". Constat : {r.evidence}" if r.evidence else "")
            for r in report.by_status(PASS)] or ["- Aucun."]
    return "\n".join(out) + "\n"


def catalog_markdown(sections: dict[str, list[Spec]]) -> str:
    """Documentation de tous les contrôles, générée depuis le code."""
    out = ["# Guide des contrôles", "",
           "Ce guide est généré depuis le code (`python -m hardaudit --doc`) : il est donc toujours à jour.",
           "Pour chaque contrôle : ce qui est vérifié, pourquoi ça compte, et comment corriger.", "",
           "## Profils", "",
           "L'option `--profil` adapte les gravités au type de machine. Un contrôle hors profil "
           "n'est pas exécuté et n'entre pas dans le score.", ""]
    for p in profiles.PROFILES.values():
        default = " (par défaut)" if p.name == profiles.DEFAULT else ""
        out.append(f"- **{p.name}**{default} : {p.description} {len(p.adjustments)} contrôle(s) ajusté(s).")
    out.append("")
    for system, specs in sections.items():
        out += [f"## {system} ({len(specs)} contrôles)", ""]
        category = None
        for s in sorted(specs, key=lambda s: (s.category, s.id)):
            if s.category != category:
                category = s.category
                out += [f"### {category}", ""]
            out += [f"#### {s.id} : {s.title}", "",
                    f"- **Gravité** : {SEV_LABEL[s.severity]} (poids {SEVERITY[s.severity][0]}, horizon {_horizons(s)})",
                    f"- **Pourquoi** : {s.why}",
                    f"- **Correction** : {s.fix}",
                    f"- **Script de correction** : {remediation.describe(s.id)}",
                    f"- **Référence** : {s.reference}",
                    f"- **{frameworks.NAME} et NIS2** : {frameworks.label(s.id)}"]
            adjusted = _profile_lines(s)
            if adjusted:
                out.append("- **Selon le profil** : " + " ; ".join(adjusted))
            out.append("")
    return "\n".join(out)


# ------------------------------------------------------------------ HTML

_CSS = """
:root{--bg:#f4f5f8;--card:#fff;--ink:#181b2a;--muted:#5d6279;--line:#dcdfea;--accent:#2f4bd8;
--ok:#1b8a4c;--ok-bg:#e4f4ea;--fail:#c22b3a;--fail-bg:#fbe7e9;--warn:#a86400;--warn-bg:#fdf1dc;--skip:#6b7089;--skip-bg:#eceef4}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#10121c;--card:#191c2b;--ink:#eceef8;--muted:#9aa0bc;
--line:#2b2f45;--accent:#8f9bff;--ok:#4fd08a;--ok-bg:#12301f;--fail:#ff7381;--fail-bg:#3a161b;--warn:#ffb95a;--warn-bg:#3a2a10;--skip:#9aa0bc;--skip-bg:#222638}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:860px;margin:0 auto;padding:28px 16px 60px;display:flex;flex-direction:column;gap:22px}
h1{font-size:26px;line-height:1.2;margin:0}h2{font-size:19px;margin:10px 0 0}p{margin:0}
.meta{color:var(--muted);font-size:14px}
.top{display:flex;gap:20px;flex-wrap:wrap;align-items:center;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:20px}
.gauge{flex:none;width:132px;height:132px;border-radius:50%;display:grid;place-items:center;
background:conic-gradient(var(--g) calc(var(--p)*1%),var(--line) 0)}
.gauge>div{width:104px;height:104px;border-radius:50%;background:var(--card);display:grid;place-items:center;text-align:center}
.gauge b{font-size:34px;line-height:1;font-variant-numeric:tabular-nums}.gauge small{color:var(--muted);font-size:12px;display:block}
.tiles{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;flex:1 1 240px}
.tile{border-radius:10px;padding:10px 12px;font-size:14px}.tile b{display:block;font-size:22px;font-variant-numeric:tabular-nums}
.t-ok{background:var(--ok-bg);color:var(--ok)}.t-fail{background:var(--fail-bg);color:var(--fail)}
.t-warn{background:var(--warn-bg);color:var(--warn)}.t-skip{background:var(--skip-bg);color:var(--skip)}
.item{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--c);border-radius:10px;padding:14px 16px;display:flex;flex-direction:column;gap:8px}
.item h3{margin:0;font-size:16px}.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.pill{font-size:12px;font-weight:600;border-radius:99px;padding:2px 9px;background:var(--b);color:var(--c)}
.ref{font:12px ui-monospace,Consolas,monospace;color:var(--muted)}
dl{margin:0;display:grid;grid-template-columns:auto 1fr;gap:4px 12px;font-size:14.5px}dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}
.plan{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}
.col{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px}.col h3{margin:0 0 8px;font-size:15px}
ul{margin:0;padding-left:18px;font-size:14.5px}li+li{margin-top:4px}
table{width:100%;border-collapse:collapse;font-size:14px;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
td,th{text-align:left;padding:8px 12px;border-top:1px solid var(--line);vertical-align:top}th{border-top:0;color:var(--muted);font-weight:600}
.scroll{overflow-x:auto}footer{color:var(--muted);font-size:13px}
.hist{width:100%;height:auto;display:block}.hg{stroke:var(--line);stroke-width:1}
.ht{fill:var(--muted);font-size:12px}.hv{fill:var(--ink);font-size:13px;font-weight:600}
.hl{fill:none;stroke:var(--accent);stroke-width:2;stroke-linejoin:round;stroke-linecap:round}
.hd{fill:var(--accent);stroke:var(--card);stroke-width:2}g:hover>.hd{r:7}
details{font-size:14.5px}summary{cursor:pointer;color:var(--muted);margin-bottom:8px}
@media print{body{background:#fff}.item,.col,.top{break-inside:avoid}}
"""
_TONE = {PASS: "ok", FAIL: "fail", WARN: "warn", SKIP: "skip", NA: "skip"}


def _history_svg(history: list) -> str:
    """Courbe du score dans le temps (un audit = un point), en SVG autonome.
    Une seule série : pas de légende, le titre la nomme. Survol : date et score (title)."""
    e = html.escape
    w, h, left, right, top, bottom = 640, 190, 36, 16, 30, 34
    n = len(history)
    # Axe des scores resserré sur les valeurs (par dizaines) : de 88 à 99, la courbe reste lisible.
    low = max(0, (min(p.score for p in history) - 5) // 10 * 10)
    span = 100 - low or 100

    def y_of(v: float) -> float:
        return top + (h - top - bottom) * (1 - (v - low) / span)
    xs = [left + (w - left - right) * (i / (n - 1) if n > 1 else 0.5) for i in range(n)]
    ys = [y_of(p.score) for p in history]
    grid = "".join(
        f"<line x1=\"{left}\" x2=\"{w - right}\" y1=\"{y_of(v):.1f}\" y2=\"{y_of(v):.1f}\" class=\"hg\"/>"
        f"<text x=\"{left - 6}\" y=\"{y_of(v) + 4:.1f}\" class=\"ht\" text-anchor=\"end\">{v}</text>"
        for v in sorted({low, (low + 100) // 2, 100}))
    path = " ".join(f"{'M' if i == 0 else 'L'}{x:.1f},{y:.1f}" for i, (x, y) in enumerate(zip(xs, ys)))
    step = max(1, n // 6)
    labels = "".join(f"<text x=\"{x:.1f}\" y=\"{h - 12}\" class=\"ht\" text-anchor=\"middle\">"
                     f"{p.when:%d/%m}</text>" for i, (x, p) in enumerate(zip(xs, history))
                     if i % step == 0 or i == n - 1)
    dots = "".join(
        f"<g><circle cx=\"{x:.1f}\" cy=\"{y:.1f}\" r=\"14\" fill=\"transparent\"/>"
        f"<circle cx=\"{x:.1f}\" cy=\"{y:.1f}\" r=\"{6 if i == n - 1 else 4.5}\" class=\"hd\"/>"
        f"<title>{e(p.label)} : {p.score}/100, {p.failures} échec(s), {p.warnings} à surveiller</title></g>"
        for i, (x, y, p) in enumerate(zip(xs, ys, history)))
    last = f"<text x=\"{xs[-1]:.1f}\" y=\"{ys[-1] - 12:.1f}\" class=\"hv\" text-anchor=\"end\">{history[-1].score}</text>"
    return (f"<svg viewBox=\"0 0 {w} {h}\" role=\"img\" aria-label=\"Évolution du score sur {n} audits\" "
            f"class=\"hist\">{grid}<path d=\"{path}\" class=\"hl\"/>{dots}{last}{labels}</svg>")


def history_section(history: list) -> str:
    """Section HTML « Évolution du score » : courbe + tableau (lisible sans la couleur)."""
    if len(history) < 2:
        return ""
    e = html.escape
    first, last = history[0], history[-1]
    delta = last.score - first.score
    sign = "+" if delta > 0 else ""
    rows = "".join(f"<tr><td>{e(p.label)}</td><td>{p.score}/100</td><td>{p.failures}</td><td>{p.warnings}</td>"
                   f"<td class=\"ref\">{e(p.version)}</td></tr>" for p in reversed(history[-15:]))
    return (f"<section><h2>Évolution du score</h2><p class=\"meta\">{len(history)} audits de cette machine avec ce "
            f"profil, du {first.when:%d/%m/%Y} à aujourd'hui : {first.score} → {last.score} "
            f"(<b>{sign}{delta}</b>).</p></section>"
            f"<div class=\"col\">{_history_svg(history)}</div>"
            f"<details><summary>Tableau des audits</summary><div class=\"scroll\"><table><tr><th>Date</th><th>Score</th>"
            f"<th>Échecs</th><th>À surveiller</th><th>Version</th></tr>{rows}</table></div></details>")


def to_html(report: Report, cmp: Comparison | None = None, history: list | None = None) -> str:
    e = html.escape
    c = report.counts
    score = report.score
    gauge = "var(--ok)" if score >= 75 else "var(--warn)" if score >= 50 else "var(--fail)"
    parts = [f"<!DOCTYPE html><html lang=\"fr\"><head><meta charset=\"utf-8\">"
             f"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
             f"<title>Audit de durcissement : {e(report.hostname)}</title><style>{_CSS}</style></head><body><main>",
             f"<header><h1>Audit de durcissement : {e(report.hostname)}</h1>"
             f"<p class=\"meta\">{e(report.system)} · {e(report.date)} · profil {e(_profile_label(report))}"
             + (f" ({c[NA]} contrôles hors profil)" if c.get(NA) else "") + " · contrôles en lecture seule</p></header>",
             f"<section class=\"top\"><div class=\"gauge\" style=\"--p:{score};--g:{gauge}\"><div><span><b>{score}</b>"
             f"<small>sur 100 · niveau {grade(score)}</small></span></div></div><div class=\"tiles\">"]
    for status, label in ((PASS, "conformes"), (FAIL, "échecs"), (WARN, "à surveiller"), (SKIP, "non vérifiables")):
        parts.append(f"<div class=\"tile t-{_TONE[status]}\"><b>{c[status]}</b>{label}</div>")
    parts.append("</div></section>")

    if cmp is not None:
        sign = "+" if cmp.delta > 0 else ""
        when = f" ({e(cmp.old_when)})" if cmp.old_when else ""
        parts.append(f"<section><h2>Évolution depuis l'audit précédent{when}</h2><p>Score : {cmp.old_score} → {cmp.new_score} "
                     f"(<b>{sign}{cmp.delta}</b>). {len(cmp.fixed)} corrigé(s), {len(cmp.regressed)} régression(s), "
                     f"{len(cmp.still_open)} toujours ouvert(s)."
                     + (f" Attention : profil différent ({e(cmp.old_profile)} puis {e(cmp.new_profile)}), "
                        "les scores ne sont pas directement comparables." if cmp.old_profile != cmp.new_profile else "")
                     + "</p></section>")

    if history:
        parts.append(history_section(history))

    parts.append("<section><h2>Risques identifiés</h2></section>")
    if not report.findings:
        parts.append("<p>Aucun écart relevé sur les contrôles exécutés.</p>")
    for r in report.findings:
        tone = _TONE[r.status]
        parts.append(
            f"<article class=\"item\" style=\"--c:var(--{tone})\"><div class=\"row\"><span class=\"ref\">{e(r.id)}</span>"
            f"<span class=\"pill\" style=\"--c:var(--{tone});--b:var(--{tone}-bg)\">{STATUS_LABEL[r.status]}</span>"
            f"<span class=\"pill\" style=\"--c:var(--muted);--b:var(--skip-bg)\">Gravité {SEV_LABEL[r.severity].lower()}</span></div>"
            f"<h3>{e(r.title)}</h3><dl><dt>Constat</dt><dd>{e(r.evidence)}</dd><dt>Risque</dt><dd>{e(r.spec.why)}</dd>"
            f"<dt>Mesure</dt><dd>{e(r.spec.fix)}</dd><dt>Référence</dt><dd>{e(r.spec.reference)}</dd>"
            f"<dt>Exigences</dt><dd>{e(frameworks.label(r.id))}</dd>"
            + (f"<dt>Note</dt><dd>{e(r.note)}</dd>" if r.note else "") + "</dl></article>")

    if report.accepted:
        parts.append(f"<section><h2>Risques acceptés</h2><p class=\"meta\">{ACCEPTED_NOTE}</p></section>")
    for r in report.accepted:
        parts.append(
            f"<article class=\"item\" style=\"--c:var(--skip)\"><div class=\"row\"><span class=\"ref\">{e(r.id)}</span>"
            f"<span class=\"pill\" style=\"--c:var(--skip);--b:var(--skip-bg)\">Accepté</span>"
            f"<span class=\"pill\" style=\"--c:var(--muted);--b:var(--skip-bg)\">{STATUS_LABEL[r.status]}, gravité "
            f"{SEV_LABEL[r.severity].lower()}</span></div><h3>{e(r.title)}</h3><dl><dt>Constat</dt><dd>{e(r.evidence)}</dd>"
            f"<dt>Motif</dt><dd>{e(r.accepted)}</dd>"
            f"<dt>Exigences</dt><dd>{e(frameworks.label(r.id))}</dd></dl></article>")

    for r in report.to_review:
        parts.append(
            f"<article class=\"item\" style=\"--c:var(--accent)\"><div class=\"row\"><span class=\"ref\">{e(r.id)}</span>"
            f"<span class=\"pill\" style=\"--c:var(--accent);--b:var(--skip-bg)\">À examiner</span></div>"
            f"<h3>{e(r.title)}</h3><dl><dt>Constat</dt><dd>{e(r.evidence)}</dd>"
            f"<dt>Pourquoi</dt><dd>Conforme, mais inhabituel : vérifier que ce programme doit être joignable depuis le réseau.</dd>"
            f"</dl></article>")

    parts.append(f"<section><h2>Plan d'action priorisé</h2><p class=\"meta\">{PLAN_NOTE}</p></section><div class=\"plan\">")
    for h in HORIZONS:
        items = [r for r in report.findings if r.horizon == h]
        lis = "".join(f"<li><span class=\"pill\" style=\"--c:var(--{_TONE[r.status]});--b:var(--{_TONE[r.status]}-bg)\">"
                      f"{STATUS_LABEL[r.status]}</span> {e(r.id)} : {e(r.title)}</li>" for r in items) \
            or "<li>Rien à planifier.</li>"
        parts.append(f"<div class=\"col\"><h3>{h}</h3><ul>{lis}</ul></div>")
    parts.append("</div>")

    parts.append("<section><h2>Tous les contrôles</h2></section><div class=\"scroll\"><table>"
                 "<tr><th>Réf.</th><th>Contrôle</th><th>Gravité</th><th>Résultat</th><th>Constat</th><th>Exigences</th></tr>")
    order = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    for r in sorted(report.results, key=lambda r: (r.category, order[r.severity], r.id)):
        tone = _TONE[r.status]
        parts.append(f"<tr><td class=\"ref\">{e(r.id)}</td><td>{e(r.title)}</td><td>{SEV_LABEL[r.severity]}</td>"
                     f"<td><span class=\"pill\" style=\"--c:var(--{tone});--b:var(--{tone}-bg)\">{STATUS_LABEL[r.status]}</span></td>"
                     f"<td>{e(r.evidence)}</td><td class=\"ref\">{e(frameworks.label(r.id))}</td></tr>")
    parts.append("</table></div><footer>Généré par hardaudit. Le score pondère chaque contrôle par sa gravité ; "
                 f"les contrôles non vérifiables n'entrent pas dans le calcul. {e(frameworks.NOTICE)}</footer></main></body></html>")
    return "".join(parts)


# ------------------------------------------------------------------ SARIF

# Échelle de GitHub et des outils SARIF : 9+ critique, 7+ élevée, 4+ moyenne, sinon faible.
_SECURITY_SEVERITY = {"critique": "9.5", "elevee": "8.0", "moyenne": "5.5", "faible": "2.0"}


def to_sarif(report: Report) -> str:
    """Rapport au format SARIF 2.1.0, lu par les outils de suivi de vulnérabilités
    (DefectDojo, visionneuse SARIF de VS Code, etc.). Seuls les écarts deviennent des résultats."""
    findings = report.findings + report.accepted
    rules, index = [], {}
    for r in report.results:
        index[r.id] = len(rules)
        rules.append({
            "id": r.id,
            "name": r.id.replace("-", ""),
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.spec.why},
            "help": {"text": f"{r.spec.fix} (Référence : {r.spec.reference or 'aucune'})"},
            "defaultConfiguration": {"level": "error" if r.severity in ("critique", "elevee") else "warning"},
            "properties": {"category": r.category, "severity": r.severity,
                           "security-severity": _SECURITY_SEVERITY[r.severity], "tags": ["security", r.category],
                           "cyberfundamentals": list(frameworks.requirements_for(r.id)),
                           "nis2": [f"21.2.{letter}" for letter in frameworks.nis2_for(r.id)]},
            "relationships": [
                {"target": {"id": taxon, "toolComponent": {"name": name}}, "kinds": ["relevant"]}
                for name, taxa in ((frameworks.NAME, frameworks.requirements_for(r.id)),
                                   ("NIS2", [f"21.2.{letter}" for letter in frameworks.nis2_for(r.id)]))
                for taxon in taxa],
        })
    results = [{
        "ruleId": r.id,
        "ruleIndex": index[r.id],
        "level": "error" if r.status == FAIL else "warning",
        "message": {"text": f"{r.title} : {r.evidence}"},
        "locations": [{"logicalLocations": [{"name": report.hostname, "fullyQualifiedName": f"{report.hostname}/{r.id}",
                                             "kind": "resource"}]}],
        "properties": {"status": r.status, "horizon": r.horizon},
        **({"suppressions": [{"kind": "external", "status": "accepted", "justification": r.accepted}]} if r.accepted else {}),
    } for r in findings]
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "hardaudit", "version": __version__,
                                "informationUri": "https://github.com/cleminho667/HardAudit", "rules": rules}},
            "taxonomies": [
                {"name": frameworks.NAME, "organization": "Centre pour la Cybersécurité Belgique (CCB)",
                 "informationUri": frameworks.URL, "shortDescription": {"text": frameworks.NOTICE},
                 "taxa": [{"id": q.id, "shortDescription": {"text": q.title}} for q in frameworks.REQUIREMENTS]},
                {"name": "NIS2", "organization": "Union européenne", "informationUri": frameworks.NIS2_URL,
                 "taxa": [{"id": f"21.2.{p.letter}", "shortDescription": {"text": p.title}} for p in frameworks.NIS2]},
            ],
            "invocations": [{"executionSuccessful": True}],
            "results": results,
            "properties": {"hostname": report.hostname, "system": report.system, "date": report.date,
                           "profile": report.profile, "score": report.score, "counts": report.counts},
        }],
    }
    return json.dumps(sarif, ensure_ascii=False, indent=2)
