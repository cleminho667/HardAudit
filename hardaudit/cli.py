"""Interface en ligne de commande : python -m hardaudit"""

from __future__ import annotations

import argparse
import json
import platform
import socket
import sys
from datetime import datetime
from pathlib import Path

from . import __version__, exceptions, fleet, framework_report, history, linux, profiles, remediation, windows
from .core import FAIL, Spec, compare, run_checks
from .report import (catalog_markdown, catalog_text, comparison_text, explain,
                     to_html, to_json, to_markdown, to_sarif, to_text)

EXT_FORMAT = {".md": "md", ".json": "json", ".html": "html", ".htm": "html", ".txt": "text", ".sarif": "sarif",
              ".ps1": "ps1", ".sh": "sh"}
SCRIPT_SYSTEM = {"ps1": "Windows", "sh": "Linux"}


def _catalogs() -> dict[str, list[Spec]]:
    return {"Linux": linux.catalog(), "Windows": windows.catalog()}


def _write(path: Path, text: str, script: bool = False) -> None:
    # PowerShell 5 lit un .ps1 sans BOM comme du texte ANSI : les accents seraient abîmés.
    encoding = "utf-8-sig" if script and path.suffix.lower() == ".ps1" else "utf-8"
    path.write_text(text, encoding=encoding)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="hardaudit",
        description="Audit de durcissement en lecture seule (Linux et Windows).",
        epilog="Exemples : hardaudit -o rapport.html | hardaudit --profil perso | hardaudit -o avant.json | "
               "hardaudit --compare avant.json | hardaudit -o audit.sarif | hardaudit --corrections corrections.ps1 | "
               "hardaudit --explain WIN-NET-02")
    p.add_argument("--profil", "--profile", dest="profile", choices=tuple(profiles.PROFILES), default=profiles.DEFAULT,
                   help="type de machine : entreprise (défaut, référentiel complet), perso (PC personnel), "
                        "serveur. Adapte la gravité des contrôles")
    p.add_argument("--format", choices=("text", "md", "json", "html", "sarif", "ps1", "sh"),
                   help="format de sortie (déduit de l'extension de -o, sinon text) ; ps1 et sh donnent "
                        "le script de correction")
    p.add_argument("-o", "--output", type=Path, help="écrire le rapport dans ce fichier")
    p.add_argument("--corrections", type=Path, metavar="FICHIER",
                   help="écrire aussi un script de correction à relire puis lancer soi-même "
                        "(corrections.ps1 sous Windows, corrections.sh sous Linux). HardAudit ne l'exécute jamais")
    p.add_argument("-v", "--verbose", action="store_true", help="expliquer chaque écart dans le terminal")
    p.add_argument("--compare", type=Path, metavar="AUDIT.json",
                   help="comparer avec un audit précédent enregistré en JSON")
    p.add_argument("--historique", action="store_true",
                   help="afficher l'évolution du score des audits précédents (même machine, même profil) "
                        "sans lancer d'audit")
    p.add_argument("--sans-historique", action="store_true",
                   help="ne pas enregistrer cet audit dans l'historique ni le comparer au précédent")
    p.add_argument("--historique-dossier", type=Path, metavar="DOSSIER",
                   help=f"dossier de l'historique (défaut : {history.default_dir()}, ou variable {history.ENV})")
    p.add_argument("--logiciels", action="store_true",
                   help="chercher aussi les logiciels pas à jour et les comparer au catalogue CISA des failles "
                        "exploitées (utilise le réseau ; la liste des logiciels n'est pas envoyée à la CISA)")
    p.add_argument("--parc", type=Path, metavar="DOSSIER",
                   help="réunir les rapports JSON de plusieurs machines sur une page (avec -o parc.html, "
                        "sinon dans le terminal), sans lancer d'audit")
    p.add_argument("--referentiel", choices=("cyberfundamentals",),
                   help="ranger le rapport par exigence du référentiel belge CyberFundamentals (CCB) au lieu de par "
                        "contrôle, avec la couverture (formats text, md, html, json)")
    p.add_argument("--couverture", action="store_true",
                   help="afficher les exigences CyberFundamentals et NIS2 que HardAudit vérifie, vérifie en partie ou "
                        "ne vérifie pas (avec -o couverture.html ou .md), sans lancer d'audit")
    p.add_argument("--exceptions", type=Path, metavar="FICHIER",
                   help=f"risques acceptés, avec motif et date de fin (défaut : {exceptions.default_path()} s'il existe)")
    p.add_argument("--modele-exceptions", type=Path, metavar="FICHIER",
                   help="écrire un fichier d'exceptions prérempli avec les écarts de cet audit, à compléter")
    p.add_argument("--min-score", type=int, metavar="N",
                   help="code de sortie 1 si le score est sous N (au lieu de : au moindre échec)")
    p.add_argument("--root", default="/", help="Linux : racine à auditer (disque monté, tests)")
    p.add_argument("--list", action="store_true", help="lister les contrôles de ce système sans rien exécuter")
    p.add_argument("--explain", metavar="REF", help="expliquer un contrôle (ex. SSH-01, WIN-AV-01)")
    p.add_argument("--doc", action="store_true", help="générer le guide Markdown de tous les contrôles")
    p.add_argument("--version", action="version", version=f"hardaudit {__version__}")
    return p


def _fleet(args: argparse.Namespace) -> int:
    fmt = args.format or (EXT_FORMAT.get(args.output.suffix.lower()) if args.output else "text")
    if fmt not in ("html", "text"):
        print("La vue de parc s'écrit en .html ou en .txt.", file=sys.stderr)
        return 2
    if not args.parc.is_dir():
        print(f"Dossier introuvable : {args.parc}", file=sys.stderr)
        return 2
    machines, ignored = fleet.load(args.parc)
    if ignored:
        print(f"{len(ignored)} fichier(s) ignoré(s), pas des rapports hardaudit : {', '.join(ignored[:5])}", file=sys.stderr)
    if not machines:
        print(f"Aucun rapport JSON de hardaudit dans {args.parc}.", file=sys.stderr)
        return 2
    now = datetime.now()
    text = fleet.to_html(machines, now) if fmt == "html" else fleet.to_text(machines, now)
    if args.output:
        _write(args.output, text)
        print(f"Vue de parc écrite dans {args.output} ({len(machines)} machine(s))")
    else:
        print(text)
    return 0


def _coverage(args: argparse.Namespace) -> int:
    fmt = args.format or (EXT_FORMAT.get(args.output.suffix.lower(), "text") if args.output else "text")
    render = {"text": framework_report.coverage_text, "md": framework_report.coverage_markdown,
              "html": framework_report.coverage_html}.get(fmt)
    if not render:
        print("La page de couverture s'écrit en .html, .md ou .txt.", file=sys.stderr)
        return 2
    if args.output:
        _write(args.output, render())
        print(f"Page de couverture écrite dans {args.output}")
    else:
        print(render())
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    # Sous Windows, la console n'est pas toujours en UTF-8 : éviter un plantage sur un accent.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")

    catalogs = _catalogs()
    system = platform.system()

    if args.doc:
        text = catalog_markdown(catalogs)
        if args.output:
            args.output.write_text(text, encoding="utf-8")
            print(f"Guide écrit dans {args.output}")
        else:
            print(text)
        return 0

    if args.explain:
        wanted = args.explain.upper()
        for specs in catalogs.values():
            for spec in specs:
                if spec.id == wanted:
                    print(explain(spec))
                    return 0
        print(f"Contrôle inconnu : {args.explain}. Utilise --list pour voir les références.", file=sys.stderr)
        return 2

    if args.parc:
        return _fleet(args)

    if args.couverture:
        return _coverage(args)

    if system not in catalogs:
        print(f"Système non pris en charge : {system}", file=sys.stderr)
        return 2

    profile = profiles.get(args.profile)
    if args.list:
        print(catalog_text(catalogs[system], profile))
        return 0

    hist_dir = args.historique_dossier or history.default_dir()
    hostname = socket.gethostname()
    if args.historique:
        past = history.points(history.load(hist_dir, hostname, profile.name))
        if not past:
            print(f"Aucun audit enregistré pour {hostname} en profil {profile.name} dans {hist_dir}.")
            return 0
        print(history.evolution_text(past, profile.label, current=False).lstrip("\n"))
        return 0

    old = None
    if args.compare:
        try:
            old = json.loads(args.compare.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"Impossible de lire l'audit précédent {args.compare} : {exc}", file=sys.stderr)
            return 2

    fmt = args.format or (EXT_FORMAT.get(args.output.suffix.lower(), "text") if args.output else "text")
    script_kind = "ps1" if system == "Windows" else "sh"
    for kind in {fmt, args.corrections.suffix.lower().lstrip(".") if args.corrections else None} & set(SCRIPT_SYSTEM):
        if SCRIPT_SYSTEM[kind] != system:
            print(f"Un script .{kind} sert à corriger {SCRIPT_SYSTEM[kind]} ; ici, demander un script .{script_kind}.",
                  file=sys.stderr)
            return 2

    if args.referentiel and fmt not in ("text", "md", "html", "json"):
        print("--referentiel s'écrit en .txt, .md, .html ou .json. En SARIF, les exigences sont déjà jointes à "
              "chaque contrôle sans cette option.", file=sys.stderr)
        return 2

    if args.modele_exceptions and args.modele_exceptions.exists():
        print(f"{args.modele_exceptions} existe déjà : choisir un autre nom pour ne pas écraser tes exceptions.",
              file=sys.stderr)
        return 2
    now = datetime.now()
    waivers = []
    # Les exceptions de cette machine ne valent pas pour un autre disque (--root), sauf fichier donné exprès.
    waiver_file = args.exceptions or (exceptions.default_path() if Path(args.root) == Path("/") else None)
    if waiver_file and (args.exceptions or waiver_file.exists()):
        try:
            waivers, problems = exceptions.load(waiver_file, {s.id for specs in catalogs.values() for s in specs})
        except (OSError, ValueError) as exc:
            print(f"Impossible de lire les exceptions {waiver_file} : {exc}", file=sys.stderr)
            return 2
        for problem in problems:
            print(f"Exception ignorée, {problem}", file=sys.stderr)
    options = {"with_software": args.logiciels, "accepted_ports": exceptions.accepted_ports(waivers, now.date())}

    if system == "Windows":
        checks, workers = windows.checks(**options), 6   # PowerShell est lent à démarrer : on parallélise
    else:
        checks, workers = linux.checks(args.root, **options), 1

    report = run_checks(profiles.apply(checks, profile), system=f"{system} {platform.release()}",
                        hostname=hostname, date=now.date().isoformat(), workers=workers,
                        profile=profile.name)
    report.time = now.isoformat(timespec="seconds")
    exceptions.apply(report, waivers, now.date())

    # Historique : seulement pour un audit de cette machine (--root vise un autre disque).
    use_history = not args.sans_historique and Path(args.root) == Path("/")
    past = history.load(hist_dir, hostname, profile.name) if use_history else []
    brief = old is None and bool(past)
    if brief:
        old = past[-1]   # sans --compare, on compare au dernier audit enregistré, en ne montrant que les changements
    cmp = compare(old, report) if old is not None else None
    evolution = history.points(past) + [history.current_point(report, now)] if past else []

    if args.referentiel:
        text = {"text": framework_report.to_text, "md": framework_report.to_markdown,
                "html": framework_report.to_html, "json": framework_report.to_json}[fmt](report)
    elif fmt == "text":
        text = (to_text(report, verbose=args.verbose) + (comparison_text(cmp, brief) if cmp else "")
                + history.evolution_text(evolution, profile.label))
    elif fmt == "html":
        text = to_html(report, cmp, evolution)
    elif fmt == "md":
        text = to_markdown(report, evolution)
    elif fmt == "sarif":
        text = to_sarif(report)
    elif fmt in SCRIPT_SYSTEM:
        text = remediation.for_report(report, script_kind)[0]
    else:
        text = to_json(report)

    if args.output:
        _write(args.output, text, script=fmt in SCRIPT_SYSTEM)
        print(f"{'Script de correction' if fmt in SCRIPT_SYSTEM else 'Rapport'} écrit dans {args.output} "
              f"(score {report.score}/100)")
        if cmp:
            print(comparison_text(cmp, brief).strip())
        if evolution:
            print(history.evolution_text(evolution, profile.label).strip())
    else:
        print(text)

    if use_history:
        try:
            saved = history.save(report, hist_dir, now)
            print(f"Audit enregistré dans l'historique : {saved}", file=sys.stderr)
        except OSError as exc:
            print(f"Historique non enregistré ({exc}) ; l'audit lui-même est complet.", file=sys.stderr)

    if args.corrections:
        _write(args.corrections, remediation.for_report(report, script_kind)[0], script=True)
        print(f"Script de correction écrit dans {args.corrections} : à relire, puis à lancer soi-même "
              f"(rien n'a été modifié).")

    if args.modele_exceptions:
        args.modele_exceptions.write_text(exceptions.template(report), encoding="utf-8")
        print(f"Modèle d'exceptions écrit dans {args.modele_exceptions} : garder ce qui est accepté, remplir motif "
              f"et expire, puis le ranger dans {exceptions.default_path()}.")

    if args.min_score is not None:
        return 1 if report.score < args.min_score else 0
    return 1 if any(r.status == FAIL for r in report.findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
