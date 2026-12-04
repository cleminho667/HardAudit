"""Interface en ligne de commande : python -m hardaudit"""

from __future__ import annotations

import argparse
import json
import platform
import socket
import sys
from datetime import date
from pathlib import Path

from . import __version__, linux, profiles, windows
from .core import FAIL, Spec, compare, run_checks
from .report import (catalog_markdown, catalog_text, comparison_text, explain,
                     to_html, to_json, to_markdown, to_sarif, to_text)

EXT_FORMAT = {".md": "md", ".json": "json", ".html": "html", ".htm": "html", ".txt": "text", ".sarif": "sarif"}


def _catalogs() -> dict[str, list[Spec]]:
    return {"Linux": linux.catalog(), "Windows": windows.catalog()}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="hardaudit",
        description="Audit de durcissement en lecture seule (Linux et Windows).",
        epilog="Exemples : hardaudit -o rapport.html | hardaudit --profil perso | hardaudit -o avant.json | "
               "hardaudit --compare avant.json | hardaudit -o audit.sarif | hardaudit --explain WIN-NET-02")
    p.add_argument("--profil", "--profile", dest="profile", choices=tuple(profiles.PROFILES), default=profiles.DEFAULT,
                   help="type de machine : entreprise (défaut, référentiel complet), perso (PC personnel), "
                        "serveur. Adapte la gravité des contrôles")
    p.add_argument("--format", choices=("text", "md", "json", "html", "sarif"),
                   help="format de sortie (déduit de l'extension de -o, sinon text)")
    p.add_argument("-o", "--output", type=Path, help="écrire le rapport dans ce fichier")
    p.add_argument("-v", "--verbose", action="store_true", help="expliquer chaque écart dans le terminal")
    p.add_argument("--compare", type=Path, metavar="AUDIT.json",
                   help="comparer avec un audit précédent enregistré en JSON")
    p.add_argument("--min-score", type=int, metavar="N",
                   help="code de sortie 1 si le score est sous N (au lieu de : au moindre échec)")
    p.add_argument("--root", default="/", help="Linux : racine à auditer (disque monté, tests)")
    p.add_argument("--list", action="store_true", help="lister les contrôles de ce système sans rien exécuter")
    p.add_argument("--explain", metavar="REF", help="expliquer un contrôle (ex. SSH-01, WIN-AV-01)")
    p.add_argument("--doc", action="store_true", help="générer le guide Markdown de tous les contrôles")
    p.add_argument("--version", action="version", version=f"hardaudit {__version__}")
    return p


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

    if system not in catalogs:
        print(f"Système non pris en charge : {system}", file=sys.stderr)
        return 2

    profile = profiles.get(args.profile)
    if args.list:
        print(catalog_text(catalogs[system], profile))
        return 0

    old = None
    if args.compare:
        try:
            old = json.loads(args.compare.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"Impossible de lire l'audit précédent {args.compare} : {exc}", file=sys.stderr)
            return 2

    if system == "Windows":
        checks, workers = windows.checks(), 6   # PowerShell est lent à démarrer : on parallélise
    else:
        checks, workers = linux.checks(args.root), 1

    report = run_checks(profiles.apply(checks, profile), system=f"{system} {platform.release()}",
                        hostname=socket.gethostname(), date=date.today().isoformat(), workers=workers,
                        profile=profile.name)
    cmp = compare(old, report) if old is not None else None

    fmt = args.format or (EXT_FORMAT.get(args.output.suffix.lower(), "text") if args.output else "text")
    if fmt == "text":
        text = to_text(report, verbose=args.verbose) + (comparison_text(cmp) if cmp else "")
    elif fmt == "html":
        text = to_html(report, cmp)
    elif fmt == "md":
        text = to_markdown(report)
    elif fmt == "sarif":
        text = to_sarif(report)
    else:
        text = to_json(report)

    if args.output:
        args.output.write_text(text, encoding="utf-8")
        print(f"Rapport écrit dans {args.output} (score {report.score}/100)")
        if cmp:
            print(comparison_text(cmp).strip())
    else:
        print(text)

    if args.min_score is not None:
        return 1 if report.score < args.min_score else 0
    return 1 if report.by_status(FAIL) else 0


if __name__ == "__main__":
    raise SystemExit(main())
