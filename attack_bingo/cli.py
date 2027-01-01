"""Command-line interface: ``attack-bingo scan | card | gaps | diff``."""

from __future__ import annotations

import argparse
import json
import sys

from attack_bingo import __version__
from attack_bingo.attack import load_matrix
from attack_bingo.coverage import CoverageReport, analyse
from attack_bingo.diff import compare, render_json, render_markdown, render_text
from attack_bingo.html_report import write_html
from attack_bingo.navigator import write_layer
from attack_bingo.profile import load_profile
from attack_bingo.rules import load_rules
from attack_bingo.terminal import render_card, render_gaps, render_summary, sanitise, want_colour, write


def _percentage(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {text!r}") from None
    if not 0.0 <= value <= 100.0:
        raise argparse.ArgumentTypeError("must be between 0 and 100")
    return value


def _non_negative_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not an integer: {text!r}") from None
    if value < 0:
        raise argparse.ArgumentTypeError("must be 0 or more")
    return value


def _common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "rules", help="folder (or single file) of Sigma / Sentinel YAML rules and/or savedsearches.conf"
    )
    parser.add_argument(
        "--profile",
        "--threat-profile",
        dest="profile",
        metavar="FILE",
        help="threat profile (.json or .txt list of technique IDs)",
    )
    _analysis_options(parser)


def _analysis_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--data", metavar="FILE", help="alternative ATT&CK dataset (same format as the bundled one)")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="only count a technique when a rule maps to it directly (no credit via sub-techniques)",
    )
    colour = parser.add_mutually_exclusive_group()
    colour.add_argument("--color", dest="colour", action="store_const", const=True, help="force ANSI colour")
    colour.add_argument("--no-color", dest="colour", action="store_const", const=False, help="disable colour")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="attack-bingo",
        description=(
            "Map Sigma, Microsoft Sentinel and Splunk detections to MITRE ATT&CK and see how full your bingo card is."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="{scan,card,gaps,diff}")
    sub.required = True

    scan = sub.add_parser("scan", help="full coverage summary, plus optional HTML / Navigator exports")
    _common(scan)
    scan.add_argument("--html", metavar="FILE", help="write a self-contained HTML heatmap report")
    scan.add_argument("--navigator", metavar="FILE", help="write an ATT&CK Navigator layer (v4.5)")
    scan.add_argument("--title", default="ATT&CK Bingo", help="title for the HTML report / layer")
    scan.add_argument(
        "--fail-under", type=_percentage, metavar="PCT", help="exit 1 if technique coverage is below PCT (handy in CI)"
    )
    scan.add_argument(
        "--fail-under-profile",
        type=_percentage,
        metavar="PCT",
        help="exit 1 if threat-profile coverage is below PCT (requires --profile)",
    )

    card = sub.add_parser("card", help="print the bingo card")
    _common(card)

    gaps = sub.add_parser("gaps", help="list high-priority uncovered techniques")
    _common(gaps)
    gaps.add_argument("--limit", type=_non_negative_int, default=15, help="how many gaps to show (default 15, 0 = all)")
    gaps.add_argument("--all", action="store_true", help="include techniques that are not on the priority list")
    gaps.add_argument("--json", action="store_true", help="machine-readable output")

    diff = sub.add_parser("diff", help="compare the coverage of two rule sets")
    diff.add_argument("old", help="rules before the change (folder or file)")
    diff.add_argument("new", help="rules after the change (folder or file)")
    _analysis_options(diff)
    diff.add_argument("--format", choices=("text", "md", "json"), default="text", help="output format (default text)")
    diff.add_argument("--fail-on-loss", action="store_true", help="exit 1 if a covered technique is no longer covered")
    return parser


def _load(args: argparse.Namespace) -> CoverageReport:
    matrix = load_matrix(args.data)
    ruleset = load_rules(args.rules)
    profile = load_profile(args.profile) if args.profile else None
    return analyse(matrix, ruleset, profile, strict=args.strict)


def main(argv: list[str] | None = None) -> int:
    """Entry point for the ``attack-bingo`` console script."""
    args = build_parser().parse_args(argv)
    if args.command == "diff":
        return _diff(args)
    try:
        report = _load(args)
    except (OSError, ValueError) as exc:
        print(f"attack-bingo: error: {exc}", file=sys.stderr)
        return 2
    colour = want_colour(sys.stdout, args.colour)

    if args.command == "card":
        write(render_card(report, colour=colour))
        return 0

    if args.command == "gaps":
        limit = None if args.limit == 0 else args.limit
        if args.json:
            gaps = report.gaps(limit=limit, priority_only=not args.all)
            payload = [
                {
                    "id": g.technique.id,
                    "name": report.matrix.name(g.technique.id),
                    "tactics": list(g.technique.tactics),
                    "priority": None if g.rank is None else g.rank + 1,
                    "in_profile": g.in_profile,
                }
                for g in gaps
            ]
            write(json.dumps(payload, indent=2))
        else:
            write(render_gaps(report, limit=limit, colour=colour, everything=args.all))
        return 0

    return _scan(args, report, colour)


def _diff(args: argparse.Namespace) -> int:
    try:
        matrix = load_matrix(args.data)
        old, new = (analyse(matrix, load_rules(path), strict=args.strict) for path in (args.old, args.new))
    except (OSError, ValueError) as exc:
        print(f"attack-bingo: error: {exc}", file=sys.stderr)
        return 2
    # A rule that fails to parse looks exactly like a deleted one, so never stay quiet about it.
    for side, report in (("old", old), ("new", new)):
        for warning in report.ruleset.warnings:
            message = f"attack-bingo: warning ({side}): {warning.source}: {warning.message}"
            write(sanitise(message), sys.stderr)
    diff = compare(old, new)
    if args.format == "json":
        write(render_json(diff))
    elif args.format == "md":
        write(render_markdown(diff))
    else:
        write(render_text(diff, colour=want_colour(sys.stdout, args.colour)))
    if args.fail_on_loss and diff.lost:
        ids = ", ".join(c.technique_id for c in diff.lost)
        print(f"attack-bingo: {len(diff.lost)} technique(s) no longer covered: {ids}", file=sys.stderr)
        return 1
    return 0


def _scan(args: argparse.Namespace, report: CoverageReport, colour: bool) -> int:
    if args.fail_under_profile is not None and report.profile is None:
        print("attack-bingo: error: --fail-under-profile needs --profile", file=sys.stderr)
        return 2
    write(render_summary(report, colour=colour))
    try:
        if args.html:
            path = write_html(report, args.html, title=args.title)
            write(f"\nHTML report     -> {path}")
        if args.navigator:
            path = write_layer(report, args.navigator, name=args.title)
            write(f"Navigator layer -> {path}  (import at https://mitre-attack.github.io/attack-navigator/)")
    except OSError as exc:
        print(f"attack-bingo: error: could not write output: {exc}", file=sys.stderr)
        return 2

    failed = False
    if args.fail_under is not None and report.percent < args.fail_under:
        print(f"attack-bingo: coverage {report.percent:.1f}% is below --fail-under {args.fail_under}", file=sys.stderr)
        failed = True
    if args.fail_under_profile is not None and report.profile_percent < args.fail_under_profile:
        print(
            f"attack-bingo: threat-profile coverage {report.profile_percent:.1f}% "
            f"is below --fail-under-profile {args.fail_under_profile}",
            file=sys.stderr,
        )
        failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
