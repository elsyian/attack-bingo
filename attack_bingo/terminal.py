"""Plain-text renderers: the bingo card, the scan summary and the gap list.

Output is pure ASCII so it survives every Windows console, CI log and
``> report.txt`` redirect. Colour is optional ANSI on top.
"""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Sequence
from typing import ClassVar, TextIO

from attack_bingo.coverage import COVERED, NONE, PARTIAL, CoverageReport, Gap
from attack_bingo.rules import Rule

SHORT_TACTIC = {
    "reconnaissance": "RECON",
    "resource-development": "RESOURCE DEV",
    "initial-access": "INITIAL ACCESS",
    "execution": "EXECUTION",
    "persistence": "PERSISTENCE",
    "privilege-escalation": "PRIV ESC",
    "defense-evasion": "DEF EVASION",
    "credential-access": "CRED ACCESS",
    "discovery": "DISCOVERY",
    "lateral-movement": "LATERAL MOVE",
    "collection": "COLLECTION",
    "command-and-control": "C2",
    "exfiltration": "EXFIL",
    "impact": "IMPACT",
}

MARK = {COVERED: "X", PARTIAL: "~", NONE: " "}
CELL = 15  # width inside the borders, e.g. " [X] T1059.001 "
BANK_SIZE = 5
LABEL_WIDTH = 56  # technique label column in gap lists
FORMAT_NAMES = {"sigma": "Sigma", "sentinel": "Sentinel", "splunk": "Splunk"}

# C0/C1 control characters (ESC included). Rule titles come from untrusted files, so they
# must not be able to smuggle terminal escape sequences into the output.
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def sanitise(text: str) -> str:
    """Replace control characters in untrusted text with ``?``."""
    return _CONTROL_RE.sub("?", text)


class Style:
    """Tiny ANSI helper that turns itself off when colour is not wanted."""

    CODES: ClassVar[dict[str, str]] = {
        "green": "32",
        "yellow": "33",
        "red": "31",
        "dim": "2",
        "bold": "1",
        "magenta": "1;35",
        "cyan": "36",
    }

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def __call__(self, text: str, *names: str) -> str:
        if not self.enabled or not names:
            return text
        codes = ";".join(self.CODES[n] for n in names)
        return f"\033[{codes}m{text}\033[0m"


def want_colour(stream: TextIO, force: bool | None = None) -> bool:
    """Decide whether to emit ANSI colour.

    Precedence: ``--color`` / ``--no-color``, then ``NO_COLOR`` (https://no-color.org),
    then ``FORCE_COLOR`` (any value except ``0``), then whether ``stream`` is a TTY.
    """
    if force is not None:
        return force
    if os.environ.get("NO_COLOR"):
        return False
    force_env = os.environ.get("FORCE_COLOR")
    if force_env is not None and force_env.strip() not in ("", "0"):
        return True
    isatty = getattr(stream, "isatty", None)
    return bool(isatty and isatty())


def _status_style(status: str) -> tuple[str, ...]:
    return {COVERED: ("green", "bold"), PARTIAL: ("yellow",), NONE: ("dim",)}[status]


def _bar(percent: float, width: int = 20) -> str:
    filled = round(percent / 100.0 * width)
    return "#" * filled + "-" * (width - filled)


# ---------------------------------------------------------------------------
# Bingo card
# ---------------------------------------------------------------------------
def render_card(report: CoverageReport, colour: bool = False) -> str:
    """Render the tactic columns as a bingo card, five columns per bank."""
    style = Style(colour)
    tactics = report.tactics()
    lines: list[str] = []
    title = "A T T & C K   B I N G O"
    width = BANK_SIZE * (CELL + 1) + 1
    lines.append(style(title.center(width).rstrip(), "bold", "cyan"))
    lines.append("")

    for start in range(0, len(tactics), BANK_SIZE):
        bank = tactics[start : start + BANK_SIZE]
        sep = "+" + "+".join("-" * CELL for _ in bank) + "+"
        lines.append(sep)
        lines.append(
            "|" + "|".join(SHORT_TACTIC.get(t.shortname, t.shortname.upper())[:CELL].center(CELL) for t in bank) + "|"
        )
        lines.append(sep)
        rows = max(len(t.squares) for t in bank)
        for row in range(rows):
            cells = []
            for tactic in bank:
                if row < len(tactic.squares):
                    status = tactic.square_status[row]
                    raw = f" [{MARK[status]}] {tactic.squares[row].id}".ljust(CELL)
                    cells.append(style(raw, *_status_style(status)))
                else:
                    cells.append(" " * CELL)
            lines.append("|" + "|".join(cells) + "|")
        lines.append(sep)
        footer = []
        for tactic in bank:
            if tactic.bingo:
                footer.append(style("BINGO!".center(CELL), "magenta"))
            else:
                footer.append(f"{tactic.squares_hit}/{len(tactic.squares)}".center(CELL))
        lines.append("|" + "|".join(footer) + "|")
        lines.append(sep)
        lines.append("")

    bingos = [t.name for t in tactics if t.bingo]
    partial_note = "(not counted: --strict)" if report.strict else "via a sub-technique"
    lines.append(f"Legend: [X] detected  [~] parent covered {partial_note}  [ ] gap")
    lines.append(
        f"Coverage: {report.parents_covered}/{len(report.parent_techniques)} techniques "
        f"({report.percent:.1f}%), {report.subtechniques_covered} sub-techniques detected directly"
    )
    if bingos:
        lines.append(style(f"{len(bingos)} x BINGO! -> {', '.join(bingos)}", "magenta"))
    else:
        best = max(tactics, key=lambda t: (t.squares_hit, t.percent))
        lines.append(f"No BINGO yet - closest is {best.name} ({best.squares_hit}/{len(best.squares)}).")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Scan summary
# ---------------------------------------------------------------------------
def render_summary(report: CoverageReport, colour: bool = False, gap_limit: int = 5) -> str:
    """Full scan output: rule counts, per-tactic bars, profile and top gaps."""
    style = Style(colour)
    rs = report.ruleset
    format_counts = rs.count_by_format()
    order = [*FORMAT_NAMES, *sorted(set(format_counts) - set(FORMAT_NAMES))]
    by_format = ", ".join(f"{format_counts[fmt]} {FORMAT_NAMES.get(fmt, fmt)}" for fmt in order if fmt in format_counts)
    parents = len(report.parent_techniques)
    subs = len(report.matrix.techniques) - parents
    lines = [
        style("attack-bingo scan", "bold", "cyan"),
        f"Rules loaded : {len(rs.rules)} ({by_format or 'none'}) - "
        f"{len(rs.enabled)} enabled, {len(rs.disabled)} disabled/deprecated",
        f"Dataset      : ATT&CK Enterprise v{report.matrix.attack_version} subset "
        f"({parents} techniques, {subs} sub-techniques)",
        f"Coverage     : {report.parents_covered}/{parents} techniques ({report.percent:.1f}%)"
        + (" [strict: sub-techniques do not roll up]" if report.strict else ""),
        "",
        style("Per-tactic coverage", "bold"),
    ]
    for tactic in report.tactics():
        flag = style("  BINGO!", "magenta") if tactic.bingo else ""
        counts = f"{tactic.covered:>2}/{tactic.total:<2}"
        lines.append(f"  {tactic.name:<22} {_bar(tactic.percent)} {counts} {tactic.percent:5.1f}%{flag}")

    if report.profile:
        lines += ["", style(f"Threat profile: {sanitise(report.profile.name)}", "bold")]
        rows = report.profile_rows()
        hit = sum(1 for r in rows if report.counts(r["status"]))
        lines.append(f"  {hit}/{len(rows)} profile techniques covered ({report.profile_percent:.1f}%)")
        for row in rows:
            mark = MARK[row["status"]]
            text = f"  [{mark}] {row['label']}"
            lines.append(style(text, *_status_style(row["status"])))

    if report.unknown:
        lines += ["", style("Techniques not in the bundled dataset (still exported to Navigator)", "bold")]
        for tid, rules in sorted(report.unknown.items()):
            lines.append(f"  {tid}  <- {_names(rules)}")
    if report.tactic_only:
        lines += ["", style("Rules tagged with a tactic but no technique", "bold")]
        for tactic_name, rules in report.tactic_only.items():
            lines.append(f"  {sanitise(tactic_name)}: {_names(rules)}")
    if report.invalid_tactics:
        lines += ["", style("Tactic tags that are not ATT&CK tactics (typo?)", "bold", "yellow")]
        for tactic_name, rules in sorted(report.invalid_tactics.items()):
            lines.append(f"  {sanitise(tactic_name)}: {_names(rules)}")
    if report.untagged:
        lines += ["", style("Rules with no ATT&CK mapping", "bold")]
        for rule in report.untagged:
            lines.append(f"  {sanitise(rule.name)} ({sanitise(rule.display_source)})")
    if rs.warnings:
        lines += ["", style("Warnings", "bold", "yellow")]
        for warning in rs.warnings:
            lines.append(f"  {sanitise(warning.source)}: {sanitise(warning.message)}")

    gaps = report.gaps(limit=gap_limit)
    if gaps:
        lines += ["", style(f"Top {len(gaps)} gaps (run `attack-bingo gaps` for more)", "bold")]
        lines += ["  " + line for line in _gap_lines(report, gaps, style)]
    return "\n".join(lines)


def _names(rules: Sequence[Rule]) -> str:
    return ", ".join(sanitise(r.name) for r in rules)


# ---------------------------------------------------------------------------
# Gaps
# ---------------------------------------------------------------------------
def _gap_lines(report: CoverageReport, gaps: Sequence[Gap], style: Style) -> list[str]:
    out = []
    for gap in gaps:
        rank = f"#{gap.rank + 1}" if gap.rank is not None else "-"
        tactics = ", ".join(gap.technique.tactics)
        tag = style(" [profile]", "red") if gap.in_profile else ""
        label = report.matrix.label(gap.technique.id)
        if len(label) > LABEL_WIDTH:
            label = label[: LABEL_WIDTH - 3] + "..."
        out.append(f"{rank:>4}  {label:<{LABEL_WIDTH}} {tactics}{tag}")
    return out


def render_gaps(report: CoverageReport, limit: int | None = 15, colour: bool = False, everything: bool = False) -> str:
    """Ranked list of uncovered techniques."""
    style = Style(colour)
    gaps = report.gaps(limit=limit, priority_only=not everything)
    header = "High-priority detection gaps"
    if report.profile:
        header += f" (threat profile '{sanitise(report.profile.name)}' first)"
    lines = [style(header, "bold", "cyan"), f"{'rank':>4}  {'technique':<{LABEL_WIDTH}} tactics"]
    if not gaps:
        lines.append("  Nothing left on the priority list - nice work.")
    lines += _gap_lines(report, gaps, style)
    return "\n".join(lines)


def write(text: str, stream: TextIO | None = None) -> None:
    """Write text with a trailing newline (to ``sys.stdout`` as it is *now*).

    Rule titles can contain characters a legacy console code page (e.g. cp1252
    on Windows) cannot encode; those are replaced rather than crashing the run.
    """
    out = stream or sys.stdout
    try:
        out.write(text + "\n")
    except UnicodeEncodeError:
        encoding = getattr(out, "encoding", None) or "ascii"
        safe = (text + "\n").encode(encoding, errors="replace").decode(encoding, errors="replace")
        out.write(safe)
