"""Compare the coverage of two rule sets, e.g. a pull request against its base branch."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from attack_bingo.coverage import COVERED, NONE, PARTIAL, CoverageReport
from attack_bingo.rules import Rule
from attack_bingo.terminal import Style, sanitise

_RANK = {NONE: 0, PARTIAL: 1, COVERED: 2}
_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>|#~&])")


@dataclass(frozen=True)
class Change:
    """One technique whose status differs between the two rule sets."""

    technique_id: str
    label: str
    before: str
    after: str
    rules: tuple[str, ...]  # what covers it now, or what used to if it got worse


@dataclass(frozen=True)
class CoverageDiff:
    """Result of :func:`compare`."""

    old: CoverageReport
    new: CoverageReport
    improved: list[Change]
    reduced: list[Change]

    @property
    def lost(self) -> list[Change]:
        """Techniques that counted as covered before and no longer do.

        Narrower than ``reduced``: a parent that drops from a direct rule to
        sub-technique credit is weaker, but still counts unless strict mode is on.
        """
        return [c for c in self.reduced if self.old.counts(c.before) and not self.new.counts(c.after)]


def _rule_names(rules: list[Rule]) -> tuple[str, ...]:
    return tuple(sorted({r.name for r in rules}))


def compare(old: CoverageReport, new: CoverageReport) -> CoverageDiff:
    """Compare two reports built from the same ATT&CK dataset and mode."""
    improved: list[Change] = []
    reduced: list[Change] = []
    for tid in sorted(new.matrix.techniques):
        before, after = old.status(tid), new.status(tid)
        if before == after:
            continue
        better = _RANK[after] > _RANK[before]
        source = new if better else old
        change = Change(tid, new.matrix.label(tid), before, after, _rule_names(source.rules_for(tid)))
        (improved if better else reduced).append(change)
    return CoverageDiff(old, new, improved, reduced)


def _headline(diff: CoverageDiff) -> str:
    old, new = diff.old, diff.new
    return (
        f"{old.parents_covered} -> {new.parents_covered} of {len(new.parent_techniques)} techniques "
        f"({old.percent:.1f}% -> {new.percent:.1f}%, {new.percent - old.percent:+.1f} points)"
    )


def render_text(diff: CoverageDiff, colour: bool = False) -> str:
    """Terminal output."""
    style = Style(colour)
    lines = [style("Coverage change", "bold", "cyan"), f"  {_headline(diff)}"]
    for title, sign, tint, changes in (
        ("Reduced", "-", "red", diff.reduced),
        ("Improved", "+", "green", diff.improved),
    ):
        if changes:
            lines += ["", style(f"{title} ({len(changes)})", "bold", tint)]
        for c in changes:
            lines.append(f"  {sign} {sanitise(c.label)}: {c.before} -> {c.after}")
            lines.append(f"      {', '.join(sanitise(name) for name in c.rules)}")
    if not diff.improved and not diff.reduced:
        lines += ["", "No technique changed status."]
    return "\n".join(lines)


def _md(text: str) -> str:
    """Escape rule-supplied text for one Markdown table cell."""
    return _MD_SPECIAL.sub(r"\\\1", " ".join(sanitise(text).split()))


def render_markdown(diff: CoverageDiff) -> str:
    """Summary for a pull request comment or a GitHub job summary."""
    lines = ["## ATT&CK coverage change", "", _headline(diff)]
    for title, heading, changes in (
        ("Reduced", "Previously covered by", diff.reduced),
        ("Improved", "Covered by", diff.improved),
    ):
        if changes:
            lines += ["", f"### {title}", "", f"| Technique | Before | After | {heading} |", "|---|---|---|---|"]
        for c in changes:
            lines.append(f"| {_md(c.label)} | {c.before} | {c.after} | {', '.join(_md(n) for n in c.rules)} |")
    if not diff.improved and not diff.reduced:
        lines += ["", "No technique changed status."]
    return "\n".join(lines)


def render_json(diff: CoverageDiff) -> str:
    """The same information for scripts."""

    def rows(changes: list[Change]) -> list[dict[str, Any]]:
        return [
            {"id": c.technique_id, "label": c.label, "before": c.before, "after": c.after, "rules": list(c.rules)}
            for c in changes
        ]

    return json.dumps(
        {
            "before_percent": round(diff.old.percent, 1),
            "after_percent": round(diff.new.percent, 1),
            "reduced": rows(diff.reduced),
            "improved": rows(diff.improved),
            "lost": [c.technique_id for c in diff.lost],
        },
        indent=2,
    )
