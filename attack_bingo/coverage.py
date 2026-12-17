"""The coverage engine: rules + ATT&CK matrix -> who covers what."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TypedDict

from attack_bingo.attack import AttackMatrix, Technique
from attack_bingo.profile import ThreatProfile
from attack_bingo.rules import Rule, RuleSet

COVERED = "covered"
PARTIAL = "partial"  # parent technique covered only through a sub-technique
NONE = "none"

BINGO_SIZE = 5


@dataclass
class TacticSummary:
    """Coverage numbers and bingo squares for one tactic column."""

    shortname: str
    name: str
    total: int
    covered: int
    squares: list[Technique]
    square_status: list[str]
    strict: bool = False

    @property
    def percent(self) -> float:
        return 100.0 * self.covered / self.total if self.total else 0.0

    def _hit(self, status: str) -> bool:
        return status == COVERED if self.strict else status != NONE

    @property
    def bingo(self) -> bool:
        return bool(self.squares) and all(self._hit(s) for s in self.square_status)

    @property
    def squares_hit(self) -> int:
        return sum(1 for s in self.square_status if self._hit(s))


@dataclass
class Gap:
    """An uncovered technique worth writing a detection for."""

    technique: Technique
    rank: int | None
    in_profile: bool = False


class ProfileRow(TypedDict):
    """Coverage of one threat-profile technique."""

    id: str
    name: str
    label: str
    status: str
    rules: list[str]


@dataclass
class CoverageReport:
    """Result of :func:`analyse`. Everything the renderers need lives here."""

    matrix: AttackMatrix
    ruleset: RuleSet
    direct: dict[str, list[Rule]] = field(default_factory=dict)
    unknown: dict[str, list[Rule]] = field(default_factory=dict)
    tactic_only: dict[str, list[Rule]] = field(default_factory=dict)
    untagged: list[Rule] = field(default_factory=list)
    invalid_tactics: dict[str, list[Rule]] = field(default_factory=dict)
    profile: ThreatProfile | None = None
    # Strict mode: a parent technique only counts when a rule maps to it directly,
    # not when one of its sub-techniques is covered.
    strict: bool = False

    # -- per-technique ---------------------------------------------------
    def status(self, technique_id: str) -> str:
        """``covered`` (direct rule), ``partial`` (via a sub-technique) or ``none``."""
        if self.direct.get(technique_id):
            return COVERED
        if "." not in technique_id:
            prefix = technique_id + "."
            if any(k.startswith(prefix) for k in self.direct) or any(k.startswith(prefix) for k in self.unknown):
                return PARTIAL
        return NONE

    def counts(self, status: str) -> bool:
        """Whether a status counts as covered (``partial`` does not in strict mode)."""
        return status == COVERED if self.strict else status != NONE

    def is_covered(self, technique_id: str) -> bool:
        return self.counts(self.status(technique_id))

    def rules_for(self, technique_id: str, include_subs: bool = True) -> list[Rule]:
        """Rules covering a technique (optionally including its sub-techniques)."""
        found = list(self.direct.get(technique_id, []))
        if include_subs and "." not in technique_id:
            prefix = technique_id + "."
            for tid, rules in list(self.direct.items()) + list(self.unknown.items()):
                if tid.startswith(prefix):
                    found.extend(r for r in rules if r not in found)
        return found

    # -- aggregate -------------------------------------------------------
    @property
    def parent_techniques(self) -> list[Technique]:
        return [t for t in self.matrix.techniques.values() if not t.is_subtechnique]

    @property
    def parents_covered(self) -> int:
        return sum(1 for t in self.parent_techniques if self.is_covered(t.id))

    @property
    def subtechniques_covered(self) -> int:
        return sum(1 for t in self.matrix.techniques.values() if t.is_subtechnique and t.id in self.direct)

    @property
    def percent(self) -> float:
        total = len(self.parent_techniques)
        return 100.0 * self.parents_covered / total if total else 0.0

    def tactics(self) -> list[TacticSummary]:
        """One :class:`TacticSummary` per tactic, in kill-chain order."""
        out = []
        for tactic in self.matrix.tactics:
            parents = [t for t in self.matrix.techniques_for_tactic(tactic.shortname) if not t.is_subtechnique]
            squares = self.matrix.top_techniques(tactic.shortname, BINGO_SIZE)
            out.append(
                TacticSummary(
                    shortname=tactic.shortname,
                    name=tactic.name,
                    total=len(parents),
                    covered=sum(1 for t in parents if self.is_covered(t.id)),
                    squares=squares,
                    square_status=[self.status(t.id) for t in squares],
                    strict=self.strict,
                )
            )
        return out

    def bingos(self) -> list[TacticSummary]:
        return [t for t in self.tactics() if t.bingo]

    def gaps(self, limit: int | None = 15, priority_only: bool = True) -> list[Gap]:
        """Uncovered techniques, most important first.

        Ordering: techniques in the threat profile (if any), then the bundled
        priority list, then everything else by ID (only when
        ``priority_only`` is false).
        """
        profile_ids = set(self.profile.techniques) if self.profile else set()
        candidates = []
        for tech in self.matrix.techniques.values():
            if self.is_covered(tech.id):
                continue
            rank = self.matrix.priority_rank(tech.id)
            in_profile = tech.id in profile_ids
            if priority_only and rank is None and not in_profile:
                continue
            candidates.append(Gap(tech, rank, in_profile))
        candidates.sort(
            key=lambda g: (not g.in_profile, g.rank is None, g.rank if g.rank is not None else 0, g.technique.id)
        )
        return candidates if limit is None else candidates[: max(limit, 0)]

    # -- threat profile --------------------------------------------------
    def profile_rows(self) -> list[ProfileRow]:
        """Per-technique coverage rows for the loaded threat profile."""
        if not self.profile:
            return []
        rows: list[ProfileRow] = []
        for tid in self.profile.techniques:
            tech = self.matrix.get(tid)
            status = self.status(tid)
            if status == NONE and tid in self.unknown:
                status = COVERED
            rules = self.rules_for(tid) or self.unknown.get(tid, [])
            rows.append(
                ProfileRow(
                    id=tid,
                    name=self.matrix.name(tid) if tech else "(not in bundled dataset)",
                    label=self.matrix.label(tid),
                    status=status,
                    rules=[r.name for r in rules],
                )
            )
        return rows

    @property
    def profile_percent(self) -> float:
        rows = self.profile_rows()
        if not rows:
            return 0.0
        return 100.0 * sum(1 for r in rows if self.counts(r["status"])) / len(rows)


def analyse(
    matrix: AttackMatrix, ruleset: RuleSet, profile: ThreatProfile | None = None, strict: bool = False
) -> CoverageReport:
    """Map every enabled rule onto the matrix.

    With ``strict=True`` a parent technique that is only covered through one
    of its sub-techniques does not count towards coverage, bingos or the
    threat-profile percentage; it is still shown as partial.
    """
    report = CoverageReport(matrix=matrix, ruleset=ruleset, profile=profile, strict=strict)
    known_tactics = set(matrix.tactic_shortnames())
    for rule in ruleset.enabled:
        for tactic in rule.tactics:
            if tactic not in known_tactics:
                report.invalid_tactics.setdefault(tactic, []).append(rule)
        if not rule.techniques:
            valid = [t for t in rule.tactics if t in known_tactics]
            if valid:
                for tactic in valid:
                    report.tactic_only.setdefault(tactic, []).append(rule)
            else:
                report.untagged.append(rule)
            continue
        for tid in rule.techniques:
            bucket = report.direct if matrix.get(tid) else report.unknown
            bucket.setdefault(tid, []).append(rule)
    return report
