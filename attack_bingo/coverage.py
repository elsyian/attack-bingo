"""The coverage engine: rules + ATT&CK matrix -> who covers what."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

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
    squares: List[Technique]
    square_status: List[str]

    @property
    def percent(self) -> float:
        return 100.0 * self.covered / self.total if self.total else 0.0

    @property
    def bingo(self) -> bool:
        return bool(self.squares) and all(s != NONE for s in self.square_status)

    @property
    def squares_hit(self) -> int:
        return sum(1 for s in self.square_status if s != NONE)


@dataclass
class Gap:
    """An uncovered technique worth writing a detection for."""

    technique: Technique
    rank: Optional[int]
    in_profile: bool = False


@dataclass
class CoverageReport:
    """Result of :func:`analyse`. Everything the renderers need lives here."""

    matrix: AttackMatrix
    ruleset: RuleSet
    direct: Dict[str, List[Rule]] = field(default_factory=dict)
    unknown: Dict[str, List[Rule]] = field(default_factory=dict)
    tactic_only: Dict[str, List[Rule]] = field(default_factory=dict)
    untagged: List[Rule] = field(default_factory=list)
    profile: Optional[ThreatProfile] = None

    # -- per-technique ---------------------------------------------------
    def status(self, technique_id: str) -> str:
        """``covered`` (direct rule), ``partial`` (via a sub-technique) or ``none``."""
        if self.direct.get(technique_id):
            return COVERED
        if "." not in technique_id:
            prefix = technique_id + "."
            if any(k.startswith(prefix) for k in self.direct) or any(
                k.startswith(prefix) for k in self.unknown
            ):
                return PARTIAL
        return NONE

    def is_covered(self, technique_id: str) -> bool:
        return self.status(technique_id) != NONE

    def rules_for(self, technique_id: str, include_subs: bool = True) -> List[Rule]:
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
    def parent_techniques(self) -> List[Technique]:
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

    def tactics(self) -> List[TacticSummary]:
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
                )
            )
        return out

    def bingos(self) -> List[TacticSummary]:
        return [t for t in self.tactics() if t.bingo]

    def gaps(self, limit: Optional[int] = 15, priority_only: bool = True) -> List[Gap]:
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
        return candidates if limit is None else candidates[:limit]

    # -- threat profile --------------------------------------------------
    def profile_rows(self) -> List[dict]:
        """Per-technique coverage rows for the loaded threat profile."""
        if not self.profile:
            return []
        rows = []
        for tid in self.profile.techniques:
            tech = self.matrix.get(tid)
            status = self.status(tid)
            if status == NONE and tid in self.unknown:
                status = COVERED
            rows.append(
                {
                    "id": tid,
                    "name": tech.name if tech else "(not in bundled dataset)",
                    "label": self.matrix.label(tid),
                    "status": status,
                    "rules": [r.name for r in (self.rules_for(tid) or self.unknown.get(tid, []))],
                }
            )
        return rows

    @property
    def profile_percent(self) -> float:
        rows = self.profile_rows()
        if not rows:
            return 0.0
        return 100.0 * sum(1 for r in rows if r["status"] != NONE) / len(rows)


def analyse(matrix: AttackMatrix, ruleset: RuleSet, profile: Optional[ThreatProfile] = None) -> CoverageReport:
    """Map every enabled rule onto the matrix."""
    report = CoverageReport(matrix=matrix, ruleset=ruleset, profile=profile)
    for rule in ruleset.enabled:
        if not rule.techniques:
            if rule.tactics:
                for tactic in rule.tactics:
                    report.tactic_only.setdefault(tactic, []).append(rule)
            else:
                report.untagged.append(rule)
            continue
        for tid in rule.techniques:
            bucket = report.direct if matrix.get(tid) else report.unknown
            bucket.setdefault(tid, []).append(rule)
    return report
