"""Loading and querying the bundled ATT&CK Enterprise subset."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Union

DATA_FILE = Path(__file__).resolve().parent / "data" / "enterprise_subset.json"

TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)


def normalise_technique_id(raw: str) -> Optional[str]:
    """Return a canonical technique ID (``T1059.001``) or ``None``.

    Accepts the various spellings seen in the wild: ``t1059.001``,
    ``attack.t1059.001``, ``T1059_001`` and surrounding whitespace.
    """
    text = raw.strip().upper().replace("_", ".")
    if text.startswith("ATTACK."):
        text = text[len("ATTACK."):]
    match = re.fullmatch(r"T(\d{4})(?:\.(\d{3}))?", text)
    if not match:
        return None
    base = "T" + match.group(1)
    return f"{base}.{match.group(2)}" if match.group(2) else base


def normalise_tactic(raw: str) -> str:
    """Convert ``attack.defense_evasion`` / ``Defense Evasion`` to ``defense-evasion``."""
    text = raw.strip().lower()
    if text.startswith("attack."):
        text = text[len("attack."):]
    return re.sub(r"[\s_]+", "-", text)


def parent_id(technique_id: str) -> str:
    """``T1059.001`` -> ``T1059``; parents are returned unchanged."""
    return technique_id.split(".", 1)[0]


@dataclass(frozen=True)
class Tactic:
    """An ATT&CK tactic (a column of the matrix)."""

    id: str
    shortname: str
    name: str


@dataclass(frozen=True)
class Technique:
    """An ATT&CK technique or sub-technique."""

    id: str
    name: str
    tactics: tuple

    @property
    def is_subtechnique(self) -> bool:
        return "." in self.id

    @property
    def parent(self) -> str:
        return parent_id(self.id)


@dataclass
class AttackMatrix:
    """In-memory view of the ATT&CK dataset with a few convenience lookups."""

    tactics: List[Tactic]
    techniques: Dict[str, Technique]
    priority: List[str]
    attack_version: str = "unknown"
    source: str = ""
    _priority_rank: Dict[str, int] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        self._priority_rank = {tid: i for i, tid in enumerate(self.priority)}

    # -- lookups -----------------------------------------------------------
    def tactic(self, shortname: str) -> Optional[Tactic]:
        for tactic in self.tactics:
            if tactic.shortname == shortname:
                return tactic
        return None

    def get(self, technique_id: str) -> Optional[Technique]:
        return self.techniques.get(technique_id)

    def tactic_shortnames(self) -> List[str]:
        return [t.shortname for t in self.tactics]

    def techniques_for_tactic(self, shortname: str) -> List[Technique]:
        """All techniques in a tactic, ordered by ID."""
        found = [t for t in self.techniques.values() if shortname in t.tactics]
        return sorted(found, key=lambda t: t.id)

    def subtechniques_of(self, technique_id: str) -> List[Technique]:
        return sorted(
            (t for t in self.techniques.values() if t.is_subtechnique and t.parent == technique_id),
            key=lambda t: t.id,
        )

    def priority_rank(self, technique_id: str) -> Optional[int]:
        """0-based position in the bundled priority list, or ``None``."""
        return self._priority_rank.get(technique_id)

    def sort_key(self, technique_id: str) -> tuple:
        """Sort by priority first, then by ID for anything not on the list."""
        rank = self.priority_rank(technique_id)
        return (0, rank, technique_id) if rank is not None else (1, 0, technique_id)

    def top_techniques(self, shortname: str, n: int = 5) -> List[Technique]:
        """The ``n`` highest-priority techniques for a tactic (the bingo squares)."""
        ranked = sorted(self.techniques_for_tactic(shortname), key=lambda t: self.sort_key(t.id))
        return ranked[:n]

    def label(self, technique_id: str) -> str:
        """Human label such as ``T1059.001 PowerShell`` (parent name included for subs)."""
        tech = self.get(technique_id)
        if tech is None:
            return technique_id
        if tech.is_subtechnique:
            parent = self.get(tech.parent)
            if parent is not None:
                return f"{tech.id} {parent.name}: {tech.name}"
        return f"{tech.id} {tech.name}"


def load_matrix(path: Union[str, Path, None] = None) -> AttackMatrix:
    """Load the bundled dataset (or an alternative file in the same format)."""
    data_path = Path(path) if path else DATA_FILE
    with open(data_path, "r", encoding="utf-8") as handle:
        raw = json.load(handle)
    return matrix_from_dict(raw)


def matrix_from_dict(raw: dict) -> AttackMatrix:
    """Build an :class:`AttackMatrix` from the JSON structure used on disk."""
    tactics = [Tactic(t["id"], t["shortname"], t["name"]) for t in raw["tactics"]]
    techniques: Dict[str, Technique] = {}
    for item in raw["techniques"]:
        techniques[item["id"]] = Technique(item["id"], item["name"], tuple(item["tactics"]))
    priority = [tid for tid in raw.get("priority", []) if tid in techniques]
    return AttackMatrix(
        tactics=tactics,
        techniques=techniques,
        priority=priority,
        attack_version=str(raw.get("attack_version", "unknown")),
        source=raw.get("source", ""),
    )


def find_technique_ids(text: str) -> List[str]:
    """Extract every technique ID mentioned in free text, de-duplicated, in order."""
    seen: List[str] = []
    for match in TECHNIQUE_RE.findall(text):
        tid = normalise_technique_id(match)
        if tid and tid not in seen:
            seen.append(tid)
    return seen


def unique(items: Iterable[str]) -> List[str]:
    """De-duplicate while preserving order."""
    out: List[str] = []
    for item in items:
        if item not in out:
            out.append(item)
    return out
