"""Loading and querying the bundled ATT&CK Enterprise subset."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DATA_FILE = Path(__file__).resolve().parent / "data" / "enterprise_subset.json"

TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:[._]\d{3})?\b", re.IGNORECASE)
_TECHNIQUE_FULL_RE = re.compile(r"T(\d{4})(?:\.(\d{3}))?")


def normalise_technique_id(raw: str) -> str | None:
    """Return a canonical technique ID (``T1059.001``) or ``None``.

    Accepts the various spellings seen in the wild: ``t1059.001``,
    ``attack.t1059.001``, ``T1059_001`` and surrounding whitespace.
    """
    text = raw.strip().upper().replace("_", ".")
    text = text.removeprefix("ATTACK.")
    match = _TECHNIQUE_FULL_RE.fullmatch(text)
    if not match:
        return None
    base = "T" + match.group(1)
    return f"{base}.{match.group(2)}" if match.group(2) else base


def normalise_tactic(raw: str) -> str:
    """Convert ``attack.defense_evasion`` / ``Defense Evasion`` to ``defense-evasion``."""
    text = raw.strip().lower().removeprefix("attack.")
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
    tactics: tuple[str, ...]

    @property
    def is_subtechnique(self) -> bool:
        return "." in self.id

    @property
    def parent(self) -> str:
        return parent_id(self.id)


@dataclass
class AttackMatrix:
    """In-memory view of the ATT&CK dataset with a few convenience lookups."""

    tactics: list[Tactic]
    techniques: dict[str, Technique]
    priority: list[str]
    attack_version: str = "unknown"
    source: str = ""
    _priority_rank: dict[str, int] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        self._priority_rank = {tid: i for i, tid in enumerate(self.priority)}

    # -- lookups -----------------------------------------------------------
    def tactic(self, shortname: str) -> Tactic | None:
        for tactic in self.tactics:
            if tactic.shortname == shortname:
                return tactic
        return None

    def get(self, technique_id: str) -> Technique | None:
        return self.techniques.get(technique_id)

    def tactic_shortnames(self) -> list[str]:
        return [t.shortname for t in self.tactics]

    def techniques_for_tactic(self, shortname: str) -> list[Technique]:
        """All techniques in a tactic, ordered by ID."""
        found = [t for t in self.techniques.values() if shortname in t.tactics]
        return sorted(found, key=lambda t: t.id)

    def subtechniques_of(self, technique_id: str) -> list[Technique]:
        return sorted(
            (t for t in self.techniques.values() if t.is_subtechnique and t.parent == technique_id),
            key=lambda t: t.id,
        )

    def priority_rank(self, technique_id: str) -> int | None:
        """0-based position in the bundled priority list, or ``None``."""
        return self._priority_rank.get(technique_id)

    def sort_key(self, technique_id: str) -> tuple[int, int, str]:
        """Sort by priority first, then by ID for anything not on the list."""
        rank = self.priority_rank(technique_id)
        return (0, rank, technique_id) if rank is not None else (1, 0, technique_id)

    def top_techniques(self, shortname: str, n: int = 5) -> list[Technique]:
        """The ``n`` highest-priority techniques for a tactic (the bingo squares)."""
        ranked = sorted(self.techniques_for_tactic(shortname), key=lambda t: self.sort_key(t.id))
        return ranked[:n]

    def name(self, technique_id: str) -> str:
        """Human name such as ``OS Credential Dumping: LSASS Memory`` (ID if unknown)."""
        tech = self.get(technique_id)
        if tech is None:
            return technique_id
        if tech.is_subtechnique:
            parent = self.get(tech.parent)
            if parent is not None:
                return f"{parent.name}: {tech.name}"
        return tech.name

    def label(self, technique_id: str) -> str:
        """Human label such as ``T1059.001 PowerShell`` (parent name included for subs)."""
        if self.get(technique_id) is None:
            return technique_id
        return f"{technique_id} {self.name(technique_id)}"


def load_matrix(path: str | Path | None = None) -> AttackMatrix:
    """Load the bundled dataset (or an alternative file in the same format).

    Raises :class:`ValueError` if the file is not valid JSON or not in the
    expected shape, so callers only have to handle ``OSError``/``ValueError``.
    """
    data_path = Path(path) if path else DATA_FILE
    with open(data_path, encoding="utf-8") as handle:
        raw = json.load(handle)
    return matrix_from_dict(raw, source_name=str(data_path))


def matrix_from_dict(raw: Any, source_name: str = "<dict>") -> AttackMatrix:
    """Build an :class:`AttackMatrix` from the JSON structure used on disk."""
    try:
        return _matrix_from_dict(raw)
    except (KeyError, TypeError, AttributeError, ValueError) as exc:
        detail = f"{exc.__class__.__name__}: {exc}"
        raise ValueError(f"{source_name} is not a valid attack-bingo dataset ({detail})") from exc


def _matrix_from_dict(raw: Mapping[str, Any]) -> AttackMatrix:
    tactics = [Tactic(str(t["id"]), str(t["shortname"]), str(t["name"])) for t in raw["tactics"]]
    known_tactics = {t.shortname for t in tactics}
    techniques: dict[str, Technique] = {}
    for item in raw["techniques"]:
        tid = normalise_technique_id(str(item["id"]))
        if tid is None:
            raise ValueError(f"invalid technique ID in dataset: {item['id']!r}")
        item_tactics = item["tactics"]
        if isinstance(item_tactics, str):
            raise TypeError(f"tactics for {tid} must be a list")
        unknown = [t for t in item_tactics if t not in known_tactics]
        if unknown:
            raise ValueError(f"{tid} references unknown tactic(s): {', '.join(map(str, unknown))}")
        techniques[tid] = Technique(tid, str(item["name"]), tuple(str(t) for t in item_tactics))
    priority = [tid for tid in raw.get("priority", []) if tid in techniques]
    return AttackMatrix(
        tactics=tactics,
        techniques=techniques,
        priority=priority,
        attack_version=str(raw.get("attack_version", "unknown")),
        source=str(raw.get("source", "")),
    )


def find_technique_ids(text: str) -> list[str]:
    """Extract every technique ID mentioned in free text, de-duplicated, in order."""
    found = (normalise_technique_id(match) for match in TECHNIQUE_RE.findall(text))
    return unique(tid for tid in found if tid)


def unique(items: Iterable[str]) -> list[str]:
    """De-duplicate while preserving order."""
    return list(dict.fromkeys(items))
