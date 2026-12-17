"""Threat profiles: the list of techniques a given adversary is known to use."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from attack_bingo.attack import find_technique_ids, normalise_technique_id, unique


@dataclass
class ThreatProfile:
    """A named set of techniques to measure coverage against."""

    name: str
    techniques: list[str]
    description: str = ""
    references: list[str] = field(default_factory=list)


def _profile_from_json(data: Any, file: Path) -> ThreatProfile:
    if not isinstance(data, dict):
        raise ValueError(f"{file}: threat profile must be a JSON object with a 'techniques' list")
    raw_items = data.get("techniques", [])
    if not isinstance(raw_items, list):
        raise ValueError(f"{file}: 'techniques' must be a list")
    ids: list[str] = []
    for item in raw_items:
        value = item.get("techniqueID", "") if isinstance(item, dict) else item
        if not isinstance(value, str):
            continue
        tid = normalise_technique_id(value)
        if tid:
            ids.append(tid)
    references = data.get("references", [])
    return ThreatProfile(
        name=str(data.get("name") or file.stem),
        techniques=unique(ids),
        description=str(data.get("description") or ""),
        references=[str(r) for r in references] if isinstance(references, list) else [],
    )


def load_profile(path: str | Path) -> ThreatProfile:
    """Load a threat profile.

    Two formats are accepted:

    * JSON: ``{"name": "...", "description": "...", "techniques": ["T1566.001", ...]}``.
      ``techniques`` entries may also be objects with a ``techniqueID`` key, so a
      trimmed-down ATT&CK Navigator layer works too.
    * Plain text: one technique ID per line; ``#`` starts a comment.

    Raises :class:`ValueError` for malformed files and when no technique IDs
    are found, because an empty profile would silently report 0% coverage.
    """
    file = Path(path)
    text = file.read_text(encoding="utf-8-sig")
    if file.suffix.lower() == ".json":
        profile = _profile_from_json(json.loads(text), file)
    else:
        ids: list[str] = []
        for line in text.splitlines():
            content = line.split("#", 1)[0]
            ids.extend(find_technique_ids(content))
        profile = ThreatProfile(name=file.stem, techniques=unique(ids))
    if not profile.techniques:
        raise ValueError(f"{file}: threat profile contains no ATT&CK technique IDs")
    return profile
