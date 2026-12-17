"""Threat profiles: the list of techniques a given adversary is known to use."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Union

from attack_bingo.attack import find_technique_ids, normalise_technique_id, unique


@dataclass
class ThreatProfile:
    """A named set of techniques to measure coverage against."""

    name: str
    techniques: List[str]
    description: str = ""
    references: List[str] = field(default_factory=list)


def load_profile(path: Union[str, Path]) -> ThreatProfile:
    """Load a threat profile.

    Two formats are accepted:

    * JSON: ``{"name": "...", "description": "...", "techniques": ["T1566.001", ...]}``.
      ``techniques`` entries may also be objects with a ``techniqueID`` key, so a
      trimmed-down ATT&CK Navigator layer works too.
    * Plain text: one technique ID per line; ``#`` starts a comment.
    """
    file = Path(path)
    text = file.read_text(encoding="utf-8-sig")
    if file.suffix.lower() == ".json":
        data = json.loads(text)
        raw_items = data.get("techniques", [])
        ids: List[str] = []
        for item in raw_items:
            value = item.get("techniqueID", "") if isinstance(item, dict) else str(item)
            tid = normalise_technique_id(value)
            if tid:
                ids.append(tid)
        return ThreatProfile(
            name=str(data.get("name", file.stem)),
            techniques=unique(ids),
            description=str(data.get("description", "")),
            references=[str(r) for r in data.get("references", [])],
        )

    ids = []
    for line in text.splitlines():
        content = line.split("#", 1)[0]
        ids.extend(find_technique_ids(content))
    return ThreatProfile(name=file.stem, techniques=unique(ids))
