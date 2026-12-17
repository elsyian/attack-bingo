"""Parsers for detection rules: Sigma YAML and Splunk ``savedsearches.conf``.

Both formats are reduced to the same :class:`Rule` record so the coverage
engine never has to care where a detection came from.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple, Union

import yaml

from attack_bingo.attack import find_technique_ids, normalise_tactic, normalise_technique_id, unique

SIGMA_SUFFIXES = (".yml", ".yaml")
SPLUNK_FILENAME = "savedsearches.conf"

# Sigma statuses that should not count towards coverage.
INACTIVE_SIGMA_STATUSES = {"deprecated", "unsupported"}

_ATTACK_COMMENT_RE = re.compile(r"^\s*[#;]\s*ATT&?CK\s*:\s*(?P<ids>.+)$", re.IGNORECASE)
_SPLUNK_FIELDS_WITH_IDS = ("action.correlationsearch.annotations",)


@dataclass
class Rule:
    """A single detection, normalised across rule formats."""

    name: str
    source: str
    fmt: str  # "sigma" or "splunk"
    techniques: List[str] = field(default_factory=list)
    tactics: List[str] = field(default_factory=list)
    enabled: bool = True
    level: str = ""
    rule_id: str = ""

    @property
    def display_source(self) -> str:
        return self.source.replace("\\", "/")


@dataclass
class ParseWarning:
    """Something odd we noticed but skipped rather than crashing on."""

    source: str
    message: str


@dataclass
class RuleSet:
    """Everything loaded from a rules directory."""

    rules: List[Rule] = field(default_factory=list)
    warnings: List[ParseWarning] = field(default_factory=list)

    @property
    def enabled(self) -> List[Rule]:
        return [r for r in self.rules if r.enabled]

    @property
    def disabled(self) -> List[Rule]:
        return [r for r in self.rules if not r.enabled]

    def extend(self, other: "RuleSet") -> None:
        self.rules.extend(other.rules)
        self.warnings.extend(other.warnings)


# ---------------------------------------------------------------------------
# Sigma
# ---------------------------------------------------------------------------
def split_sigma_tags(tags: Iterable[object]) -> Tuple[List[str], List[str]]:
    """Split Sigma ``tags`` into (technique IDs, tactic shortnames).

    Group (``attack.g0016``), software (``attack.s0002``) and non-ATT&CK tags
    such as ``cve.2021-44228`` are ignored.
    """
    techniques: List[str] = []
    tactics: List[str] = []
    for tag in tags:
        if not isinstance(tag, str):
            continue
        lowered = tag.strip().lower()
        if not lowered.startswith("attack."):
            continue
        tid = normalise_technique_id(lowered)
        if tid:
            techniques.append(tid)
            continue
        value = lowered[len("attack."):]
        if re.fullmatch(r"[gs]\d{4}", value):
            continue
        tactics.append(normalise_tactic(value))
    return unique(techniques), unique(tactics)


def parse_sigma_text(text: str, source: str = "<string>") -> RuleSet:
    """Parse one Sigma file, which may contain several YAML documents."""
    result = RuleSet()
    try:
        documents = [d for d in yaml.safe_load_all(text) if d is not None]
    except yaml.YAMLError as exc:
        result.warnings.append(ParseWarning(source, f"invalid YAML: {exc.__class__.__name__}"))
        return result

    base: Dict[str, object] = {}
    for index, doc in enumerate(documents):
        if not isinstance(doc, dict):
            continue
        # Sigma "collections": a document with action: global supplies defaults.
        if doc.get("action") == "global":
            base = dict(doc)
            continue
        merged = {**base, **doc}
        if "title" not in merged or not ({"detection", "tags", "logsource"} & merged.keys()):
            continue
        tags = merged.get("tags") or []
        if not isinstance(tags, list):
            tags = [tags]
        techniques, tactics = split_sigma_tags(tags)
        status = str(merged.get("status", "")).lower()
        name = str(merged["title"])
        if len(documents) > 1 and index:
            name = f"{name} (#{index + 1})"
        result.rules.append(
            Rule(
                name=name,
                source=source,
                fmt="sigma",
                techniques=techniques,
                tactics=tactics,
                enabled=status not in INACTIVE_SIGMA_STATUSES,
                level=str(merged.get("level", "")),
                rule_id=str(merged.get("id", "")),
            )
        )
    return result


# ---------------------------------------------------------------------------
# Splunk savedsearches.conf
# ---------------------------------------------------------------------------
def _ids_from_annotations(value: str) -> List[str]:
    """Pull ``mitre_attack`` IDs out of an ES ``annotations`` JSON blob."""
    try:
        data = json.loads(value)
    except (ValueError, TypeError):
        return find_technique_ids(value)
    found: List[str] = []
    if isinstance(data, dict):
        for key, items in data.items():
            if "mitre" not in key.lower():
                continue
            if isinstance(items, str):
                items = [items]
            for item in items or []:
                tid = normalise_technique_id(str(item))
                if tid:
                    found.append(tid)
    return found


def parse_savedsearches_text(text: str, source: str = "<string>") -> RuleSet:
    """Parse a Splunk ``savedsearches.conf``.

    Technique IDs are read from (in order):

    * ``action.correlationsearch.annotations`` JSON (``{"mitre_attack": [...]}``)
    * any key ending in ``mitre_attack`` (comma or space separated)
    * ``# ATT&CK: T1059.001, T1105`` comments - a comment block directly above
      a stanza header belongs to that stanza.

    Searches with ``disabled = 1`` are loaded but marked as not enabled.
    """
    result = RuleSet()
    stanzas: List[Dict[str, object]] = []
    current: Optional[Dict[str, object]] = None
    pending_comment_ids: List[str] = []

    # Join backslash-continued lines first.
    logical_lines: List[str] = []
    buffer = ""
    for raw in text.splitlines():
        if raw.rstrip().endswith("\\"):
            buffer += raw.rstrip()[:-1] + "\n"
            continue
        logical_lines.append(buffer + raw)
        buffer = ""
    if buffer:
        logical_lines.append(buffer)

    def flush_comments(target: Optional[Dict[str, object]]) -> None:
        if target is not None and pending_comment_ids:
            target["ids"].extend(pending_comment_ids)  # type: ignore[union-attr]
        pending_comment_ids.clear()

    for line in logical_lines:
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith(("#", ";")):
            match = _ATTACK_COMMENT_RE.match(stripped)
            if match:
                pending_comment_ids.extend(find_technique_ids(match.group("ids")))
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            current = {"name": stripped[1:-1].strip(), "ids": [], "keys": {}}
            stanzas.append(current)
            flush_comments(current)
            continue
        if "=" in stripped and current is not None:
            flush_comments(current)
            key, value = stripped.split("=", 1)
            current["keys"][key.strip()] = value.strip()  # type: ignore[index]
    flush_comments(current)

    for stanza in stanzas:
        name = str(stanza["name"])
        if name == "default":
            continue
        keys: Dict[str, str] = stanza["keys"]  # type: ignore[assignment]
        ids: List[str] = list(stanza["ids"])  # type: ignore[arg-type]
        for key, value in keys.items():
            if key in _SPLUNK_FIELDS_WITH_IDS:
                ids.extend(_ids_from_annotations(value))
            elif key.lower().endswith("mitre_attack"):
                ids.extend(find_technique_ids(value))
        disabled = keys.get("disabled", "0").strip().lower() in {"1", "true", "yes"}
        result.rules.append(
            Rule(
                name=name,
                source=source,
                fmt="splunk",
                techniques=unique(ids),
                enabled=not disabled,
                level=keys.get("alert.severity", ""),
            )
        )
    return result


# ---------------------------------------------------------------------------
# Directory loading
# ---------------------------------------------------------------------------
def load_rules(path: Union[str, Path]) -> RuleSet:
    """Recursively load every Sigma rule and ``savedsearches.conf`` under ``path``.

    ``path`` may also point at a single rule file.
    """
    root = Path(path)
    if not root.exists():
        raise FileNotFoundError(f"rules path not found: {root}")
    files = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file())

    result = RuleSet()
    for file in files:
        rel = file.name if root.is_file() else file.relative_to(root).as_posix()
        try:
            text = file.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError) as exc:
            result.warnings.append(ParseWarning(rel, f"could not read file: {exc.__class__.__name__}"))
            continue
        if file.name.lower() == SPLUNK_FILENAME:
            result.extend(parse_savedsearches_text(text, rel))
        elif file.suffix.lower() in SIGMA_SUFFIXES:
            result.extend(parse_sigma_text(text, rel))
    return result
