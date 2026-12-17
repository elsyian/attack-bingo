"""Parsers for detection rules: Sigma YAML and Splunk ``savedsearches.conf``.

Every format is reduced to the same :class:`Rule` record so the coverage
engine never has to care where a detection came from.

Rule files are untrusted input. YAML is only ever read with
``yaml.safe_load_all``; oversized files, unreadable files and documents that
do not parse are reported as :class:`ParseWarning` records instead of
aborting the whole run.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from attack_bingo.attack import find_technique_ids, normalise_tactic, normalise_technique_id, unique

SIGMA_SUFFIXES = (".yml", ".yaml")
SPLUNK_FILENAME = "savedsearches.conf"

# Real rule files are a few KB; anything this large is almost certainly not a rule
# (or is hostile) and is skipped with a warning rather than fed to the YAML parser.
MAX_RULE_FILE_BYTES = 2 * 1024 * 1024

# Sigma statuses that should not count towards coverage.
INACTIVE_SIGMA_STATUSES = {"deprecated", "unsupported"}

_ATTACK_COMMENT_RE = re.compile(r"^\s*[#;]\s*ATT&?CK\s*:\s*(?P<ids>.+)$", re.IGNORECASE)
_SPLUNK_FIELDS_WITH_IDS = ("action.correlationsearch.annotations",)
_SPLUNK_TRUE = {"1", "true", "yes", "t", "y"}
_SIGMA_GROUP_OR_SOFTWARE_RE = re.compile(r"[gs]\d{4}")


@dataclass
class Rule:
    """A single detection, normalised across rule formats."""

    name: str
    source: str
    fmt: str  # "sigma", "splunk" or "sentinel"
    techniques: list[str] = field(default_factory=list)
    tactics: list[str] = field(default_factory=list)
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

    rules: list[Rule] = field(default_factory=list)
    warnings: list[ParseWarning] = field(default_factory=list)

    @property
    def enabled(self) -> list[Rule]:
        return [r for r in self.rules if r.enabled]

    @property
    def disabled(self) -> list[Rule]:
        return [r for r in self.rules if not r.enabled]

    def extend(self, other: RuleSet) -> None:
        self.rules.extend(other.rules)
        self.warnings.extend(other.warnings)

    def count_by_format(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for rule in self.rules:
            counts[rule.fmt] = counts.get(rule.fmt, 0) + 1
        return counts


# ---------------------------------------------------------------------------
# YAML helpers
# ---------------------------------------------------------------------------
def load_yaml_documents(text: str, source: str, result: RuleSet) -> list[Any] | None:
    """Safely parse every YAML document in ``text``.

    Returns ``None`` (and records a warning on ``result``) if the YAML is
    invalid. ``ValueError`` is caught as well as ``YAMLError`` because PyYAML
    raises it for impossible timestamps such as ``date: 2025-13-45``.
    """
    try:
        return [d for d in yaml.safe_load_all(text) if d is not None]
    except (yaml.YAMLError, ValueError, RecursionError) as exc:
        result.warnings.append(ParseWarning(source, f"invalid YAML: {exc.__class__.__name__}"))
        return None


def _as_list(value: object) -> list[object]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


# ---------------------------------------------------------------------------
# Sigma
# ---------------------------------------------------------------------------
def split_sigma_tags(tags: Iterable[object]) -> tuple[list[str], list[str]]:
    """Split Sigma ``tags`` into (technique IDs, tactic shortnames).

    Group (``attack.g0016``), software (``attack.s0002``) and non-ATT&CK tags
    such as ``cve.2021-44228`` are ignored.
    """
    techniques: list[str] = []
    tactics: list[str] = []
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
        value = lowered.removeprefix("attack.")
        if not value or _SIGMA_GROUP_OR_SOFTWARE_RE.fullmatch(value):
            continue
        tactics.append(normalise_tactic(value))
    return unique(techniques), unique(tactics)


def _is_sigma_rule(doc: dict[str, Any]) -> bool:
    return "title" in doc and bool({"detection", "tags", "logsource", "correlation"} & doc.keys())


def parse_sigma_text(text: str, source: str = "<string>") -> RuleSet:
    """Parse one Sigma file, which may contain several YAML documents."""
    result = RuleSet()
    documents = load_yaml_documents(text, source, result)
    if documents is None:
        return result
    return sigma_rules_from_documents(documents, source, result)


def sigma_rules_from_documents(documents: list[Any], source: str, result: RuleSet | None = None) -> RuleSet:
    """Turn already-parsed YAML documents into Sigma :class:`Rule` records.

    Supports Sigma rule collections: ``action: global`` supplies defaults for
    the following documents, ``action: reset`` clears them and
    ``action: repeat`` re-uses the previous document with overrides.
    """
    result = result if result is not None else RuleSet()
    base: dict[str, Any] = {}
    previous: dict[str, Any] = {}
    candidates: list[dict[str, Any]] = []
    for doc in documents:
        if not isinstance(doc, dict):
            continue
        action = doc.get("action")
        if action == "global":
            base = {k: v for k, v in doc.items() if k != "action"}
            continue
        if action == "reset":
            base = {}
            continue
        if action == "repeat":
            merged = {**previous, **{k: v for k, v in doc.items() if k != "action"}}
        else:
            merged = {**base, **doc}
        previous = merged
        if _is_sigma_rule(merged):
            candidates.append(merged)

    for number, merged in enumerate(candidates, start=1):
        title = merged.get("title")
        if not isinstance(title, str) or not title.strip():
            result.warnings.append(ParseWarning(source, "Sigma rule without a usable title skipped"))
            continue
        techniques, tactics = split_sigma_tags(_as_list(merged.get("tags")))
        status = str(merged.get("status", "")).strip().lower()
        name = title.strip()
        if len(candidates) > 1 and number > 1:
            name = f"{name} (#{number})"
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
def _ids_from_annotations(value: str) -> list[str]:
    """Pull ``mitre_attack`` IDs out of an ES ``annotations`` JSON blob.

    Anything that is not the expected ``{"mitre_attack": [...]}`` shape falls
    back to a regex scan of the raw value rather than raising.
    """
    try:
        data = json.loads(value)
    except ValueError:
        return find_technique_ids(value)
    if not isinstance(data, dict):
        return find_technique_ids(value)
    found: list[str] = []
    for key, items in data.items():
        if "mitre" not in str(key).lower():
            continue
        for item in _as_list(items):
            if isinstance(item, (str, int)):
                tid = normalise_technique_id(str(item))
                if tid:
                    found.append(tid)
    return found


@dataclass
class _Stanza:
    name: str
    keys: dict[str, str] = field(default_factory=dict)
    comment_ids: list[str] = field(default_factory=list)


def _logical_lines(text: str) -> list[str]:
    """Join backslash-continued lines, as Splunk does."""
    lines: list[str] = []
    buffer = ""
    for raw in text.splitlines():
        if raw.rstrip().endswith("\\"):
            buffer += raw.rstrip()[:-1] + "\n"
            continue
        lines.append(buffer + raw)
        buffer = ""
    if buffer:
        lines.append(buffer)
    return lines


def parse_savedsearches_text(text: str, source: str = "<string>") -> RuleSet:
    """Parse a Splunk ``savedsearches.conf``.

    Technique IDs are read from (in order):

    * ``action.correlationsearch.annotations`` JSON (``{"mitre_attack": [...]}``)
    * any key ending in ``mitre_attack`` (comma or space separated)
    * ``# ATT&CK: T1059.001, T1105`` comments - a comment directly above a
      stanza header (or between its settings) belongs to that stanza.

    Searches with ``disabled = 1`` are loaded but marked as not enabled.
    Repeated stanzas are merged, later settings winning, as Splunk does.
    """
    result = RuleSet()
    stanzas: dict[str, _Stanza] = {}
    current: _Stanza | None = None
    pending: list[str] = []

    for line in _logical_lines(text):
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith(("#", ";")):
            match = _ATTACK_COMMENT_RE.match(stripped)
            if match:
                pending.extend(find_technique_ids(match.group("ids")))
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            name = stripped[1:-1].strip()
            current = stanzas.setdefault(name, _Stanza(name))
            current.comment_ids.extend(pending)
            pending.clear()
            continue
        if "=" in stripped and current is not None:
            current.comment_ids.extend(pending)
            pending.clear()
            key, value = stripped.split("=", 1)
            current.keys[key.strip()] = value.strip()
    # A trailing ATT&CK comment after the last setting is not "above" any stanza: drop it.

    for stanza in stanzas.values():
        if stanza.name == "default":
            continue
        ids = list(stanza.comment_ids)
        for key, value in stanza.keys.items():
            if key in _SPLUNK_FIELDS_WITH_IDS:
                ids.extend(_ids_from_annotations(value))
            elif key.lower().endswith("mitre_attack"):
                ids.extend(find_technique_ids(value))
        disabled = stanza.keys.get("disabled", "0").strip().lower() in _SPLUNK_TRUE
        result.rules.append(
            Rule(
                name=stanza.name,
                source=source,
                fmt="splunk",
                techniques=unique(ids),
                enabled=not disabled,
                level=stanza.keys.get("alert.severity", ""),
            )
        )
    return result


# ---------------------------------------------------------------------------
# Directory loading
# ---------------------------------------------------------------------------
def _is_hidden(path: Path, root: Path) -> bool:
    return any(part.startswith(".") for part in path.relative_to(root).parts)


def _rule_candidates(root: Path) -> list[Path]:
    return sorted(p for p in root.rglob("*") if p.is_file() and not _is_hidden(p, root))


def _parse_yaml_file(text: str, source: str) -> RuleSet:
    return parse_sigma_text(text, source)


def load_rules(path: str | Path) -> RuleSet:
    """Recursively load every rule file under ``path``.

    ``path`` may also point at a single rule file. Hidden files and
    directories (``.git``, ``.github`` ...) are skipped, as are files larger
    than :data:`MAX_RULE_FILE_BYTES`.
    """
    root = Path(path)
    if not root.exists():
        raise FileNotFoundError(f"rules path not found: {root}")
    files = [root] if root.is_file() else _rule_candidates(root)

    result = RuleSet()
    for file in files:
        rel = file.name if root.is_file() else file.relative_to(root).as_posix()
        is_splunk = file.name.lower() == SPLUNK_FILENAME
        if not is_splunk and file.suffix.lower() not in SIGMA_SUFFIXES:
            continue
        try:
            if file.stat().st_size > MAX_RULE_FILE_BYTES:
                result.warnings.append(ParseWarning(rel, f"skipped: larger than {MAX_RULE_FILE_BYTES} bytes"))
                continue
            text = file.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError) as exc:
            result.warnings.append(ParseWarning(rel, f"could not read file: {exc.__class__.__name__}"))
            continue
        if is_splunk:
            result.extend(parse_savedsearches_text(text, rel))
        else:
            result.extend(_parse_yaml_file(text, rel))
    return result
