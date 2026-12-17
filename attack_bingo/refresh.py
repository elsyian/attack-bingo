"""Rebuild the bundled dataset from MITRE's official STIX bundle (offline).

Download ``enterprise-attack.json`` yourself from
https://github.com/mitre-attack/attack-stix-data and then run::

    python -m attack_bingo.refresh enterprise-attack.json            # refresh names/tactics of the subset
    python -m attack_bingo.refresh enterprise-attack.json --all      # take the whole matrix
    python -m attack_bingo.refresh enterprise-attack.json -o my.json # write elsewhere

The priority list from the current dataset is preserved. This module never
touches the network.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List, Optional

from attack_bingo.attack import DATA_FILE


def _external_id(obj: dict) -> Optional[str]:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return str(ref["external_id"])
    return None


def convert_stix(bundle: dict, current: dict, take_all: bool = False) -> dict:
    """Turn a STIX 2.x bundle into the compact on-disk format."""
    objects = bundle.get("objects", [])
    live = [o for o in objects if not o.get("revoked") and not o.get("x_mitre_deprecated")]

    tactic_by_ref: Dict[str, dict] = {}
    for obj in live:
        if obj.get("type") == "x-mitre-tactic":
            tactic_by_ref[obj["id"]] = {
                "id": _external_id(obj),
                "shortname": obj.get("x_mitre_shortname"),
                "name": obj.get("name"),
            }

    order: List[str] = []
    for obj in live:
        if obj.get("type") == "x-mitre-matrix":
            order = [ref for ref in obj.get("tactic_refs", []) if ref in tactic_by_ref]
            break
    tactics = [tactic_by_ref[ref] for ref in order] if order else list(tactic_by_ref.values())

    wanted = None if take_all else {t["id"] for t in current.get("techniques", [])}
    techniques = []
    for obj in live:
        if obj.get("type") != "attack-pattern":
            continue
        tid = _external_id(obj)
        if not tid or (wanted is not None and tid not in wanted):
            continue
        phases = [
            p["phase_name"] for p in obj.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"
        ]
        techniques.append({"id": tid, "name": obj.get("name", tid), "tactics": phases})
    techniques.sort(key=lambda t: t["id"])

    version = current.get("attack_version", "unknown")
    for obj in objects:
        if obj.get("type") == "x-mitre-collection" and obj.get("x_mitre_version"):
            version = str(obj["x_mitre_version"]).split(".")[0]
            break

    ids = {t["id"] for t in techniques}
    return {
        "source": "MITRE ATT&CK Enterprise (" + ("full matrix" if take_all else "curated subset") + ")",
        "attack_version": version,
        "note": current.get("note", ""),
        "tactics": tactics,
        "techniques": techniques,
        "priority": [p for p in current.get("priority", []) if p in ids],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m attack_bingo.refresh", description=__doc__.split("\n\n")[0])
    parser.add_argument("stix", help="path to a local enterprise-attack.json STIX bundle")
    parser.add_argument("-o", "--output", default=str(DATA_FILE), help="output dataset path (default: bundled file)")
    parser.add_argument("--all", action="store_true", help="include every technique, not just the current subset")
    args = parser.parse_args(argv)

    with open(args.stix, "r", encoding="utf-8") as handle:
        bundle = json.load(handle)
    with open(DATA_FILE, "r", encoding="utf-8") as handle:
        current = json.load(handle)
    data = convert_stix(bundle, current, take_all=args.all)
    Path(args.output).write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {len(data['techniques'])} techniques / {len(data['tactics'])} tactics to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
