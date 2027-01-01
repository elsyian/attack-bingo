# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `attack-bingo diff OLD NEW` lists the techniques that gained or lost coverage between two rule
  sets, and the rules responsible, as text, Markdown or JSON. `--fail-on-loss` exits 1 when a covered
  technique is no longer covered. Parse warnings go to stderr, because a rule that fails to parse
  would otherwise look like a deleted one.

## [0.4.0] - 2026-12-17

### Added

- Microsoft Sentinel analytics rules (Azure-Sentinel YAML format) as a third rule source,
  mapped from `relevantTechniques` and `tactics`, with three example rules.
- `--strict` mode: parent techniques only count when a rule maps to them directly, so
  sub-technique roll-up cannot inflate coverage, bingos or threat-profile coverage.
- `scan --fail-under-profile PCT` to gate CI on threat-profile coverage.
- "Data quality" section in the HTML report (IDs outside the dataset, tactic-only and
  unmapped rules, parse warnings) and a warning for tactic tags that are not ATT&CK tactics
  (for example `attack.defence_evasion`).
- `FORCE_COLOR` support (after `NO_COLOR` and the `--color`/`--no-color` flags).
- GitHub Pages live demo built by `scripts/build_site.py`.
- Release workflow (GitHub Release + PyPI trusted publishing), Dependabot, issue templates,
  `SECURITY.md`, terminal screenshots and the write-up `docs/WRITEUP.md`.
- Ruff, mypy and coverage in CI, plus a package build and `twine check` job.

### Changed

- Python 3.10 is now the minimum supported version.
- Profile rows show full `Parent: Sub-technique` names.
- The example `/dev/tcp` reverse-shell rule is mapped to T1095 (Non-Application Layer
  Protocol) instead of T1071.

### Fixed

- A Sigma file with an impossible date (PyYAML `ValueError`) aborted the whole scan; it is
  now reported as a warning.
- ES annotations whose `mitre_attack` value was not a list raised `TypeError`.
- Malformed `--data` datasets and `--profile` files produced tracebacks instead of a clean
  error (exit code 2); empty profiles silently reported 0%.
- Rule titles containing control characters could inject terminal escape sequences.
- Write errors for `--html`/`--navigator` produced a traceback.
- Repeated `savedsearches.conf` stanzas became separate rules; they are now merged as
  Splunk does. A trailing `# ATT&CK:` comment no longer attaches to the last stanza.
- Sigma collections now honour `action: reset` and `action: repeat`.
- `gaps --limit` rejects negative values and `--fail-under` must be between 0 and 100.

### Security

- The HTML report and demo site set a Content-Security-Policy that blocks scripts and
  remote resources.
- Rule files larger than 2 MiB and hidden directories (`.git`, ...) are skipped.
- `refresh` validates the STIX bundle and never writes a dataset that fails to load.

## [0.3.0] - 2026-12-17

Initial release (untagged; commit `803b310`).

- Sigma and Splunk `savedsearches.conf` parsers.
- Coverage engine with sub-technique roll-up, terminal bingo card, scan summary and gap list.
- Threat profiles (JSON or plain text).
- Self-contained HTML heatmap and ATT&CK Navigator layer (v4.5) export.
- Offline dataset refresh from MITRE's STIX bundle.

[Unreleased]: https://github.com/elsyian/attack-bingo/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/elsyian/attack-bingo/compare/803b310...v0.4.0
[0.3.0]: https://github.com/elsyian/attack-bingo/tree/803b310
