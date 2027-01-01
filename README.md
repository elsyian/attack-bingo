# attack-bingo

**Your detection coverage against MITRE ATT&CK, scored like a bingo card.**

[![CI](https://github.com/elsyian/attack-bingo/actions/workflows/ci.yml/badge.svg)](https://github.com/elsyian/attack-bingo/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![type checked: mypy](https://img.shields.io/badge/type%20checked-mypy-blue)](https://mypy-lang.org/)
[![coverage ≥ 90%](https://img.shields.io/badge/coverage-%E2%89%A5%2090%25-brightgreen)](.github/workflows/ci.yml)

Point `attack-bingo` at a folder of Sigma rules, Microsoft Sentinel analytics rules and Splunk
saved searches. It maps them to ATT&CK techniques and gives you a terminal bingo card, an HTML
heatmap, an ATT&CK Navigator layer and a ranked list of what to write next. Everything runs
offline.

**[Live demo](https://elsyian.github.io/attack-bingo/)** (HTML report and Navigator layer for the
example rules) · **[Read the write-up: Measuring detection coverage honestly](docs/WRITEUP.md)**

![The attack-bingo card for the bundled example rules: fourteen tactic columns of five technique squares, covered squares in green and five columns showing BINGO](docs/img/card.svg)

## Why I built this

Two questions come up whenever I look at a detection rule set: *what can these rules actually
detect?* and *what should be written next?* The usual answer is a spreadsheet that maps rules
to ATT&CK by hand, and it goes out of date as soon as the next rule is merged.

The rules already carry their own ATT&CK tags (Sigma `tags:`, Sentinel `relevantTechniques`,
Splunk ES annotations), so I wanted something that reads them straight from the repository
and gives an honest picture in a few seconds. The bingo card is there to make it a bit more
fun: "get a BINGO on Credential Access" is a better goal than "improve coverage". It is a small
side project, not a product, and the [limitations](#limitations) section says what it does
not do.

## Features

- **Reads real rule formats**
  - **Sigma** YAML: `attack.t1059.001` and `attack.execution` style tags, rule collections
    (`action: global` / `reset` / `repeat`) and `status: deprecated` handling
  - **Microsoft Sentinel** analytics rules in the Azure-Sentinel YAML format:
    `relevantTechniques` and `tactics` (`CredentialAccess` style)
  - **Splunk** `savedsearches.conf`: ES `action.correlationsearch.annotations` JSON, any
    `*mitre_attack` key, and `# ATT&CK: T1059.001` comments above a stanza. Searches with
    `disabled = 1` are ignored
- **Bingo card**: each tactic column holds its five highest-priority techniques. Cover all five
  and the column shouts `BINGO!`
- **HTML heatmap**: one self-contained file with inline CSS, no JavaScript, no external
  requests and a strict Content-Security-Policy. You can email it or attach it to a ticket
- **ATT&CK Navigator layer** (layer format 4.5): the score is the number of rules per technique,
  and each technique lists its rule names as metadata
- **Gap list** ranked by a bundled priority list, with `--json` output for a backlog
- **Threat profiles**: `--profile actor.json` measures coverage against one adversary's
  techniques. Its gaps go to the top of the gap list and show in red in the Navigator layer
- **`--strict` mode** turns off sub-technique roll-up, so you can see the optimistic and the
  pessimistic number side by side
- **Honest about data quality**: it reports rules tagged only with a tactic, rules with no
  mapping, IDs outside the bundled dataset, tactic tags that are not ATT&CK tactics (such as
  `attack.defence_evasion`) and files that do not parse. None of these crash the run
- **CI gates**: `--fail-under 30` and `--fail-under-profile 80` return exit code 1 when coverage
  drops below the threshold
- Treats rule files as untrusted input (`yaml.safe_load` only, size limits, escaped HTML,
  terminal escape sequences stripped). One dependency (PyYAML)

## Install

Python 3.10 or newer.

```bash
python -m pip install git+https://github.com/elsyian/attack-bingo.git
```

or from a clone:

```bash
git clone https://github.com/elsyian/attack-bingo.git
cd attack-bingo
python -m pip install .
```

You can also run it from a clone without installing: `python -m attack_bingo card examples/rules`.

## Quick start

```bash
attack-bingo card examples/rules
attack-bingo scan examples/rules --profile examples/profiles/ransomware-affiliate.json \
    --html report.html --navigator layer.json
attack-bingo gaps examples/rules --limit 10
```

## Usage

```text
attack-bingo {scan,card,gaps} RULES [--profile FILE] [--data FILE] [--strict] [--color | --no-color]

  scan   coverage summary; --html FILE, --navigator FILE, --title TEXT,
         --fail-under PCT, --fail-under-profile PCT
  card   the bingo card
  gaps   ranked uncovered techniques; --limit N (0 = all), --all, --json

attack-bingo diff OLD NEW [--format text|md|json] [--fail-on-loss] [--data FILE] [--strict]

  diff   techniques that gained or lost coverage between two rule sets
```

`RULES` is a folder (searched recursively, hidden folders skipped) or a single rule file.

### Scan with a threat profile (trimmed)

The bundled examples are 19 Sigma rules, 3 Sentinel rules and 9 Splunk searches:

```text
$ attack-bingo scan examples/rules --profile examples/profiles/ransomware-affiliate.json --html examples/report.html --navigator examples/attack-bingo-layer.json
attack-bingo scan
Rules loaded : 31 (19 Sigma, 3 Sentinel, 9 Splunk) - 29 enabled, 2 disabled/deprecated
Dataset      : ATT&CK Enterprise v16 subset (112 techniques, 52 sub-techniques)
Coverage     : 33/112 techniques (29.5%)

Per-tactic coverage
  Reconnaissance         --------------------  0/6    0.0%
  Resource Development   --------------------  0/6    0.0%
  Initial Access         ##########----------  4/8   50.0%
  Execution              ##############------  5/7   71.4%  BINGO!
  Persistence            ##########----------  6/12  50.0%  BINGO!
  Privilege Escalation   ########------------  5/12  41.7%  BINGO!
  Defense Evasion        ######--------------  6/19  31.6%  BINGO!
  Credential Access      ########------------  4/10  40.0%  BINGO!
  Discovery              #####---------------  4/15  26.7%
  Lateral Movement       ###-----------------  1/6   16.7%
  Collection             ##------------------  1/10  10.0%
  Command and Control    ####----------------  2/9   22.2%
  Exfiltration           ###-----------------  1/7   14.3%
  Impact                 #######-------------  3/9   33.3%

Threat profile: Ransomware affiliate (illustrative)
  20/24 profile techniques covered (83.3%)
  [X] T1133 External Remote Services
  [~] T1078 Valid Accounts
  ...

Techniques not in the bundled dataset (still exported to Navigator)
  T1059.010  <- AutoIt Interpreter Running a Script From a Temp Folder
  T1114.003  <- Inbox Rule Forwarding or Redirecting Mail

Rules tagged with a tactic but no technique
  discovery: Burst of Built-in Recon Commands

Rules with no ATT&CK mapping
  Ops - License Usage Report (splunk/savedsearches.conf)
...
HTML report     -> examples/report.html
Navigator layer -> examples/attack-bingo-layer.json  (import at https://mitre-attack.github.io/attack-navigator/)
```

The generated files are committed: [`examples/report.html`](examples/report.html) and
[`examples/attack-bingo-layer.json`](examples/attack-bingo-layer.json), and the same report is
published as the [live demo](https://elsyian.github.io/attack-bingo/). To view a layer, open the
[ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/), choose *Open Existing Layer*,
then *Upload from local* and select the JSON file.

### What to build next

With a threat profile loaded, the profile's gaps come first:

![attack-bingo gaps output: ten uncovered techniques ranked by priority, the first four marked as threat-profile gaps](docs/img/gaps.svg)

`attack-bingo gaps examples/rules --json` prints the same list as JSON
(`id`, `name`, `tactics`, `priority`, `in_profile`).

### Strict mode

By default a parent technique counts when any of its sub-techniques has a rule. In the examples a
single Sentinel rule tagged `T1078.004` (Cloud Accounts) therefore fills the *Valid Accounts*
square in four tactic columns. `--strict` only counts direct mappings:

![attack-bingo card with --strict: Valid Accounts squares no longer count, coverage drops to 13 of 112 techniques and only two BINGOs remain](docs/img/card-strict.svg)

The default is an upper bound and `--strict` a lower bound; the truth is somewhere between. The
[write-up](docs/WRITEUP.md#sub-technique-roll-up) explains why I report both.

### Comparing two rule sets

`diff` shows what a change to the rules does, technique by technique. Here one copy of the example
rules is missing the Kerberoasting rule and the other is missing the Rclone rule:

```text
$ attack-bingo diff old/ new/
Coverage change
  32 -> 32 of 112 techniques (28.6% -> 28.6%, +0.0 points)

Reduced (2)
  - T1567 Exfiltration Over Web Service: partial -> none
      Rclone Copying Data to a Cloud Storage Remote
  - T1567.002 Exfiltration Over Web Service: Exfiltration to Cloud Storage: covered -> none
      Rclone Copying Data to a Cloud Storage Remote

Improved (2)
  + T1558 Steal or Forge Kerberos Tickets: none -> partial
      Kerberos Service Ticket Requested With RC4 Encryption
  + T1558.003 Steal or Forge Kerberos Tickets: Kerberoasting: none -> covered
      Kerberos Service Ticket Requested With RC4 Encryption
```

The headline percentage didn't move, which is why `diff` lists techniques rather than comparing
totals.

### Using it in CI

```bash
attack-bingo scan detections/ --profile profiles/our-adversaries.json \
    --fail-under 25 --fail-under-profile 80 --no-color
```

To stop a pull request from removing coverage, compare it with the base branch. This needs
`fetch-depth: 0` on the checkout step:

```yaml
- env:
    BASE: ${{ github.base_ref }}
  run: |
    git worktree add ../base "origin/$BASE"
    attack-bingo diff ../base/detections detections --format md --fail-on-loss >> "$GITHUB_STEP_SUMMARY"
```

Exit codes: `0` success, `1` below a `--fail-under*` threshold or coverage lost
with `--fail-on-loss`, `2` bad input (missing path,
malformed dataset or profile, unwritable output).

## How it works

| Source | Where technique IDs come from |
| --- | --- |
| Sigma `*.yml` / `*.yaml` | `tags:` entries such as `attack.t1059.001`. Tags like `attack.execution` are recorded as tactic-only. Group and software tags (`attack.g0016`, `attack.s0002`) are ignored |
| Sentinel `*.yaml` | `relevantTechniques` (`T1078.004`); `tactics` (`InitialAccess`) are recorded as tactics. The legacy `PreAttack` tactic is ignored. A YAML document is treated as Sentinel when it has `name` and `query` plus `relevantTechniques`, `tactics` or `kind`, and no Sigma `logsource`/`detection` |
| Splunk `savedsearches.conf` | `action.correlationsearch.annotations` (`{"mitre_attack": [...]}`), any key ending in `mitre_attack`, and `# ATT&CK: T1021.001, T1133` comments directly above a stanza. Repeated stanzas are merged |

The scoring rules:

- A rule tagged with a **sub-technique** (`T1003.001`) covers that sub-technique. It also marks
  the parent (`T1003`) as *partially covered*, shown as `[~]` on the card and amber in the
  heatmap. Partial counts towards coverage unless you pass `--strict`.
- A rule tagged with a **parent** technique does not count as covering its sub-techniques.
- **Headline coverage** is counted at parent-technique level, so twenty PowerShell rules don't
  inflate it.
- **Disabled or deprecated** rules are listed but don't count. This applies to Sigma
  `status: deprecated` / `unsupported` and Splunk `disabled = 1`.
- **Bingo squares** for each tactic are its five highest-ranked techniques on the bundled
  priority list. Techniques that span several tactics, such as `T1078 Valid Accounts`, appear
  in each of those columns.
- **Technique IDs that aren't in the bundled dataset** are still exported to the Navigator
  layer, where Navigator places them, and still count as partial coverage for their parent.

### Threat profiles

A profile is a JSON file `{"name": ..., "description": ..., "techniques": ["T1566.001", ...]}`.
Entries can also be `{"techniqueID": ...}` objects, so a trimmed Navigator layer works as a
profile. A plain `.txt` file with one ID per line also works. Both formats are in
[`examples/profiles/`](examples/profiles). The included ransomware profile is **illustrative**:
I put it together from tradecraft that public incident reports describe often, and it isn't
attributed to any group. For real use, take a group page from attack.mitre.org.

### Project layout

```
attack_bingo/
  attack.py         dataset loading, validation and ID normalisation
  rules.py          Sigma, Sentinel and savedsearches.conf parsers
  coverage.py       the coverage engine (status, strict mode, bingo, gaps, profiles)
  diff.py           compares two coverage reports
  terminal.py       card / summary / gap renderers (ASCII + optional ANSI)
  html_report.py    self-contained HTML heatmap
  navigator.py      ATT&CK Navigator layer v4.5 export
  refresh.py        rebuild the dataset from MITRE's STIX bundle (offline)
  data/enterprise_subset.json
examples/           sample rules, profiles and generated outputs
scripts/            build_site.py for the GitHub Pages demo
tests/              unittest suite (no network)
docs/               write-up and screenshots
```

## Limitations

- **Tags aren't detections.** The tool trusts the ATT&CK tags on each rule. It can't tell whether
  a rule fires, how noisy it is, or whether the log source is collected. The numbers are
  *claimed* coverage: a starting point for a conversation, not a guarantee. See the
  [write-up](docs/WRITEUP.md).
- **`diff` only sees the dataset.** Rules tagged with techniques outside the bundled subset don't
  appear in a diff; use `--data` with a full dataset if that matters.
- **The dataset is a subset.** `attack_bingo/data/enterprise_subset.json` covers all 14
  Enterprise tactics but only 112 commonly seen techniques plus 52 sub-techniques, based on
  ATT&CK v16. The full matrix has roughly 200 techniques and more than 400 sub-techniques, so
  the percentages describe this subset, not the whole of ATT&CK.
- **Refreshing from MITRE.** Download `enterprise-attack.json` from
  [mitre-attack/attack-stix-data](https://github.com/mitre-attack/attack-stix-data), then run:
  ```bash
  python -m attack_bingo.refresh enterprise-attack.json          # update names/tactics of the subset
  python -m attack_bingo.refresh enterprise-attack.json --all    # use the full matrix
  ```
  The refresh skips revoked and deprecated objects, keeps the priority list and refuses to
  write a dataset that would not load.
- **The priority list is opinionated.** It's my own ranking, loosely based on techniques that
  public threat reports mention most often. Edit the `priority` array to fit your environment.
- **Sentinel support covers the repository YAML format** (`relevantTechniques`). ARM/JSON
  exports and Elastic, Chronicle or other formats are not parsed yet.

## Roadmap

- [x] Microsoft Sentinel analytics-rule YAML parser (0.4.0)
- [x] Strict mode without sub-technique roll-up (0.4.0)
- [ ] Elastic detection-rule TOML parser
- [ ] Sentinel ARM template (JSON export) support
- [ ] Weight coverage by data-source availability (ATT&CK data components)
- [x] `attack-bingo diff old/ new/` to show coverage change between two rule sets (unreleased)
- [ ] Load group profiles straight from the STIX bundle (`--group G0016`)
- [ ] Optional confidence score per rule (`level`, `status`) instead of a binary hit

## Contributing

Issues and pull requests are welcome; please use the issue templates. To set up a development
environment:

```bash
python -m pip install -e . ruff mypy types-PyYAML coverage build twine
python -m ruff check . && python -m ruff format --check .
python -m mypy
python -m coverage run -m unittest discover -s tests && python -m coverage report
```

CI runs the same checks on Python 3.10 and 3.12, and builds and checks the package. Coverage
must stay at or above 90%. Tests must not use the network.

## Releasing

Releases are automated by [`.github/workflows/release.yml`](.github/workflows/release.yml):
pushing a tag such as `v0.4.0` builds the sdist and wheel, checks them with `twine`, creates a
GitHub Release with the files attached and publishes to PyPI.

Publishing uses PyPI **trusted publishing** (OIDC), so no API token is stored in the
repository. Before the first release the owner must configure it once on pypi.org: add a
*pending publisher* for the project `attack-bingo` with owner `elsyian`, repository
`attack-bingo`, workflow `release.yml` and environment `pypi`, and create a `pypi` environment
in the repository settings. Until then the PyPI job will fail and the package stays
unpublished. Update `CHANGELOG.md` and the version in `pyproject.toml` and
`attack_bingo/__init__.py` before tagging; the workflow refuses a tag that does not match.

## Security

See [SECURITY.md](SECURITY.md) for supported versions and how to report a vulnerability
privately.

## Licence and attribution

MIT. See [LICENSE](LICENSE).

MITRE ATT&CK&reg; is a registered trademark of The MITRE Corporation. The technique and tactic
data in this repository is derived from ATT&CK and used under the
[ATT&CK Terms of Use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).
This project is not affiliated with or endorsed by MITRE.
