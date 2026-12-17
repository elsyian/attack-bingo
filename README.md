# attack-bingo

**Your detection coverage against MITRE ATT&CK, scored like a bingo card.**

[![CI](https://github.com/elsyian/attack-bingo/actions/workflows/ci.yml/badge.svg)](https://github.com/elsyian/attack-bingo/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

Point `attack-bingo` at a folder of Sigma rules and Splunk saved searches. It maps them to ATT&CK
techniques and gives you a terminal bingo card, an HTML heatmap, an ATT&CK Navigator layer and a
ranked list of what to write next. Everything runs offline.

## Why I built this

I'm a cyber security consultant, and a lot of my work comes back to two questions: *what can we
actually detect?* and *what should we build next?* The usual answer is a spreadsheet that maps
rules to ATT&CK by hand, and it goes stale the week after someone writes it.

The rules already carry their own ATT&CK tags (Sigma `tags:`, Splunk ES annotations), so I wanted
something that reads them straight from the repo and gives an honest picture in a few seconds.
The bingo card is there to make it a bit more fun: "get a BINGO on Credential Access" turns out to
be a better sprint goal than "improve coverage". It's a small side project, not a product. The
[limitations](#limitations) section says what it doesn't do.

## Features

- **Reads real rule formats**
  - Sigma YAML: `attack.t1059.001` and `attack.execution` style tags, multi-document collections, and `status: deprecated` handling
  - Splunk `savedsearches.conf`: ES `action.correlationsearch.annotations` JSON, any `*mitre_attack` key, and `# ATT&CK: T1059.001` comments above a stanza. Searches with `disabled = 1` are ignored
- **Bingo card**: each tactic column holds its five highest-priority techniques. Cover all five and the column shouts `BINGO!`
- **HTML heatmap**: one self-contained file with inline CSS, no JavaScript and no CDN calls. You can email it or attach it to a ticket
- **ATT&CK Navigator layer** (layer format 4.5): the score is the number of rules per technique, and each technique lists its rule names as metadata
- **Gap list**: uncovered techniques, ranked by a bundled priority list. Add `--json` to feed it into a backlog
- **Threat profiles**: `--profile actor.json` measures coverage against one adversary's techniques. Its gaps go to the top of the gap list and show in red in the Navigator layer
- **Honest about edge cases**: it reports rules tagged only with a tactic, rules with no mapping, IDs newer than the bundled dataset, and YAML that won't parse, and none of these crash the run
- `--fail-under 30` returns a non-zero exit code when coverage drops below 30%, so you can use it as a CI gate
- One dependency (PyYAML). Everything else is standard library

## Quick start

```bash
git clone https://github.com/elsyian/attack-bingo.git
cd attack-bingo
python -m pip install .

attack-bingo card examples/rules
attack-bingo scan examples/rules --profile examples/profiles/ransomware-affiliate.json \
    --html report.html --navigator layer.json
attack-bingo gaps examples/rules --limit 10
```

You can also run it without installing: `python -m attack_bingo card examples/rules`.

### The bingo card

Output from the bundled example rules (19 Sigma rules and 9 Splunk searches):

```text
$ attack-bingo card examples/rules
                             A T T & C K   B I N G O

+---------------+---------------+---------------+---------------+---------------+
|     RECON     |  RESOURCE DEV | INITIAL ACCESS|   EXECUTION   |  PERSISTENCE  |
+---------------+---------------+---------------+---------------+---------------+
| [ ] T1595.002 | [ ] T1588.002 | [X] T1566.001 | [X] T1059.001 | [ ] T1078     |
| [ ] T1598     | [ ] T1583.001 | [ ] T1078     | [X] T1059.003 | [X] T1053.005 |
| [ ] T1589     | [ ] T1608     | [X] T1190     | [X] T1047     | [X] T1547.001 |
| [ ] T1592     | [ ] T1587     | [ ] T1566.002 | [X] T1053.005 | [X] T1133     |
| [ ] T1590     | [ ] T1585     | [X] T1133     | [X] T1204.002 | [X] T1543.003 |
+---------------+---------------+---------------+---------------+---------------+
|      0/5      |      0/5      |      3/5      |     BINGO!    |      4/5      |
+---------------+---------------+---------------+---------------+---------------+

+---------------+---------------+---------------+---------------+---------------+
|    PRIV ESC   |  DEF EVASION  |  CRED ACCESS  |   DISCOVERY   |  LATERAL MOVE |
+---------------+---------------+---------------+---------------+---------------+
| [ ] T1078     | [ ] T1078     | [X] T1003.001 | [X] T1087.002 | [X] T1021.001 |
| [X] T1055     | [X] T1055     | [X] T1558.003 | [X] T1482     | [ ] T1021.002 |
| [X] T1053.005 | [X] T1218.011 | [X] T1003.003 | [X] T1018     | [ ] T1570     |
| [X] T1547.001 | [X] T1562.001 | [X] T1003.006 | [X] T1069.002 | [ ] T1550.002 |
| [X] T1543.003 | [X] T1070.001 | [X] T1110.003 | [ ] T1082     | [ ] T1021.006 |
+---------------+---------------+---------------+---------------+---------------+
|      4/5      |      4/5      |     BINGO!    |      4/5      |      1/5      |
+---------------+---------------+---------------+---------------+---------------+

+---------------+---------------+---------------+---------------+
|   COLLECTION  |       C2      |     EXFIL     |     IMPACT    |
+---------------+---------------+---------------+---------------+
| [ ] T1560.001 | [ ] T1105     | [X] T1567.002 | [X] T1486     |
| [ ] T1005     | [ ] T1071.001 | [ ] T1048     | [X] T1490     |
| [ ] T1039     | [ ] T1219     | [ ] T1041     | [X] T1489     |
| [ ] T1074     | [ ] T1572     | [ ] T1029     | [ ] T1485     |
| [ ] T1114     | [ ] T1090     | [ ] T1020     | [ ] T1529     |
+---------------+---------------+---------------+---------------+
|      0/5      |      0/5      |      1/5      |      3/5      |
+---------------+---------------+---------------+---------------+

Legend: [X] detected  [~] parent covered via a sub-technique  [ ] gap
Coverage: 30/112 techniques (26.8%), 22 sub-techniques detected directly
2 x BINGO! -> Execution, Credential Access
```

When stdout is a terminal, covered squares are green and BINGOs are magenta. `NO_COLOR` and `--no-color` turn colour off.

### Scan with a threat profile (trimmed)

```text
$ attack-bingo scan examples/rules --profile examples/profiles/ransomware-affiliate.json --html examples/report.html --navigator examples/attack-bingo-layer.json
attack-bingo scan
Rules loaded : 28 (19 Sigma, 9 Splunk) - 26 enabled, 2 disabled/deprecated
Dataset      : ATT&CK Enterprise v16 subset (112 techniques, 52 sub-techniques)
Coverage     : 30/112 techniques (26.8%)

Per-tactic coverage
  Reconnaissance         --------------------  0/6    0.0%
  Resource Development   --------------------  0/6    0.0%
  Initial Access         ########------------  3/8   37.5%
  Execution              ##############------  5/7   71.4%  BINGO!
  Persistence            ########------------  5/12  41.7%
  Privilege Escalation   #######-------------  4/12  33.3%
  Defense Evasion        #####---------------  5/19  26.3%
  Credential Access      ########------------  4/10  40.0%  BINGO!
  Discovery              #####---------------  4/15  26.7%
  Lateral Movement       ###-----------------  1/6   16.7%
  Collection             --------------------  0/10   0.0%
  Command and Control    ##------------------  1/9   11.1%
  Exfiltration           ###-----------------  1/7   14.3%
  Impact                 #######-------------  3/9   33.3%

Threat profile: Ransomware affiliate (illustrative)
  18/24 profile techniques covered (75.0%)
  [X] T1133 External Remote Services
  [ ] T1078 Valid Accounts
  ...

Techniques not in the bundled dataset (still exported to Navigator)
  T1059.010  <- AutoIt Interpreter Running a Script From a Temp Folder

Rules tagged with a tactic but no technique
  discovery: Burst of Built-in Recon Commands

Rules with no ATT&CK mapping
  Ops - License Usage Report (splunk/savedsearches.conf)
...
HTML report     -> examples/report.html
Navigator layer -> examples/attack-bingo-layer.json  (import at https://mitre-attack.github.io/attack-navigator/)
```

The generated files are committed: [`examples/report.html`](examples/report.html) and
[`examples/attack-bingo-layer.json`](examples/attack-bingo-layer.json). To view the layer, open the
[ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/), choose *Open Existing Layer*,
then *Upload from local* and select the JSON file.

### What to build next

```text
$ attack-bingo gaps examples/rules --limit 8
High-priority detection gaps
rank  technique                                                tactics
  #3  T1078 Valid Accounts                                     defense-evasion, persistence, privilege-escalation, initial-access
 #16  T1105 Ingress Tool Transfer                              command-and-control
 #17  T1566.002 Phishing: Spearphishing Link                   initial-access
 #19  T1021.002 Remote Services: SMB/Windows Admin Shares      lateral-movement
 #20  T1570 Lateral Tool Transfer                              lateral-movement
 #24  T1036.005 Masquerading: Match Legitimate Resource Nam... defense-evasion
 #25  T1071.001 Application Layer Protocol: Web Protocols      command-and-control
 #26  T1219 Remote Access Software                             command-and-control
```

## How mapping works

| Source | Where technique IDs come from |
| --- | --- |
| Sigma `*.yml` / `*.yaml` | `tags:` entries such as `attack.t1059.001`. Tags like `attack.execution` are recorded as tactic-only. Group and software tags (`attack.g0016`, `attack.s0002`) are ignored |
| Splunk `savedsearches.conf` | `action.correlationsearch.annotations` (`{"mitre_attack": [...]}`), any key ending in `mitre_attack`, and `# ATT&CK: T1021.001, T1133` comments directly above a stanza |

The scoring rules:

- A rule tagged with a **sub-technique** (`T1003.001`) covers that sub-technique. It also marks the
  parent (`T1003`) as *partially covered*, shown as `[~]` on the card and amber in the heatmap.
- A rule tagged with a **parent** technique does not count as covering its sub-techniques.
- **Headline coverage** is counted at parent-technique level, so twenty PowerShell rules don't inflate it.
- **Disabled or deprecated** rules are listed but don't count as coverage. This applies to Sigma
  `status: deprecated` / `unsupported` and Splunk `disabled = 1`.
- **Bingo squares** for each tactic are its five highest-ranked techniques on the bundled priority
  list. Techniques that span several tactics, such as `T1078 Valid Accounts`, appear in each of those columns.
- **Technique IDs that aren't in the bundled dataset** are still exported to the Navigator layer,
  where Navigator places them, and they still count as partial coverage for their parent.

### Threat profiles

A profile is a JSON file `{"name": ..., "description": ..., "techniques": ["T1566.001", ...]}`.
Entries can also be `{"techniqueID": ...}` objects, so a trimmed Navigator layer works as a profile.
A plain `.txt` file with one ID per line also works. Both formats are in
[`examples/profiles/`](examples/profiles). The included ransomware profile is **illustrative**:
I put it together from tradecraft that public incident reports describe often, and it isn't
attributed to any group. For real work, use a group page from attack.mitre.org.

## Project layout

```
attack_bingo/
  attack.py         dataset loading + ID normalisation
  rules.py          Sigma and savedsearches.conf parsers
  coverage.py       the coverage engine (status, bingo, gaps, profiles)
  terminal.py       card / summary / gap renderers (ASCII + optional ANSI)
  html_report.py    self-contained HTML heatmap
  navigator.py      ATT&CK Navigator layer v4.5 export
  refresh.py        rebuild the dataset from MITRE's STIX bundle (offline)
  data/enterprise_subset.json
examples/           sample rules, profiles and generated outputs
tests/              unittest suite (no network)
```

Run the tests with `python -m unittest discover -s tests -v`.

## Limitations

- **The dataset is a subset.** `attack_bingo/data/enterprise_subset.json` covers all 14 Enterprise
  tactics, but only 112 commonly seen techniques plus 52 sub-techniques, based on ATT&CK v16. The
  full matrix has roughly 200 techniques and more than 400 sub-techniques, so the percentages
  describe this subset, not the whole of ATT&CK.
- **Refreshing from MITRE.** Download `enterprise-attack.json` from
  [mitre-attack/attack-stix-data](https://github.com/mitre-attack/attack-stix-data), then run:
  ```bash
  python -m attack_bingo.refresh enterprise-attack.json          # update names/tactics of the subset
  python -m attack_bingo.refresh enterprise-attack.json --all    # use the full matrix
  ```
  The refresh skips revoked and deprecated objects and keeps your priority list.
- **The priority list is opinionated.** It's my own ranking, loosely based on techniques that
  public threat reports mention most often. Edit the `priority` array to fit your environment.
- **Tags aren't detections.** The tool trusts the ATT&CK tags on each rule. It can't tell whether
  a rule actually fires, how noisy it is, or whether the log source is collected. Treat the
  coverage figure as a starting point for a conversation rather than a guarantee.
- It doesn't yet parse other formats such as Elastic, KQL or Chronicle YARA-L.

## Roadmap

- [ ] Elastic detection-rule TOML and Microsoft Sentinel analytic-rule YAML parsers
- [ ] Weight coverage by data-source availability (ATT&CK data components)
- [ ] `attack-bingo diff old/ new/` to show coverage change between two commits in a PR comment
- [ ] Load group profiles straight from the STIX bundle (`--group G0016`)
- [ ] Optional confidence score per rule (`level`, `status`) instead of a binary hit

## Licence and attribution

MIT. See [LICENSE](LICENSE).

MITRE ATT&CK&reg; is a registered trademark of The MITRE Corporation. The technique and tactic
data in this repository is derived from ATT&CK and used under the
[ATT&CK Terms of Use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).
This project is not affiliated with or endorsed by MITRE.
