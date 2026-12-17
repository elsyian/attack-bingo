# Commit plan

A suggested order for building this repo up in small, reviewable commits. It is a guide only:
make each commit yourself as you work through the code, run the tests before each one, and
adjust the messages to match what you actually changed.

1. `chore: initial project skeleton`
   - `pyproject.toml`, `LICENSE`, `.gitignore`, `attack_bingo/__init__.py`, `attack_bingo/__main__.py`, short `README.md`

2. `feat(data): add curated ATT&CK Enterprise subset and dataset loader`
   - `attack_bingo/data/enterprise_subset.json`, `attack_bingo/attack.py`, `tests/__init__.py`, `tests/test_attack.py`

3. `feat(rules): parse Sigma rule tags into techniques and tactics`
   - `attack_bingo/rules.py` (Sigma part), `examples/rules/sigma/*.yml` (first handful), `tests/test_rules.py`

4. `feat(rules): support Splunk savedsearches.conf annotations and ATT&CK comments`
   - `attack_bingo/rules.py` (Splunk part), `examples/rules/splunk/savedsearches.conf`, `tests/test_rules.py`

5. `feat(coverage): compute technique and tactic coverage with sub-technique roll-up`
   - `attack_bingo/coverage.py`, `tests/test_coverage.py`

6. `feat(cli): add terminal bingo card and card command`
   - `attack_bingo/terminal.py`, `attack_bingo/cli.py`

7. `feat(gaps): rank uncovered techniques by bundled priority list`
   - `attack_bingo/coverage.py`, `attack_bingo/terminal.py`, `attack_bingo/cli.py` (`gaps` command, `--json`)

8. `feat(profile): measure coverage against a threat-actor profile`
   - `attack_bingo/profile.py`, `examples/profiles/ransomware-affiliate.json`, `examples/profiles/phishing-initial-access.txt`, `tests/test_outputs.py` (profile tests)

9. `feat(navigator): export ATT&CK Navigator v4.5 layer`
   - `attack_bingo/navigator.py`, `tests/test_outputs.py` (navigator tests)

10. `feat(html): self-contained HTML heatmap report`
    - `attack_bingo/html_report.py`, `tests/test_outputs.py` (HTML tests)

11. `feat(data): add offline refresh from MITRE STIX bundle`
    - `attack_bingo/refresh.py`, `tests/test_outputs.py` (refresh test)

12. `test: add remaining sample rules and edge cases`
    - remaining `examples/rules/sigma/*.yml` (deprecated rule, tactic-only rule, out-of-dataset ID)

13. `ci: run tests on Python 3.9 and 3.12`
    - `.github/workflows/ci.yml`

14. `fix(cli): degrade gracefully on legacy console encodings`
    - `attack_bingo/terminal.py`, `tests/test_outputs.py`

15. `docs: full README with real output, generated example report and layer`
    - `README.md`, `examples/report.html`, `examples/attack-bingo-layer.json`, `COMMIT_PLAN.md`
