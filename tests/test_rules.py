import tempfile
import textwrap
import unittest
from pathlib import Path

from attack_bingo.rules import (
    load_rules,
    normalise_sentinel_tactic,
    parse_savedsearches_text,
    parse_sentinel_text,
    parse_sigma_text,
    parse_yaml_rules,
    split_sigma_tags,
)

EXAMPLES = Path(__file__).resolve().parent.parent / "examples" / "rules"

SIGMA = textwrap.dedent(
    """
    title: Test Rule
    id: 11111111-2222-3333-4444-555555555555
    status: test
    tags:
        - attack.execution
        - attack.t1059.001
        - attack.T1027
        - attack.g0016
        - attack.s0002
        - cve.2021-44228
    logsource:
        category: process_creation
        product: windows
    detection:
        sel:
            Image|endswith: '\\powershell.exe'
        condition: sel
    level: high
    """
)


class SigmaTests(unittest.TestCase):
    def test_tags_split_into_techniques_and_tactics(self):
        rs = parse_sigma_text(SIGMA, "x.yml")
        self.assertEqual(len(rs.rules), 1)
        rule = rs.rules[0]
        self.assertEqual(rule.techniques, ["T1059.001", "T1027"])
        self.assertEqual(rule.tactics, ["execution"])
        self.assertEqual(rule.level, "high")
        self.assertTrue(rule.enabled)

    def test_group_and_software_tags_ignored(self):
        techniques, tactics = split_sigma_tags(["attack.g0016", "attack.s0002", "attack.lateral_movement", 42])
        self.assertEqual(techniques, [])
        self.assertEqual(tactics, ["lateral-movement"])

    def test_deprecated_rules_are_disabled(self):
        rs = parse_sigma_text(SIGMA.replace("status: test", "status: deprecated"), "x.yml")
        self.assertFalse(rs.rules[0].enabled)

    def test_invalid_yaml_becomes_warning(self):
        rs = parse_sigma_text("title: a\ndescription: broken: yaml: here\n  - [", "bad.yml")
        self.assertEqual(rs.rules, [])
        self.assertEqual(len(rs.warnings), 1)

    def test_non_sigma_yaml_is_skipped(self):
        rs = parse_sigma_text("name: ci\non: push\n", "workflow.yml")
        self.assertEqual(rs.rules, [])
        self.assertEqual(rs.warnings, [])

    def test_collection_with_global_document(self):
        text = textwrap.dedent(
            """
            action: global
            title: Shared Title
            tags: [attack.t1003.001]
            detection:
                condition: sel
            ---
            logsource: {product: windows, category: process_access}
            detection: {sel: {TargetImage|endswith: lsass.exe}, condition: sel}
            ---
            logsource: {product: windows, service: sysmon}
            detection: {sel: {EventID: 10}, condition: sel}
            """
        )
        rs = parse_sigma_text(text, "c.yml")
        self.assertEqual(len(rs.rules), 2)
        self.assertTrue(all(r.techniques == ["T1003.001"] for r in rs.rules))


CONF = textwrap.dedent(
    r"""
    [default]
    dispatch.earliest_time = -24h

    [ES Annotated]
    action.correlationsearch.annotations = {"mitre_attack": ["T1003.006", "t1078"], "cis20": ["CIS 10"]}
    search = index=x

    # ATT&CK: T1110.003
    [Commented Above]
    search = index=wineventlog \
        EventCode=4625 \
        | stats count

    [Custom Key]
    mitre_attack = T1489, T1562.001
    search = index=y

    # ATT&CK: T1110
    [Disabled One]
    disabled = 1
    search = index=z

    [Untagged]
    search = index=_internal
    """
)


class SplunkTests(unittest.TestCase):
    def setUp(self):
        self.rules = {r.name: r for r in parse_savedsearches_text(CONF, "savedsearches.conf").rules}

    def test_default_stanza_skipped(self):
        self.assertNotIn("default", self.rules)
        self.assertEqual(len(self.rules), 5)

    def test_annotations_json(self):
        self.assertEqual(self.rules["ES Annotated"].techniques, ["T1003.006", "T1078"])

    def test_comment_above_stanza_and_continuation(self):
        self.assertEqual(self.rules["Commented Above"].techniques, ["T1110.003"])
        self.assertEqual(self.rules["Custom Key"].techniques, ["T1489", "T1562.001"])

    def test_disabled_and_untagged(self):
        self.assertFalse(self.rules["Disabled One"].enabled)
        self.assertEqual(self.rules["Disabled One"].techniques, ["T1110"])
        self.assertEqual(self.rules["Untagged"].techniques, [])

    def test_malformed_annotations_fall_back_to_regex(self):
        rs = parse_savedsearches_text("[x]\naction.correlationsearch.annotations = {mitre_attack: T1486\n", "s.conf")
        self.assertEqual(rs.rules[0].techniques, ["T1486"])


SENTINEL = textwrap.dedent(
    """
    id: 0bb6a7f1-5b17-4bd1-99f4-0de4224749a3
    name: Sentinel Test Rule
    severity: High
    queryFrequency: 1h
    queryPeriod: 1h
    triggerOperator: gt
    triggerThreshold: 0
    tactics:
      - CredentialAccess
      - CommandAndControl
      - PreAttack
    relevantTechniques:
      - T1110.003
      - t1078.004
      - T1110.003
      - not-an-id
    query: |
      SigninLogs | where ResultType == "50126"
    kind: Scheduled
    """
)


class SentinelTests(unittest.TestCase):
    def test_fields_are_mapped(self):
        rs = parse_sentinel_text(SENTINEL, "s.yaml")
        self.assertEqual(len(rs.rules), 1)
        rule = rs.rules[0]
        self.assertEqual(rule.fmt, "sentinel")
        self.assertEqual(rule.name, "Sentinel Test Rule")
        self.assertEqual(rule.techniques, ["T1110.003", "T1078.004"])
        self.assertEqual(rule.tactics, ["credential-access", "command-and-control"])
        self.assertEqual(rule.level, "High")
        self.assertTrue(rule.enabled)

    def test_tactic_spellings(self):
        self.assertEqual(normalise_sentinel_tactic("DefenseEvasion"), "defense-evasion")
        self.assertEqual(normalise_sentinel_tactic("Lateral Movement"), "lateral-movement")
        self.assertIsNone(normalise_sentinel_tactic("PreAttack"))

    def test_tactic_only_rule(self):
        text = SENTINEL.split("relevantTechniques:")[0] + "query: x\nkind: NRT\n"
        rule = parse_sentinel_text(text, "s.yaml").rules[0]
        self.assertEqual(rule.techniques, [])
        self.assertEqual(rule.tactics, ["credential-access", "command-and-control"])

    def test_yaml_router_tells_sigma_and_sentinel_apart(self):
        self.assertEqual(parse_yaml_rules(SENTINEL, "a.yaml").rules[0].fmt, "sentinel")
        self.assertEqual(parse_yaml_rules(SIGMA, "b.yml").rules[0].fmt, "sigma")
        # A Sigma rule that happens to have a "name" and "query" field stays Sigma.
        hybrid = SIGMA + "name: x\nquery: y\n"
        self.assertEqual(parse_yaml_rules(hybrid, "c.yml").rules[0].fmt, "sigma")

    def test_missing_name_is_a_warning(self):
        rs = parse_sentinel_text(SENTINEL.replace("name: Sentinel Test Rule", "name: 42"), "s.yaml")
        self.assertEqual(rs.rules, [])
        self.assertEqual(len(rs.warnings), 1)

    def test_invalid_yaml(self):
        rs = parse_sentinel_text("name: [unclosed", "s.yaml")
        self.assertEqual(rs.rules, [])
        self.assertEqual(len(rs.warnings), 1)


class LoaderTests(unittest.TestCase):
    def test_load_examples(self):
        rs = load_rules(EXAMPLES)
        self.assertEqual(rs.warnings, [])
        formats = {r.fmt for r in rs.rules}
        self.assertEqual(formats, {"sigma", "splunk", "sentinel"})
        self.assertGreaterEqual(sum(1 for r in rs.rules if r.fmt == "sigma"), 15)

    def test_single_file_and_missing_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "one.yml"
            path.write_text(SIGMA, encoding="utf-8")
            rs = load_rules(path)
            self.assertEqual(rs.rules[0].source, "one.yml")
        with self.assertRaises(FileNotFoundError):
            load_rules(Path(tmp) / "nope")


if __name__ == "__main__":
    unittest.main()
