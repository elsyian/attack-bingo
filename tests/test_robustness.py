"""Regression tests for hostile, malformed and edge-case input."""

import io
import json
import os
import tempfile
import textwrap
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from attack_bingo import rules as rules_module
from attack_bingo.attack import find_technique_ids, load_matrix, matrix_from_dict
from attack_bingo.cli import main
from attack_bingo.coverage import analyse
from attack_bingo.html_report import render_html
from attack_bingo.profile import ThreatProfile, load_profile
from attack_bingo.refresh import convert_stix
from attack_bingo.refresh import main as refresh_main
from attack_bingo.rules import Rule, RuleSet, load_rules, parse_savedsearches_text, parse_sigma_text
from attack_bingo.terminal import render_summary, sanitise, want_colour

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "examples" / "rules"

MINIMAL_SIGMA = textwrap.dedent(
    """
    title: Minimal
    tags: [attack.t1486]
    logsource: {product: windows}
    detection: {sel: {EventID: 1}, condition: sel}
    """
)


def run_cli(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class SigmaRobustnessTests(unittest.TestCase):
    def test_impossible_timestamp_is_a_warning_not_a_crash(self):
        # PyYAML raises ValueError (not YAMLError) when it builds this date.
        rs = parse_sigma_text(MINIMAL_SIGMA + "date: 2025-13-45\n", "bad-date.yml")
        self.assertEqual(rs.rules, [])
        self.assertEqual(len(rs.warnings), 1)
        self.assertIn("invalid YAML", rs.warnings[0].message)

    def test_unsafe_yaml_tags_are_rejected(self):
        text = "title: !!python/object/apply:os.system ['echo pwned']\ntags: [attack.t1486]\ndetection: {}\n"
        rs = parse_sigma_text(text, "evil.yml")
        self.assertEqual(rs.rules, [])
        self.assertEqual(len(rs.warnings), 1)

    def test_non_string_title_is_skipped_with_warning(self):
        rs = parse_sigma_text(MINIMAL_SIGMA.replace("title: Minimal", "title: [a, b]"), "t.yml")
        self.assertEqual(rs.rules, [])
        self.assertIn("title", rs.warnings[0].message)

    def test_scalar_tags_value(self):
        rs = parse_sigma_text(MINIMAL_SIGMA.replace("tags: [attack.t1486]", "tags: attack.t1490"), "s.yml")
        self.assertEqual(rs.rules[0].techniques, ["T1490"])

    def test_collection_reset_and_repeat(self):
        text = textwrap.dedent(
            """
            action: global
            title: From Global
            tags: [attack.t1003.001]
            ---
            logsource: {product: windows}
            detection: {sel: {a: 1}, condition: sel}
            ---
            action: reset
            ---
            title: Standalone
            tags: [attack.t1486]
            logsource: {product: windows}
            detection: {sel: {b: 1}, condition: sel}
            ---
            action: repeat
            tags: [attack.t1490]
            """
        )
        rs = parse_sigma_text(text, "c.yml")
        self.assertEqual(
            [(r.name, r.techniques) for r in rs.rules],
            [
                ("From Global", ["T1003.001"]),
                ("Standalone (#2)", ["T1486"]),
                ("Standalone (#3)", ["T1490"]),
            ],
        )


class SplunkRobustnessTests(unittest.TestCase):
    def test_annotation_values_of_unexpected_types(self):
        conf = textwrap.dedent(
            """
            [Int]
            action.correlationsearch.annotations = {"mitre_attack": 5}
            [Dict]
            action.correlationsearch.annotations = {"mitre_attack": {"id": "T1486"}}
            [List at top level]
            action.correlationsearch.annotations = ["T1490"]
            [Scalar string]
            action.correlationsearch.annotations = {"mitre_attack": "T1489"}
            """
        )
        rules = {r.name: r.techniques for r in parse_savedsearches_text(conf, "s.conf").rules}
        self.assertEqual(rules["Int"], [])
        self.assertEqual(rules["Dict"], [])
        self.assertEqual(rules["List at top level"], ["T1490"])
        self.assertEqual(rules["Scalar string"], ["T1489"])

    def test_repeated_stanza_is_merged(self):
        conf = "[Same]\nmitre_attack = T1486\n\n[Other]\nsearch = x\n\n[Same]\ndisabled = 1\n"
        rules = parse_savedsearches_text(conf, "s.conf").rules
        self.assertEqual([r.name for r in rules], ["Same", "Other"])
        self.assertEqual(rules[0].techniques, ["T1486"])
        self.assertFalse(rules[0].enabled)

    def test_trailing_comment_is_not_attached_to_last_stanza(self):
        conf = "[Last]\nsearch = x\n# ATT&CK: T1486\n"
        self.assertEqual(parse_savedsearches_text(conf, "s.conf").rules[0].techniques, [])


class LoaderRobustnessTests(unittest.TestCase):
    def test_hidden_directories_and_other_files_are_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".git").mkdir()
            (root / ".git" / "rule.yml").write_text(MINIMAL_SIGMA, encoding="utf-8")
            (root / "notes.txt").write_text("T1486", encoding="utf-8")
            (root / "real.yml").write_text(MINIMAL_SIGMA, encoding="utf-8")
            rs = load_rules(root)
        self.assertEqual([r.source for r in rs.rules], ["real.yml"])

    def test_oversized_files_are_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "big.yml").write_text(MINIMAL_SIGMA, encoding="utf-8")
            with mock.patch.object(rules_module, "MAX_RULE_FILE_BYTES", 10):
                rs = load_rules(tmp)
        self.assertEqual(rs.rules, [])
        self.assertIn("larger than", rs.warnings[0].message)

    def test_undecodable_file_is_a_warning(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "latin1.yml").write_bytes(b"title: caf\xe9\n")
            rs = load_rules(tmp)
        self.assertEqual(rs.warnings[0].source, "latin1.yml")


class DatasetTests(unittest.TestCase):
    def test_malformed_dataset_raises_value_error(self):
        bad_inputs: list[object] = [{}, {"tactics": [], "techniques": [{"id": "T1"}]}, []]
        for bad in bad_inputs:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                matrix_from_dict(bad)

    def test_unknown_tactic_in_dataset_is_rejected(self):
        raw = {
            "tactics": [{"id": "TA0002", "shortname": "execution", "name": "Execution"}],
            "techniques": [{"id": "T1059", "name": "CSI", "tactics": ["exectuion"]}],
        }
        with self.assertRaisesRegex(ValueError, "exectuion"):
            matrix_from_dict(raw)

    def test_cli_reports_bad_dataset_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "d.json"
            data.write_text(json.dumps({"tactics": "nope"}), encoding="utf-8")
            code, _, err = run_cli("card", str(RULES), "--data", str(data))
        self.assertEqual(code, 2)
        self.assertIn("not a valid attack-bingo dataset", err)

    def test_underscore_ids_in_free_text(self):
        self.assertEqual(find_technique_ids("see T1059_001 and t1003"), ["T1059.001", "T1003"])


class ProfileRobustnessTests(unittest.TestCase):
    def _write(self, name: str, content: str) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / name
        path.write_text(content, encoding="utf-8")
        return path

    def test_json_must_be_an_object_with_a_list(self):
        with self.assertRaises(ValueError):
            load_profile(self._write("p.json", '["T1486"]'))
        with self.assertRaises(ValueError):
            load_profile(self._write("p.json", '{"techniques": "T1486"}'))

    def test_empty_profile_is_an_error(self):
        with self.assertRaisesRegex(ValueError, "no ATT&CK technique IDs"):
            load_profile(self._write("p.txt", "# nothing here\n"))

    def test_non_string_entries_are_ignored(self):
        profile = load_profile(self._write("p.json", '{"techniques": [1486, null, "T1486"]}'))
        self.assertEqual(profile.techniques, ["T1486"])

    def test_cli_reports_bad_profile_cleanly(self):
        code, _, err = run_cli("card", str(RULES), "--profile", str(self._write("p.json", "[]")))
        self.assertEqual(code, 2)
        self.assertIn("JSON object", err)


class CliRobustnessTests(unittest.TestCase):
    def test_argument_validation(self):
        for argv in (["gaps", str(RULES), "--limit", "-1"], ["scan", str(RULES), "--fail-under", "150"]):
            with self.subTest(argv=argv), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
                main(argv)
            self.assertEqual(ctx.exception.code, 2)

    def test_unwritable_output_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, _, err = run_cli("scan", str(RULES), "--html", tmp, "--no-color")
        self.assertEqual(code, 2)
        self.assertIn("could not write output", err)

    def test_fail_under_profile(self):
        profile = str(ROOT / "examples" / "profiles" / "ransomware-affiliate.json")
        code, _, err = run_cli("scan", str(RULES), "--profile", profile, "--fail-under-profile", "100", "--no-color")
        self.assertEqual(code, 1)
        self.assertIn("threat-profile coverage", err)
        code, _, _ = run_cli("scan", str(RULES), "--profile", profile, "--fail-under-profile", "10", "--no-color")
        self.assertEqual(code, 0)
        code, _, err = run_cli("scan", str(RULES), "--fail-under-profile", "10", "--no-color")
        self.assertEqual(code, 2)
        self.assertIn("needs --profile", err)


class OutputSafetyTests(unittest.TestCase):
    matrix = load_matrix()

    def test_terminal_strips_escape_sequences_from_rule_names(self):
        evil = "Evil\x1b]0;pwned\x07\x1b[2J"
        rs = RuleSet(rules=[Rule(evil, "e.yml", "sigma")])
        text = render_summary(analyse(self.matrix, rs))
        self.assertNotIn("\x1b", text)
        self.assertIn("Evil?]0;pwned??[2J", text)
        self.assertEqual(sanitise("tab\tok\nnewline"), "tab?ok?newline")

    def test_colour_environment_precedence(self):
        stream = io.StringIO()
        with mock.patch.dict(os.environ, {"FORCE_COLOR": "1"}, clear=True):
            self.assertTrue(want_colour(stream))
            self.assertFalse(want_colour(stream, force=False))
        with mock.patch.dict(os.environ, {"FORCE_COLOR": "1", "NO_COLOR": "1"}, clear=True):
            self.assertFalse(want_colour(stream))
        with mock.patch.dict(os.environ, {"FORCE_COLOR": "0"}, clear=True):
            self.assertFalse(want_colour(stream))

    def test_html_has_csp_and_escapes_every_untrusted_field(self):
        payload = '"><script>alert(1)</script>'
        rs = RuleSet(rules=[Rule(payload, payload, "sigma", tactics=[payload]), Rule("x", "x.yml", "sigma", ["T1486"])])
        profile = ThreatProfile(payload, ["T1486", "T1490"], description=payload)
        html = render_html(analyse(self.matrix, rs, profile), title=payload, generated="2026-01-01")
        self.assertNotIn("<script", html)
        self.assertIn("Content-Security-Policy", html)
        self.assertIn("default-src 'none'", html)
        self.assertIn("Data quality", html)

    def test_invalid_tactic_tags_are_flagged(self):
        rs = parse_sigma_text(MINIMAL_SIGMA.replace("[attack.t1486]", "[attack.t1486, attack.defence_evasion]"), "x")
        report = analyse(self.matrix, rs)
        self.assertIn("defence-evasion", report.invalid_tactics)
        self.assertIn("not ATT&CK tactics", render_summary(report))

    def test_negative_gap_limit_returns_nothing(self):
        self.assertEqual(analyse(self.matrix, RuleSet()).gaps(limit=-3), [])


class RefreshRobustnessTests(unittest.TestCase):
    def test_bundle_shape_is_validated(self):
        with self.assertRaises(ValueError):
            convert_stix([], {})
        with self.assertRaises(ValueError):
            convert_stix({"objects": "x"}, {})

    def test_main_reports_errors_and_never_overwrites_dataset(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "b.json"
            bundle.write_text("{not json", encoding="utf-8")
            out = Path(tmp) / "out.json"
            err = io.StringIO()
            with redirect_stderr(err):
                code = refresh_main([str(bundle), "-o", str(out)])
            self.assertEqual(code, 2)
            self.assertFalse(out.exists())
            self.assertIn("error", err.getvalue())


if __name__ == "__main__":
    unittest.main()
