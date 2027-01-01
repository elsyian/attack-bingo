import json
import shutil
import tempfile
import unittest
from pathlib import Path

from attack_bingo.attack import AttackMatrix, load_matrix
from attack_bingo.coverage import COVERED, NONE, PARTIAL, analyse
from attack_bingo.diff import compare, render_markdown, render_text
from attack_bingo.rules import RuleSet
from tests.test_coverage import rule
from tests.test_outputs import RULES, run_cli


class CompareTests(unittest.TestCase):
    matrix: AttackMatrix

    @classmethod
    def setUpClass(cls):
        cls.matrix = load_matrix()

    def diff(self, old, new, strict=False):
        return compare(*(analyse(self.matrix, RuleSet(rules=r), strict=strict) for r in (old, new)))

    def test_same_rules(self):
        diff = self.diff([rule("a", "T1490")], [rule("renamed", "T1490")])
        self.assertEqual((diff.improved, diff.reduced), ([], []))
        self.assertIn("No technique changed status", render_text(diff))
        self.assertIn("No technique changed status", render_markdown(diff))

    def test_new_subtechnique_rule_improves_parent_too(self):
        diff = self.diff([], [rule("ps", "T1059.001")])
        self.assertEqual(
            [(c.technique_id, c.before, c.after) for c in diff.improved],
            [("T1059", NONE, PARTIAL), ("T1059.001", NONE, COVERED)],
        )
        self.assertEqual(diff.improved[0].rules, ("ps",))

    def test_removed_rule_is_lost_and_named(self):
        diff = self.diff([rule("vss", "T1490")], [])
        self.assertEqual([c.technique_id for c in diff.lost], ["T1490"])
        self.assertEqual(diff.lost[0].rules, ("vss",))

    def test_one_of_two_rules_removed_is_no_change(self):
        diff = self.diff([rule("a", "T1490"), rule("b", "T1490")], [rule("b", "T1490")])
        self.assertEqual(diff.reduced, [])

    def test_disabling_a_rule_loses_coverage(self):
        diff = self.diff([rule("a", "T1490")], [rule("a", "T1490", enabled=False)])
        self.assertEqual([c.technique_id for c in diff.lost], ["T1490"])

    def test_direct_to_partial_is_lost_only_in_strict_mode(self):
        old = [rule("any", "T1059"), rule("ps", "T1059.001")]
        new = [rule("ps", "T1059.001")]
        normal = self.diff(old, new)
        self.assertEqual([(c.before, c.after) for c in normal.reduced], [(COVERED, PARTIAL)])
        self.assertEqual(normal.lost, [])
        self.assertEqual([c.technique_id for c in self.diff(old, new, strict=True).lost], ["T1059"])

    def test_rule_names_are_escaped(self):
        diff = self.diff([], [rule("<b>|[x](y)\x1b[31m", "T1490")])
        self.assertIn(r"\<b\>\|\[x\](y)", render_markdown(diff))
        self.assertNotIn("\x1b", render_markdown(diff) + render_text(diff))


class DiffCommandTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.smaller = Path(tmp.name) / "rules"
        shutil.copytree(RULES, self.smaller)
        (self.smaller / "sigma" / "proc_creation_win_shadow_copy_deletion.yml").unlink()

    def test_formats(self):
        code, out, _ = run_cli("diff", str(self.smaller), str(RULES), "--no-color")
        self.assertEqual(code, 0)
        self.assertIn("Coverage change", out)
        code, out, _ = run_cli("diff", str(RULES), str(self.smaller), "--format", "md")
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("## ATT&CK coverage change"))
        code, out, _ = run_cli("diff", str(RULES), str(RULES), "--format", "json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["reduced"], [])

    def test_fail_on_loss(self):
        only = self.smaller / "sigma" / "win_security_audit_log_cleared.yml"
        empty = self.smaller.parent / "empty"
        empty.mkdir()
        code, _, err = run_cli("diff", str(only), str(empty), "--fail-on-loss")
        self.assertEqual(code, 1)
        self.assertIn("no longer covered", err)
        self.assertEqual(run_cli("diff", str(only), str(only), "--fail-on-loss")[0], 0)

    def test_missing_folder(self):
        code, _, err = run_cli("diff", str(RULES), "does-not-exist")
        self.assertEqual(code, 2)
        self.assertIn("error", err)


if __name__ == "__main__":
    unittest.main()
