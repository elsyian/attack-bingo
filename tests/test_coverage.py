import unittest

from attack_bingo.attack import AttackMatrix, load_matrix
from attack_bingo.coverage import COVERED, NONE, PARTIAL, analyse
from attack_bingo.profile import ThreatProfile
from attack_bingo.rules import Rule, RuleSet


def rule(name, *techniques, enabled=True, tactics=()):
    return Rule(
        name=name,
        source=f"{name}.yml",
        fmt="sigma",
        techniques=list(techniques),
        tactics=list(tactics),
        enabled=enabled,
    )


class CoverageTests(unittest.TestCase):
    matrix: AttackMatrix

    @classmethod
    def setUpClass(cls):
        cls.matrix = load_matrix()

    def analyse(self, rules, profile=None):
        return analyse(self.matrix, RuleSet(rules=rules), profile)

    def test_direct_partial_and_none(self):
        report = self.analyse([rule("ps", "T1059.001"), rule("vss", "T1490")])
        self.assertEqual(report.status("T1059.001"), COVERED)
        self.assertEqual(report.status("T1059"), PARTIAL)
        self.assertEqual(report.status("T1490"), COVERED)
        self.assertEqual(report.status("T1486"), NONE)
        # A parent-level rule does not cover the sub-techniques.
        report = self.analyse([rule("cmd", "T1059")])
        self.assertEqual(report.status("T1059.003"), NONE)

    def test_disabled_rules_do_not_count(self):
        report = self.analyse([rule("old", "T1486", enabled=False)])
        self.assertEqual(report.status("T1486"), NONE)

    def test_unknown_and_tactic_only_and_untagged(self):
        report = self.analyse(
            [
                rule("autoit", "T1059.010"),
                rule("recon", tactics=["discovery"]),
                rule("nothing"),
            ]
        )
        self.assertIn("T1059.010", report.unknown)
        self.assertEqual(report.status("T1059"), PARTIAL)  # parent credited via unknown sub
        self.assertIn("discovery", report.tactic_only)
        self.assertEqual([r.name for r in report.untagged], ["nothing"])

    def test_bingo_when_top_five_covered(self):
        squares = [t.id for t in self.matrix.top_techniques("credential-access", 5)]
        report = self.analyse([rule(f"r{i}", tid) for i, tid in enumerate(squares)])
        cred = {t.shortname: t for t in report.tactics()}["credential-access"]
        self.assertTrue(cred.bingo)
        self.assertEqual([t.name for t in report.bingos()], ["Credential Access"])

        report = self.analyse([rule(f"r{i}", tid) for i, tid in enumerate(squares[:4])])
        self.assertFalse(report.bingos())

    def test_percent_counts_parent_techniques(self):
        report = self.analyse([rule("a", "T1003.001"), rule("b", "T1003.003"), rule("c", "T1486")])
        self.assertEqual(report.parents_covered, 2)
        self.assertEqual(report.subtechniques_covered, 2)
        self.assertAlmostEqual(report.percent, 200.0 / len(report.parent_techniques))

    def test_gaps_ordered_by_priority(self):
        report = self.analyse([rule("ps", "T1059.001")])
        gaps = report.gaps(limit=3)
        self.assertNotIn("T1059.001", [g.technique.id for g in gaps])
        ranks = [g.rank for g in gaps]
        self.assertEqual(ranks, sorted(ranks))
        self.assertEqual(gaps[0].technique.id, "T1566.001")

    def test_gaps_put_profile_first(self):
        profile = ThreatProfile("p", ["T1486", "T1029"])
        report = self.analyse([], profile)
        ids = [g.technique.id for g in report.gaps(limit=3)]
        self.assertEqual(ids[:2], ["T1486", "T1029"])
        self.assertTrue(report.gaps(limit=1)[0].in_profile)

    def test_gaps_all_includes_non_priority(self):
        report = self.analyse([])
        self.assertGreater(len(report.gaps(limit=None, priority_only=False)), len(report.gaps(limit=None)))

    def test_profile_rows_and_percent(self):
        profile = ThreatProfile("p", ["T1486", "T1490", "T1059.010", "T1003"])
        report = self.analyse([rule("x", "T1486"), rule("y", "T1059.010"), rule("z", "T1003.001")], profile)
        rows = {r["id"]: r for r in report.profile_rows()}
        self.assertEqual(rows["T1486"]["status"], COVERED)
        self.assertEqual(rows["T1490"]["status"], NONE)
        self.assertEqual(rows["T1059.010"]["status"], COVERED)
        self.assertEqual(rows["T1003"]["status"], PARTIAL)
        self.assertEqual(rows["T1003"]["rules"], ["z"])
        self.assertAlmostEqual(report.profile_percent, 75.0)


class StrictModeTests(unittest.TestCase):
    matrix: AttackMatrix

    @classmethod
    def setUpClass(cls):
        cls.matrix = load_matrix()

    def test_partial_parents_do_not_count_in_strict_mode(self):
        rules = RuleSet(rules=[rule("lsass", "T1003.001"), rule("enc", "T1486")])
        lenient = analyse(self.matrix, rules)
        strict = analyse(self.matrix, rules, strict=True)
        self.assertEqual(lenient.parents_covered, 2)
        self.assertEqual(strict.parents_covered, 1)
        self.assertEqual(strict.status("T1003"), PARTIAL)  # still reported as partial
        self.assertIn("T1003", [g.technique.id for g in strict.gaps(limit=None, priority_only=False)])

    def test_strict_bingo_needs_direct_hits(self):
        # Valid Accounts (T1078) is a top-five square in several tactics; a T1078.004
        # rule only covers it partially.
        squares = [t.id for t in self.matrix.top_techniques("persistence", 5)]
        self.assertIn("T1078", squares)
        techniques = ["T1078.004" if tid == "T1078" else tid for tid in squares]
        rules = RuleSet(rules=[rule(f"r{i}", tid) for i, tid in enumerate(techniques)])
        self.assertIn("Persistence", [t.name for t in analyse(self.matrix, rules).bingos()])
        self.assertNotIn("Persistence", [t.name for t in analyse(self.matrix, rules, strict=True).bingos()])

    def test_strict_profile_percent(self):
        profile = ThreatProfile("p", ["T1003", "T1486"])
        rules = RuleSet(rules=[rule("lsass", "T1003.001"), rule("enc", "T1486")])
        self.assertAlmostEqual(analyse(self.matrix, rules, profile).profile_percent, 100.0)
        self.assertAlmostEqual(analyse(self.matrix, rules, profile, strict=True).profile_percent, 50.0)


if __name__ == "__main__":
    unittest.main()
