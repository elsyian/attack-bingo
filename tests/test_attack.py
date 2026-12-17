import re
import unittest

from attack_bingo.attack import (
    AttackMatrix,
    find_technique_ids,
    load_matrix,
    normalise_tactic,
    normalise_technique_id,
    parent_id,
)


class NormalisationTests(unittest.TestCase):
    def test_technique_id_variants(self):
        self.assertEqual(normalise_technique_id("attack.t1059.001"), "T1059.001")
        self.assertEqual(normalise_technique_id(" t1003 "), "T1003")
        self.assertEqual(normalise_technique_id("T1059_001"), "T1059.001")
        self.assertIsNone(normalise_technique_id("attack.execution"))
        self.assertIsNone(normalise_technique_id("T10"))

    def test_tactic_variants(self):
        self.assertEqual(normalise_tactic("attack.defense_evasion"), "defense-evasion")
        self.assertEqual(normalise_tactic("Command and Control"), "command-and-control")

    def test_parent(self):
        self.assertEqual(parent_id("T1059.001"), "T1059")
        self.assertEqual(parent_id("T1059"), "T1059")

    def test_find_ids_in_text(self):
        self.assertEqual(find_technique_ids("ATT&CK: T1021.001, t1133 and T1021.001"), ["T1021.001", "T1133"])


class DatasetIntegrityTests(unittest.TestCase):
    matrix: AttackMatrix

    @classmethod
    def setUpClass(cls):
        cls.matrix = load_matrix()

    def test_all_fourteen_tactics_in_order(self):
        names = self.matrix.tactic_shortnames()
        self.assertEqual(len(names), 14)
        self.assertEqual(names[0], "reconnaissance")
        self.assertEqual(names[-1], "impact")

    def test_technique_ids_and_tactics_are_valid(self):
        tactics = set(self.matrix.tactic_shortnames())
        for tid, tech in self.matrix.techniques.items():
            self.assertRegex(tid, r"^T\d{4}(\.\d{3})?$")
            self.assertTrue(tech.tactics, tid)
            self.assertTrue(set(tech.tactics) <= tactics, tid)

    def test_subtechniques_have_parents(self):
        for tech in self.matrix.techniques.values():
            if tech.is_subtechnique:
                self.assertIn(tech.parent, self.matrix.techniques, tech.id)

    def test_dataset_size_is_sensible(self):
        parents = [t for t in self.matrix.techniques.values() if not t.is_subtechnique]
        self.assertGreaterEqual(len(parents), 80)
        self.assertLessEqual(len(parents), 120)

    def test_priority_list_references_known_techniques(self):
        self.assertTrue(self.matrix.priority)
        for tid in self.matrix.priority:
            self.assertIn(tid, self.matrix.techniques)

    def test_every_tactic_has_a_full_bingo_column(self):
        for shortname in self.matrix.tactic_shortnames():
            self.assertEqual(len(self.matrix.top_techniques(shortname, 5)), 5, shortname)

    def test_top_techniques_follow_priority(self):
        top = [t.id for t in self.matrix.top_techniques("execution", 2)]
        self.assertEqual(top, ["T1059.001", "T1059.003"])

    def test_label_includes_parent_name(self):
        self.assertEqual(self.matrix.label("T1003.001"), "T1003.001 OS Credential Dumping: LSASS Memory")
        self.assertEqual(self.matrix.label("T9999"), "T9999")
        self.assertTrue(re.match(r"T1486 ", self.matrix.label("T1486")))


if __name__ == "__main__":
    unittest.main()
