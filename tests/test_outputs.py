import importlib.util
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from attack_bingo.attack import AttackMatrix, load_matrix
from attack_bingo.cli import main
from attack_bingo.coverage import CoverageReport, analyse
from attack_bingo.html_report import render_html
from attack_bingo.navigator import build_layer
from attack_bingo.profile import load_profile
from attack_bingo.refresh import convert_stix
from attack_bingo.rules import Rule, RuleSet, load_rules
from attack_bingo.terminal import render_card, render_gaps, render_summary, write

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "examples" / "rules"
PROFILE = ROOT / "examples" / "profiles" / "ransomware-affiliate.json"


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class ExampleReportMixin:
    matrix: AttackMatrix
    report: CoverageReport

    @classmethod
    def setUpClass(cls):
        cls.matrix = load_matrix()
        cls.report = analyse(cls.matrix, load_rules(RULES), load_profile(PROFILE))


class TerminalTests(ExampleReportMixin, unittest.TestCase):
    def test_card_layout(self):
        card = render_card(self.report)
        self.assertIn("BINGO!", card)
        self.assertIn("[X] T1003.001", card)
        self.assertNotIn("\033[", card)  # no colour unless asked
        widths = {len(line) for line in card.splitlines() if line.startswith(("|", "+"))}
        self.assertLessEqual(max(widths), 81)
        self.assertTrue(card.isascii())

    def test_colour_is_optional(self):
        self.assertIn("\033[", render_card(self.report, colour=True))

    def test_summary_mentions_everything(self):
        text = render_summary(self.report)
        for needle in (
            "Per-tactic coverage",
            "Threat profile",
            "T1059.010",
            "tactic but no technique",
            "no ATT&CK mapping",
            "gaps",
        ):
            self.assertIn(needle, text)

    def test_gaps_text(self):
        text = render_gaps(self.report, limit=3)
        self.assertEqual(len(text.splitlines()), 5)
        self.assertIn("[profile]", text)

    def test_write_survives_legacy_console_encoding(self):
        raw = io.BytesIO()
        stream = io.TextIOWrapper(raw, encoding="cp1252", errors="strict", newline="\n")
        write("Détection → lsass ✓", stream)
        stream.flush()
        self.assertEqual(raw.getvalue().decode("cp1252"), "Détection ? lsass ?\n")


class NavigatorTests(ExampleReportMixin, unittest.TestCase):
    def test_layer_shape(self):
        layer = build_layer(self.report)
        self.assertEqual(layer["versions"]["layer"], "4.5")
        self.assertEqual(layer["domain"], "enterprise-attack")
        json.dumps(layer)  # serialisable
        entries = layer["techniques"]
        ids = {e["techniqueID"] for e in entries}
        self.assertIn("T1003.001", ids)
        self.assertIn("T1059.010", ids)  # unknown technique still exported
        tactics = set(self.matrix.tactic_shortnames())
        for entry in entries:
            if "tactic" in entry:
                self.assertIn(entry["tactic"], tactics)

    def test_multi_tactic_techniques_get_one_entry_per_tactic(self):
        layer = build_layer(self.report)
        sched = [e for e in layer["techniques"] if e["techniqueID"] == "T1053.005"]
        self.assertEqual({e["tactic"] for e in sched}, {"execution", "persistence", "privilege-escalation"})

    def test_profile_gaps_are_red(self):
        layer = build_layer(self.report)
        gaps = [e for e in layer["techniques"] if e["comment"].startswith("GAP")]
        self.assertTrue(gaps)
        self.assertTrue(all(e["score"] == 0 and e["color"] for e in gaps))


class HtmlTests(ExampleReportMixin, unittest.TestCase):
    def test_self_contained(self):
        html = render_html(self.report, generated="2026-01-01")
        self.assertTrue(html.startswith("<!DOCTYPE html>"))
        self.assertNotRegex(html, r"<(script|link)\b")
        self.assertNotRegex(html, r'(src|href)\s*=\s*"https?:')
        self.assertIn("BINGO!", html)
        self.assertIn("Ransomware affiliate", html)

    def test_escapes_rule_names(self):
        rs = RuleSet(rules=[Rule("<img src=x onerror=alert(1)>", "a.yml", "sigma", ["T1486"])])
        html = render_html(analyse(self.matrix, rs), generated="2026-01-01")
        self.assertNotIn("<img src=x", html)
        self.assertIn("&lt;img src=x", html)


class ProfileTests(unittest.TestCase):
    def test_text_profile(self):
        profile = load_profile(ROOT / "examples" / "profiles" / "phishing-initial-access.txt")
        self.assertEqual(profile.name, "phishing-initial-access")
        self.assertEqual(profile.techniques[0], "T1566.001")
        self.assertEqual(len(profile.techniques), 8)

    def test_navigator_style_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "layer.json"
            path.write_text(json.dumps({"name": "L", "techniques": [{"techniqueID": "T1486"}, "t1490"]}))
            profile = load_profile(path)
        self.assertEqual(profile.techniques, ["T1486", "T1490"])


class CliTests(unittest.TestCase):
    def test_scan_writes_exports(self):
        with tempfile.TemporaryDirectory() as tmp:
            html, layer = Path(tmp) / "r.html", Path(tmp) / "l.json"
            code, out, _ = run_cli(
                "scan",
                str(RULES),
                "--html",
                str(html),
                "--navigator",
                str(layer),
                "--profile",
                str(PROFILE),
                "--no-color",
            )
            self.assertEqual(code, 0)
            self.assertIn("Coverage", out)
            self.assertTrue(html.read_text(encoding="utf-8").startswith("<!DOCTYPE html>"))
            self.assertEqual(json.loads(layer.read_text(encoding="utf-8"))["versions"]["layer"], "4.5")

    def test_card_and_gaps_json(self):
        code, out, _ = run_cli("card", str(RULES), "--no-color")
        self.assertEqual(code, 0)
        self.assertIn("A T T & C K", out)
        code, out, _ = run_cli("gaps", str(RULES), "--json", "--limit", "4")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(len(data), 4)
        self.assertEqual(set(data[0]), {"id", "name", "tactics", "priority", "in_profile"})

    def test_strict_flag(self):
        code, out, _ = run_cli("scan", str(RULES), "--strict", "--no-color")
        self.assertEqual(code, 0)
        self.assertIn("[strict: sub-techniques do not roll up]", out)
        code, out, _ = run_cli("card", str(RULES), "--strict", "--no-color")
        self.assertIn("not counted: --strict", out)

    def test_fail_under_and_errors(self):
        code, _, err = run_cli("scan", str(RULES), "--fail-under", "99", "--no-color")
        self.assertEqual(code, 1)
        self.assertIn("below", err)
        code, _, err = run_cli("card", str(ROOT / "does-not-exist"))
        self.assertEqual(code, 2)
        self.assertIn("not found", err)


class RefreshTests(unittest.TestCase):
    def test_convert_minimal_bundle(self):
        bundle = {
            "objects": [
                {"type": "x-mitre-collection", "x_mitre_version": "17.1"},
                {
                    "type": "x-mitre-tactic",
                    "id": "x-mitre-tactic--1",
                    "name": "Execution",
                    "x_mitre_shortname": "execution",
                    "external_references": [{"source_name": "mitre-attack", "external_id": "TA0002"}],
                },
                {"type": "x-mitre-matrix", "tactic_refs": ["x-mitre-tactic--1"]},
                {
                    "type": "attack-pattern",
                    "name": "PowerShell",
                    "external_references": [{"source_name": "mitre-attack", "external_id": "T1059.001"}],
                    "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
                },
                {
                    "type": "attack-pattern",
                    "name": "Old",
                    "revoked": True,
                    "external_references": [{"source_name": "mitre-attack", "external_id": "T1086"}],
                    "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
                },
            ]
        }
        current = {"techniques": [{"id": "T1059.001"}, {"id": "T1086"}], "priority": ["T1059.001", "T1086"]}
        data = convert_stix(bundle, current)
        self.assertEqual(data["attack_version"], "17")
        self.assertEqual([t["id"] for t in data["techniques"]], ["T1059.001"])
        self.assertEqual(data["tactics"][0]["shortname"], "execution")
        self.assertEqual(data["priority"], ["T1059.001"])


class SiteTests(unittest.TestCase):
    def test_build_site(self):
        spec = importlib.util.spec_from_file_location("build_site", ROOT / "scripts" / "build_site.py")
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as tmp:
            written = module.build(Path(tmp) / "site", generated="2026-01-01")
            names = sorted(p.name for p in written)
            self.assertEqual(names, [".nojekyll", "attack-bingo-layer.json", "index.html", "report.html"])
            index = (Path(tmp) / "site" / "index.html").read_text(encoding="utf-8")
            self.assertIn('href="report.html"', index)
            self.assertIn("Content-Security-Policy", index)
            layer = json.loads((Path(tmp) / "site" / "attack-bingo-layer.json").read_text(encoding="utf-8"))
            self.assertEqual(layer["versions"]["layer"], "4.5")


if __name__ == "__main__":
    unittest.main()
