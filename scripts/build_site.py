"""Build the GitHub Pages live demo into ``site/``.

The site is generated from the bundled example rules and the illustrative
ransomware threat profile, so it always reflects the current code:

* ``site/report.html``               - the HTML heatmap report
* ``site/attack-bingo-layer.json``   - the ATT&CK Navigator layer, for download
* ``site/index.html``                - a small landing page linking to both

Usage::

    python scripts/build_site.py            # writes ./site
    python scripts/build_site.py -o public  # writes ./public
"""

from __future__ import annotations

import argparse
import datetime as dt
import sys
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from attack_bingo import __version__  # noqa: E402
from attack_bingo.attack import load_matrix  # noqa: E402
from attack_bingo.coverage import analyse  # noqa: E402
from attack_bingo.html_report import CSP, write_html  # noqa: E402
from attack_bingo.navigator import write_layer  # noqa: E402
from attack_bingo.profile import load_profile  # noqa: E402
from attack_bingo.rules import load_rules  # noqa: E402

RULES = ROOT / "examples" / "rules"
PROFILE = ROOT / "examples" / "profiles" / "ransomware-affiliate.json"
REPO_URL = "https://github.com/elsyian/attack-bingo"
NAVIGATOR_URL = "https://mitre-attack.github.io/attack-navigator/"

INDEX_CSS = """
body{margin:0;background:#0f1720;color:#e6edf3;font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:760px;margin:0 auto;padding:48px 24px}
h1{font-size:30px;margin:0 0 6px}h1 span{color:#7cc4ff}
p.lead{color:#8b9bb0;margin-top:0}
a{color:#7cc4ff}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:16px;margin:28px 0}
.card{background:#16212d;border:1px solid #253445;border-radius:10px;padding:18px}
.card h2{font-size:17px;margin:0 0 8px}
.stats{display:flex;gap:24px;flex-wrap:wrap;margin:20px 0}
.stats b{display:block;font-size:24px}
.stats small{color:#8b9bb0}
code{background:#16212d;padding:2px 6px;border-radius:4px}
footer{color:#8b9bb0;font-size:13px;margin-top:40px}
"""


def render_index(percent: str, covered: str, rules: int, profile_name: str, profile_percent: str, stamp: str) -> str:
    """Return the landing page HTML."""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{CSP}">
<title>attack-bingo live demo</title>
<style>{INDEX_CSS}</style>
</head>
<body>
<main>
<h1>ATT&amp;CK <span>Bingo</span> &mdash; live demo</h1>
<p class="lead">Output of <a href="{REPO_URL}">attack-bingo</a> {escape(__version__)} run against the bundled
example Sigma, Microsoft Sentinel and Splunk rules, measured against an illustrative ransomware-affiliate
threat profile. Generated {escape(stamp)}.</p>
<div class="stats">
<div><b>{escape(percent)}</b><small>{escape(covered)} techniques (bundled subset)</small></div>
<div><b>{rules}</b><small>example rules</small></div>
<div><b>{escape(profile_percent)}</b><small>of &ldquo;{escape(profile_name)}&rdquo;</small></div>
</div>
<div class="cards">
<div class="card"><h2><a href="report.html">HTML heatmap report</a></h2>
Bingo card, heatmap, threat-profile coverage, top gaps, data-quality notes and rule inventory.</div>
<div class="card"><h2><a href="attack-bingo-layer.json" download>Navigator layer (JSON)</a></h2>
Open the <a href="{NAVIGATOR_URL}">ATT&amp;CK Navigator</a>, choose <em>Open Existing Layer</em> &rarr;
<em>Upload from local</em>.</div>
</div>
<p>Run it on your own rules:</p>
<p><code>pip install git+{REPO_URL}</code><br>
<code>attack-bingo scan path/to/rules --html report.html --navigator layer.json</code></p>
<p>The numbers describe example rules against a curated subset of ATT&amp;CK and are a demonstration,
not a benchmark. Tags are not tested detections.</p>
<footer>MITRE ATT&amp;CK&reg; is a registered trademark of The MITRE Corporation. This project is not
affiliated with or endorsed by MITRE.</footer>
</main>
</body>
</html>
"""


def build(out_dir: Path, generated: str | None = None) -> list[Path]:
    """Generate the site into ``out_dir`` and return the files written."""
    stamp = generated or dt.date.today().isoformat()
    out_dir.mkdir(parents=True, exist_ok=True)
    report = analyse(load_matrix(), load_rules(RULES), load_profile(PROFILE))
    title = "ATT&CK Bingo - example rules"
    html = write_html(report, out_dir / "report.html", title=title, generated=stamp)
    layer = write_layer(report, out_dir / "attack-bingo-layer.json", name=title)
    index = out_dir / "index.html"
    profile_name = report.profile.name if report.profile else ""
    index.write_text(
        render_index(
            percent=f"{report.percent:.1f}%",
            covered=f"{report.parents_covered}/{len(report.parent_techniques)}",
            rules=len(report.ruleset.rules),
            profile_name=profile_name,
            profile_percent=f"{report.profile_percent:.0f}%",
            stamp=stamp,
        ),
        encoding="utf-8",
    )
    # GitHub Pages: serve files as-is (no Jekyll processing).
    nojekyll = out_dir / ".nojekyll"
    nojekyll.write_text("", encoding="utf-8")
    return [index, html, layer, nojekyll]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the attack-bingo GitHub Pages demo.")
    parser.add_argument("-o", "--output", default=str(ROOT / "site"), help="output directory (default: ./site)")
    parser.add_argument("--date", help="override the generated date (YYYY-MM-DD)")
    args = parser.parse_args(argv)
    for path in build(Path(args.output), args.date):
        print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
