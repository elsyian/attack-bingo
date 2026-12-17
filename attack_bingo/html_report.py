"""Self-contained HTML heatmap report (one file, inline CSS, no JS, no external assets).

Every string that comes from a rule file, profile or the command line is passed
through :func:`html.escape`, and the document ships a Content-Security-Policy
that forbids scripts and remote resources as a second line of defence.
"""

from __future__ import annotations

import datetime as _dt
from html import escape
from pathlib import Path

from attack_bingo import __version__
from attack_bingo.coverage import COVERED, NONE, PARTIAL, CoverageReport

CSS = """
:root{--bg:#0f1720;--panel:#16212d;--ink:#e6edf3;--muted:#8b9bb0;--line:#253445;
--c0:#2a3441;--c1:#1f6f43;--c2:#2e9b5e;--c3:#4fd08a;--partial:#b98a1e;--gap:#a33b3b;--accent:#7cc4ff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
header{padding:28px 32px 8px}
h1{margin:0;font-size:26px;letter-spacing:.5px}
h1 span{color:var(--accent)}
h2{font-size:17px;margin:32px 0 12px}
.sub{color:var(--muted);margin-top:4px}
main{padding:0 32px 40px}
.tiles{display:flex;gap:14px;flex-wrap:wrap;margin:18px 0}
.tile{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 18px;min-width:170px}
.tile b{display:block;font-size:26px}
.tile small{color:var(--muted)}
.matrix{display:grid;grid-template-columns:repeat(14,minmax(128px,1fr));gap:6px;overflow-x:auto;padding-bottom:8px}
.col h3{font-size:12px;margin:0 0 6px;padding:8px 6px;background:var(--panel);border-radius:6px;text-align:center;
min-height:52px;display:flex;flex-direction:column;justify-content:center}
.col h3 small{color:var(--muted);font-weight:400}
.cell{border-radius:5px;padding:5px 6px;margin-bottom:4px;font-size:11px;background:var(--c0);
border-left:3px solid transparent}
.cell .id{font-family:ui-monospace,Consolas,monospace;opacity:.8}
.cell.s1{background:var(--c1)}.cell.s2{background:var(--c2)}.cell.s3{background:var(--c3);color:#06210f}
.cell.partial{background:var(--c0);border-left-color:var(--partial)}
.cell.profile-gap{border-left-color:#ff6b6b;box-shadow:inset 0 0 0 1px #ff6b6b}
.subs{margin:2px 0 0 8px;font-size:10px;color:var(--muted)}
.subs .hit{color:var(--c3)}
.legend{display:flex;gap:14px;flex-wrap:wrap;color:var(--muted);font-size:12px;margin:10px 0}
.legend i{display:inline-block;width:12px;height:12px;border-radius:3px;margin-right:5px;vertical-align:-2px}
.bingo{display:grid;grid-template-columns:repeat(auto-fill,minmax(170px,1fr));gap:12px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:10px}
.card.win{border-color:#d36bff;box-shadow:0 0 0 1px #d36bff inset}
.card h4{margin:0 0 8px;font-size:12px;display:flex;justify-content:space-between}
.card h4 em{font-style:normal;color:#d36bff}
.sq{display:flex;gap:6px;align-items:center;font-size:11px;padding:4px 6px;border-radius:5px;margin-bottom:3px;
background:var(--c0)}
.sq.covered{background:var(--c1)}.sq.partial{background:#4a3a12}
table{border-collapse:collapse;width:100%;background:var(--panel);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);font-size:13px;vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.4px}
td code{font-family:ui-monospace,Consolas,monospace;color:var(--accent)}
.tag{display:inline-block;padding:1px 7px;border-radius:9px;font-size:11px;background:var(--c0)}
.tag.covered{background:var(--c1)}.tag.partial{background:#4a3a12}.tag.none{background:var(--gap)}
footer{color:var(--muted);font-size:12px;padding:0 32px 30px}
ul.notes{margin:0;padding-left:20px}ul.notes li{margin-bottom:4px}
"""

# No scripts, no remote fetches, no forms; inline <style> and style="" attributes only.
CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"


def _cell_class(report: CoverageReport, technique_id: str, profile_ids: set[str]) -> str:
    status = report.status(technique_id)
    classes = ["cell"]
    if status == COVERED:
        count = len(report.direct.get(technique_id, []))
        classes.append(f"s{min(count, 3)}")
    elif status == PARTIAL:
        classes.append("partial")
    if status == NONE and technique_id in profile_ids:
        classes.append("profile-gap")
    return " ".join(classes)


def _matrix(report: CoverageReport) -> str:
    profile_ids = set(report.profile.techniques) if report.profile else set()
    cols: list[str] = []
    summaries = {t.shortname: t for t in report.tactics()}
    for tactic in report.matrix.tactics:
        summary = summaries[tactic.shortname]
        parts = [
            f'<div class="col"><h3>{escape(tactic.name)}'
            f"<small>{summary.covered}/{summary.total} &middot; {summary.percent:.0f}%</small></h3>"
        ]
        parents = [t for t in report.matrix.techniques_for_tactic(tactic.shortname) if not t.is_subtechnique]
        for tech in parents:
            rules = report.rules_for(tech.id)
            title = "\n".join(r.name for r in rules) or "No detections"
            subs_html = ""
            subs = report.matrix.subtechniques_of(tech.id)
            if subs:
                items = []
                for sub in subs:
                    cls = "hit" if sub.id in report.direct else ""
                    mark = "&#10003;" if cls else "&middot;"
                    items.append(f'<div class="{cls}">{mark} {escape(sub.id[-4:])} {escape(sub.name)}</div>')
                subs_html = f'<div class="subs">{"".join(items)}</div>'
            parts.append(
                f'<div class="{_cell_class(report, tech.id, profile_ids)}" title="{escape(title)}">'
                f'<span class="id">{escape(tech.id)}</span><br>{escape(tech.name)}{subs_html}</div>'
            )
        parts.append("</div>")
        cols.append("".join(parts))
    return f'<div class="matrix">{"".join(cols)}</div>'


def _bingo(report: CoverageReport) -> str:
    cards = []
    for tactic in report.tactics():
        squares = []
        for tech, status in zip(tactic.squares, tactic.square_status, strict=True):
            mark = {COVERED: "&#9632;", PARTIAL: "&#9680;", NONE: "&#9633;"}[status]
            squares.append(f'<div class="sq {status}">{mark} <code>{escape(tech.id)}</code> {escape(tech.name)}</div>')
        badge = "<em>BINGO!</em>" if tactic.bingo else f"{tactic.squares_hit}/{len(tactic.squares)}"
        win = " win" if tactic.bingo else ""
        cards.append(f'<div class="card{win}"><h4>{escape(tactic.name)} {badge}</h4>{"".join(squares)}</div>')
    return f'<div class="bingo">{"".join(cards)}</div>'


def _gaps(report: CoverageReport, limit: int) -> str:
    rows = []
    for gap in report.gaps(limit=limit):
        rank = f"#{gap.rank + 1}" if gap.rank is not None else "&ndash;"
        profile = ' <span class="tag none">profile</span>' if gap.in_profile else ""
        rows.append(
            f"<tr><td>{rank}</td><td><code>{escape(gap.technique.id)}</code></td>"
            f"<td>{escape(report.matrix.label(gap.technique.id).split(' ', 1)[1])}{profile}</td>"
            f"<td>{escape(', '.join(gap.technique.tactics))}</td></tr>"
        )
    if not rows:
        rows.append('<tr><td colspan="4">No priority gaps left.</td></tr>')
    return (
        "<table><thead><tr><th>Priority</th><th>ID</th><th>Technique</th><th>Tactics</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def _profile(report: CoverageReport) -> str:
    if not report.profile:
        return ""
    rows = []
    for row in report.profile_rows():
        label = {COVERED: "covered", PARTIAL: "via sub-technique", NONE: "gap"}[row["status"]]
        rows.append(
            f"<tr><td><code>{escape(row['id'])}</code></td><td>{escape(row['name'])}</td>"
            f'<td><span class="tag {row["status"]}">{label}</span></td>'
            f"<td>{escape(', '.join(row['rules'])) or '&ndash;'}</td></tr>"
        )
    desc = f'<p class="sub">{escape(report.profile.description)}</p>' if report.profile.description else ""
    return (
        f"<h2>Threat profile: {escape(report.profile.name)} &mdash; {report.profile_percent:.0f}% covered</h2>{desc}"
        "<table><thead><tr><th>ID</th><th>Technique</th><th>Status</th><th>Rules</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def _notes(report: CoverageReport) -> str:
    """Data-quality findings: the things that make a coverage number less trustworthy."""
    items: list[str] = []
    for tid, rules in sorted(report.unknown.items()):
        names = ", ".join(r.name for r in rules)
        items.append(f"<li><code>{escape(tid)}</code> is not in the bundled dataset: {escape(names)}</li>")
    for tactic, rules in report.tactic_only.items():
        names = ", ".join(r.name for r in rules)
        items.append(f"<li>Tagged with tactic <code>{escape(tactic)}</code> but no technique: {escape(names)}</li>")
    for tactic, rules in sorted(report.invalid_tactics.items()):
        names = ", ".join(r.name for r in rules)
        items.append(f"<li>Unknown tactic tag <code>{escape(tactic)}</code> (typo?): {escape(names)}</li>")
    for rule in report.untagged:
        source = escape(rule.display_source)
        items.append(f"<li>No ATT&amp;CK mapping: {escape(rule.name)} (<code>{source}</code>)</li>")
    for warning in report.ruleset.warnings:
        items.append(f"<li>Skipped <code>{escape(warning.source)}</code>: {escape(warning.message)}</li>")
    if not items:
        return ""
    return f'<h2>Data quality</h2><ul class="notes">{"".join(items)}</ul>'


def _inventory(report: CoverageReport) -> str:
    rows = []
    for rule in sorted(report.ruleset.rules, key=lambda r: (r.fmt, r.name.lower())):
        if rule.techniques:
            techs = ", ".join(rule.techniques)
        elif rule.tactics:
            techs = ", ".join(rule.tactics) + " (tactic only)"
        else:
            techs = "-"
        state = "" if rule.enabled else ' <span class="tag none">disabled</span>'
        rows.append(
            f"<tr><td>{escape(rule.name)}{state}</td><td>{escape(rule.fmt)}</td>"
            f"<td><code>{escape(rule.display_source)}</code></td><td>{escape(techs)}</td></tr>"
        )
    return (
        "<table><thead><tr><th>Rule</th><th>Format</th><th>Source</th><th>ATT&amp;CK</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def render_html(
    report: CoverageReport, title: str = "ATT&CK Bingo", gap_limit: int = 20, generated: str | None = None
) -> str:
    """Return the complete HTML document as a string."""
    stamp = generated or _dt.date.today().isoformat()
    bingos = report.bingos()
    tiles = [
        (f"{report.percent:.1f}%", f"{report.parents_covered}/{len(report.parent_techniques)} techniques covered"),
        (str(len(report.ruleset.enabled)), f"enabled rules ({len(report.ruleset.disabled)} disabled)"),
        (str(len(bingos)), "BINGO! " + (", ".join(t.name for t in bingos) if bingos else "none yet")),
        (str(report.subtechniques_covered), "sub-techniques detected directly"),
    ]
    if report.profile:
        tiles.append((f"{report.profile_percent:.0f}%", f"of '{report.profile.name}' covered"))
    tiles_html = "".join(f'<div class="tile"><b>{escape(v)}</b><small>{escape(k)}</small></div>' for v, k in tiles)
    legend = (
        '<div class="legend"><span><i style="background:var(--c0)"></i>no detection</span>'
        '<span><i style="background:var(--c1)"></i>1 rule</span>'
        '<span><i style="background:var(--c2)"></i>2 rules</span>'
        '<span><i style="background:var(--c3)"></i>3+ rules</span>'
        '<span><i style="background:var(--partial)"></i>sub-technique only</span>'
        + ('<span><i style="background:#ff6b6b"></i>threat-profile gap</span>' if report.profile else "")
        + "</div>"
    )
    subtitle = (
        "Detection coverage against MITRE ATT&amp;CK&reg; Enterprise "
        f"v{escape(report.matrix.attack_version)} (bundled subset) &middot; generated {escape(stamp)}"
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{CSP}">
<title>{escape(title)}</title>
<style>{CSS}</style>
</head>
<body>
<header>
<h1>{escape(title).replace("Bingo", "<span>Bingo</span>")}</h1>
<div class="sub">{subtitle}</div>
</header>
<main>
<div class="tiles">{tiles_html}</div>
<h2>Bingo card</h2>
<p class="sub">Each card holds the five highest-priority techniques for that tactic. Cover all five for a BINGO.</p>
{_bingo(report)}
<h2>Heatmap</h2>
{legend}
{_matrix(report)}
{_profile(report)}
<h2>Top gaps</h2>
{_gaps(report, gap_limit)}
{_notes(report)}
<h2>Rule inventory</h2>
{_inventory(report)}
</main>
<footer>Generated by attack-bingo {escape(__version__)}.
MITRE ATT&amp;CK&reg; is a registered trademark of The MITRE Corporation;
technique data is used under the ATT&amp;CK Terms of Use.</footer>
</body>
</html>
"""


def write_html(
    report: CoverageReport,
    path: str | Path,
    title: str = "ATT&CK Bingo",
    gap_limit: int = 20,
    generated: str | None = None,
) -> Path:
    """Write the HTML report and return its path."""
    out = Path(path)
    out.write_text(render_html(report, title=title, gap_limit=gap_limit, generated=generated), encoding="utf-8")
    return out
