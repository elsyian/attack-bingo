# Measuring detection coverage honestly

ATT&CK coverage maps are everywhere: a matrix of green, amber and grey squares that is meant
to answer "what can we detect?" They are useful. They are also very easy to read too much
into. While building [attack-bingo](../README.md) I kept running into the same question:
what does a coverage number actually measure, and how do you stop it saying more than it
knows? This note is my attempt at an answer.

## What a coverage map tells you

A coverage map built from rule metadata tells you one thing reliably: **someone wrote a rule
and claimed it relates to a technique.** That is not nothing. It shows where detection effort
has gone, it shows which tactics nobody has looked at, and it gives a shared vocabulary for
planning. If an entire column is grey, that is a real finding: there is no claim of detection
there at all, so there certainly is no detection.

What it does not tell you is whether any of those claims are true. A tag on a rule says
nothing about:

- **whether the rule fires.** The query may have a typo, depend on a field your parser no
  longer extracts, or be disabled in production while enabled in Git.
- **whether the data exists.** A Sysmon process-access rule is worthless on hosts without
  Sysmon, or where event ID 10 is filtered out to save licence cost.
- **how much of the technique it covers.** "T1003.001 LSASS Memory" covers many procedures:
  `procdump`, `comsvcs.dll MiniDump`, direct syscalls from an implant, a signed driver. A
  rule looking for `procdump -ma lsass` is tagged with the same ID as one that catches every
  handle open to `lsass.exe` with suspicious access rights.
- **whether anyone acts on it.** A rule that fires 4,000 times a day and is auto-closed by
  the triage team is, in practice, not a detection.

So the first rule of honest coverage is to name the measurement correctly. A tag-based map
measures **claimed** coverage. It is an upper bound.

## Tag-based versus tested coverage

The gap between claimed and real coverage closes only through testing. In rough order of
effort:

1. **Tagged:** the rule declares an ATT&CK ID. This is what attack-bingo reads.
2. **Validated against data:** the rule's log source is actually collected from the
   relevant hosts, with the fields it needs. This is a data-source inventory exercise and
   is where ATT&CK data components help.
3. **Tested:** an emulation of the procedure (Atomic Red Team, a purple-team exercise, a
   replayed dataset) produced an alert. Each test covers a procedure, not a technique.
4. **Operational:** the alert reached a person or automation, was triaged correctly, and
   the noise level is low enough that it will be again next month.

Each level is a subset of the one above. A mature programme reports them separately rather
than blending them into a single percentage, because blending hides exactly the
information you need: *where* the claims stop being backed by evidence.

attack-bingo stays at level 1 on purpose. It is a quick, offline way to see the claims in a
rule repository and to keep them current in CI. The [limitations](../README.md#limitations)
section says so, and the HTML report carries a "Data quality" section listing rules that
make the claims less trustworthy: IDs outside the dataset, tactic-only tags, unmapped rules
and files that did not parse.

## Prioritising gaps with threat profiles

Even a perfectly measured matrix does not tell you what to do next. There are around 200
techniques and over 400 sub-techniques in ATT&CK Enterprise, and covering all of them is
neither possible nor sensible. Some (Reconnaissance, Resource Development) happen almost
entirely outside your network. Others matter only for platforms you do not run.

A **threat profile** narrows the question from "how much of ATT&CK do we cover?" to "how much
of *what the adversaries we care about actually do* do we cover?". In attack-bingo a profile
is just a list of technique IDs, for example from a group page on attack.mitre.org, a CTI
report, or an incident in your own sector. Profile techniques jump to the top of the gap list
and show in red in the Navigator layer.

Two cautions apply. First, profiles built from public reporting inherit its biases: techniques
that are easy to observe in incident response (ransomware deployment, credential dumping) are
over-represented compared with quieter ones. Second, a profile is a hypothesis about your
adversary, not a fact. Review it as often as you review the rules.

## Pitfalls

### Counting techniques

A headline like "we cover 62% of ATT&CK" treats every technique as equally important and
equally covered. Neither is true. Covering T1595 Active Scanning (which happens on the
internet before an attacker reaches you) counts the same as covering T1003 OS Credential
Dumping. Weighted or profile-based numbers are more meaningful, and per-tactic numbers are
more actionable than one global figure.

Denominators matter too. attack-bingo ships a curated subset of 112 techniques, so its
percentages describe that subset. Switch to the full matrix and the same rules produce a much
smaller number. Always state what the percentage is *of*.

### Sub-technique roll-up

Most tools, including attack-bingo by default, mark a parent technique as covered (or
partially covered) when any of its sub-techniques has a rule. That is reasonable on a heatmap
but generous in a headline. In the bundled examples a single Microsoft Sentinel rule tagged
`T1078.004` (Cloud Accounts) lights up T1078 Valid Accounts, which appears in four tactics.
With roll-up the example rules score 33 of 112 techniques and five BINGOs. With `--strict`,
where a parent only counts if a rule maps to it directly, the same rules score 13 of 112 and
two BINGOs.

Neither number is "right". The default is an optimistic upper bound and `--strict` is a
pessimistic lower bound, because it also ignores parents whose sub-techniques are genuinely
well covered. Reporting both, and the distance between them, is more honest than picking the
one that looks better.

### Coverage theatre

The most damaging failure is when the number becomes the goal. Once a coverage percentage
appears on a dashboard, there is pressure to raise it, and the cheapest way is to add tags.
Rules gain broad tags ("this PowerShell rule is also T1027, T1140 and T1105"), low-value
techniques get trivial rules, and the map turns greener while detection stays the same.

Some practical defences:

- Review ATT&CK tags in code review with the same care as the query.
- Prefer the most specific sub-technique a rule really detects, and resist adding tags for
  techniques it only touches incidentally.
- Track tested coverage separately and make the gap between claimed and tested visible.
- Gate CI on *profile* coverage (`--fail-under-profile`) rather than on global coverage, so
  the incentive points at relevant techniques.
- Treat the bingo card as a prompt for a conversation, not a scorecard.

## Summary

A coverage map is a good map of intentions and a poor map of capability. Use it to find
blind spots and to plan, label it as claimed coverage, show the roll-up assumptions, focus it
with threat profiles, and back the parts that matter with tests. A smaller number you can
defend beats a big one nobody believes.
