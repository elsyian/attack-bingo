# Security policy

## Supported versions

attack-bingo is a small project maintained in spare time. Security fixes go into the latest
minor release only.

| Version | Supported |
| ------- | --------- |
| 0.4.x   | Yes       |
| < 0.4   | No        |

## Reporting a vulnerability

Please **do not open a public issue** for a security problem.

Report it privately through GitHub instead: open the repository's **Security** tab and choose
**Report a vulnerability** (GitHub private vulnerability reporting). Include:

- the version (`attack-bingo --version`) and Python version
- a minimal rule file, profile or command that reproduces the problem
- what you expected and what happened

## What to expect

- An acknowledgement within 7 days.
- An initial assessment (accepted, needs more information, or not a vulnerability) within 14 days.
- For accepted reports, a fix and a release as soon as practical, usually within 30 days, with
  credit in the release notes unless you would rather stay anonymous.

These are best-effort targets for a volunteer project, not a contractual SLA.

## Scope

In scope, because attack-bingo reads files that may come from third-party rule repositories:

- code execution or file writes triggered by parsing a rule file, threat profile or dataset
- script injection in the generated HTML report
- terminal escape-sequence injection through rule titles or other parsed text
- denial of service from small, crafted input (for example YAML that exhausts memory)
- anything that makes the tool contact the network (it should never do so)

Out of scope:

- the accuracy of ATT&CK mappings in your own rules or of the bundled priority list
  (please open a normal issue)
- vulnerabilities in Python, PyYAML or other dependencies themselves (report them upstream)
- problems that need an attacker who can already modify the installed package or run
  commands as your user

## Safe use

- attack-bingo only reads rule files: it never executes searches, queries or code from them.
  YAML is parsed with `yaml.safe_load_all`, rule files over 2 MiB are skipped, and the HTML
  report escapes all rule-derived text and ships a Content-Security-Policy with no scripts.
- Treat rule repositories from unknown sources like any other untrusted input: review them
  before you deploy the rules themselves.
- The coverage figures describe ATT&CK tags on rules. They are not evidence that a detection
  works, and they should not be used as an assurance statement on their own.
