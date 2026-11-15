# Authored Java and Python benchmark fixtures

These are small authored source fixtures, not applications or production code.
They combine intentionally unsafe examples with controls that use scanner-flagged
APIs without the corresponding vulnerability. Treat them as data: scan and parse
them, and execute regression probes only through the configured offline sandbox.
Nothing in the fixture collection should be imported or executed on the host.

`manifest.json` records per-file cases, exact source hashes, line intervals,
vulnerability classes, expected rule families and hand-authored rationales. The
manifest is ground truth, not a measured scanner result. Expected coverage must be
checked against installed scanner versions; absent coverage is a miss, and extra
unlabelled findings remain unlabelled rather than becoming false positives.

The threat boundary is each named function's public input and purpose. In the
unsafe expression, process, record and query examples, the caller controls the
input reaching the dangerous operation. In the fixed-expression, fixed-command,
immutable-record and fixed-query controls, no attacker-controlled value reaches
that operation. The color control has no credential or authorization purpose.
Labels make no claim about deployment, unknown callers, other vulnerability
classes, machine compromise or an entire application's security.

Bandit can attach CWE-78 to `eval` while the Semgrep starter policy attaches
CWE-95. Expression labels explicitly list both identifiers for that operation;
the mapping does not imply every CWE-78 issue is an eval issue. Python import
warnings B403/B404 receive separate false-positive labels at the import line:
an import is not itself an exploitable deserialization or command operation.
Operation labels use non-overlapping intervals, so the dangerous call and the
advisory import warning cannot be conflated by line-based matching.

The collection covers only code evaluation, OS command execution, deserialization,
SQL construction and insecure randomness. It is small, synthetic and deliberately
unrepresentative of real PR distributions. Multiple tools may detect one labelled
issue; issue-level recall must deduplicate by issue ID. Safe controls are bounded
to the named injection/deserialization/randomness class, not proofs of universal
security.

The Java JDBC fixtures require a caller-supplied Statement, and the process
fixtures return Process objects. These are legitimate scanner/triage cases, but
the current JSON-only regression probe cannot exercise every interface. Such
cases must remain unverified or manual review; they must not be recorded as
verified fixes. No external dependency, credential or exploit payload is bundled.

Rule-family references:

- [Bundled Semgrep policy](../../app/tools/semgrep-rules.yml)
- [Bandit call checks](https://bandit.readthedocs.io/en/latest/blacklists/blacklist_calls.html)
- [Bandit import checks](https://bandit.readthedocs.io/en/latest/blacklists/blacklist_imports.html)
