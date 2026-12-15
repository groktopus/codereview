# Contributing

## Development checks

Use a full, all-branch clone for final verification. From a clean checkout
on Linux with Python 3.13, start with the following commands. The first
check runs without installed dependencies.

```sh
python3.13 -I -B scripts/check_contributor_git.py
python3.13 -m venv .venv
. .venv/bin/activate
```

Stop on a nonzero exit. The Git check is read-only and offline. It checks
`--no-lazy-fetch`, the status observation commit and local commit references
in the documentation manifest. It does not certify evidence freshness or
replace the suite. Git 2.47.3 passed this probe on Linux. Git 2.39.5 lacked
the option. Upgrade Git if the flag is rejected.

A single-branch clone can lack evidence even with every ancestor of main.
On a trusted connected host, confirm `origin` is the canonical upstream
before fetching. Substitute your verified upstream remote when using a fork.
For a shallow checkout include `--unshallow` in the fetch.

```sh
git fetch --no-tags origin 'refs/heads/*:refs/remotes/origin/*'
python3.13 -I -B scripts/check_contributor_git.py
```

For an offline runner, provision the verified history before isolation.
A bundle of main alone omits commits retained only on other branches.
Use a fresh bare clone of the trusted upstream and run
`git bundle create /path/to/source.bundle --branches` there. Treat this
bundle as private repository history. In the isolated runner, use
`git clone -b main /path/to/source.bundle project` and run the diagnostic
from `project`. If a
commit still cannot be resolved, record the missing ID and stop the
affected verification. Do not rewrite pins or reclassify historical evidence.

The development/test environment is hash-locked in `requirements-dev.lock`
(generated from `pyproject.toml` with the pinned `uv`; see the
[support matrix](docs/SUPPORT-MATRIX.md)). Install it, then the editable project
without resolving new dependencies:

```sh
python -m pip install --require-hashes --no-deps -r requirements-dev.lock
python -m pip install --no-deps --no-build-isolation -e .
python scripts/check_dev_lock.py   # uv lock --check + byte-identical export diff
```

Before handing off a change, including a test-only edit, run the relevant
focused tests and these non-fixing checks. Keep the exact base and candidate
IDs, reproduction, attempted commands, failures, skips, remaining checks and
rollback instructions with the diff. After interruption, verify the base
and diff before resuming. A partial run cannot establish a passing result.

```sh
git diff --check
python scripts/check_declaration_annotations.py --json
ruff check .
ruff format --check .
```

Run `python -m pytest -q` for the full suite before submitting a change. Keep
historical compatibility checks separately selectable with
`python -m pytest -m compatibility`. Do not hand-edit either lockfile; if a
reviewed change alters `pyproject.toml`, regenerate both with the commands in
the support matrix. Runtime dependencies must stay empty; see the
[public API and internal-module policy](docs/PUBLIC-API.md).

### Formatting, lint, and complexity (VD-4)

`ruff format` is the canonical formatter at the configured 120-column line
length. CI runs:

```sh
ruff check .
ruff format --check .
python scripts/check_complexity.py
python scripts/check_expanded_lint.py --json
```

Run the same commands locally before opening a pull request; to apply the
formatter, run `ruff format .`. The formatter deliberately skips the sha256-pinned
historical compatibility fixtures under `tests/fixtures/frozen-runtime-7d550b6/`
and `tests/fixtures/*-base.py`. Those files are immutable evidence (VD-3);
reformatting them would break their pins. Everything else, including `src/`,
`scripts/`, `experiments/`, and `tests/`, is formatted.

The optional [pre-commit](https://pre-commit.com/) runner is separate from
the locked environment. On a connected host with pipx and Python 3.13,
install it in its own environment. The first hook run downloads tools
and may edit files. For offline or read-only work use the direct checks
above and the typing, complexity and expanded lint commands below.

```sh
pipx install --python python3.13 pre-commit
pre-commit install
pre-commit run --all-files
```

[`.pre-commit-config.yaml`](.pre-commit-config.yaml) pins `ruff-pre-commit` to
the exact lint/format release in `requirements-dev.lock`, runs `ruff check --fix`
plus `ruff format`, and runs the complexity guard and a full-tree expanded lint
ratchet in its own pinned Ruff environment. `--fix` applies only to the original
core lint selection; expanded debt is never autofixed by the hook. The resulting
tree still has to pass the non-fixing CI checks.

The complexity guard is a ratchet, not a refactoring mandate. It measures each
function's physical span and fails any function over 150 lines that is not in
the explicit checked-in baseline
([`scripts/complexity-baseline.v1.json`](scripts/complexity-baseline.v1.json)).
A baselined function may not grow past its recorded length. If it shrinks to
the threshold or below, it is no longer an offender, so the entry fails as stale
until it is removed or the baseline is deliberately regenerated; a removed or
renamed entry fails the same way. Use `--diff-base <revision>` to check only functions touched since
a revision (useful before opening a pull request), and
`--update-baseline` only as a reviewed maintenance action when a legitimate
refactor or rename changes the offender set. The immutable historical fixtures
are excluded from the scan for the same reason they are excluded from
formatting.

### Expanded lint debt ratchet

The original zero-debt `E4/E7/E9/F/I` gate remains unchanged. The additive
[`check_expanded_lint.py`](scripts/check_expanded_lint.py) gate checks stable
`B/SIM/UP/C4/RUF/ASYNC` rules with **Ruff 0.17.3**, matching the hash-locked CI
tool. Run it with the Python environment containing that exact release; a
missing/different version is an error, not a compatible baseline. Preview rules
are not enabled. No expanded rule is globally ignored. The isolated scan ignores
local Ruff configuration, gitignore, and `noqa` so new suppression comments
cannot hide debt. Core rules are enabled for correct unused-noqa context, but
remain owned by the original hard lint gate, never grandfathered here.

The versioned [baseline](scripts/expanded-lint-baseline.v1.json) inventories
**548 findings / 531 identities in 335 maintained Python files at initial capture**:
199 in source, 119 in scripts, 27 in experiments, and 203 in tests. Family totals
are B 96, SIM 133, UP 123, C4 56, RUF 140, ASYNC 0. This is an inventory,
**not a cleanup claim or permanent approval of unsafe code**. Prior diagnostics
from older Ruff releases or scans including frozen fixtures are not this baseline.
New checker/tests have zero expanded-rule debt. The canonical-pin migration retires
one C420 allowance; that reviewed baseline contains 546 findings. The subsequent
installed runtime-pin migration retires one B007 finding, leaving 545 findings
in 528 identities. The SYNTH-001 script-pin migration retires one obsolete
RUF100 suppression and one UP022 test-helper finding, leaving 543 findings in
526 identities. The original initial-capture counts above remain historical.

Scan roots are `src`, `scripts`, `experiments`, and `tests` (including `.pyi`).
Historical `tests/fixtures/frozen-runtime-7d550b6/**` and
`tests/fixtures/*-base.py` are excluded only when their exact paths and bytes match
the existing [historical pin manifest](src/pr_review_harness/compatibility-pins.v1.json);
unregistered matching files and changed pins fail. Hashed, untrusted evaluation
payloads under `examples/evaluation/adversarial-pairs-v1/fixtures/**` are explicitly
outside this maintained-code scan; they retain their corpus hash checks. Other
maintained test fixtures are scanned. The isolated development environments are
outside the maintained roots and must not be committed.

Identity uses repository-relative filename + rule + qualified class/function
scope + a SHA-256 of canonical smallest-statement AST and diagnostic message;
comment diagnostics include the actual comment token. Counts distinguish repeated
identical findings. Pure line movement/formatting does not buy a new allowance.
New identities, count growth, removed/renamed identities, and count reductions
all fail; cleanup requires removing stale allowances. Replacing debt elsewhere
cannot spend a per-file or per-rule budget. A deliberately identical diagnostic
in the same scope is indistinguishable except by count; this is not semantic
proof of equivalent behavior. Substantive statement edits may require reviewed
fingerprint refresh even when rule/count are unchanged.

For cleanup, renames, or a reviewed tool/rule migration, generate a separate
candidate (the command refuses to overwrite the accepted baseline or an existing
candidate), inspect the diff and code, then replace the baseline in the reviewed
change and rerun the check:

```sh
python scripts/check_expanded_lint.py --write-candidate expanded-lint-candidate.json \
  --reason "Reviewed debt cleanup or explicit migration rationale"
diff -u scripts/expanded-lint-baseline.v1.json expanded-lint-candidate.json
```

Never refresh simply to bless new findings; fix new code and prioritize unsafe
historical findings as separate reviewed repairs. CI retains the JSON report and
runs an actual pinned-Ruff seeded B006 CLI probe asserting exit 1/NEW_FINDING,
plus growth/stale/rename/suppression/version/fixture-boundary regression tests.

### Strict implementation typing ratchet

The existing `python -m mypy` strict boundary-stub checks and wrong-shape stub
probe remain unchanged. They do **not** establish that the implementation is
fully typed. The additive [implementation checker](scripts/check_typing.py) runs
**mypy 1.15.0** against **every discovered `src/**/*.py` implementation** (42 at
initial inventory), plus its own checker and regression tests with zero debt:

```sh
python scripts/check_typing.py --json
python -m pytest -q tests/test_typing_guard.py
```

Use the hash-locked development environment on **Python 3.11, 3.12, or 3.13**.
Mypy 1.15 is not claimed to support a 3.14 host: the dedicated CI gate and
pre-commit environment use 3.13, and these checker-specific tests skip on 3.14.
The runtime test matrix remains unchanged. The checker records actual host Python,
platform, and exact tool/type-provider distribution versions in every JSON report;
the [configuration](scripts/typing-ratchet.ini) fixes target Python 3.11/Linux.
Its exact bytes, mypy/type-provider versions, coverage policy, and identity scheme
are bound into the [baseline](scripts/typing-baseline.v1.json). PyJWT and
cryptography provide their own types; pytest supplies checker-test types. No new
runtime dependency, third-party stub package, or `ignore_missing_imports` exception
was needed. Missing/untyped imports are unbaselineable environment errors.

The initial inventory contains **1,072 mypy errors plus one existing explicit
`type: ignore` suppression**, in 907 distinct identities. These are historical
exceptions, not evidence of a typed core or a cleanup claim. Identity is relative
implementation path + diagnostic code + qualified class/function scope + SHA-256
of the smallest containing statement's canonical AST and exact diagnostic message,
with multiplicity. Line movement/formatting alone does not change an allowance.
New errors, per-identity count growth, and stale/renamed/removed debt fail. New
implementation modules are automatically included and must have zero debt; a
missing inventoried module or a `.pyi` shadowing an implementation fails closed.
The checker/test implementations cannot acquire baseline allowances.

The installed runtime-pin migration retires six CLI diagnostics, leaving 1,067
existing diagnostics in 901 identities, including the existing suppression.
Two `_run_one` signature-debt fingerprints change because their containing
function body changes; all seven corresponding diagnostics retain their prior
counts and the signature is unchanged. The reviewed candidate adds no debt.

All source implementations are passed explicitly. Imported experiment/tooling
modules are followed for types with `follow_imports=silent`, but diagnostics in
those non-target modules are outside this bounded gate; existing lint/tests still
own them. Local mypy configuration and `MYPYPATH`/`PYTHONPATH` overrides cannot
shrink the explicit targets. Inline `# mypy:` directives, `typing.no_type_check`
suppressions (including imported aliases), and wildcard typing imports are forbidden; every
`# type: ignore` is separate fingerprinted debt, so new suppression comments
cannot silently buy an exception. Strict mypy still permits explicit `Any`, casts,
and other dynamic boundaries: this is a no-new-diagnostics ratchet, not a proof of
runtime type safety or fully typed repository-wide code. Identical errors within
the same statement/scope are distinguished only by counts, not semantic identity.

To retire stale allowances or review an intentional migration, write a separate
candidate; the checker refuses to overwrite either the accepted baseline or any
existing candidate. Review both the code and diagnostic identity/count changes,
then replace the baseline in the reviewed change:

```sh
python scripts/check_typing.py --write-candidate typing-candidate.json \
  --reason "Reviewed cleanup or explicit tool/type-provider migration rationale"
diff -u scripts/typing-baseline.v1.json typing-candidate.json
```

Do not refresh the baseline merely to bless new code errors. There is no source
revision pin to refresh to hide them: the current implementation is always scanned.
CI retains coverage, environment identity, error totals, and violations; real
mypy probes prove that new untyped functions and wrong-shape implementation
records fail, including in newly added modules.

### Non-core declaration annotation ratchet

The additive [declaration checker](scripts/check_declaration_annotations.py)
scans every maintained `.py` and `.pyi` file under `scripts/`, `experiments/`,
and `tests/`, plus maintained `src/**/*.pyi` standalone stubs. It uses the same
maintained-file inventory and immutable-fixture exclusions as the expanded
lint checker. Source `.py` implementations remain covered by the separate
strict implementation checker; the declaration checker does not expand that
scope. It checks declarations only and does not run mypy or claim that the
non-core modules are fully typed. Run it with:

```sh
python scripts/check_declaration_annotations.py --json
python -m pytest -q tests/test_declaration_annotation_guard.py
```

Ordinary and async functions must annotate every positional-only,
positional-or-keyword, keyword-only, `*args`, and `**kwargs` parameter and the
return. Explicit `Any` is accepted. A first positional parameter of a direct
class method is treated as its receiver regardless of its name; instance and
class methods receive this exemption, while static methods do not. The checker
recognizes the builtin `staticmethod` decorator and direct `builtins` aliases
that it can resolve syntactically. It does not execute decorators or infer the
effects of custom/dynamic decorators. A class member named `__init__` may omit
its return annotation when at least one parameter, including the receiver, has
an inline annotation; this matches the pinned mypy rule. Other unannotated
parameters remain findings, and an `__init__` with no annotated parameters
still needs a return annotation.

Valid Python function type comments are parsed as signatures and must match the
declared arity (with or without the bound instance receiver). A bare ellipsis
does not annotate explicit parameters; malformed, conflicting, or mismatched
comments fail closed. There are no inline suppression directives. Lambdas
cannot carry inline parameter/return annotations and are outside this
declaration rule; this is not a guarantee about every runtime callable.

The initial reviewed inventory recorded **3,634 existing gaps in 3,633 signature
identities** in
[`declaration-annotations-baseline.v1.json`](scripts/declaration-annotations-baseline.v1.json).
Its policy additionally covers three maintained standalone source stubs, which
currently have no missing declarations; their addition preserved every prior
debt entry. The remaining SYNTH-001 pin migration retires three obsolete
allowances after adding complete test signatures, leaving **3,631 gaps in 3,630
identities**. The baseline is a finite historical exception list, not a quality claim.
New signatures and newly added maintained files are scanned automatically;
new gaps, increased counts, and stale/renamed/removed allowances fail. The
checker and its own regression tests must remain at zero gaps. Do not refresh
the baseline merely to accept new code; candidate generation is explicit and
requires review. CI and pre-commit run the same gate.

**Remaining VD-4 work:** historical expanded lint, implementation typing, and
declaration annotation debt still need incremental repair. The new non-core
gate checks declaration annotations only; it does not type-check function
bodies or establish comprehensive typing for scripts, experiments, or tests.
This finite no-new-debt slice does not close VD-4 or imply the existing typed
contracts cover the runtime core.

## Merge review evidence (GA-1)

Every pull request must carry a review receipt in its body before merge. Fill in
the fenced `review-receipt` block from the pull request template as the
reviewer, and replace every placeholder. The `Review receipt` workflow
(`.github/workflows/review-receipt.yml`) validates the block on open, edit,
push, and reopen.

A receipt records the reviewer identity and kind (human or agent), the full
reviewed head SHA, an independence statement, the scope examined, a
`CLEAR`/`NOT CLEAR` verdict, evidence links or commands, a timestamp, and the
post-merge verification procedure. The reviewed SHA must equal the pull request
head; self-review must be declared as such; an agent reviewer must record its
protocol; and `NOT CLEAR` blocks. Merge only after the required checks are green
at the exact reviewed head, then verify the merge commit and its checks. The
field contract, exit codes, owner settings action, and enforcement limits are in
[review evidence](docs/REVIEW-EVIDENCE.md).

## Decision records (GA-2)

Major decisions and their owners are recorded in the
[decision-record index](docs/adr/README.md), with status, date, evidence, and
reversal conditions. The surfaces that require a record are listed in
[`docs/adr/safety-invariants.json`](docs/adr/safety-invariants.json): exact
paths, directory paths, and globs, plus the manifest file itself.

**Enforcement is active.** A pull request that changes a path that carries a
**safety invariant** must cite a decision record in the `decision_records` list of its review receipt
(an ID such as `0002`, a `docs/adr/NNNN-*.md` path, or an https link to that
file). The `Decision record links` workflow
([`.github/workflows/decision-record-links.yml`](.github/workflows/decision-record-links.yml))
reads the changed-file list from the read-only GitHub API and fails closed
unless every cited record already exists on `main`, is listed in the index, and
has Status **Accepted**. It never checks out or executes pull request code. Land
the accepted record first and cite it from the change; a record added by the same
pull request is not on the base revision yet.

A proposed record is a proposal, not approval. Do not mark a record accepted
without recorded decision authority, and do not invent an owner, approval, or
evidence link. Run both checks before opening the pull request:

```sh
python scripts/check_decision_records.py
python scripts/check_decision_record_links.py --event event.json --changed-files changed-files.json
```

The structural check verifies that the index covers every record, required
fields and statuses are valid, safety-invariant surfaces map to accepted
records, and the process is documented here and in the pull request template.
The diff check verifies the receipt links. Neither judges whether the evidence is
sufficient. Failure codes, the fixture format, and the limits are in
[review evidence](docs/REVIEW-EVIDENCE.md).

**Required on `main`.** `Decision record links` (like `Review receipt`) is a
required status check. The sole maintainer retains an explicit administrator
bypass, so the owner can merge their own PRs; every non-admin merge requires the
check. GA-2 closes with the sampled safety-invariant trace in PR #310, whose
receipt cites accepted records `0002` and `0009`.

## Ownership, review routing, and backlog triage (GA-3)

[`.github/CODEOWNERS`](.github/CODEOWNERS) assigns every path to the recorded
accountable owner, with narrower groups for core review, publication/effects,
security/credentials, workflows, docs, and release. The owner is one person:
the repository is honestly **bus factor 1**. Do not invent a second human or
describe an agent as one.

[Ownership, review authority, and access record](docs/OWNERSHIP.md) documents
the module map, the independent read-only agent review protocol and its limits,
publication incident/rollback ownership, credential rotation/recovery, and the
freeze rules if the maintainer is unavailable. An agent review can produce a
GA-1 receipt; it cannot approve live publication, credentials, releases,
repository settings, or a merge.

New findings use the issue forms under
[`.github/ISSUE_TEMPLATE/`](.github/ISSUE_TEMPLATE/). The
[backlog triage rules](docs/BACKLOG.md) define the five open states, state
labels, owners, closure-evidence rules, and the current mapping. An
issue closes only with observable evidence for its exit criteria, not because a
pull request merged.

Run the structural check before changing CODEOWNERS, the ownership record, the
backlog table, or a production module:

```sh
python3 scripts/check_ownership.py
```

## Versioning, changelog, and releases

Package and contract versions follow the [versioning policy](docs/VERSIONING.md).
Every pull request that changes behavior or a promised surface updates the
`Unreleased` section of [`CHANGELOG.md`](CHANGELOG.md) in the same change. Use
`python scripts/check_changelog.py --classify "<conventional commit message>"`
to choose the category; `!` or a `BREAKING CHANGE:` footer means `Breaking`.

Run the release-metadata checks before opening the pull request:

```sh
python scripts/check_changelog.py
python scripts/check_version_policy.py
```

Do not create tags, GitHub Releases, or version bumps outside the
[release procedure](docs/RELEASING.md). Maintainers cut releases only from green
`main`; the release workflow itself never creates a tag.

## Historical compatibility pins (VD-3)

Historical evidence is pinned under `tests/fixtures/frozen-runtime-7d550b6` and checked with `pytest -m compatibility`; CI runs that suite as a separate job. These pins are immutable evidence: do not edit a fixture or the manifest to make a current test pass. A legitimate historical migration requires a reviewed change that updates the fixture set, tree pins, verifier literals, and any plan artifacts together.

Refresh the file pins with [`scripts/refresh_compatibility_pins.py`](scripts/refresh_compatibility_pins.py). It is dry-run by default, performs no network access, and prints only sanitized names and digests:

```sh
python scripts/refresh_compatibility_pins.py \
  --reason "Reviewed migration of the historical fixture set" \
  --source-revision <40-hex-commit>
```

Review the reported old and new hashes, then re-run with `--confirm` to rewrite [`pins.json`](src/pr_review_harness/compatibility-pins.v1.json) atomically. The tool appends the changed file's `name`, `old_sha256`, `new_sha256`, `timestamp`, `reason`, and `source_revision` to `file_refresh_history` and updates `file_pins` plus `pin_revisions` only for changed files; it preserves the schema and historical revision. It refuses to run without a reason of at least 10 characters, a 40-hex source revision, and at least one changed pin, and it also refuses missing files or an unchanged pin set. Pins require reviewed provenance: never run `--confirm` merely to make a compatibility test pass.

Both file-byte and named value pins now share one installed, runtime-neutral resource. Its `file_pins` and `value_pins` sections preserve their separate meanings and histories; a refresh changes only the selected section. The canonical loader rejects missing, malformed, and duplicate-key resources. Historical fixture bytes are unchanged.

Scattered SHA-256 literals that pin historical evidence or contract artifacts are recorded as named entries in [`src/pr_review_harness/compatibility-pins.v1.json`](src/pr_review_harness/compatibility-pins.v1.json) and loaded in tests with `compatibility_pins.pin("<name>")`. Each entry carries its `kind` and `provenance` (`artifact`, `source_revision`, `recorded_at`, and a `reason`). Value pins are semantic identities (module-tree, snapshot, plan, or contract digests), not single-file bytes, so the reviewed replacement is supplied explicitly:

```sh
python scripts/refresh_compatibility_pins.py --value-pins \
  --set <pin-name>=<new-64-hex-sha256> \
  --reason "Reviewed migration of the historical identity" \
  --source-revision <40-hex-commit>
```

The value-pin mode is also dry-run by default and prints the pin, artifact, old digest, and new digest without writing. Re-run with `--confirm` to update the `value` plus `provenance.source_revision`, `provenance.recorded_at`, and `provenance.reason` and to append `name`, `old_sha256`, `new_sha256`, `timestamp`, `reason`, and `source_revision` to `value_refresh_history`. It refuses a malformed `--set`, an unknown or ambiguous pin, a missing or invalid reason/source revision, an unchanged pin set, and any manifest entry without complete provenance. Tests that assert a historical value pin carry `@pytest.mark.compatibility` so the ordinary suite does not depend on historical evidence; a mismatch uses `compatibility_pins.assert_pin_value(...)`, whose error names the module, historical revision, and the exact refresh command.

Current-source capture, the CLI shadow policy, the SYNTH-001 fixture path, and the active PR-457/PR-464 v3 shadow policy load named identities from the runtime-neutral resource through explicit lazy accessors. These runtime paths do not import test fixtures or read the resource at import time. The SYNTH-001 v3 finalizer preserves idempotent verification of an already-frozen identity. For a pending identity, prepare and review canonical file pins for the exact candidate runtime tree and finalized identity bytes before invoking it. The finalizer refuses before writing when either selected named pin is absent or mismatched; it never changes the compatibility resource. A new runtime cohort requires dedicated named pins and provenance and must not refresh historical `pr170-tree-synthesis`. Use the provenance-aware value-pin refresh command above only as a reviewed migration action. Other script families still contain inline identities, so VD-3 remains open. Some historical comparisons still use bare assertions. Do not copy digests into new tests: add or reuse a named manifest entry instead.

Synthetic fixture and serialization-golden digests are not compatibility pins: they are derived from local test data and may be regenerated with the test fixture. Keep those literals inline and put an explicit `# vd3-non-pin: <reason>` comment on the line directly above them. [`tests/test_compatibility_pins.py`](tests/test_compatibility_pins.py) fails when a 64-character hexadecimal literal appears in the test suite outside `tests/fixtures` without either a named manifest entry or that marker, and it also detects unreferenced manifest entries.
