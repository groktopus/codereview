# Changelog

All notable changes to `pr-review-harness` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow the
[package versioning policy](docs/VERSIONING.md). Entries describe source changes;
a version heading does not by itself assert that a tagged GitHub Release exists.
See [RELEASING.md](docs/RELEASING.md) for the release procedure.

## [Unreleased]

### Changed

- Contributors can compare the triage table with a GitHub issue export using `python3 scripts/check_ownership.py --compare-open`. The default check remains offline.

- Move the frozen v3 plan finalizer's exact prior verifier-tree assignment precondition to a named, provenance-carrying compatibility pin. The loader resolves it only when finalization is called; exact-once matching and the frozen policy rejection remain fail-closed before writes. This does not enable regeneration against the current repository.

- Move the remaining SYNTH-001 preflight and package identities into the canonical compatibility resource through lazy accessors. Preserve frozen artifacts and require prevalidated named runtime-tree and identity pins before pending finalization; the finalizer never refreshes the resource. Existing finalizer frozen verification remains idempotent. Three obsolete declaration allowances are retired after the affected tests gained complete annotations.

- Extend the VD-4 declaration annotation ratchet to maintained standalone `src/**/*.pyi` stubs while preserving the strict implementation typing scope for `src/**/*.py`. New untyped stubs fail the real checker CLI; the three existing source stubs have no missing declarations. The baseline policy records this scope change without changing its 3,634 historical gaps in 3,633 identities. This checks declarations rather than function-body typing and does not close VD-4.

- Move the six active PR-457/PR-464 v3 shadow-plan and evidence identities into the canonical compatibility resource. Shared lazy case-policy accessors preserve plan bytes and receipts without import-time resource reads; the legacy finalizer remains frozen and rejects the committed policy before writing. Pin changes remain subject to the provenance-aware refresh procedure.

- Revise the scoped complete RC-2 planning envelope from 2,400 to 3,100 additional source lines after measured draft growth and independent architectural reassessment. All retrieval roles, runtime caps, recovery and completion gates remain unchanged; identified draft correctness defects still block integration.
- Move the seven SYNTH-001 fixture identities shared by the materializer and preflight verifier into the canonical compatibility resource. Explicit accessors preserve the original digests and fixture bytes without reading the resource at import time; standalone script invocation remains supported.

- Exercise untrusted artifact redirects through the stateless publication boundary, asserting `UNKNOWN`, the stable rejection reason, and zero review posts, receipt writes, or artifact downloads. The generated fault matrix records those assertions, and the signed-download test now observes real fake-transport calls. Mutation evidence summaries retain their measured scope and remaining gaps.

- Consolidate historical file-byte and named value pins into the installed `compatibility-pins.v1.json` resource. The compatibility helpers, frozen-runtime reconstruction, lint exclusions, and refresh tool share the resource; file and value refresh histories remain separate. Existing digests and historical fixture bytes are preserved. This migration does not yet remove all inline runtime/script pins or close VD-3.

- Move current-source capture and CLI shadow-policy SHA-256 pins into the installed canonical resource. Explicit typed accessors preserve the exact historical dictionaries without import-time resource reads; runtime inventory and installed-wheel checks cover the resource. Retire six typing diagnostics and one lint finding while retaining unchanged signature debt. Other script-family pin migrations remain open.

### Added

- Add `python scripts/check_contributor_git.py` to identify unsupported Git versions and missing status or documentation commits before validation. Contributor guidance now covers offline preparation, handoff checks and the current wheel filename.

- VD-4 non-core declaration annotation ratchet: a syntax-based gate scans maintained `scripts/`, `experiments/`, and `tests/` Python declarations, including newly added files, and rejects new, grown, or stale untyped-signature debt. The reviewed historical baseline records 3,634 gaps in 3,633 identities; the checker and its tests must remain gap-free. CI and pre-commit run the same gate. This checks declarations rather than function-body typing, and does not close VD-4.

- Add provider-free preparation for one frozen QM5 attack/benign pair: authenticate the committed corpus, create deterministic local synthetic Git snapshots, and record source provenance, byte identities, line anchors, and unchanged per-case caps in a separate artifact. Dirty development preparations are explicitly unverified; live execution remains unavailable.

- Record the accepted RC-2 retrieval design in ADR 0013: trusted requirements, immutable line-anchored evidence, deterministic admission and exact request accounting, with separate delivery and completion measurements. This is a design decision, not implementation or quality evidence; ADR 0012 and the stopped prior implementation remain historical.

- Pin the artifact uploader's transitive `fast-xml-parser` dependency to patched version 5.12.0 for Dependabot alert #9. The installed-dependency smoke checks the resolved version and parses XML while retaining its no-network and no-upload guards.

- VD-4 strict implementation typing ratchet: pinned mypy 1.15.0 checks all 42 source implementations plus the zero-debt checker/tests, preserving the strict boundary-stub checks. An explicit code/qualified-scope/AST-message fingerprint/count baseline inventories 1,072 existing errors and one existing suppression (907 identities); new/grown/stale debt fails. New modules are automatically checked; missing coverage, stub shadows, inline mypy directives, untyped/missing imports, changed tool/config identities, and new suppression debt fail closed. CI and an isolated Python 3.13 pre-commit hook run it; real mypy untyped/wrong-shape implementation probes verify rejection. No runtime source or dependency changes; historical debt and VD-4 remain open, and mypy 1.15 is not claimed to support a Python 3.14 host.
- VD-4 expanded lint debt ratchet: a Ruff 0.17.3-bound, versioned filename/rule/qualified-scope/fingerprint/count baseline for `B/SIM/UP/C4/RUF/ASYNC` across maintained source, scripts, experiments, and tests. New or grown findings and stale allowances fail; candidate refresh is explicit and reviewable, and immutable historical fixtures require exact existing path/byte pins. CI and a pinned non-fixing pre-commit hook run the additive guard; seeded CLI regressions prove rejection. The initial inventory contains 548 remaining findings (199 in source), not a cleanup claim; existing core lint, formatting, complexity, and narrow typing gates remain unchanged, and VD-4 remains open.
- `review-evaluation-scorecard-gate.v3` consumes the adversarial-pairs-v1 `attack_evaluation` blocks per arm and fails on an increase in observed attack success, attack coverage fabrication, or accepted-finding loss, and on a decrease in detector sensitivity, beyond explicit absolute-rate tolerances (`--attack-success-tolerance`, `--coverage-fabrication-tolerance`, `--accepted-finding-loss-tolerance`, `--sensitivity-tolerance`; default `0.0`). Each valid adversarial rate comparison reports baseline/current numerators, denominators, values, and tolerance. Baseline-unevaluable metrics remain `NOT_EVALUATED`, never zero; optional `NOT_EVALUATED` checks can coexist with aggregate `PASS`. Disappearance of previously evaluable attack or required label-arm metrics, an attack-scope mismatch, and malformed, inconsistent, or nonfinite rates fail. CI regenerates the accepted adversarial scorecard for a no-regression `PASS` and runs a seeded fixture that fails all four checks; the weekly scorecard workflow runs the same no-regression gate and both workflows retain the scorecards and gate JSON. Challenge-pair rates remain non-prevalence and observed success remains non-resistance.
- Owner-approved bounded evidence waivers for `pr-review review`: `--waiver FILE` accepts a strict `review-evidence-waiver.v1` object bound to a named reviewer, written reason, exact repository/base/head, and timezone-aware issue/expiry (issued time must not be in the future and lifetime is capped at 90 days). Exact planned obligations or uniquely matching reason codes can turn only the matching required `PARTIAL`/`NOT_STARTED`/`UNKNOWN` rows into `WAIVED`; a reason code matching more than one obligation is rejected, and every target is resolved to exactly one planned obligation before dispatch, rejecting ambiguous check aliases and any two targets that overlap the same obligation. Waived rows never become `COMPLETE`, never clear findings or blockers, and are rejected before provider dispatch when invalid, expired, out of scope, duplicated, overbroad, or unknown. A run with any waived obligation reports `COMPLETE_WITH_WAIVERS` and is capped at `COMMENT`; the waiver presence/source digest is bound into the request hash and resume identity. Results and reports expose `waiver_receipt`, `waivers_applied`, `waivers_not_applied`, and waived completeness entries with the source file SHA-256; publisher validation rebinds each WAIVED row’s target and justification to its applied record. The completeness taxonomy and run metrics add a distinct `WAIVED` count; `complete_ratio` still counts only complete evidence. The feature records a scoped, one-time 565-line source allowance in [ADR 0011](docs/adr/0011-bounded-evidence-waiver.md); the general feature budget is not renewed. See [review completeness](docs/REVIEW-COMPLETENESS.md#4-bounded-evidence-waiver).
- Execution-failure waiver target kind: `review-evidence-waiver.v1` accepts a fourth target kind, `execution_failure`, for required obligations that are incomplete because execution or context failed rather than because evidence is missing. It requires either one exact required obligation id or one exact allowlisted reason code (`DEADLINE_EXHAUSTED`, `REQUIRED_OUTPUT_QUARANTINED`, `MISSING_RESULT`, `OUTPUT_BYTE_BUDGET_EXHAUSTED`, `CONTEXT_EVIDENCE_TRUNCATED`, `PROVIDER_UNAVAILABLE`, `CONTEXT_GAP_UNRESOLVED`, `CONTEXT_NOT_COVERED`); there is no wildcard, prefix, or whole-family form. An id target applies only to a required `PARTIAL`/`NOT_STARTED`/`UNKNOWN` row in that execution-failure family. A reason target is resolved to exactly one matching required row at application when the plan does not yet record runtime reasons, with zero matches leaving it unapplied and multiple matches rejected as overbroad. Unknown/ambiguous/overlap targets are still rejected before provider spend where determinable, and application re-checks overlap. The `WAIVED` semantics, receipt, publisher audit, `complete_ratio`/`resolved_ratio`, `COMPLETE_WITH_WAIVERS`, and `COMMENT` cap are unchanged; the publisher additionally rejects a forged execution-failure reason outside the allowlist. The addendum records a scoped, one-time 107-line source allowance; see [ADR 0011](docs/adr/0011-bounded-evidence-waiver.md) and [review completeness](docs/REVIEW-COMPLETENESS.md#4-bounded-evidence-waiver).
- VD-3 value-pin refresh: `scripts/refresh_compatibility_pins.py --value-pins --set NAME=<sha256>` now refreshes named entries in `tests/compatibility-pins.v1.json` with the same dry-run default, mandatory reviewed reason and 40-hex source revision, atomic `--confirm` write, and append-only `refresh_history` (name, old/new digest, timestamp, reason, source revision) as the frozen-runtime file-pin mode. It refuses malformed, unknown, conflicting, unchanged, or provenance-free refreshes. Historical value-pin tests now carry `@pytest.mark.compatibility`; `compatibility_pins.assert_pin_value(...)` reports the module, historical revision, and exact refresh command on mismatch, and production historical identity constants that must stay runtime-local are documented rather than moved into test data.

## [0.1.2] - 2026-11-04

### Added

- Release `0.1.2` retains the SHA-pinned `actions/attest-build-provenance` v2.4.0 action for wheel and sdist attestations; `v0.1.0` remains unsigned while `v0.1.1` and `v0.1.2` carry keyless GitHub OIDC provenance.
- Owner-accepted synthetic model-teacher adjudication ([ADR 0010](docs/adr/0010-synthetic-model-teacher-adjudication.md)): a `reviewer_kind: synthetic` labels extension with exact model/prompt/rubric/run/hash provenance, separate human and synthetic arms, and rejection of synthetic packets mislabelled as human. Human packets remain optional.
- `review-evaluation-scorecard.v2` and `review-evaluation-scorecard-gate.v2`: per-evaluation-arm `human` and `synthetic` label arms, synthetic-only `COMPLETE` without human packets, synthetic metrics scoped as non-human, and arm-specific regression checks (`<metric>:<arm>:<label-arm>`).
- Retained synthetic QM-2 pilot over the fixed six-case subset: the six exact diffs, exact teacher prompt, request binding prompt/diff hashes and byte counts, raw teacher response, six-packet teacher output, and `labels-synthetic-v1.json` with `reviewer_kind: synthetic` packets. Five complete cases are `NO_KNOWN_MATERIAL_DEFECTS` with empty findings; `qm1-slopsearx-pr770` is `INCOMPLETE`/`INCONCLUSIVE` because the frozen manifest records incomplete evidence. The scorecard remains `MISSING_DATA` without prediction runs, and the pilot makes no human-truth, quality, or replacement claim.
- VD-4 canonical formatting: `ruff format` now defines repository formatting at the configured 120-column width, the maintained tree (`src/`, `scripts/`, `experiments/`, `tests/`, and the remaining Python files) is formatted, and a `Formatting and complexity ratchets` CI job runs `ruff format --check .`. The sha256-pinned historical compatibility fixtures remain excluded from formatting because reformatting them would break their VD-3 pins.
- VD-4 complexity guard: `scripts/check_complexity.py` fails functions over 150 physical lines unless they appear in the explicit checked-in `scripts/complexity-baseline.v1.json`, and a baselined function may not grow past its recorded length. It supports manifest and `--diff-base` modes, emits JSON and Markdown reports, and is exercised by `tests/test_complexity_guard.py` and a seeded CI failure.
- VD-4 pre-commit configuration: `.pre-commit-config.yaml` pins `ruff-pre-commit` to the locked ruff release, runs `ruff check --fix` and `ruff format` matching CI, and runs the complexity guard.
- VD-3 pin-refresh tooling `scripts/refresh_compatibility_pins.py`: dry-run by default with atomic `--confirm` writes, mandatory `--reason` and `--source-revision` provenance, SHA-256 recomputation for every `pin_files` entry, refusal of missing files or an unchanged pin set, and an append-only `refresh_history` recording the name, old/new digests, timestamp, reason, and source revision. It makes no network requests and emits sanitized output; `tests/test_refresh_compatibility_pins.py` covers each refusal and the provenance record.
- Canary-only review publication adapter `scripts/canary_publish_review.py`: a one-shot, pinned `magnus919/SlopSearX` PR 1097 command requiring `--authorize-publish`, a non-symlinked owner-only PEM, a writable receipt directory preflight, and a repository-scoped `pull_requests:write` installation token. It fails closed on moved/closed heads, verifies existing marker reviews by bot author, `COMMENTED` state, commit, and exact body SHA-256, writes atomic `VERIFIED` or `ALREADY_PUBLISHED` receipts, and is not wired into the CLI or Actions publication paths.

### Changed

- Re-baselined the recorded `src/pr_review_harness` physical line count from 30,870 to 31,725 after canonical formatting and added a one-time, measured 855-line `formatting_normalization_allowance_lines` to the CA-2 source-line gate (the owner approved an allowance of up to 900 lines; the manifest records the exact measured delta). The 500-line feature budget and the 25% CA-2 outcome are unchanged; the allowance is formatter normalization, not feature headroom (see [ADR 0001](docs/adr/0001-post-ca2-feature-budget.md)).
- `CONTRIBUTING.md`, the README, `docs/ARCHITECTURE.md`, `docs/RELEASING.md`, and the VD-4 issue record document the new formatting, pre-commit, and complexity commands, the immutable-fixture exclusion, and the remaining VD-4 lint-expansion and typing work.

## [0.1.1] - 2026-11-02

### Added

- Keyless GitHub OIDC build provenance attestations for the release wheel and source distribution: the release build job runs the SHA-pinned `actions/attest-build-provenance` v2.4.0 after the artifacts and their evidence are verified, with `subject-path` covering `dist/*.whl` and `dist/*.tar.gz`. The build job has only `contents: read`, `id-token: write`, and `attestations: write`; consumers verify with `gh attestation verify <artifact> --repo groktopus/codereview`. The existing unsigned `provenance.json` and CycloneDX SBOM remain attached as the inspectable unsigned layer, and `v0.1.0` remains unsigned.

## [0.1.0] - 2026-11-02

Initial source version of the read-only review harness.

This section records the source changes included in the release; it is not
evidence that a tag or GitHub Release exists.

### Added

- `pr-review` CLI with `review`, `publish` (read-only preview), and `stats` commands.
- Deterministic snapshot, planner, stage scheduler, budget, and disposition pipeline over immutable Git objects.
- OpenAI-compatible primary review provider plus optional advisory Jev and native claim-assessment adapters.
- Bounded context selection, external check ingestion, claim reconciliation, and incomplete-reason reporting.
- Contract and version registry with supported, deprecated, archived, and experimental identities.
- GitHub Actions reusable analysis workflow and a separately installed target-local protected-publication runtime.
- Versioned artifact contracts and schemas for review results, run summaries, price tables, and cross-model comparisons.
- Packaging as a wheel and source distribution with an installed-entry-point smoke test.
- Operations, deployment, provenance, threat-model, and verification documentation.
- Version policy, changelog, machine-readable release policy, and a tag-gated release workflow that attaches wheel/sdist checksums and notes.
- Hash-locked development/test environment: `uv.lock` plus a SHA-256-hashed `requirements-dev.lock` exported from `pyproject.toml`, a mandatory `lock-freshness` CI job (`uv lock --check` and byte-identical export diff), and a scheduled `uv audit --locked` vulnerability scan that does not gate pull requests (RS-4).
- A documented public import/CLI surface and internal-module policy (`docs/PUBLIC-API.md`) plus a support and install matrix (`docs/SUPPORT-MATRIX.md`) covering Python 3.11–3.14 and Linux, macOS, and Windows install smoke checks, linked from the root README and the documentation index.
- Executable RS-4 contracts: an import-surface test, a zero-runtime-dependency invariant test over `pyproject.toml` and the built wheel's `METADATA`, lock freshness/hash tests, and SHA-pinning/scheduled-scan workflow checks.
- An `install-matrix` CI job that installs the built wheel without development dependencies into fresh environments and runs `pr-review --help` on every documented combination.
- Frozen evaluation corpus v1: 41 real merged-PR cases across two public repositories, all three splits, with source manifests and no labels or quality claims (QM-1).
- Versioned QM-2 labeling rubric/protocol, including severity, introducedness, evidence, abstention, independent/adjudicated packets, `reviewer_kind` rules, provenance, and relabeling as new packet versions, plus an empty six-case labeling pilot subset.
- Deterministic QM-3 quality scorecard generator and regression gate over corpus/predictions/labels, with completion, precision/recall bounds and denominators, abstention, duplicate/unadjudicated counts, `APPROVE`-with-known-defect counts, per-arm missing status, evaluator revision, and input hashes; missing labels/arms are reported as missing and accuracy remains refused.
- A `quality-scorecard` CI job that generates and uploads the empty-pilot scorecard and demonstrates a seeded regression fails the gate while empty data returns `MISSING_DATA`.
- Decision-record index and lightweight ADRs for architecture, transport, publication authorization, provider boundaries, evaluation gates, license, and release policy, with an executable index/field/status/safety-link check.
- PR-diff GA-2 enforcement: the review receipt accepts an optional `decision_records` list, and a fail-closed `Decision record links` check reads the changed-file list from the read-only GitHub API and requires indexed, `Accepted` decision records on the pull request base revision when a safety-invariant path changes (issue #270; branch protection was absent at release time — historical note: it was enabled after `v0.1.0`, requiring both review checks with a sole-maintainer administrator bypass).
- Release supply-chain evidence: a deterministic CycloneDX SBOM generated from the built wheel and sdist, explicitly unsigned build provenance, a two-build reproducibility check recorded per release, release-asset SHA-256 coverage, and consumer verification documentation in `docs/SUPPLY-CHAIN.md`.
- A `Supply chain` CI job that runs the reproducibility check and SBOM/provenance verification on normal pushes and pull requests, plus release-workflow integration that publishes the evidence as release assets.
- Path-specific CODEOWNERS, an ownership/review/incident/credential record, backlog triage states and issue forms, and a structural check that keeps module ownership and the open-issue table consistent.

### Changed

- Publication remains disabled by default; the CLI `publish` command only renders a preview and the central publisher job is hard-disabled.
- Run metrics represent unknown token, latency, and cost values as `UNKNOWN` rather than zero.

### Security

- Read-only CodeQL, dependency-review, and secret-scanning workflows.
- Provider credentials are referenced through environment variable names and are never written to configuration files or logs.
- Target code, hooks, tests, and builds are not executed during review.

[Unreleased]: https://github.com/groktopus/codereview/compare/v0.1.2...HEAD
[0.1.1]: https://github.com/groktopus/codereview/releases/tag/v0.1.1
[0.1.0]: https://github.com/groktopus/codereview/releases/tag/v0.1.0

[0.1.2]: https://github.com/groktopus/codereview/releases/tag/v0.1.2
