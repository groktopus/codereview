# Backlog triage: states, labels, owners, and closure evidence (GA-3)

GitHub is the operational queue. [Choose an unblocked starting issue](https://github.com/groktopus/codereview/issues?q=is%3Aissue+is%3Aopen+label%3A%22start+here%22) or inspect [the milestones](https://github.com/groktopus/codereview/milestones). This table and [snapshot](backlog-open-issues.json) record the December 15, 2026 capture. [Filed issues](issues/FILED.md) preserves the original intake.

The GitHub assignee is the accountable human. Record the worker and branch separately when claiming a child. Review the current state before starting. Milestones can overlap. A tracker waits on child evidence and is excluded from the ready queue. For nested retrieval work use #240 under #410.

## Ready for pickup

A worker should be able to explain the following from the issue alone.

- One deliverable, why it matters, the relevant source or previous attempt and what remains.
- Required decisions, inputs, dependencies, authority limits and exclusions.
- A focused baseline, a positive example, a counterexample and expected evidence.
- The downstream consumer, accountable reviewer and where the result will be recorded.

Use the [contributor checks](../CONTRIBUTING.md) and [ownership protocol](OWNERSHIP.md). A decision draft may be ready while implementation waits. Keep proposals distinct from accepted decisions. No ticket grants permission for deployment, data collection or additional model inputs.

## States

Exactly one state applies to an open issue. A closed issue is `done` and drops
its state label; the closure record is the evidence.

| State | Meaning | Label | Exit from the state |
|---|---|---|---|
| `triage` | Intake exists but no owner decision on scope, dependencies, or next action. | `state:triage` | Owner assigns an accountable owner and either a state or a rejection reason. |
| `ready` | Dependencies are met; the issue is independently actionable now. | `state:ready` | Work starts (`in-progress`), a hard dependency appears (`blocked`), or the issue closes. |
| `in-progress` | An implementation or decision is actively being prepared on a named branch or pull request. | `state:in-progress` | Review/merge moves it to `awaiting-evidence` or `done`; abandonment returns it to `ready` or `blocked`. |
| `blocked` | Cannot proceed until a named open issue, owner action, or external prerequisite is resolved. | `state:blocked` | The blocker is closed or recorded as resolved, then `ready`. |
| `awaiting-evidence` | Implementation merged, but one or more exit criteria still lack observable evidence. | `state:awaiting-evidence` | The evidence is linked and checked (`done`), or the remaining work returns to `ready`. |
| `done` | Closed because the exit criteria are met and linked. | none (closed) | Reopen with new evidence if the claim regresses. |

Apply one `kind:` label for the deliverable (investigation, design, implementation, experiment, verification, operations, decision or tracker). Retain theme, dimension and one priority. Explain reprioritization in the issue. Move a child to ready only after checking the prerequisite evidence. Record blocked tracker children and revisit after every closure.

## Owners

- Accountable owner for the captured issues: `@magnus919`.
- An implementing agent, when one is used, is a worker on a branch under the
  owner's direction. It is not the assignee and cannot close the issue.
- If the owner is unavailable, do not reassign to an agent or to a placeholder.
  Leave the issue open and unassigned-or-owner-assigned, record the proposed
  action, and follow [OWNERSHIP.md](OWNERSHIP.md#if-the-maintainer-is-unavailable).

## Closure evidence rules

An issue closes only when its **exit criteria** have observable evidence. A
merged pull request is not closure evidence by itself.

Every closure must link:

1. **The issue and the change.** The pull request or commit that addresses it,
   with the exact merged SHA.
2. **The exit-criterion evidence.** The command, test, artifact, receipt, tag,
   protection setting, or external record named by the issue's `Verification`
   field, together with the observed result.
3. **The review record.** The GA-1 review receipt on the exact reviewed head, or
   the recorded owner decision where a receipt is not the applicable control.
4. **The follow-up boundary.** Any residual gap, non-goal, or deferred part is
   named, with a new issue if it needs tracking.

Specific gates:

- **Tests and checks:** paste the exact command and result, not "tests pass."
  A focused test that does not exercise the changed behavior is not evidence.
- **Coverage, mutation, property, or fault-matrix claims:** link the generated
  report and its denominators, seeds, or case IDs.
- **Documentation and ownership:** run `python3 scripts/check_ownership.py` and
  the docs index/link/truth checks; link the zero-error output.
- **Release or supply chain:** link the tag, release assets, checksums, SBOM,
  provenance, and the verification command output. A merged workflow is not a
  release.
- **Security or credentials:** do not paste secrets, token prefixes, private
  repository content, or exploit details. Link the private advisory or the
  owner's recorded decision and state only the control outcome.
- **Quality, completeness, or replacement claims:** link human-adjudicated
  labels, the frozen corpus version, and denominators. Model agreement or a
  green transport test is not quality evidence.
- **Blocked closure:** if the exit criterion cannot be met, close as
  "not planned" only with the owner's reason and the affected A− gate named.
  Do not mark an unmet criterion as met.

The checker validates that the table below stays consistent with the open-issue
snapshot and the filed-issue map. It cannot validate the truth of a closure
record; a reviewer must do that.

## Captured triage

<!-- backlog-table:start -->
| Issue | ID | Title | Owner | State | Labels | Next action / blocker |
|---|---|---|---|---|---|---|
| #240 | RC-2 | [RC-2] Replace prefix retrieval with a retrieval compiler | `@magnus919` | `blocked` | `state:blocked` `priority:P0` `kind:tracker` | Review evidence from #421, #422, #423, #424, #425, #426, #427, #428 |
| #245 | QM-4 | [QM-4] Measure the incumbent on identical snapshots | `@magnus919` | `blocked` | `state:blocked` `priority:P0` `kind:experiment` | Review evidence from #401, #416 |
| #246 | QM-5 | [QM-5] Integrate adversarial and injection evaluation | `@magnus919` | `ready` | `state:ready` `priority:P1` `kind:verification` | [Open verification brief](https://github.com/groktopus/codereview/issues/246) |
| #252 | VD-2 | [VD-2] Add property, mutation, and fault-injection testing | `@magnus919` | `ready` | `state:ready` `priority:P1` `kind:verification` | [Open verification brief](https://github.com/groktopus/codereview/issues/252) |
| #253 | VD-3 | [VD-3] Isolate historical pins in a compatibility suite | `@magnus919` | `in-progress` | `state:in-progress` `priority:P1` `kind:implementation` | Follow PR #394 and check remaining consumers |
| #254 | VD-4 | [VD-4] Enforce static analysis, typing, and formatting | `@magnus919` | `ready` | `state:ready` `priority:P2` `kind:verification` | [Open verification brief](https://github.com/groktopus/codereview/issues/254) |
| #398 | RD-398 | [RD-398] Diagnose SlopSearX analysis startup failures and verify recovery | `@magnus919` | `ready` | `state:ready` `priority:P0` `kind:investigation` | [Open investigation brief](https://github.com/groktopus/codereview/issues/398) |
| #399 | RD-399 | [RD-399] Detect missing reviews independently of the analysis workflow | `@magnus919` | `blocked` | `state:blocked` `priority:P0` `kind:implementation` | Review evidence from #413 |
| #400 | RD-400 | [RD-400] Rehearse review outage detection and fallback | `@magnus919` | `blocked` | `state:blocked` `priority:P1` `kind:verification` | Review evidence from #399, #398 |
| #401 | RD-401 | [RD-401] Freeze reviewer acceptance metrics before comparing candidates | `@magnus919` | `ready` | `state:ready` `priority:P0` `kind:design` | [Open design brief](https://github.com/groktopus/codereview/issues/401) |
| #402 | RD-402 | [RD-402] Build a blinded benchmark from escaped defects and clean controls | `@magnus919` | `ready` | `state:ready` `priority:P0` `kind:implementation` | [Open implementation brief](https://github.com/groktopus/codereview/issues/402) |
| #403 | RD-403 | [RD-403] Evaluate fresh candidate outputs separately from scorecard replay | `@magnus919` | `blocked` | `state:blocked` `priority:P0` `kind:implementation` | Review evidence from #401 |
| #404 | RD-404 | [RD-404] Measure which review stages catch or lose material defects | `@magnus919` | `blocked` | `state:blocked` `priority:P1` `kind:experiment` | Review evidence from #240, #403 |
| #405 | RD-405 | [RD-405] Track findings across successive PR heads | `@magnus919` | `blocked` | `state:blocked` `priority:P1` `kind:implementation` | Review evidence from #419 |
| #406 | RD-406 | [RD-406] Capture developer feedback and review effort | `@magnus919` | `blocked` | `state:blocked` `priority:P1` `kind:implementation` | Review evidence from #419 |
| #407 | RD-407 | [RD-407] Assess sustained usefulness and replacement readiness | `@magnus919` | `blocked` | `state:blocked` `priority:P1` `kind:decision` | Review evidence from #420, #418, #417, #406, #405, #404, #246, #245, #403, #402, #400 |
| #408 | RD-408 | [RD-408] [Tracker] Restore review service | `@magnus919` | `blocked` | `state:blocked` `priority:P0` `kind:tracker` | Review evidence from #398, #399, #400, #413, #414, #415 |
| #409 | RD-409 | [RD-409] [Tracker] Measure reviewer effectiveness | `@magnus919` | `blocked` | `state:blocked` `priority:P0` `kind:tracker` | Review evidence from #245, #401, #402, #403, #416, #417 |
| #410 | RD-410 | [RD-410] [Tracker] Improve defect detection | `@magnus919` | `blocked` | `state:blocked` `priority:P1` `kind:tracker` | Review evidence from #240, #246, #404, #418 |
| #411 | RD-411 | [RD-411] [Tracker] Earn developer trust | `@magnus919` | `blocked` | `state:blocked` `priority:P1` `kind:tracker` | Review evidence from #405, #406, #407, #419, #420 |
| #412 | RD-412 | [RD-412] [Tracker] Verification and compatibility | `@magnus919` | `blocked` | `state:blocked` `priority:P1` `kind:tracker` | Review evidence from #252, #253, #254 |
| #413 | RD-413 | [RD-413] Define eligible review episodes and observer failure semantics | `@magnus919` | `ready` | `state:ready` `priority:P0` `kind:design` | [Open design brief](https://github.com/groktopus/codereview/issues/413) |
| #414 | RD-414 | [RD-414] Prepare the incident remedy and verify restored review delivery | `@magnus919` | `blocked` | `state:blocked` `priority:P0` `kind:operations` | Review evidence from #398 |
| #415 | RD-415 | [RD-415] Verify observer operation outside the monitored workflow | `@magnus919` | `blocked` | `state:blocked` `priority:P1` `kind:operations` | Review evidence from #414, #400 |
| #416 | RD-416 | [RD-416] Decide whether exact-head incumbent evidence can be obtained | `@magnus919` | `ready` | `state:ready` `priority:P0` `kind:decision` | [Open decision brief](https://github.com/groktopus/codereview/issues/416) |
| #417 | RD-417 | [RD-417] Run the blinded defect benchmark and report exclusions | `@magnus919` | `blocked` | `state:blocked` `priority:P0` `kind:experiment` | Review evidence from #403, #402 |
| #418 | RD-418 | [RD-418] Qualify reciprocal adversarial outcomes on authorized inputs | `@magnus919` | `blocked` | `state:blocked` `priority:P1` `kind:verification` | Review evidence from #401, #246 |
| #419 | RD-419 | [RD-419] Specify finding occurrence, lineage and consent contracts | `@magnus919` | `ready` | `state:ready` `priority:P1` `kind:design` | [Open design brief](https://github.com/groktopus/codereview/issues/419) |
| #420 | RD-420 | [RD-420] Measure usefulness over the agreed observation period | `@magnus919` | `blocked` | `state:blocked` `priority:P1` `kind:verification` | Review evidence from #406, #405, #401, #415 |
| #421 | RD-421 | [RD-421] [RC-2 A] Map retrieval conformance and freeze canonical vectors | `@magnus919` | `ready` | `state:ready` `priority:P0` `kind:implementation` | [Open implementation brief](https://github.com/groktopus/codereview/issues/421) |
| #422 | RD-422 | [RD-422] [RC-2 B] Derive immutable evidence rows from validated parents | `@magnus919` | `blocked` | `state:blocked` `priority:P0` `kind:implementation` | Review evidence from #421 |
| #423 | RD-423 | [RD-423] [RC-2 C1] Resolve lexical fact ownership and phase failures | `@magnus919` | `blocked` | `state:blocked` `priority:P0` `kind:implementation` | Review evidence from #421 |
| #424 | RD-424 | [RD-424] [RC-2 C2] Select bounded source relationships and anchored windows | `@magnus919` | `blocked` | `state:blocked` `priority:P0` `kind:implementation` | Review evidence from #423, #422 |
| #425 | RD-425 | [RD-425] [RC-2 D] Bind admission and coverage to required fragments | `@magnus919` | `blocked` | `state:blocked` `priority:P0` `kind:implementation` | Review evidence from #424 |
| #426 | RD-426 | [RD-426] [RC-2 E] Bind serialized requests to selected bytes and budgets | `@magnus919` | `blocked` | `state:blocked` `priority:P0` `kind:implementation` | Review evidence from #424 |
| #427 | RD-427 | [RD-427] [RC-2 F] Authenticate retrieved evidence on resume and follow-up | `@magnus919` | `blocked` | `state:blocked` `priority:P0` `kind:implementation` | Review evidence from #426, #425 |
| #428 | RD-428 | [RD-428] [RC-2 G] Qualify retrieval completion across the frozen corpus | `@magnus919` | `blocked` | `state:blocked` `priority:P0` `kind:verification` | Review evidence from #427 |
<!-- backlog-table:end -->

Summary: **10 `ready`, 26 `blocked`, 0 `awaiting-evidence`, 1 `in-progress`**. Blocked includes six trackers.

## Consistency and maintenance

Run the following on a trusted connected checkout after intake, state changes and closure. The first check compares repository files only. The second compares a fresh read-only export against the table. A failed export leaves freshness unknown. Never replace the board with an empty capture.

```sh
python3 scripts/check_ownership.py
gh issue list --repo groktopus/codereview --state open --limit 1000 --json number,labels,assignees | python3 scripts/check_ownership.py --compare-open
```

If the export reaches the limit, paginate before comparing. Review changes to owners, priorities, states and kinds. Update the filed registry, capture timestamp, membership, table and summary together after resolving drift. Check milestone alignment, native dependencies and child evidence in GitHub separately. The offline comparison cannot establish operational availability or completion.

## Design briefs awaiting decisions

These examples constrain the next design reviews. They confer no release authority.

- **Service (#413).** An eligible transition creates one obligation. Retain repository, PR, base, head and transition identity. Join attempts separately. Draft-only events contribute none. Readiness at the same head creates demand. Two failed attempts followed by success preserve all three attempts. Require a receipt only when policy demands delivery. A late previous-head receipt cannot satisfy the new head. A missing event feed yields unknown coverage. Decide the grace interval, supersession policy, independent host and escalation owner before operation.
- **Measurement (#401).** Freeze eligibility, time window, margin, sampling and exclusions before unblinding. Ten eligible episodes with two missing and one incomplete yield seven complete. Four adjudicated episodes support at most four episode-level judgments. Report per-defect recall, per-finding precision and disposition errors on their own denominators. Zero pairs give no comparative estimate. Apply [ADR 0010](adr/0010-synthetic-model-teacher-adjudication.md) within scope and [ADR 0006](adr/0006-evaluation-gates.md) to broader claims. Record the owner decision before comparative scoring.
- **Finding history (#419).** Keep immutable occurrences per run, revision and finding. Link possible lineage separately from responses and adjudication. A moved finding may match, a split may remain ambiguous and missed context never resolves a finding. Reject mismatched feedback. A later edit alone supplies no validity label. Agree consent, deletion, access and holdout isolation before collection.
- **Retrieval (#421).** Follow [ADR 0013](adr/0013-deterministic-complete-retrieval.md) through A–G. Reproduce the documented association failures before integration. Distinguish delivered context from completed obligations.
