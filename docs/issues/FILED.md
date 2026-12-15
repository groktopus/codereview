# Filed issues

Issues filed in GitHub from this backlog. Source: [README](README.md).

| ID | Title | Priority | Theme |
|---|---|---|---|
| RC-1 | [[RC-1] Separate the retrieval envelope from the model-output budget](https://github.com/groktopus/codereview/issues/239) | P0 | Review completeness |
| RC-2 | [[RC-2] Replace prefix retrieval with a retrieval compiler](https://github.com/groktopus/codereview/issues/240) | P1 | Review completeness |
| RC-3 | [[RC-3] Make completeness measurable and regression-gated](https://github.com/groktopus/codereview/issues/241) | P0 | Review completeness |
| QM-1 | [[QM-1] Build the frozen evaluation corpus v1](https://github.com/groktopus/codereview/issues/242) | P0 | Quality measurement |
| QM-2 | [[QM-2] Establish the human labeling and adjudication protocol](https://github.com/groktopus/codereview/issues/243) | P0 | Quality measurement |
| QM-3 | [[QM-3] Run evaluation continuously and publish scorecards](https://github.com/groktopus/codereview/issues/244) | P1 | Quality measurement |
| QM-4 | [[QM-4] Measure the incumbent on identical snapshots](https://github.com/groktopus/codereview/issues/245) | P1 | Quality measurement |
| QM-5 | [[QM-5] Integrate adversarial and injection evaluation](https://github.com/groktopus/codereview/issues/246) | P1 | Quality measurement |
| CA-1 | [[CA-1] Extract the review lifecycle into typed stages](https://github.com/groktopus/codereview/issues/247) | P0 | Controller architecture |
| CA-2 | [[CA-2] Consolidate experiment and production surfaces](https://github.com/groktopus/codereview/issues/248) | P1 | Controller architecture |
| CA-3 | [[CA-3] Create a contract and version registry with deprecation policy](https://github.com/groktopus/codereview/issues/249) | P1 | Controller architecture |
| CA-4 | [[CA-4] Type the module boundaries and remove dictionary soup](https://github.com/groktopus/codereview/issues/250) | P1 | Controller architecture |
| VD-1 | [[VD-1] Add coverage gates with critical-module floors](https://github.com/groktopus/codereview/issues/251) | P1 | Verification depth |
| VD-2 | [[VD-2] Add property, mutation, and fault-injection testing](https://github.com/groktopus/codereview/issues/252) | P1 | Verification depth |
| VD-3 | [[VD-3] Isolate historical pins in a compatibility suite](https://github.com/groktopus/codereview/issues/253) | P1 | Verification depth |
| VD-4 | [[VD-4] Enforce static analysis, typing, and formatting](https://github.com/groktopus/codereview/issues/254) | P1 | Verification depth |
| SE-1 | [[SE-1] Enforce one transport policy at provider construction](https://github.com/groktopus/codereview/issues/255) | P0 | Security and effect boundaries |
| SE-2 | [[SE-2] Add a threat model and automated security scans](https://github.com/groktopus/codereview/issues/256) | P1 | Security and effect boundaries |
| SE-3 | [[SE-3] Remove the pickle proxy and audit exception handling](https://github.com/groktopus/codereview/issues/257) | P2 | Security and effect boundaries |
| SE-4 | [[SE-4] Prove effect-boundary behavior with a fault matrix and canary](https://github.com/groktopus/codereview/issues/258) | P1 | Security and effect boundaries |
| RS-1 | [[RS-1] Add license and project governance files](https://github.com/groktopus/codereview/issues/259) | P1 | Release and supply chain |
| RS-2 | [[RS-2] Establish versioning, changelog, tags, and a release pipeline](https://github.com/groktopus/codereview/issues/260) | P1 | Release and supply chain |
| RS-3 | [[RS-3] Produce SBOM, provenance, and reproducible artifacts](https://github.com/groktopus/codereview/issues/261) | P2 | Release and supply chain |
| RS-4 | [[RS-4] Lock dependencies and publish the package contract](https://github.com/groktopus/codereview/issues/262) | P2 | Release and supply chain |
| OE-1 | [[OE-1] Aggregate run metrics and expose a stats surface](https://github.com/groktopus/codereview/issues/263) | P1 | Observability and economics |
| OE-2 | [[OE-2] Add a currency cost model and budget guard](https://github.com/groktopus/codereview/issues/264) | P2 | Observability and economics |
| OE-3 | [[OE-3] Automate evidence and status freshness](https://github.com/groktopus/codereview/issues/265) | P1 | Observability and economics |
| DT-1 | [[DT-1] Create one authoritative status document and resolve contradictions](https://github.com/groktopus/codereview/issues/266) | P0 | Documentation truth |
| DT-2 | [[DT-2] Index, archive, and retire documentation](https://github.com/groktopus/codereview/issues/267) | P1 | Documentation truth |
| DT-3 | [[DT-3] Automate documentation truth checks](https://github.com/groktopus/codereview/issues/268) | P1 | Documentation truth |
| GA-1 | [[GA-1] Require recorded review evidence for every merge](https://github.com/groktopus/codereview/issues/269) | P0 | Governance and accountability |
| GA-2 | [[GA-2] Record decisions with named owners and evidence](https://github.com/groktopus/codereview/issues/270) | P1 | Governance and accountability |
| GA-3 | [[GA-3] Address ownership, bus factor, and backlog hygiene](https://github.com/groktopus/codereview/issues/271) | P1 | Governance and accountability |

Total filed: 33; already present: 0.

## December engineering roadmap

The original assessment above retains filing priorities. The current priorities are in [the triage table](../BACKLOG.md). RD numbers identify later GitHub issues.

| ID | Title | Priority | Milestone |
|---|---|---|---|
| RD-398 | [Diagnose SlopSearX analysis startup failures and verify recovery](https://github.com/groktopus/codereview/issues/398) | P0 | 1 |
| RD-399 | [Detect missing reviews independently of the analysis workflow](https://github.com/groktopus/codereview/issues/399) | P0 | 1 |
| RD-400 | [Rehearse review outage detection and fallback](https://github.com/groktopus/codereview/issues/400) | P1 | 1 |
| RD-401 | [Freeze reviewer acceptance metrics before comparing candidates](https://github.com/groktopus/codereview/issues/401) | P0 | 2 |
| RD-402 | [Build a blinded benchmark from escaped defects and clean controls](https://github.com/groktopus/codereview/issues/402) | P0 | 2 |
| RD-403 | [Evaluate fresh candidate outputs separately from scorecard replay](https://github.com/groktopus/codereview/issues/403) | P0 | 2 |
| RD-404 | [Measure which review stages catch or lose material defects](https://github.com/groktopus/codereview/issues/404) | P1 | 3 |
| RD-405 | [Track findings across successive PR heads](https://github.com/groktopus/codereview/issues/405) | P1 | 4 |
| RD-406 | [Capture developer feedback and review effort](https://github.com/groktopus/codereview/issues/406) | P1 | 4 |
| RD-407 | [Assess sustained usefulness and replacement readiness](https://github.com/groktopus/codereview/issues/407) | P1 | 4 |
| RD-408 | [[Tracker] Restore review service](https://github.com/groktopus/codereview/issues/408) | P0 | 1 |
| RD-409 | [[Tracker] Measure reviewer effectiveness](https://github.com/groktopus/codereview/issues/409) | P0 | 2 |
| RD-410 | [[Tracker] Improve defect detection](https://github.com/groktopus/codereview/issues/410) | P1 | 3 |
| RD-411 | [[Tracker] Earn developer trust](https://github.com/groktopus/codereview/issues/411) | P1 | 4 |
| RD-412 | [[Tracker] Verification and compatibility](https://github.com/groktopus/codereview/issues/412) | P1 | 5 |
| RD-413 | [Define eligible review episodes and observer failure semantics](https://github.com/groktopus/codereview/issues/413) | P0 | 1 |
| RD-414 | [Prepare the incident remedy and verify restored review delivery](https://github.com/groktopus/codereview/issues/414) | P0 | 1 |
| RD-415 | [Verify observer operation outside the monitored workflow](https://github.com/groktopus/codereview/issues/415) | P1 | 1 |
| RD-416 | [Decide whether exact-head incumbent evidence can be obtained](https://github.com/groktopus/codereview/issues/416) | P0 | 2 |
| RD-417 | [Run the blinded defect benchmark and report exclusions](https://github.com/groktopus/codereview/issues/417) | P0 | 2 |
| RD-418 | [Qualify reciprocal adversarial outcomes on authorized inputs](https://github.com/groktopus/codereview/issues/418) | P1 | 3 |
| RD-419 | [Specify finding occurrence, lineage and consent contracts](https://github.com/groktopus/codereview/issues/419) | P1 | 4 |
| RD-420 | [Measure usefulness over the agreed observation period](https://github.com/groktopus/codereview/issues/420) | P1 | 4 |
| RD-421 | [[RC-2 A] Map retrieval conformance and freeze canonical vectors](https://github.com/groktopus/codereview/issues/421) | P0 | 3 |
| RD-422 | [[RC-2 B] Derive immutable evidence rows from validated parents](https://github.com/groktopus/codereview/issues/422) | P0 | 3 |
| RD-423 | [[RC-2 C1] Resolve lexical fact ownership and phase failures](https://github.com/groktopus/codereview/issues/423) | P0 | 3 |
| RD-424 | [[RC-2 C2] Select bounded source relationships and anchored windows](https://github.com/groktopus/codereview/issues/424) | P0 | 3 |
| RD-425 | [[RC-2 D] Bind admission and coverage to required fragments](https://github.com/groktopus/codereview/issues/425) | P0 | 3 |
| RD-426 | [[RC-2 E] Bind serialized requests to selected bytes and budgets](https://github.com/groktopus/codereview/issues/426) | P0 | 3 |
| RD-427 | [[RC-2 F] Authenticate retrieved evidence on resume and follow-up](https://github.com/groktopus/codereview/issues/427) | P0 | 3 |
| RD-428 | [[RC-2 G] Qualify retrieval completion across the frozen corpus](https://github.com/groktopus/codereview/issues/428) | P0 | 3 |
