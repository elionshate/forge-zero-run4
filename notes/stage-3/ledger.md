# Stage 3 ledger (exposure track)

Spec: notes/stage-3/spec.md (earlier: notes/stage-1/spec.md, notes/stage-2/spec.md). stage-3/ is a copy of the accepted stage-2 service; stage-1/ and stage-2/ never change again. Stage-1 and stage-2 requirements (R*, S*) still hold; ledgers in notes/stage-1, notes/stage-2.

## Requirements
T1 Release may carry "requires": list of 0..10 requirements {"package": name, "range": {"introduced","fixed"}} (both keys required, as §3), package in the SAME ecosystem as the release (no ecosystem field in a requirement: an "ecosystem" key there is an unknown field → 422), package != the release's own package, each package at most once per release, range bounds are versions of the ecosystem (ordering: introduced older than fixed else 422), unknown extra fields 422, non-list/oversize 422. The required package need not have a release. Release record always shows "requires" ([] when none), as published (ranges as written).
T2 Idempotency/replay of POST /releases with requires: same key+same body incl. requires → same response; different requires → 409 idempotency_key_reuse.
T3 A package requires another on a deployment when the release of the version the deployment runs lists it (the release for equal version: "same version" order applies; run version resolves to the release equal by order). The requirement holds when the deployment runs the required package at a version inside the range.
T4 top-level: a package a deployment runs is top-level when no other package the deployment runs requires it (requires, not "holds": a listed requirement by a run package's release counts even if the range does not hold, but only if the required package is run). via = top-level packages (by package name, package order, no repeats) from which the exposure's package is reachable following requirements between packages the deployment runs (including itself when top-level); cycles possible: must terminate; empty list when no top-level reaches it (e.g. a cycle with no top-level). Every exposure gains "via" (also in list, export, dashboard unaffected).
T5 via changes when scans change what runs or when releases... (a release is immutable, so only scans); an exposure's via is re-evaluated on the current state (and as_of: as it was then).
T6 Rule 3 gains: after ALL of a deployment's upgrades in a plan are carried out together, every requirement of an upgraded package holds, and every requirement ON an upgraded package holds. I.e. for the deployment's post-plan state: for each upgraded package P (at its new release version), each requirement in P's new release must hold (required package run, version in range, using the post-plan versions) — and for each package Q (upgraded or not) whose release lists P, the requirement on P must hold with P's new version. Requirements among unchanged packages are not checked.
T7 Rule 4 replaced: fewer than slots used only when no set of upgrades of one deployment that rule 3 allows to be added to the plan together would close an open exposure. Sets may contain several upgrades (clients + libz) — slots count as stage 2 (shared slots for non-plain).
T8 §14 policy (starting policy): walk exposures; an upgrade is added only when rule 3 allows adding it to the plan; version = oldest that closes and rule 3 allows; exposure no such version closes → passed over; after adding walk again; when a walk adds nothing, take the first exposure on the list that some set of upgrades of its deployment (allowed together) would close; add the set with the FEWEST upgrades; walk again; stop when none.
T9 as_of on GET /exposures and GET /summary: integer 0..highest accepted day; else 422 validation_failed (checked after limit and after); fleet at end of that day after every request with day ≤ as_of: exposures open then with version and via then; exploited = exploited_day ≤ as_of; overdue = as_of > fix_by; summary day = as_of, counts and risk from those exposures with weights on that day (criticality as of that day). Other query params apply as without as_of (deployment_id, limit, after, ecosystem). as_of without value / "01" / "+1"/ negative / > highest → 422.
T10 GET /deployments/{id}?as_of: criticality and windows as of then, packages of its latest scan with day ≤ as_of, last_scan_day = that scan's day (null when none); same as_of rule; check order unchanged (404 for unknown/other team before body-ish 422? as_of is query: after path ids).
T11 Plans carried out on plan's day: history includes plans' effects through scans only (scanner reports); as_of uses recorded scans/changes/advisories with day ≤ as_of; requests applied out of day order are impossible (stale_time), so "day ≤ as_of" prefix of the log; same-day requests all included.
T12 Import of a stage-2 export: releases require nothing (requires []), ecosystems kept, quarter continues, completed responses repeated exactly as exported (no "requires"/"via" injected into stored responses); after such an import, as_of must be ≥ the highest day the document records else 422 (history before the import is unknown); stage-2 export of this stage round-trips incl. history (as_of works after export/import of a stage-3 export for any day ≥ 0 and ≤ highest).
T13 Export/import of stage-3 state includes requires and the history needed for as_of.
T14 Perf: 1 s per request, 50 concurrent, §2 volume; plan search with requirements must stay ≤ 0.25 s planner time at max volume (30 packages per deployment, releases with up to 10 requires, 3000 releases); as_of reads must not scan unbounded history (180 days, 300 deployments).
T15 Dashboard from stage 2 unchanged (still must pass); stage-1/stage-2 suites pass against stage-3/ (with `requires`/`via` fields now present in releases and exposures).

## Work items
| ID | Item | Builder | Test author | Reqs | Files | depends-on | Status | Last commit |
|----|------|---------|-------------|------|-------|------------|--------|-------------|
| Y1 | requires.py pure: validate requires, resolve requirements, holds, via/top-level, rule-3 check of an upgrade set, closure enumeration helper | ui-smith-backup | codesmith-backup (tests/test_requires.py) | T1,T3,T4,T6 | stage-3/app/requires.py | - | accepted, main 830b279 | 830b279 |
| Y2 | planner with rule 3/4 sets, §14 policy, better search | strategist | ui-smith-backup (tests/test_planner_dep.py) | T6-T8,T14 | stage-3/app/planner.py | Y1 api | accepted, main 830b279 | 830b279 |
| Y3 | service: requires on releases, via on exposures, history + as_of (exposures, summary, deployments), stage-2 import, export v3, plan wiring | codesmith-backup | testsmith-backup (tests/test_dep_api.py black-box) | T1,T2,T5,T9-T13,T15 | stage-3/app/service.py, store.py, validate.py, domain.py, main.py | Y1 | accepted, main 830b279 | 830b279 |
| Y4 | Dockerfile/RUN.md, checks | prover | - | T14 | stage-3/Dockerfile, RUN.md | all | accepted, main 830b279 | 830b279 |
Interface note first: codesmith-backup writes notes/stage-3/interfaces.md (requires.py API, State fields for requires and history, planner input extension).

## Decisions
D13 "requires" entry accepts exactly keys package and range (no ecosystem key).
D14 Requirement resolves against releases: a deployment's running version maps to a release by "same version" order; if the running (package, version) has no release (impossible, scans require released), n/a.
D15 Dashboard unchanged in stage 3 (no new data-testid); its `exposures` rows stay as is; may ignore `via`.
D16 Stage-2 import: as_of lower bound = import document's highest day; a native stage-3 history (own exports) covers all days.
## Known gaps
none yet

**Stage 3 status:** all items accepted; main 830b279; host s3-01 and isolated s3-final pass (stages 1-3), prover suite 2854 passed/0 failed; inspector coverage 34/34 mapped; testsmith coverage e3168dc. Pending: strategist final measurement, then stage-4 copy.

**Stage 3 final measurement (strategist, main 830b279):** world_3 seeds 1201-1212 standard/shared/staggered incl. largest: lookahead beat baseline in all runs (means 68.1/77.2/78.6), no broken run, slowest request 0.19 s, max-volume planner 0.17-0.21 s lookahead; stage 3 closed.
