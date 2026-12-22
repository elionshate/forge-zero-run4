# Stage 3 coverage map (inspector)

Every sentence of notes/stage-3/spec.md (branch foreman) that states a rule, limit, order, default, error case, format or visible state.
Stage-1/2 rules (notes/stage-1, notes/stage-2 maps) continue to apply. Test column `-` = unmapped (blocks the owning item).

| ID | Spec part | Rule | Test | Verified |
|----|-----------|------|------|----------|
| Q1 | Requirements | release may carry "requires": list of at most 10 entries; more -> 422; non-list -> 422 | - | - |
| Q2 | Requirements | each entry names a package of the SAME ecosystem and a range {introduced, fixed} (ranges as §3, in the ecosystem's order: introduced older than fixed, null bounds as §3); unknown/extra keys (incl. "ecosystem") -> 422 | - | - |
| Q3 | Requirements | a requirement names a package other than the release's own (-> 422) and at most once per release (-> 422) | - | - |
| Q4 | Requirements | the required package need not have a release yet (201) | - | - |
| Q5 | Requirements | release record always shows `requires`, `[]` when none; ranges as written; also on replay, export/import, list responses | - | - |
| Q6 | Requirements | release without requires requires nothing; idempotency: same key and body incl. requires replays, different requires = key reuse 409 | - | - |
| Q7 | Requirements | a package requires another on a deployment when the release of the version the deployment runs (same version by order, not text) lists it | - | - |
| Q8 | Requirements | the requirement holds when the deployment runs the required package at a version inside the range (ecosystem order) | - | - |
| V1 | Top-level / via | top-level = no other package the deployment runs requires it (a listed requirement counts even if its range does not hold; required package must be run) | - | - |
| V2 | Top-level / via | every exposure gains `via` (list, export, plan/other responses that show exposures) | - | - |
| V3 | Top-level / via | via = top-level packages from which the exposure's package is reachable following requirements between run packages, including itself when top-level | - | - |
| V4 | Top-level / via | named by package name, in package order, no repeats; cycles terminate; empty when no top-level reaches it | - | - |
| V5 | Top-level / via | via re-evaluated on current state (a new scan changes it) | - | - |
| R1 | Plans | rule 3 third sentence: after a deployment's upgrades in a plan are carried out together, every requirement of an upgraded package holds and every requirement on an upgraded package holds | - | - |
| R2 | Plans | requirements among unchanged packages are not checked; requirement of an upgraded package needs the required package run (post-plan versions) | - | - |
| R3 | Plans | rule 4 replaced: fewer than slots slots only when no set of upgrades of one deployment, which rule 3 allows together, would close an open exposure (sets of several upgrades; slot-counted with sharing as stage 2) | - | - |
| R4 | Plans | a deployment's upgrades on one day are carried out at the same time | - | - |
| R5 | Plans | the spec example: libz/api/worker at 1.0.0, 3 slots + window: api 2.0.0, worker 2.0.0, libz 1.1.0 closes the exposure; libz 2.0.0 breaks worker; with 2 slots no set fits, exposure may stay open | - | - |
| B1 | Starting policy | §14 with rule 3: upgrade added only when rule 3 allows it to be added; version = oldest that closes and rule 3 allows; exposure no such version closes is passed over | - | - |
| B2 | Starting policy | when a walk adds an upgrade, walk the list again; when a walk adds nothing, take first exposure on the list that a set of upgrades of its deployment (allowed together) would close; add a set with the fewest upgrades; walk again; stop when none | - | - |
| A1 | as_of | GET /exposures and /summary accept as_of: integer 0..highest accepted day; anything else (empty, "01", "+1", negative, > highest, non-numeric, repeated?) -> 422 validation_failed, checked after limit and after | - | - |
| A2 | as_of | state at the end of that day after every request with day <= as_of and nothing later (scans, releases, advisories, exploited, criticality/window changes) | - | - |
| A3 | as_of | exposures = those open at the end of that day, with the version and via they had then | - | - |
| A4 | as_of | exploited = exploited_day <= as_of; overdue = as_of > fix_by | - | - |
| A5 | as_of | summary day = as_of; counts and risk from those exposures with weights on that day (§11; criticality as of that day) | - | - |
| A6 | as_of | every other GET /exposures parameter (deployment_id, ecosystem, limit, after) applies as without as_of; order/cursor/has_more unchanged | - | - |
| A7 | as_of | GET /deployments/{id}?as_of: same rule; criticality and windows as of then, packages of latest scan up to that day, last_scan_day (null when none) | - | - |
| A8 | as_of | as_of = current day / without as_of equal to current state; as_of on a day with no requests equals previous day | - | - |
| A9 | as_of | check order: as_of 422 after limit/after; for deployments after path ids (404/403) | - | - |
| U1 | Upgrades | /_test/import accepts a stage-2 export: releases require nothing (requires []), ecosystems kept, quarter continues, completed responses repeated exactly as before (no requires/via added) | - | - |
| U2 | Upgrades | after a stage-2 import as_of must be >= highest day the document records; earlier -> 422 | - | - |
| U3 | Upgrades | stage-3 export/import round-trips requires and history (as_of works for every day after import) | - | - |
| P1 | Quality/limits | 1 s per request (<= 0.5 s by inspector) at §2 volume incl. plans with requirements and as_of at 180 days x 300 deployments, 50 concurrent | - | - |
| P2 | Quality | strategist's planner beats the §14 baseline on the judges' simulator (world held for stage 3), re-measured by inspector on 3 fresh seeds per variant | - | - |
| C1 | Continuity | stage-1/2 suites and dashboard tests unchanged and pass against stage-3/ | - | - |
