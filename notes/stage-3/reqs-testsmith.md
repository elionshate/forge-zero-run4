# Stage 3 requirements (testsmith, independent list; stages 1 and 2 continue)

## Requirements on releases
1. POST /releases accepts optional "requires": list of 0..10 items {package, range{introduced,fixed}}; >10 -> 422; absent = []. Unknown field in a requirement or in range -> 422; null requires -> 422 (assume); not a list -> 422.
2. A requirement names a package of the SAME ecosystem (no ecosystem field allowed in the requirement; extra key 422), a package other than the release's own, at most once per release (duplicates 422). Package name pattern as §3. The named package need not have a release yet.
3. Range as §3 in the ecosystem's order ("Versions"): both keys required, bounds valid in the release's ecosystem and <=64 chars, introduced < fixed by order when both given (equal-by-order -> 422); both null = any version.
4. The release record (201 body) always shows "requires" ([] when none); ranges are kept as written. Idempotency replay and key reuse (different requires -> 409 idempotency_key_reuse; same body -> replay). Duplicate (ecosystem, package, version) still 409 already_released even with different requires. Check order unchanged (422 validation before stale/state).
5. A package requires another on a deployment when the release of the running version (same-version semantics) lists it; the requirement holds when the deployment runs the required package at a version inside the range (order of the ecosystem). Requirement on a package the deployment does not run does not hold.

## via
6. Every exposure gains "via": top-level packages (names only, package order, no repeats) from which the exposure's package is reachable by following requirements among packages the deployment runs, incl. itself when top-level. Empty list when no top-level reaches it (e.g. a cycle with no top-level entry).
7. Top-level = a package the deployment runs that no other package the deployment runs requires (a requirement counts as "requires" per #5 definition irrespective of holding? "requires ... when release lists it" -> the listing counts, holds or not; ambiguity to confirm).
8. Reachability: chains, diamonds (no repeats), cycles, multiple top-levels, self reachable, requirement targets that are not run are ignored; packages in other ecosystems with same name are separate. via is recomputed when scans change what the deployment runs, and when a release is published? (releases are immutable; requires fixed at release time) so only scans change via; opened_day/fix_by unaffected.
9. Package order for via = string order by package name (ecosystem not shown, names only).

## Plans
10. Rule 3 adds: after a deployment's upgrades in a plan are carried out together, every requirement of an upgraded package holds, and every requirement ON an upgraded package holds (requirements of the new version of an upgraded package must hold given the final set; requirements of other running packages on an upgraded package must hold with its new version).
11. Rule 4 replaced: fewer than slots slots only when no SET of upgrades of ONE deployment, which rule 3 allows to be added to the plan together, would close an open exposure. So sets (multi-upgrade) must be found when slots allow (api+worker+libz example with 3 slots closes the exposure; with 2 slots may stay open; libz 2.0.0 forbidden because worker requires <2.0.0).
12. Slot counting from stage 2 unchanged (shared slot per non-plain (eco,pkg,version); plain one slot each). One upgrade per (deployment, ecosystem, package). Windows/freezes/yanks/released rules continue.
13. Upgrades closing an exposure by upgrading a client that no longer requires the vulnerable version etc. Upgrading only the library breaks a client requirement -> not allowed alone (rule 3 other direction).
14. Starting policy: walk with rule-3-allowed single upgrades; then the fewest-upgrade set; repeated walks. (Quality, not a hard test.)

## as_of
15. GET /exposures and GET /summary accept as_of: integer 0..highest accepted day; else 422 validation_failed, checked after limit and after (so a bad limit with bad as_of reports the limit error either way 422, but ordering of other errors e.g. 404 deployment_id vs 422 as_of per §4 order: ids before body/query validity?). Non-integer (1.5, "x", "", "-1", highest+1, bool) -> 422. Repeated as_of? ambiguity.
16. With as_of: exposures open at the end of that day, with version and via they had then; exploited = exploited_day <= as_of; overdue = as_of > fix_by. Summary day = as_of; counts/risk from those exposures, weights on that day (§11: criticality as of that day, exploited_day<=d, d>fix_by).
17. End-of-day semantics: includes every request with day <= as_of, nothing later; same-day events after others count (day-level granularity); an exposure opened on D and closed on D is not open at the end of D; an exposure opened on D is in as_of=D. Re-opened exposures are distinct (opened_day differs).
18. Every other GET /exposures parameter (deployment_id, ecosystem, limit, after) applies as without as_of; team scope still applies to as_of (team sees own); as_of on /summary is ops only (still 403 for others).
19. GET /deployments/{id}?as_of: same rule; shows criticality and windows as of then (changes with day <= as_of), packages as of the latest scan up to that day, last_scan_day = that scan's day (null if none); unknown/other team's 404; team can read own with as_of.
20. as_of = highest accepted day equals present view (except nothing differs); as_of equals present for open exposures with overdue consistent.
21. as_of reads change nothing and never raise the day; GET only.

## Upgrades (import)
22. POST /_test/import accepts a stage-2 export: releases require nothing (requires []), ecosystems kept, quarter continues, completed responses repeat exactly as they were (no requires field added to stored responses). After such an import as_of must be >= the highest day the document records; earlier -> 422; at/above works (history before the import is not known: as_of=highest day shows the imported state).
23. Stage-3 export/import round trip includes releases with requires, via data, history needed for as_of; after import as_of reads equal the exporter's. Foreign doc 422, unchanged.
24. Stage-1 export imports still? (not stated; stage-2 handled stage-1; assume still accepted).

## Carry-over
25. All stage-1/2 behaviours still hold with "requires" and "via" fields now present in responses (release shape, exposure shape). Dashboard still works (rows have via? not required).
26. Performance 1 s per request at max volume with requirements (3000 releases each up to 10 requirements) and as_of reads over 180 days of history; 50 concurrent; durability (journal replay of history).

## Ambiguities to confirm
- Does a requirement that does not hold still make its target "not top-level"? (listing vs holding)
- via for an exposure of a package that is top-level: includes itself.
- as_of validation vs path 404 order; duplicate as_of params.
- Whether `requires` may reference a package never released (yes) and whether requirement range introduced<fixed equal-by-order is 422 (assume yes).
