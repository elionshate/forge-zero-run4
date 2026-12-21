# Stage 1 requirements (testsmith, independent list)

## A. Global / invariants
1. Running packages of a deployment = latest scan only; nothing else changes it (plans, changes do not).
2. Exposed iff deployment runs advisory's package at version inside any range.
3. Plan upgrade: only deployments whose windows contain day%7; only packages the deployment runs; only to released version strictly newer than running; <= slots upgrades; <=1 per (deployment,package).
4. Plan has < slots upgrades only if no further allowed upgrade would close an open exposure (maximal fill).
5. fix_by set at open, never changes (not by change, exploited flag, later events).
6. Days are integers, exact arithmetic; clock never used. Concurrency (50 in flight) and retries must keep all of these.

## B. Delivery
7. Dockerfile builds; started with -e PORT=<port>; RUN.md with build+start command. No outbound network at runtime.
8. Healthy within 60s; GET /health 200 when ready (no auth).
9. Per-request timeout 1s (10s for /_test/reset and /_test/import) at max volume: 20 teams, 300 deployments, 100 packages, 3000 releases, 600 advisories, 30 pkgs/deployment, 180 days.
10. State durable across container restart incl. kill -9: every response sent stays true (write before respond); idempotency records survive too.

## C. Days / versions / names
11. Every state-changing request has `day` int >=0 (bool, float, string, negative, missing -> 422).
12. day < highest accepted day -> 409 stale_time, nothing changed. day == highest OK. Highest day rises only on 200/201; refusals (4xx) never raise it.
13. Window match: day mod 7 in windows.
14. Version regex ^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$ ; leading zeros, 10 digits, 4 components, "v1.0.0", whitespace, prerelease, non-string -> 422. Compare numerically (1.10.0 > 1.9.0).
15. Range {introduced, fixed} both keys required (null allowed); containment: introduced null or v>=introduced; fixed null or v<fixed. When both versions, introduced < fixed strictly (equal or reversed -> 422). Both null = everything.
16. Package name ^[a-z0-9][a-z0-9-]{0,63}$ (uppercase, leading '-', 65 chars, empty -> 422). Ids ^[A-Za-z0-9_.:-]{1,64}$. Ordering = plain string (codepoint) comparison.

## D. Runtime contract
17. Error shape {"error":{"code","message"}}.
18. Malformed JSON, missing field, wrong type, out-of-range -> 422 validation_failed. Unknown field in body or nested object (ranges, packages entries) -> 422.
19. Unknown id in path -> 404 not_found.
20. Check order, first failure wins: token(401) -> caller permission(403) -> path ids(404) -> body(422) -> repeated key (idempotency, 409 idempotency_key_reuse / replay) -> stale_time(409) -> state (409 already_*, unknown_release, etc.).
21. POST /_test/reset: replaces everything, 204; invalid body 422 and changes nothing. After reset highest day=0, no releases/advisories/scans/plans. Ids and tokens unique non-empty strings (dup -> 422), criticality int 1..5, windows non-empty distinct ints 0..6, deployment team_id must be a listed team, id patterns apply; feed/scanner/ops tokens required. Unknown fields -> 422. (Tokens unique across all callers incl. feed/scanner/ops.)

## E. Auth
22. All endpoints except /health and /_test/* need Bearer token; missing/unknown/malformed header -> 401 unauthenticated.
23. Known token not allowed -> 403 forbidden. Matrix: feed: releases, advisories, exploited. scanner: scans. team: GET own deployment, GET exposures (own). ops: plans, changes, tokens, GET any deployment/exposures/advisory, summary.
24. Team requesting another team's deployment (GET deployment, exposures?deployment_id) -> 404 not_found, not 403. Team GET /advisories/{id} -> 403; team GET /summary -> 403.
25. 401/403 precede 404 and 422.

## F. POST /tokens (ops)
26. Body exactly: team_id, token, day, and exactly one of role/feed/scanner (spec text: "names exactly one of role, feed or scanner, and team_id"); zero or two -> 422; extras -> 422. Response 200 {"token":{"team_id","day"}} with no token echoed. (Ambiguity: shape of role/feed/scanner value - to ask Foreman; example shows team_id only, i.e. rotating a team.)
27. Unknown team -> 404. Token held now or ever by any caller (incl. old rotated ones, feed/scanner/ops) -> 409 token_taken. Rotating to the same current token -> 409.
28. After: old token -> 401, new acts as that caller. Idempotency keys stay with the caller across token change.
29. Needs Idempotency-Key; raises highest day on 200.

## G. Releases
30. POST /releases feed {package, version, day} -> 201 {"release":{package,version,day}}. Duplicate (package,version) -> 409 already_released. Package exists after first release. Validation per C.

## H. Advisories
31. POST /advisories feed: advisory_id, package, ranges (1..10 items), severity int 0..100, likelihood int 0..1000, day. 0 or >10 ranges -> 422. Package need not have releases. Known advisory_id -> 409 already_exists. 201 {"advisory":{advisory_id,package,ranges,severity,likelihood,published_day=day,exploited_day=null}}.
32. Publication opens exposures for every deployment currently running package at version in range, opened_day = advisory day (request day), fix_by from severity.
33. POST /advisories/{id}/exploited feed {day}: 200 advisory with exploited_day=day; unknown id 404; already flagged -> 409 already_exploited. Exposures' exploited flag becomes true; weight x10 from d >= exploited_day.
34. GET /advisories/{id} ops -> {"advisory":{...}}; 404 unknown; team/feed/scanner -> 403.

## I. Scans / deployments
35. POST /deployments/{id}/scans scanner {day, packages:[{package,version}]}: replaces full list; empty list ok. Duplicate package in list -> 422. Unreleased (package,version) -> 409 unknown_release (check after body and stale). Unknown fields in entries -> 422. Max 30 packages. Returns 200 {"deployment":{...}} with last_scan_day=day.
36. Scan diff: exposures newly holding open on scan day (fix_by = day + severity offset); exposures no longer holding close on scan day; unchanged ones keep opened_day and fix_by. Version change that stays inside range keeps exposure (version field updates to running version). Exposure that closed then re-holds = new exposure with new opened_day/fix_by.
37. GET /deployments/{id} (team own, ops): fields deployment_id, team_id, criticality, windows, packages sorted by package name (string order), last_scan_day null before first scan.
38. POST /deployments/{id}/changes ops {day, criticality?, windows?}: at least one of the two else 422; validated as in reset. 200 deployment. New values apply from change day: record, weights, plans after. Does not alter fix_by of open exposures. Unknown id 404.
39. Windows in response: same list as stored (order: as given—assume preserved).

## J. Exposures
40. Fields: deployment_id, advisory_id, package, version, opened_day, fix_by, exploited, overdue.
41. fix_by offsets: sev>=90:+7; 70..89:+30; 40..69:+90; <40:+180 (boundaries 90,89,70,69,40,39,0,100).
42. overdue = highest accepted day > fix_by (strict; equals => false). Evaluated at read time against current highest day.
43. GET /exposures: open only, sorted by deployment_id then advisory_id (string order), {"exposures","has_more"}. Team sees own only; ops all. Query: deployment_id (unknown or other team's for team -> 404), limit 1..500 default 100 (0, 501, non-int -> 422), after "<dep>/<adv>" (exclusive; must be exactly two valid ids joined by '/', else 422; need not exist). has_more true iff more remain after page. Unknown query params -> presumably 422 (ask). feed/scanner -> 403.
44. Exposure closing via plan upgrade only after scan reports it (plans change nothing).

## K. Plans
45. POST /plans ops {day, slots 0..1000} -> 201 {"plan":{day,slots,upgrades:[{deployment_id,package,version}]}}. slots out of range/non-int -> 422. Second plan for same day -> 409 already_planned (replay with same idempotency key returns original instead).
46. Upgrade rules per 3,4: deployment windows include day%7 (using window values current after changes); package currently running; target released version > running; one per (deployment,package); count<=slots; slots=0 -> empty upgrades. Maximal when upgrades each close an open exposure; no upgrade that closes nothing required (rule 4 only counts closing ones; upgrades that close nothing are allowed by 3 but pointless—verify tests accept either?).
47. Plan does not change running packages nor exposures; only scan does. Plan day must be >= highest day (stale_time), raises highest day.
48. Closing: upgrade version outside all advisory ranges. Upgrade may close several exposures at once on the same package; policy in §14 is a baseline: loss (sum of weights after plan carried out) must be <= baseline policy's.
49. Tie-breaking baseline: weight desc, deployment_id asc, advisory_id asc; target = oldest released version newer than running outside every range of that advisory.

## L. Summary / risk
50. GET /summary ops: {day, open_exposures, overdue, exploited_open, risk} as of highest accepted day (day 0 after reset, zeros).
51. weight(d) = criticality(d) * severity * (10 if exploited_day<=d) * (5 if d>fix_by). Criticality as of day d (changes by day). Risk = sum over open exposures at highest day.
52. Quarter loss: sum over days of weights after the day's plan carried out.

## M. Idempotency
53. Header Idempotency-Key required on releases, advisories, exploited, scans, changes, tokens, plans: 1..200 chars; missing/empty/201 chars/invalid chars -> 422 (validation order: after body? spec: key checked as validation_failed).
54. Same key+same body -> identical status+body, no state change, including prior refusals (4xx). Same key diff body or diff path -> 409 idempotency_key_reuse. Body equality semantic (key order irrelevant, presumably).
55. Scope = caller (feed/scanner/ops/each team), not token: survives token rotation; different callers may reuse the same key independently.
56. Replay recognised before stale_time (so a stale repeat returns first response), but after 401/403/404/422.
57. Replay survives restart.

## N. Export/import
58. GET /_test/export returns JSON with teams, deployments (with changes), tokens (incl. rotated/former), releases, advisories, scans, changes, new tokens, exposures, plans, highest day, idempotency responses. No auth presumably.
59. POST /_test/import restores; 204; after import behaves identically (replays, token_taken for old tokens, stale_time, exposures with same fix_by/opened_day). Garbage / foreign document -> 422 and state unchanged. Export->reset->import roundtrip equality of export.
60. Import within 10s at max volume.

## Open ambiguities to raise
- /tokens body shape for role/feed/scanner.
- Unknown query params on GET /exposures.
- Whether /_test/export & import need auth (spec: no).
- Same-day plan vs. scans ordering; plan on day below highest -> stale_time.
