# Stage 1 ledger (exposure track)

Spec: notes/stage-1/spec.md (section numbers below refer to it).
Decisions: stack = Python 3.12 (stdlib or FastAPI/uvicorn, builder's choice), one global lock, state in memory + durable journal/SQLite fsync'd BEFORE a response is sent. Dockerfile/RUN.md owned by @prover.

## Requirements
R1 §1.1 deployment's packages = its latest scan; nothing else changes it (not plans, not changes).
R2 §1.2 exposure exists exactly while deployment runs advisory's package at version inside any range.
R3 §1.3 plan: only deployments whose windows contain plan day (day mod 7 in windows, using the deployment's values as of the plan's day), only packages it runs, only to released version newer than run, ≤slots upgrades, ≤1 per (deployment,package).
R4 §1.4 plan has fewer than slots upgrades only if no further allowed upgrade would close an open exposure.
R5 §1.5 fix_by set at open, never changes (also not by criticality change, exploit flag).
R6 §2 /health 200 when ready; state + idempotency records survive hard kill (every sent response stays true); PORT env; no outbound at run time; <1s per request, 50 concurrent, data volume §2 table.
R7 §3 days: ints >=0 on every state-changing request; day lower than highest accepted → 409 stale_time, no change; highest day rises only with 200/201; equal day allowed. Day d in windows iff d mod 7 in windows.
R8 §3 versions: MAJOR.MINOR.PATCH, ≤9 digits each, no leading zero (0 ok), numeric compare; anything else (incl. non-string, "1.2", "01.2.3", "1.2.3.4", " 1.2.3", "+1") → 422.
R9 §3 ranges: {"introduced": v|null,"fixed": v|null}, both keys required, extra keys 422; v in range iff (intro null or v>=intro) and (fixed null or v<fixed); when both versions, introduced < fixed else 422 (equal also 422).
R10 §3 names ^[a-z0-9][a-z0-9-]{0,63}$; ids ^[A-Za-z0-9_.:-]{1,64}$ ; ordering by plain string (codepoint) compare.
R11 §4 error shape {"error":{"code","message"}}; malformed JSON/missing field/wrong type/out of range/unknown field (body or nested object) → 422 validation_failed (bool is not an int); unknown path id → 404 not_found.
R12 §4 check order, first failure wins: token(401) → permission(403) → path ids(404) → body(422) → idempotency-key repeat/reuse (§12) → stale_time(409) → state (409 etc).
R13 §4 POST /_test/reset: replaces all state, 204; invalid body 422 and nothing changes; ids/tokens unique non-empty strings (teams, deployments, and all tokens incl. feed/scanner/ops distinct from team tokens?) ; criticality int 1-5; windows non-empty distinct ints 0-6; deployment team_id is a listed team; after reset highest day 0, no releases/advisories/scans/plans, idempotency keys cleared. /_test/* needs no token.
R14 §5 every endpoint except /health and /_test/* needs Bearer token: missing/unknown/malformed header → 401 unauthenticated; known token not allowed → 403 forbidden (per table: feed: releases, advisories, exploited; scanner: scans; team: GET own deployments + exposures; ops: plans, changes, tokens, read all deployments/exposures/advisories, summary). Team reading another team's deployment → 404 not_found (not 403).
R15 §5 POST /tokens (ops): body exactly team_id + token + day + exactly one of role/feed/scanner (spec text says "role, feed or scanner": role = team's own token, feed/scanner = feed/scanner token; shape of the field left open: builder must accept the shape the harness sends — check harness/world sims — and reject any other shape 422). Unknown team 404. Token held now or ever by any caller (incl. replaced ones, reset tokens) → 409 token_taken. Old token then unknown (401), new acts as that caller. Response {"token":{"team_id","day"}} never repeats token. Counts as state change for day/stale_time.
R16 §6 POST /releases (feed): {package,version,day} → 201 {"release":{package,version,day}}; duplicate package+version → 409 already_released; package validated by name regex, version by §3.
R17 §7 POST /advisories (feed): fields advisory_id, package, ranges (1..10), severity int 0..100, likelihood int 0..1000, day; 201 {"advisory":{... "published_day":day,"exploited_day":null}}; known id → 409 already_exists; package need not have releases; advisory may expose already-scanned deployments at publication day → opens exposures that day.
R18 §7 POST /advisories/{id}/exploited (feed) {"day":d} → 200 {"advisory":{...,"exploited_day":d}}; already flagged → 409 already_exploited; unknown id 404. GET /advisories/{id} (ops) → {"advisory":{...}}; team → 403.
R19 §8 POST /deployments/{id}/scans (scanner) {day,packages:[{package,version}]}: replaces all; empty list ok; duplicate package → 422; unreleased package+version → 409 unknown_release; 200 {"deployment":{...}}; sets last_scan_day=day; opens exposures for newly matching advisories on that day and closes those no longer holding (also when version changes inside the same range: exposure's `version` is the running version — a new version staying exposed is the same exposure? decision: exposure keeps opening day while rule 2 holds continuously; `version` shows current version).
R20 §8 GET /deployments/{id} (team own, ops): {"deployment":{deployment_id,team_id,criticality,windows,packages sorted by package name,last_scan_day (null before first scan)}}; unknown 404; other team's 404; scanner/feed 403.
R21 §8 POST /deployments/{id}/changes (ops): {day, criticality?, windows?} at least one (empty → 422), each as in §4; 200 {"deployment":{...}} with new values; does not move fix_by of open exposures; weights/plans from change day use new values.
R22 §9 exposure object fields: deployment_id, advisory_id, package, version, opened_day, fix_by, exploited, overdue. fix_by = opened_day + 7 (sev>=90) / 30 (70-89) / 90 (40-69) / 180 (<40). exploited true once advisory has exploited_day; overdue = highest accepted day > fix_by (strictly).
R23 §9 exposure opens on the day rule 2 starts to hold (scan day or advisory publication day); closes on the day it stops holding; closed-then-holds-again = new exposure (new opened_day, new fix_by).
R24 §9 GET /exposures: {"exposures":[...],"has_more":bool}; open exposures sorted by deployment_id then advisory_id (string order); team sees own only; ops all; query deployment_id (unknown or other team's → 404), limit 1..500 default 100 (outside/non-int → 422), after "<deployment_id>/<advisory_id>" (exclusive; not two ids joined by one "/" → 422); has_more true iff more remain beyond page. Unknown query params → 422 (decision: treated as unnamed field).
R25 §10 POST /plans (ops) {day,slots 0..1000}; 201 {"plan":{day,slots,"upgrades":[{deployment_id,package,version}]}}; second plan for same day 409 already_planned; slots outside → 422; plan day also subject to stale_time (a plan for a lower day is refused) and raises highest day.
R26 §10 an upgrade closes an exposure iff advisory ranges don't contain upgrade version; plan changes nothing a deployment runs; the team carries it out on the plan's day and scanner reports it.
R27 §10/§1.4 planner picks only upgrades that close ≥1 open exposure (rule 4 means a plan is "full or nothing more useful"); upgrade target is a released version strictly newer than running one.
R28 §11 weight = criticality × severity × (10 if exploited_day ≤ d) × (5 if d > fix_by), criticality as of d. GET /summary (ops): {"day","open_exposures","overdue","exploited_open","risk"} as of highest accepted day; day 0 after reset; exact integer arithmetic.
R29 §12 Idempotency-Key header (1..200 chars) required on POST releases, advisories, exploited, scans, changes, tokens, plans: missing/invalid → 422. Scoped per caller (feed/scanner/ops/team id), not token. Same key + same body → identical first response (status+body incl. refusals e.g. 409/422? only after check order position: refusal that were produced post-key stage), nothing changes. Same key + different body or different path → 409 idempotency_key_reuse. Repeat recognised before stale_time. Survives restart. Check order: invalid/missing key is a body-level 422.
R30 §13 GET /_test/export document; POST /_test/import restores: teams, deployments, tokens, releases, advisories, scans, changes, new tokens, exposures, plans, highest day, completed responses; 204; after import behaves as exporter would (incl. idempotent repeats, token_taken history, plans per day). Foreign/invalid doc → 422 and no change. Round trip export→reset→import→export equal. 10 s limit.
R31 §2 data volume/perf: 300 deployments × 30 packages, 600 advisories, 3000 releases; plans and listings well within 1 s; persistence must not make requests slow.
R32 §14/score: plan quality beats starting policy (strategist); never breaks rules 3-4; simulator-visible state (deployments, exposures, advisories, summary) matches what simulator told.

## Work items
| ID | Item | Builder | Test author | Reqs | Files | depends-on | Status | Last commit |
|----|------|---------|-------------|------|-------|-----------|--------|-------------|
| W0 | requirement lists (testsmith) | testsmith-backup | - | all | notes/stage-1/reqs-testsmith.md | - | accepted | main 0932ea6 |
| W1 | service core: http, auth, validation order, error shape, reset, health, store+durable journal, idempotency, tokens, export/import, wiring of domain+planner | codesmith-backup | testsmith-backup (black-box tests/test_core.py) | R6,R11-R15,R29,R30,R31 | stage-1/app/main.py, store.py, validate.py, stage-1/tests/test_core.py | - | accepted | main 0932ea6 |
| W2 | pure domain: versions.py (parse/compare/range), exposure logic (open/close, fix_by, weight, summary, listing/pagination), release/advisory/scan/change logic | ui-smith-backup | codesmith-backup (unit tests tests/test_domain.py) | R1,R2,R5,R7-R10,R16-R24,R26,R28 | stage-1/app/versions.py, domain.py, tests/test_domain.py | - | accepted | main 0932ea6 |
| W3 | planner.py (baseline §14 then better policy) | strategist | ui-smith-backup (tests/test_planner.py incl. rules 3/4 checker) | R3,R4,R25-R27,R32 | stage-1/app/planner.py | - | accepted | main 0932ea6 |
| W4 | black-box endpoint tests for domain+plans endpoints (tests/test_api.py) | testsmith-backup (author only) | - | R14-R28 | stage-1/tests/test_api.py | - | accepted | main 0932ea6 |
| W5 | Dockerfile, RUN.md, build, full check runs | prover | - | R6 | stage-1/Dockerfile, RUN.md | W1 | accepted | main 0932ea6 |
Module interfaces: W2 exposes pure functions over a State object defined in W1's store.py; W1 owns State; ui-smith-backup and codesmith-backup agree on the State fields via notes/stage-1/interfaces.md (codesmith-backup writes it first, within 15 min).
Seats: testsmith-backup (acting testsmith), codesmith-backup (acting codesmith), ui-smith-backup (acting ui-smith), strategist, inspector (only reviewer/merger), prover (build/run/checks). Stage 1 has no UI pages.

## Decisions
D1 Unknown query params on GET /exposures treated as 422 (unnamed field rule §4).
D2 Exposure keeps opened_day across a scan that changes version while remaining exposed (rule 2 holds continuously); its `version` field tracks the running version.
D3 Day applies to plans too: /plans day lower than highest → stale_time; highest day rises on 201.
## Known gaps
none yet
D4 POST /tokens body (from harness sample + simulator): {"token","day"} plus EXACTLY ONE of {"role":"feed"|"scanner"} or {"team_id":"<team>"}. Both, neither, role other than feed/scanner, or extra fields → 422. Unknown team_id → 404. Response {"token":{"team_id"?,"day"}} never repeats the token (for role feed/scanner: {"role":..,"day"}: not specified; sample only checks 200 — return {"token":{"role":"feed","day":d}}). (Overrides R15 wording.)
D5 testsmith-backup's list (60 reqs, reqs-testsmith.md) merged: items 39 (windows order kept as given), 46 (upgrades closing nothing are allowed by rule 3 but pointless; planner only emits closing ones), 47 and 58-60 already covered by R7/R25/R30; no gaps.

Stage-1 status: all items accepted and merged; main 0932ea6; host check s1-01 pass; isolated s1-final pass 8/8. Known gaps: none. Acting seats: testsmith-backup, codesmith-backup, ui-smith-backup (from start).
