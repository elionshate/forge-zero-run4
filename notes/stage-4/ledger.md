# Stage 4 ledger (revisions, late scans, accepted risk)

Spec: `notes/stage-4/spec.md`. Starts from stage-3 service (main e536b81 has `stage-4/` = copy of `stage-3/`).
§N = stage-1.md; stage-2/3 section names as in their specs. Stage 4 weighs most (40% of Exposure).

## Requirements

### Amendments / withdrawals
U1 `POST /advisories/{id}/amendments` (feed): body `day` + at least one of `ranges` (1..10 ranges as §7, in the advisory's ecosystem order) and `severity` (int 0..100). Neither -> 422; unknown field -> 422; wrong types -> 422. 200 `{"advisory": {...}}`. Unknown id 404. Needs Idempotency-Key (missing/invalid 422). Caller other than feed 403, bad token 401.
U2 `POST /advisories/{id}/withdrawal` (feed): body `day` only (anything else 422). 200 `{"advisory": {...}}`. Idempotency-Key as §12.
U3 Amend / withdraw / flag (exploited) of an already withdrawn advisory: `409 withdrawn`. (Check order: token, caller, path ids, body, repeated key, stale_time, then state.)
U4 Advisory record shows current `ranges` and `severity`, and ALWAYS carries `amended_day` (day of last amendment or null) and `withdrawn_day` (or null) - in every response that shows an advisory (publish 201, flag, GET, amendment, withdrawal). `published_day`, `likelihood` unchanged by amendments.
U5 Amendment/withdrawal `day` follows §3: lower than highest accepted day -> 409 stale_time; raises highest accepted day on 200.
### Exploited late
U6 `POST /advisories/{id}/exploited` may carry `since`: integer 0..flag `day` (inclusive); else (negative, > day, bool, string, float) 422. `since` < advisory `published_day` -> 409 before_publication. `exploited_day` becomes `since`; without `since` it is the flag's `day`. Already exploited -> 409 already_exploited still. Without `since` behaviour as stage 1.
U7 An earlier `exploited_day` makes weights/`exploited` of earlier days read (as_of) reflect it (exploited iff exploited_day <= day read).
### Exposures over time
U8 Requests are ordered by `day`, same-day by acceptance order ("moments"). A deployment runs at a moment what its last scan up to that moment reported (by day, then acceptance order). Advisory has at a moment the ranges/severity of its last amendment up to that moment, else published values; covers nothing before publication or after withdrawal.
U9 An exposure runs from the moment rule 2 starts to hold until it stops; `opened_day` = day of its first moment. Closing and holding again = a new exposure (new `opened_day`).
U10 Rule 5 replaced: `fix_by = opened_day + days(severity of the advisory on the day read)` (§9 table; day read = highest accepted day, or `as_of`). So an amendment of severity moves `fix_by` of open exposures; reading as_of before the amendment shows old severity. Weight (§11) uses severity on the day read too.
U11 `overdue` = day read > fix_by (and not accepted, U22). An open exposure = one that holds now (end of highest accepted day).
U12 "Reading the past" shows each day as known now, including what late scans received afterwards say about it (late scans / amendments / since reach back into as_of reads; as_of reads of deployments too: package set = latest scan by day <= as_of, `last_scan_day` = highest scan day <= as_of or null).
### Late scans
U13 A scan's `day` may be up to 14 below the highest accepted day (`day >= highest-14`); lower -> 409 stale_time. Every other request keeps §3's rule (stale if < highest accepted day). Repeats recognised before stale_time (§12).
U14 A scan with a lower day than another scan of the same deployment changes what it runs only until the later scan: running set = scan with highest day (equal days: later accepted wins). `last_scan_day` = highest scan day of the deployment (not the latest accepted).
U15 A late scan does NOT lower the highest accepted day; it does not raise it either unless day higher.
U16 Late scan validation as before (unknown_release 409 etc.); release existence is checked against releases accepted so far (D17).
### known
U17 `GET /exposures` and `GET /summary` accept `known` together with `as_of`: integer from `as_of` to highest accepted day inclusive. Else 422 validation_failed; `known` without `as_of` -> 422; checked AFTER as_of's own validation (and after limit/after for exposures).
U18 With `known` the answer shows day `as_of` as known at end of day `known`: as if the only requests made were those accepted before the service first accepted a request with `day` > `known` (acceptance-order prefix; only 200/201 requests count). Late scans accepted after such a request are excluded; amendments, severity, exploited `since`, acceptances, changes, yanks likewise.
U19 After import of a stage-3 export (U29): `known` must also be >= the highest day the document records; lower -> 422.
### Acceptances
U20 `POST /acceptances` (team own deployments, ops; feed/scanner 403): body `deployment_id`, `advisory_id`, `until`, `day`; all required, unknown fields 422; `until` int >= `day` else 422. 201 `{"acceptance": {"deployment_id","advisory_id","from": day,"until"}}`. Idempotency-Key as §12 (retry returns first response; same key different body 409 idempotency_key_reuse).
U21 Unknown deployment, or another team's deployment to a team -> 404 not_found. Advisory (incl. unknown advisory) to which the deployment has NO open exposure (now, at highest accepted day) -> 409 not_exposed. stale_time per §3.
U22 Exposure is accepted on day d when an acceptance of its deployment+advisory has from <= d <= until. Every exposure record carries `accepted_until`: highest `until` among acceptances covering the day read, else null (also in as_of / known reads). On an accepted day: `overdue` false and weight 0 (summary `overdue` and `risk` exclude it). It stays open (counts in `open_exposures`; `exploited` still true and counts in `exploited_open`).
U23 Acceptances are per (deployment, advisory), not per exposure instance: they cover a later new exposure of the same pair too.
U24 Rule 4 does not count an exposure accepted on the plan's day (planner must not spend slots only for accepted exposures; rule 4 over sets ignores them). §14 policy list leaves them off.
### Failing upgrades
U25 A plan upgrade may not be carried out: the deployment keeps what it ran; the service takes only scans as truth (rule 1); a later scan reporting no change opens/closes nothing. Plans are never re-made (one per day); the same upgrade may be planned again later. Planner is robust to this (strategist: lookahead does not depend on success).
### Upgrades / state
U26 `POST /_test/import` accepts a stage-3 export: advisories never amended/withdrawn (amended_day/withdrawn_day null), no acceptances, quarter continues; response completed before the export repeated exactly. Stage-1 and stage-2 exports still accepted (earlier stages' upgrade checks).
U27 After import of a stage-3 export: scan with day < highest day recorded in the document -> 409 stale_time (late-scan allowance does not reach below the imported day); `known` below that day -> 422. (as_of floor of stage 3 for stage-2 imports stays.)
U28 Export v4 must restore a stage-4 service exactly (including acceptance order/known behaviour, late scans, amendments, acceptances, completed responses); a restart (kill -9) loses nothing that a response promised.
### Cross-cutting
U29 Stage 1-3 behaviour unchanged where not restated (ecosystems, versions, yank, freeze, requires, via, as_of, dashboard, tokens, idempotency, error order).
U30 Performance: 1 s per request at spec §2 volume (300 deployments x 30 packages, 600 advisories, 3000 releases, 180 days): late scan, amendment, withdrawal, `since` flag, acceptance, `known` reads (the costly one), plans <= 0.25 s at max volume.
U31 Dashboard (stage 2 test ids) keeps working; `overdue`/`exploited`/`open` row states use the new accepted-aware `overdue` (D19).

U32 (from testsmith list) An amendment that widens ranges opens exposures from the amendment's day (the moment it takes effect: opened_day = amendment day unless that exposure already held earlier); one that narrows closes them at the amendment day; earlier days keep old coverage in as_of reads. Withdrawal closes exposures at its day; earlier days still show them.
U33 Completed responses are never rewritten: a repeat of an earlier request returns exactly the first response (no new fields injected, e.g. no `accepted_until`/`amended_day` added to stored stage-3-era responses).
U34 `GET /deployments/{id}` ignores unknown query params incl. `known` as in stage 3 (ruled; D24). Duplicate `known`/`as_of` 422. Check order for /exposures: limit, after, as_of, known (then other params as before).
U35 Summary counts: `open_exposures` and `exploited_open` keep counting accepted exposures; `overdue` and `risk` exclude them (D21).
U36 Acceptance of the same pair more than once: `accepted_until` = highest until among those covering the day; expired -> null. An acceptance does not close the exposure. Withdrawn advisory -> acceptance gives 409 not_exposed.
U37 A late scan can open exposures in the past and remove ones; reads for past days change; current state unchanged when a later scan exists; the late scan never lowers `day`, and raises it only if its day is higher (it never is).
U38 Same-day sequences (scan, amend, withdraw, scan) apply in acceptance order; reads at end of day show the final state; exposure flicker inside a day (close then re-hold) makes a new exposure.

## Decisions
D17 Release existence for a scan (unknown_release) is checked against releases accepted so far, regardless of the scan's day.
D18 Check order for state errors on advisory ops: withdrawn first, then already_exploited, then before_publication (for exploited); stale_time before all of them.
D19 Dashboard unchanged; its state cell uses the exposure's `overdue` (accepted -> not overdue).
D20 `known` prefix cut is by acceptance order over accepted (200/201) mutating requests, including plans, tokens, etc.
D21 Summary counts keep accepted exposures in `open_exposures` and `exploited_open`; `overdue` and `risk` exclude accepted ones.
D22 Interface for the planner (Z2<->Z1): `build_plan(...)` receives exposure dicts with `fix_by` (computed from severity on the plan's day) and `accepted_until` (highest until covering the plan's day, else None); advisories carry current severity/ranges; withdrawn advisories are passed with no ranges (cover nothing) or left out.
D23 Work split: ui-smith-backup builds `validate.py` + `main.py` only (Z3); codesmith-backup builds `domain.py`, `store.py`, `service.py` (Z1); strategist builds `planner.py` (Z2). Service op names: `amendment`, `withdrawal`, `exploited` (with optional since), `acceptance`; validators `V.amendment`, `V.withdrawal`, `V.exploited`, `V.acceptance`; routes `POST /advisories/{id}/amendments`, `/advisories/{id}/withdrawal`, `POST /acceptances`.


## Work items
| ID | What | Builder | Test author | Reqs | Files | depends-on | Status | Last commit |
|---|---|---|---|---|---|---|---|---|
| Z1 | timeline model: moment-ordered replay, late scans, amend/withdraw/since/accept ops, accepted_until, fix_by by day, `known` reads, export v4 + import of stage-3, perf | codesmith-backup | testsmith-backup (tests/test_rev_api.py HTTP) + ui-smith-backup (tests/test_rev_oracle.py reference model, differential) | U1-U22,U26-U30,U32-U38 | stage-4/app/domain.py, store.py, service.py | Z3 (validators/routes), Z2 interface D22 | accepted, main 1f586f7 | 1f586f7 |
| Z2 | planner: accepted exposures left off (rule 4 over sets, §14), severity-by-day weights, robust to failed upgrades, timing | strategist | codesmith-backup (tests/test_planner_rev.py in-process) | U24,U25,U10,U22 | stage-4/app/planner.py | - | accepted, main 1f586f7 | 1f586f7 |
| Z3 | validators + routes for amendments, withdrawal, exploited `since`, acceptances, `known` query | ui-smith-backup | codesmith-backup (tests/test_rev_validation.py HTTP) | U1-U6,U17,U20,U21,U34 | stage-4/app/validate.py, main.py | - | accepted, main 1f586f7 | 1f586f7 |
| Z4 | Dockerfile/RUN.md for stage 4, host + isolated checks (stages 1-4), final isolated check | prover | - | U29-U31 | stage-4/Dockerfile, RUN.md | all | accepted, main 1f586f7 | 1f586f7 |
D24 /deployments/{id} keeps ignoring unknown query parameters (known included); main.py passes the raw query to service.read, which parses `known` (codesmith-backup).

## Stage 4 status
All items accepted. Main deadd7c (1f586f7 + tests/notes). Host check s4-01 pass (stages 1-4, upgrade builds from 1,2,3); isolated s4-final and s4-final2 (on deadd7c) pass, claimed stage 4. Prover suite 4032 passed/34 skipped/0 failed in 2CPU/3GiB with kill -9. Inspector: 48 coverage rows mapped, none unmapped; testsmith coverage map + 14 gap tests (deadd7c). Strategist world_4 (seeds 1301-1312, 4 profiles incl. largest): lookahead beat baseline 48/48, no broken run, planner 0.17-0.22 s at max volume; inspector world_4 audit 8/8, slowest request 0.37 s. Known gaps: none recorded. Z2 final measurement on 1f586f7 pending but planner byte-identical to measured 1579e5c.
