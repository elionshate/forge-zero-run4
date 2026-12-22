# Stage 4 coverage map (inspector)

Independent list from notes/stage-4/spec.md (branch foreman), one row per sentence that states a rule, limit, order, default, error case, format or visible state.
Stages 1-3 rules continue to apply. Test column `-` = unmapped (blocks the owning item).

| ID | Spec part | Rule | Test | Verified |
|----|-----------|------|------|----------|
| M1 | Amendments | POST /advisories/{id}/amendments, feed only (403 others, 401 bad token); 200 {"advisory":{...}} | - | - |
| M2 | Amendments | body: day + at least one of ranges, severity; each as §7 (ranges in the advisory's ecosystem order, 1..10; severity int 0..100); neither / unknown field / wrong types -> 422; unknown advisory 404 | - | - |
| M3 | Amendments | from then on the advisory has the new values (ranges and/or severity); the other one stays | - | - |
| M4 | Withdrawal | POST /advisories/{id}/withdrawal, feed only; body day only (anything else 422); 200 {"advisory"}; from then on the advisory exposes nothing | - | - |
| M5 | Amendments | Idempotency-Key as §12 on both: missing/invalid 422, replay returns first response, reuse with another body 409 | - | - |
| M6 | Amendments | amending, withdrawing or flagging (§7) a withdrawn advisory -> 409 withdrawn | - | - |
| M7 | Amendments | advisory record shows current ranges and severity and ALWAYS carries amended_day (day of last amendment or null) and withdrawn_day (or null) in every response that shows an advisory | - | - |
| M8 | Amendments | day follows §3: lower than highest accepted day -> 409 stale_time; check order token, caller, path id, body, repeated key, stale_time, state | - | - |
| X1 | Exploits | flag may carry since: integer 0..flag day inclusive; anything else (negative, > day, bool, string, float) -> 422 | - | - |
| X2 | Exploits | since earlier than the advisory's published_day -> 409 before_publication | - | - |
| X3 | Exploits | exploited_day becomes since; without since the flag's day (stage-1 behaviour, already_exploited 409 still) | - | - |
| X4 | Exploits | earlier exploited_day shows in reads of earlier days (exploited iff exploited_day <= day read; weights too) | - | - |
| T1 | Over time | requests ordered by day, same-day by acceptance order | - | - |
| T2 | Over time | a deployment runs at a moment what its last scan up to that moment reported | - | - |
| T3 | Over time | an advisory has at a moment the ranges/severity of its last amendment up to that moment, else as published; covers nothing before publication or after withdrawal | - | - |
| T4 | Over time | an exposure runs from the moment rule 2 starts to hold until it stops; opened_day = day of its first moment; closing and holding again = new exposure with new opened_day | - | - |
| T5 | Over time | rule 5: fix_by = opened_day + days §9 gives for the severity on the day read (highest accepted day, or as_of); amendment of severity moves fix_by of open exposures; as_of before the amendment shows old severity | - | - |
| T6 | Over time | an open exposure is one that holds now; "reading the past" shows each day as known now, incl. what a late scan received afterwards says about it | - | - |
| T7 | Over time | widening amendment opens exposures at the amendment day (unless held earlier); narrowing closes them there; withdrawal closes at its day; earlier days keep old coverage | - | - |
| T8 | Over time | same-day sequences (scan, amend, withdraw, scan) apply in acceptance order; reads at end of day show the final state | - | - |
| L1 | Late scans | a scan's day may be up to 14 lower than the highest accepted day; lower -> 409 stale_time; exactly 14 lower accepted | - | - |
| L2 | Late scans | every other request keeps §3's rule (lower than highest -> 409 stale_time); repeat recognised before stale_time | - | - |
| L3 | Late scans | a scan with a lower day than another scan of the same deployment changes what it runs only until the later scan (equal day: later accepted wins) | - | - |
| L4 | Late scans | last_scan_day = highest day among the deployment's scans (GET /deployments, as_of = highest scan day <= as_of or null) | - | - |
| L5 | Late scans | a late scan never lowers the highest accepted day; reads of past days change, current state unchanged when a later scan exists | - | - |
| L6 | Late scans | unknown_release etc. as before; release existence checked against releases accepted so far | - | - |
| K1 | known | GET /exposures and /summary accept known only together with as_of; known: integer from as_of to highest accepted day; anything else, or known without as_of, -> 422 validation_failed, checked after as_of (and after limit/after) | - | - |
| K2 | known | with known: day as_of as the service knew it at the end of day known = as if the only requests made were those accepted before it first accepted a request with day > known (acceptance-order prefix; only 200/201) | - | - |
| K3 | known | duplicate as_of/known -> 422; /deployments/{id} does not take known (422 as unknown param) | - | - |
| A1 | Acceptances | POST /acceptances: team (own deployments) or ops; feed/scanner 403; body deployment_id, advisory_id, until, day all required; unknown fields 422; until int >= day else 422 | - | - |
| A2 | Acceptances | 201 {"acceptance":{deployment_id, advisory_id, from (=day), until}} | - | - |
| A3 | Acceptances | unknown deployment, or another team's to a team -> 404 not_found | - | - |
| A4 | Acceptances | advisory (incl. unknown or withdrawn) to which the deployment has no open exposure -> 409 not_exposed | - | - |
| A5 | Acceptances | idempotent as §12; stale_time per §3; check order | - | - |
| A6 | Acceptances | exposure accepted on day d when acceptance of its deployment+advisory has from <= d <= until; per (deployment, advisory), covers later new exposures of the pair too | - | - |
| A7 | Acceptances | every exposure record carries accepted_until: highest until among covering acceptances, else null (also as_of/known reads; expired -> null) | - | - |
| A8 | Acceptances | on an accepted day: not overdue and weight 0 (summary overdue and risk exclude it); stays open (counts in open_exposures; exploited still true and counted in exploited_open) | - | - |
| A9 | Acceptances | rule 4 does not count an exposure accepted on the plan's day; §14 list leaves it off | - | - |
| F1 | Failing upgrades | a plan upgrade may not be carried out; deployment runs what it ran; only scans are truth; a later scan reporting no change opens/closes nothing; planner robust | - | - |
| I1 | Upgrades | /_test/import accepts a stage-3 export: advisories never amended/withdrawn (amended_day/withdrawn_day null), no acceptances, quarter continues; completed responses repeated exactly (no new fields injected) | - | - |
| I2 | Upgrades | after a stage-3 import a scan dated before the document's highest day -> 409 stale_time; known below that day -> 422; stage-1/2 exports still imported (with their as_of floors) | - | - |
| I3 | State | export v4 round-trips late scans, amendments, acceptances, known prefix order, completed responses; kill -9 loses nothing | - | - |
| P1 | Policy | §14 of stage 3 applies with every open exposure accepted on the plan's day left off the list | - | - |
| P2 | Limits | 1 s per request (<= 0.5 s by inspector) at §2 volume for late scans, amendments, withdrawals, since flags, acceptances, known reads, plans; planner <= 0.25 s | - | - |
| P3 | Quality | planner beats baseline on judges' world_4, re-measured by inspector, 3 fresh seeds per variant | - | - |
| C1 | Continuity | stage 1-3 suites and dashboard unchanged and pass against stage-4/ (new fields amended_day/withdrawn_day/accepted_until present) | - | - |
