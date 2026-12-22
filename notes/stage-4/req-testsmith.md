# Stage 4 requirements (testsmith-backup, independent list from the spec text)

Check order stays: token, permission, path ids, body, repeated key, stale_time, state (409). Errors keep the `{"error":{"code","message"}}` shape.

## Amendments / withdrawals
1. `POST /advisories/{id}/amendments` (feed only): body `{day, ranges?, severity?}`; at least one of ranges/severity, else 422. Unknown fields 422. Returns 200 `{"advisory": {...}}`.
2. `ranges` in an amendment validate as §7 (non-empty list? ecosystem order, introduced<fixed, bounds valid); `severity` as §7 (integer 0..100, bool/float rejected). `day` integer ≥0, wrong types 422.
3. Unknown advisory → 404 not_found (after path ids; before body validation per check order).
4. `POST /advisories/{id}/withdrawal` (feed only): body is exactly `{day}`; extra fields 422; 200 with advisory.
5. Idempotency-Key as §12 on both: same key+body repeats the response exactly; same key different body 409 idempotency_key_reuse; scoped per caller; replay still works after the advisory is later withdrawn/amended.
6. Amend/withdraw/flag on a withdrawn advisory → 409 `withdrawn` (flagging included). Order: body 422 before 409; repeated key replay before the 409 state check; stale_time before withdrawn.
7. Amendment `day` follows §3 monotone rule (not below highest day → 409 stale_time); only scans get the 14-day grace.
8. Advisory record: current `ranges` and `severity`, always `amended_day` (day of the last amendment or null) and `withdrawn_day` (or null); stays in list/get views; an amendment of only severity keeps the ranges (and vice versa).
9. After amendment the advisory has the new values from `day` on; earlier moments keep old ones (history; `as_of` before the amend day shows the old ranges/severity).
10. After withdrawal the advisory exposes nothing from then on; open exposures close at the withdrawal day; earlier days still show the exposure in `as_of`.
11. `amended_day` is the day of the LAST amendment; two amendments the same day keep order of acceptance.

## Exploited late
12. Flag body may carry `since`: integer 0..flag `day`; bool/float/string/negative/greater than `day` → 422 validation_failed.
13. `since` < advisory `published_day` → 409 before_publication (body 422 first; state check after).
14. `exploited_day` becomes `since` (else the flag's `day`); response shows it. Re-flag semantic from §7 (already flagged) unchanged.
15. Exploitedness in reads: `exploited` = `exploited_day` ≤ as_of (so a late flag with since changes past days' `exploited`); weights/risk follow.

## Exposures over time
16. Runs at a moment = last scan up to that moment; scan ordering by `day`, ties by acceptance order.
17. Advisory at a moment has last amendment's ranges/severity up to then, else published; covers nothing before publication or after withdrawal.
18. Exposure = interval from the moment rule 2 starts to hold until it stops; `opened_day` = day of first moment (changes when a late scan changes history; re-opening after a gap is a new exposure with a new opened_day).
19. `fix_by` = `opened_day` + days for the advisory's severity on the day read (highest accepted day, or `as_of`) — so an amended severity moves `fix_by` for exposures already open, and `as_of` reads use the severity valid at `as_of`.
20. Open exposure = holds now (at the highest day / as_of end of day); `overdue` = read day > fix_by.
21. Reading the past shows each day as known now, including late scans received afterwards.
22. A same-day request order matters (acceptance order), e.g. scan then amendment on the same day.

## Late scans
23. A scan's `day` may be up to 14 below the highest accepted day; 15 or more below → 409 stale_time; exactly 14 allowed. Other requests (releases, advisories, changes, yanks, freezes, acceptances, plans, amendments, withdrawals, flags) keep stale_time against the highest day.
24. A late scan changes what the deployment runs only until the next later scan (it does not override a scan of a higher day); a late scan below an existing scan of the same day... ordering by day then acceptance.
25. `last_scan_day` is the highest scan `day` of the deployment (not the latest accepted).
26. A late scan does not raise the highest accepted day; days of other requests unaffected.
27. A late scan can open exposures in the past (with `opened_day` in the past, closed by a later scan) and can remove ones that existed; summaries/listings for as_of days change accordingly; current state unchanged if a later scan exists.
28. Late scan on a day equal to an existing scan's day: the later accepted wins (order of acceptance).
29. Responses/records of earlier requests are not rewritten (completed responses repeat exactly), only reads change.

## Reading what was known
30. `known` accepted only with `as_of` on `GET /exposures` and `GET /summary`; integer from as_of to the highest accepted day; else 422 validation_failed; `known` without `as_of` 422; checked after `as_of` (order: limit, after, as_of, known). Duplicate `known` 422 (as stage 3 as_of).
31. `known` semantics: day `as_of` as the service knew at end of day `known`: as if only requests accepted before it first accepted a request with day > `known` were made (so a late scan of day ≤ known accepted after a day>known request is NOT included; amendments/withdrawals/flags/acceptances/plans likewise).
32. `known` = highest day equals plain as_of view; `known` = as_of with nothing later equals the as_of view known then.
33. Applies to deployments? No: `GET /deployments/{id}` does not accept `known` (unknown query parameter → 422 as before).
34. Other params (deployment_id, limit, after, ecosystem) apply with `known`; summary `day` = as_of.

## Accepted risk
35. `POST /acceptances` (team for own deployments, ops): body `{deployment_id, advisory_id, until, day}`; `until` integer ≥ `day`; all fields required; wrong types/unknown fields 422; response 201 `{"acceptance": {deployment_id, advisory_id, from (= day), until}}`.
36. Permissions: feed/scanner tokens → 403 (per §5), no token 401; team token for another team's deployment or unknown deployment → 404 not_found (before body 422? path ids precede body; deployment id is in body, so 422 first then 404 — as spec'd).
37. Advisory with no OPEN exposure for that deployment (including unknown advisory, closed, withdrawn, or exposure not yet open at `day`) → 409 not_exposed. 404 before 409 before... stale_time before state.
38. Idempotent as §12 (same key repeats; different body 409 reuse; scoped per caller).
39. Accepted on a day: some acceptance with from ≤ day ≤ until. `accepted_until` on every exposure record = highest `until` among acceptances covering the day read (read day = highest day or as_of), else null.
40. On a day it is accepted: `overdue` false, weight 0 (so summary `risk` excludes it; counts still count it as open exposure? — counts as before, risk weight 0; verify with spec text only "weight is 0").
41. Multiple acceptances of the same pair: highest `until` among covering; expired acceptance → null again; acceptance extends over later days.
42. `as_of` reads show acceptance as of that day (from ≤ as_of ≤ until); `known` hides acceptances accepted after the known cut.
43. Rule 4 does not count an exposure accepted on the plan's day; starting policy leaves such exposures off the list (no upgrade planned for them, so fewer slots used).
44. Acceptance of an exposure does not close it (still open, listed).

## Upgrades that fail
45. A team may fail to carry out a plan upgrade: the deployment keeps running what it ran; the scanner reports only changes (§8). Tests: the plan changes nothing by itself; a scan that equals the old state leaves exposures open and a later plan proposes the upgrade again.

## Import
46. `POST /_test/import` accepts a stage-3 export: advisories never amended/withdrawn (`amended_day` null, `withdrawn_day` null), no acceptances, quarter continues, completed responses repeated exactly (no new fields injected, e.g. no `accepted_until`/`amended_day` in stored responses).
47. After a stage-3 import: scan dated before the highest `day` in the document → 409 stale_time (no 14-day grace for history that is not known); scan at/after that day accepted (the 14-day grace then applies relative to highest day, but not below the document's highest day).
48. After a stage-3 import `known` must be ≥ that highest day; lower → 422; `as_of` lower bound of stage-3 imports (stage-2 floor) still holds for stage-2 imports (chain).
49. Stage-1, stage-2 exports still import; stage-4 export/import round trips amendments, withdrawals, acceptances, late scans and the full ordering/history (as_of/known results identical before/after, replays identical).

## Cross-cutting / edges
50. Every exposure record has `accepted_until` (null default) in lists, `as_of`, team views; old fields stay (`via`, ecosystem, ...).
51. `fix_by` change on amend applies to open exposures (no frozen fix_by): read now vs. read as_of with differing severity both consistent with "severity on the day read".
52. Amendment that removes coverage (ranges no longer cover a version) closes the exposure at the amendment day; amendment that widens opens new exposures at the amendment day (opened_day = amendment day, unless the deployment's scan day makes rule 2 hold earlier? rule 2 starts to hold at the amendment moment).
53. Withdrawn advisory: acceptances of its exposures irrelevant; `not_exposed` for new acceptance.
54. Deployments changes (criticality) feed the weight as before; accepted weight 0 beats criticality.
55. Same-day sequences: scan, amend, withdraw, scan on one day apply in acceptance order; reads at end of day show final state.
56. Crash/restart (kill -9) keeps amendments, acceptances, late-scan order; restart preserves acceptance order for same-day ties.
57. Load: 1 s per request, 50 concurrent; late-scan recomputation and `known` reads must stay within limits at max volume (180 days, 300 deployments).
58. Unknown query params still 422; `known`/`as_of` with whitespace/"01"/"+1"/negative/float/bool strings 422.
59. Stage-1..3 behaviour unchanged for requests that do not use the new fields (old suites pass with `accepted_until`, `amended_day`, `withdrawn_day` added to shapes).
60. Dashboard (stage 2/3) still works; not otherwise specified for stage 4.

## Ambiguities to ask the Foreman
A1. Does a late scan (day below highest) raise the highest accepted day? (assumed no).
A2. Are counts in summary affected by accepted exposures (only risk weight 0)? (assumed counts keep them).
A3. `since` with an advisory flagged before: is a second flag still 409 as §7? (assumed unchanged).
A4. A late scan within 14 days but below the stage-3 import floor: 409 stale_time (per Upgrades).
A5. Does amendment `day` earlier than `published_day` matter? (publication day ≤ amend day implied by stale_time unless late).
A6. `known` and acceptances/plans: plans do not change state; confirm only reads of requests accepted before the cut.
