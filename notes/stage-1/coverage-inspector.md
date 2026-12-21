# Stage 1 coverage map (inspector)

Every sentence of notes/stage-1/spec.md that states a rule, limit, order, default, error case, format or visible state.
Test column: `-` = no test yet (unmapped = blocks the owning item). Status updated as items land and I run them myself.
Spec ref = section.sentence-ish label. Verified = I ran the test on a checked-out revision and it passed.

| ID | Spec | Rule | Test (file::name) | Verified |
|----|------|------|-------------------|----------|
| C1.1 | §1 r1 | Deployment runs what its latest scan reported; nothing else (plans, changes) changes it | test_domain::test_R1_only_scans_change_what_runs | domain-level, W2 cbeaccd, 80 pass (my run) |
| C1.2 | §1 r2 | Exposed exactly while running advisory's package at version inside one of its ranges | test_domain::test_R2_* (scan_opens, not_exposed_outside, several_advisories) | domain-level, W2 cbeaccd, 80 pass (my run) |
| C1.3a | §1 r3 | Plan only upgrades deployments whose windows include plan day | - | - |
| C1.3b | §1 r3 | Plan only upgrades packages the deployment runs | - | - |
| C1.3c | §1 r3 | Plan only to a released version newer than the one it runs | - | - |
| C1.3d | §1 r3 | At most `slots` upgrades; at most one per deployment+package | - | - |
| C1.4 | §1 r4 | Fewer than slots only when no further allowed upgrade closes an open exposure | - | - |
| C1.5 | §1 r5 | fix_by set at open, never changes (change, exploit flag, new scan keeping exposure) | test_domain::test_R5_fix_by_never_changes + test_R21 (change)  | domain-level, W2 cbeaccd, 80 pass (my run) |
| C1.6 | §1 | Rules hold under concurrent requests and retries | - | - |
| C1.7 | §1 | Days integers, arithmetic exact (big ints, no float) | test_domain::test_R28_summary_exact_big_numbers | domain-level, W2 cbeaccd, 80 pass (my run) |
| C1.8 | §1 | Teams and deployments exist before referenced | - | - |
| C2.1 | §2 | Service builds/starts from Dockerfile with -e PORT, port mapping; RUN.md command | - | - |
| C2.2 | §2 | Start to first healthy response <= 60 s | - | - |
| C2.3 | §2 | Up to 50 requests in flight, each < 1 s (10 s for /_test/reset, /_test/import); reject > 0.5 s (inspector rule) | - | - |
| C2.4 | §2 | Max volume: 20 teams, 300 deployments, 100 packages, 3000 releases, 600 advisories, 30 pkgs/deployment, 180 days | - | - |
| C2.5 | §2 | No outbound network at run time | - | - |
| C2.6 | §2 | State survives container restart incl. kill -9; every response sent stays true | - | - |
| C3.1 | §3 | Every state-changing request carries day int >= 0 (missing/neg/non-int/bool/float -> 422) | - | - |
| C3.2 | §3 | Day from request, never from clock | - | - |
| C3.3 | §3 | day < highest accepted -> 409 stale_time, nothing changed | - | - |
| C3.4 | §3 | day == highest accepted allowed | - | - |
| C3.5 | §3 | Highest day rises only with 200/201 (refusals 404/409/422 do not raise it) | - | - |
| C3.6 | §3 | Day d in windows iff d mod 7 in windows | - | - |
| C3.7 | §3 | Version grammar: 3 ints, <=9 digits, no leading zero (0 ok), nothing else; else 422 | test_domain::test_R8_parse_bad (22 cases) | domain-level, W2 cbeaccd, 80 pass (my run) |
| C3.8 | §3 | Version compare numeric (1.10.0 > 1.9.0) | test_domain::test_R8_numeric_compare | domain-level, W2 cbeaccd, 80 pass (my run) |
| C3.9 | §3 | Range {introduced, fixed} each version or null; inside iff (intro null or v>=intro) and (fixed null or v<fixed) | test_domain::test_R9_in_range_semantics, test_R9_in_ranges_any | domain-level, W2 cbeaccd, 80 pass (my run) |
| C3.10 | §3 | Both versions -> introduced older than fixed else 422 (equal too) | test_domain::test_R9_bad_range | domain-level, W2 cbeaccd, 80 pass (my run) |
| C3.11 | §3 | Package name regex ^[a-z0-9][a-z0-9-]{0,63}$ | - | - |
| C3.12 | §3 | Id regex ^[A-Za-z0-9_.:-]{1,64}$ (team, deployment, advisory) | - | - |
| C3.13 | §3 | Ordering of names/ids is plain string compare char by char | test_domain::test_R24_order_is_string_order | domain-level, W2 cbeaccd, 80 pass (my run) |
| C4.1 | §4 | GET /health 200 once ready | - | - |
| C4.2 | §4 | Error shape {"error":{"code","message"}} with documented status | - | - |
| C4.3 | §4 | Malformed body / missing field / wrong type / out of range -> 422 validation_failed | - | - |
| C4.4 | §4 | Unnamed field in body or nested object -> 422 | - | - |
| C4.5 | §4 | Unknown id in path -> 404 not_found | - | - |
| C4.6 | §4 | Check order: token, permission, path ids, body, repeated key, stale_time, state (each adjacent pair) | - | - |
| C4.7 | §4 | POST /_test/reset replaces all state, 204 | - | - |
| C4.8 | §4 | Invalid reset body -> 422, changes nothing | - | - |
| C4.9 | §4 | Reset validation: ids/tokens unique non-empty strings; criticality 1-5; windows non-empty distinct 0-6; team_id listed | - | - |
| C4.10 | §4 | After reset highest day 0; no releases/advisories/scans/plans | - | - |
| C5.1 | §5 | All endpoints except /health and /_test/* need Bearer token | - | - |
| C5.2 | §5 | Missing/unknown token -> 401 unauthenticated | - | - |
| C5.3 | §5 | Known token not allowed -> 403 forbidden (table: feed/scanner/team/ops matrix, every endpoint) | - | - |
| C5.4 | §5 | Other team's deployment -> 404 to a team (not 403) | - | - |
| C5.5 | §5 | POST /tokens: ops; 200 {"token":{team_id,day}}; no token echoed | - | - |
| C5.6 | §5 | Body names exactly one of role/feed/scanner, and team_id; else 422 | - | - |
| C5.7 | §5 | Unknown team -> 404 | - | - |
| C5.8 | §5 | Token that any caller holds or has held -> 409 token_taken | - | - |
| C5.9 | §5 | Old token unknown (401) afterwards; new token acts as that caller | - | - |
| C6.1 | §6 | POST /releases feed; 201 {"release":{package,version,day}} | - | - |
| C6.2 | §6 | A package exists once it has a release | test_domain::test_R16_release_and_duplicate | domain-level, W2 cbeaccd, 80 pass (my run) |
| C6.3 | §6 | Same package+version again -> 409 already_released | test_domain::test_R16_release_and_duplicate | domain-level, W2 cbeaccd, 80 pass (my run) |
| C7.1 | §7 | POST /advisories feed; fields; 201 body with published_day, exploited_day null | - | - |
| C7.2 | §7 | ranges 1..10 | test_domain::test_R9_ranges_count_limits | domain-level, W2 cbeaccd, 80 pass (my run) |
| C7.3 | §7 | severity int 0..100, likelihood int 0..1000 | - | - |
| C7.4 | §7 | Package need not have release | test_domain::test_R2_advisory_published_before_package_released | domain-level, W2 cbeaccd, 80 pass (my run) |
| C7.5 | §7 | Known advisory_id -> 409 already_exists | test_domain::test_R17_advisory_view_and_duplicate | domain-level, W2 cbeaccd, 80 pass (my run) |
| C7.6 | §7 | POST /advisories/{id}/exploited feed {"day"}; 200 with exploited_day | test_domain::test_R18_exploited | domain-level, W2 cbeaccd, 80 pass (my run) |
| C7.7 | §7 | Already flagged -> 409 already_exploited | test_domain::test_R18_exploited | domain-level, W2 cbeaccd, 80 pass (my run) |
| C7.8 | §7 | GET /advisories/{id} ops -> {"advisory":{...}}; team/scanner/feed 403 | - | - |
| C8.1 | §8 | POST scans scanner: list replaces everything; empty list = runs nothing | test_domain::test_R19_scan_replaces_and_sorts_packages | domain-level, W2 cbeaccd, 80 pass (my run) |
| C8.2 | §8 | Package listed twice -> 422 | - | - |
| C8.3 | §8 | Unreleased package+version -> 409 unknown_release | test_domain::test_R19_unknown_release_atomic_and_unknown_deployment | domain-level, W2 cbeaccd, 80 pass (my run) |
| C8.4 | §8 | Scan 200 {"deployment":{...}}; last_scan_day set | - | - |
| C8.5 | §8 | GET deployment (team own, ops) record shape, packages in package order, last_scan_day null before first scan | test_domain::test_R20_deployment_view_before_scan, test_R19_scan_replaces_and_sorts_packages | domain-level, W2 cbeaccd, 80 pass (my run) |
| C8.6 | §8 | POST changes ops: day + at least one of criticality/windows, each validated as §4 | - | - |
| C8.7 | §8 | From change day on new values in record, weights, and later plans | test_domain::test_R28_weight_uses_current_criticality (domain level only; plan use pending W3/W4) | domain-level, W2 cbeaccd, 80 pass (my run) |
| C8.8 | §8 | Change does not move fix_by of open exposure | test_domain::test_R5_fix_by_never_changes | domain-level, W2 cbeaccd, 80 pass (my run) |
| C9.1 | §9 | Exposure opens on day rule 2 starts to hold (scan or advisory publication), closes on day it stops | test_domain::test_R2_scan_opens_exposure, test_R17_advisory_publication_opens_exposures_that_day, test_R23_close_* | domain-level, W2 cbeaccd, 80 pass (my run) |
| C9.2 | §9 | Closed then holds again = new exposure (new opened_day/fix_by) | test_domain::test_R23_close_when_scan_fixes_and_reopen_is_new | domain-level, W2 cbeaccd, 80 pass (my run) |
| C9.3 | §9 | Exposure object fields, version = running version | test_domain::test_D2_version_change_inside_range_keeps_opened_day | domain-level, W2 cbeaccd, 80 pass (my run) |
| C9.4 | §9 | fix_by = opened + 7/30/90/180 by severity thresholds (boundaries 90,89,70,69,40,39) | test_domain::test_R22_fix_by_buckets (100,90,89,70,69,40,39,0) | domain-level, W2 cbeaccd, 80 pass (my run) |
| C9.5 | §9 | exploited true once advisory has exploited_day | test_domain::test_R22_exploited_flag_and_overdue_strict | domain-level, W2 cbeaccd, 80 pass (my run) |
| C9.6 | §9 | overdue true iff highest day > fix_by (strict) | test_domain::test_R22_exploited_flag_and_overdue_strict | domain-level, W2 cbeaccd, 80 pass (my run) |
| C9.7 | §9 | GET /exposures shape, order deployment_id then advisory_id, open only | test_domain::test_R24_order_is_string_order | domain-level, W2 cbeaccd, 80 pass (my run) |
| C9.8 | §9 | Team sees only own; ops all | test_domain::test_R24_team_filter_and_deployment_filter (domain) | domain-level, W2 cbeaccd, 80 pass (my run) |
| C9.9 | §9 | deployment_id filter; unknown or other team's -> 404 | test_domain::test_R24_team_filter_and_deployment_filter (filter only; 404 is API-level, pending W1/W4) | domain-level, W2 cbeaccd, 80 pass (my run) |
| C9.10 | §9 | limit 1..500 default 100; outside -> 422 | test_domain::test_R24_default_limit_100 (domain; 422 range pending W1) | domain-level, W2 cbeaccd, 80 pass (my run) |
| C9.11 | §9 | after "<dep>/<adv>" continues after it; malformed -> 422; has_more correct | test_domain::test_R24_pagination_limit_has_more_after, _exact_page_has_more_false, _after_need_not_exist_and_is_exclusive (domain; 422 on bad after pending W1) | domain-level, W2 cbeaccd, 80 pass (my run) |
| C10.1 | §10 | POST /plans ops {day,slots}; 201 plan shape | - | - |
| C10.2 | §10 | slots int 0..1000 (0 allowed -> empty upgrades) | - | - |
| C10.3 | §10 | Plan obeys rules 3 and 4 | - | - |
| C10.4 | §10 | One plan per day; second -> 409 already_planned | - | - |
| C10.5 | §10 | Upgrade closes exposure iff version outside advisory ranges | - | - |
| C10.6 | §10 | Plan changes nothing a deployment runs | - | - |
| C11.1 | §11 | weight formula (criticality x severity x 10 if exploited_day<=d x 5 if d>fix_by) | test_domain::test_R28_weight_variants | domain-level, W2 cbeaccd, 80 pass (my run) |
| C11.2 | §11 | criticality as of day d (after change) | test_domain::test_R28_weight_uses_current_criticality | domain-level, W2 cbeaccd, 80 pass (my run) |
| C11.3 | §11 | GET /summary ops fields; as of highest day; day 0 after reset | test_domain::test_R28_summary_empty, _values (domain; endpoint pending) | domain-level, W2 cbeaccd, 80 pass (my run) |
| C11.4 | §11 | exploited_open counts open exposures with exploited true; overdue counts overdue | test_domain::test_R28_summary_values | domain-level, W2 cbeaccd, 80 pass (my run) |
| C11.5 | §11 | Loss definition (planner quality; strategist handoff) | - | - |
| C12.1 | §12 | Idempotency-Key required on 7 POST endpoints, 1..200 chars; missing/invalid -> 422 | - | - |
| C12.2 | §12 | Keys scoped to caller not token; survive token change | - | - |
| C12.3 | §12 | Same key+body -> first response again (status+body), no second effect | - | - |
| C12.4 | §12 | Repeated refusal returns same refusal | - | - |
| C12.5 | §12 | Same key different body or different path -> 409 idempotency_key_reuse | - | - |
| C12.6 | §12 | Repeat recognised before stale_time | - | - |
| C12.7 | §12 | Repeat recognised after container restart | - | - |
| C13.1 | §13 | GET /_test/export document with all listed state | - | - |
| C13.2 | §13 | POST /_test/import restores; 204; behaves as exporter (incl. idempotent repeats, token history) | - | - |
| C13.3 | §13 | Foreign doc -> 422, no change | - | - |
| C14.1 | §14 | Plans no worse than starting policy (strategist item; re-measure) | - | - |

## Status after main 7ee8cd6 (W1 + W2 + W3 merged; inspector verified)
Mapped to passing tests I ran on the final revision (test_core, test_api, test_api_ui, test_load incl. 4 hard-kill restart tests via my restart.py, test_domain, test_planner; 981 passed, 4 skipped baseline_14 on the branch; 467+511 on main):
C1.x, C3.x, C4.x (check order: test_R12_*), C5.x (test_R14_*, test_R15_*), C6.x, C7.x, C8.x, C9.x, C10.x (test_R25_*, test_R3_*, test_R4_*, test_R27_*), C11.x, C12.x (test_R29_*), C13.x (test_R30_*), C2.3/C2.4 (test_load + my probes at §2 maximum), C2.6 (test_R6_state_and_replays_survive_hard_restart, my kill probes), C14.1 (re-measured: 12 fresh seeds, every one better than baseline).
Not yet verified by me (owner: prover, W5): C2.1 Dockerfile/RUN.md build and start with -e PORT, C2.2 start within 60 s in the container, C2.5 no outbound network, restart of the *container*, timings inside Docker (fsync under the global lock with 50 queued mutations on Linux).
Known soft spots (no rule broken): body read uses Content-Length only (chunked bodies read as empty -> 422); a first response that was a refusal before the key stage (401/403/404/422) is not stored, which the spec allows (repeat is recognised after the body check).
