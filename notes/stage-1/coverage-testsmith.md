# Stage 1 coverage map (testsmith-backup)

Run on main 0932ea6 + 4 new gap tests: `test_core.py` + `test_api.py` = 346 passed, 2 skipped (restart tests; they run when RESTART_CMD is set, and were exercised by inspector/prover with kill -9). `test_load.py` (ui-smith) covers §2 limits. Files: stage-1/tests/. C = core, A = api.

## §1 Scope / rules
- Rule 1 (only scan changes what runs): A test_R1_only_scan_changes_what_runs, test_R26_plan_changes_nothing_until_scan
- Rule 2 (exposed exactly while in range): A test_R17_open_ended_ranges, _boundaries_introduced_inclusive_fixed_exclusive, _multiple_ranges_any_matches, test_R23_*, test_R19_close_then_reopen_is_new_exposure
- Rule 3 (plan limits): A test_R3_window_respected, _only_running_packages_and_released_newer, _no_downgrade_or_same_version, _one_per_deployment_package, test_R4_fill_when_room_and_cap_when_not, test_R3_R4_randomised_rules (3 seeds)
- Rule 4 (fewer than slots only if nothing closable): A test_R4_fill_*, test_R27_*, test_R3_R4_randomised_rules
- Rule 5 (fix_by fixed): A test_R5_exploit_flag_*, test_R5_scan_of_other_package_*, test_R21_change_does_not_move_fix_by, test_R19_rescan_same_state_keeps_exposure, test_R19_D2_version_change_inside_range_keeps_opened_day
- Integer days / exact arithmetic: A test_R28_summary_weights (exact products), test_R7_*
- Concurrency and retries: C test_R6_concurrent_* , test_R29_*

## §2 Delivery
- /health, PORT, build: prover/inspector Docker runs; C test_R6_health_ok_without_token
- 50 concurrent, volume, per-request 1 s / 10 s: C test_R6_50_concurrent_requests, test_R30_export_import_at_volume_within_10s; test_load.py
- State survives hard restart, replays too: C test_R6_state_and_replays_survive_hard_restart, test_R6_rotated_tokens_survive_restart (RESTART_CMD)
- No outbound network: recorded check (app has no network code; Docker run with no network by prover)

## §3 Days / versions / names
- day int >= 0 on state-changing requests: A test_R16_bad_body_422 (missing/negative/str/float/bool), test_R17_bad_advisory_422, test_R21_*, test_R25_bad_body_422
- stale_time, nothing changed, equal day ok, only 200/201 raise: A test_R7_*, test_R28_day_follows_highest_accepted_day_only_on_success, test_R19_stale_scan_*, test_R21_stale_change_409, test_R25_plan_raises_highest_day_and_is_subject_to_stale; C test_R15_counts_for_stale_time_and_raises_day, test_R15_refused_token_request_does_not_raise_day
- d mod 7 in windows: A test_R3_window_respected, test_R21_changed_windows_used_by_plan
- Version format/compare: A test_R16_bad_version_422 (17 cases), test_R16_good_version_edges, test_R16_numeric_version_compare
- Ranges (null bounds, both-version ordering, strict): A test_R17_bad_advisory_422, test_R17_open_ended_ranges, boundaries
- Names/ids patterns: A test_R16_bad_package_name_422, test_R16_good_package_names, test_R17_bad_advisory_422 (ids), test_R17_limits_accepted; C test_R13_invalid_reset_422_changes_nothing
- String ordering of names/ids: A test_R24_codepoint_order, test_R20_package_order_is_string_order

## §4 Runtime contract
- GET /health 200: C test_R6_health_ok_without_token
- Error shape: C test_R11_error_shape, `err()` asserts code+message only
- 422 malformed/missing/type/range/unknown field (body + nested): C test_R11_*, A many bad-body tests, C test_R13_reset_wrong_types_422_never_5xx
- 404 unknown path id: C test_R11_unknown_path_ids_404, A test_R19_unknown_deployment_404_before_body, test_R18_*
- Check order (token, caller, path, body, repeated key, stale, state): C test_R12_*; A test_R12_*, test_R14_403_beats_404_and_422, test_R7_stale_before_state_conflicts, test_R7_validation_before_stale
- Reset: 204, replaces all, invalid 422 changes nothing, validation rules, day 0, nothing left: C test_R13_*

## §5 Callers
- 401 missing/unknown/malformed: A test_R14_missing_or_unknown_token_401 (10 endpoints); C test_R14_malformed_authorization_headers_401
- 403 caller matrix: A test_R14_wrong_caller_403, C test_R14_all_roles_distinct_and_authoritative; test_R20/test_R24/test_R18 403 cases
- Other team's deployment 404: A test_R14_team_other_team_deployment_404_not_403; C test_R14_teams_see_only_own
- POST /tokens: shape, exactly-one, unknown team 404, token_taken (held/former/other callers), old token 401, new works, no echo, idempotent: C test_R15_*

## §6 Releases
- 201 shape, duplicate 409, validation: A test_R16_*

## §7 Advisories
- Create shape, ranges 1..10, severity/likelihood limits, duplicate 409, package without release: A test_R17_*
- Exploited flow, already_exploited, 404, GET advisory ops-only: A test_R18_*

## §8 Deployments and scans
- Scan replace/empty/duplicate/unknown_release/response/last_scan_day: A test_R19_*
- GET deployment shape, packages order, null last_scan_day: A test_R20_*
- Changes: new values from change day, at least one field, each as §4, no fix_by move: A test_R21_*

## §9 Exposures
- Object fields, fix_by offsets (8 boundaries), exploited, overdue strict: A test_R22_*, test_R5_*
- Opens via scan or publication, closes, reopen is new: A test_R23_*, test_R19_close_then_reopen_is_new_exposure, test_R17_publication_opens_exposure_for_scanned_deployment, test_R9_exposure_closes_on_scan_day_and_summary_reflects_it
- GET /exposures order, scope, deployment_id 404, limit/after validation, has_more, default 100: A test_R24_*

## §10 Plans
- Shape, slots range, one per day, rules 3/4, nothing changes until scan: A test_R25_*, test_R3_*, test_R4_*, test_R26_*, test_R27_*

## §11 Risk
- Weight formula (exploited x10 at day >= exploited_day, overdue x5 strictly after fix_by, criticality as of day), summary fields, day: A test_R28_*, test_R21_change_affects_risk
- Quarter loss (§11 last paragraph): evaluated by the judge/simulator; no API test. Recorded as inspector's C11.5 check.

## §12 Retries
- Key required (7 endpoints) / 1..200 / invalid 422: C test_R29_key_required_on_all_seven_endpoints, test_R29_missing_or_invalid_key_422; A test_R29_key_missing_or_invalid_422
- Replay same status+body incl. refusals, no second effect: C test_R29_replay_*, A test_R29_replays_return_first_response
- Scoped to caller not token: C test_R15_token_idempotent_replay_and_keys_survive_rotation, test_R29_keys_scoped_to_caller_not_global
- Reuse (different body/path) 409: C test_R29_key_reuse_*, A test_R29_reuse_*
- Repeat recognised before stale_time: C test_R29_replay_beats_stale_time, test_R12_body_then_key_reuse_then_stale_then_state
- Replay after restart: C test_R6_state_and_replays_survive_hard_restart; after import: test_R30_behaves_as_exporter_idempotent_replays
- Team callers have no POST endpoint, so team key scope has no testable request. Recorded reason.

## §13 State transfer
- Export/import round trip, 204, replaces state, tokens/plans/day/replays behave as exporter, foreign doc 422 and no change, tampered doc, volume 10 s: C test_R30_*

## Sentences with no test
- §2 "no outbound access" and §11 quarter loss: recorded checks only (see above). Everything else has a passing test.
