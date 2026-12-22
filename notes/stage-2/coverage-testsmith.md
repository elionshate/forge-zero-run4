# Stage 2 coverage map (testsmith-backup)

Run on main 50f2135 (service from stage-2/app, hard restarts not exercised here): test_eco_api.py 118 passed; test_dashboard.py 31 passed x3 (Playwright, venv C:\dev\dark-factory\.venv); stage-1 copies (test_core, test_api, test_api_ui) 581 passed with test_eco_api on c192ed5 before the merge. E = test_eco_api.py, D = test_dashboard.py, C/A = test_core/test_api (stage-1 rules S19). Test names abbreviated.

## Ecosystems
- Four ecosystems, absent = plain, other value 422 (release, advisory, scan entry, yank, query): E test_S1_default_*, test_S1_bad_ecosystem_422_on_release_advisory_scan_yank (10 values incl. null), test_S5_bad_exposure_filter_422, test_S5_empty_ecosystem_param_is_422
- Package = ecosystem + name; same name in two ecosystems separate; deployment runs both: E test_S2_same_name_*, test_S2_release_of_one_ecosystem_is_unknown_in_another, test_S2_deployment_runs_same_name_*, test_S2_advisory_only_exposes_its_own_ecosystem, test_S2_publication_opens_exposure_per_ecosystem_only
- Every record carries ecosystem (release, advisory, deployment packages, exposure, plan upgrade, yank, freeze fields): E test_S1_default_*, test_S3_*, test_S3_plan_upgrade_object_has_exactly_the_documented_fields; A/api_ui shapes
- packages ordered by ecosystem then name: E test_S4_packages_ordered_*
- ?ecosystem filter (+ order, cursor, team scope): E test_S5_ecosystem_filter_with_order_and_cursor

## Versions
- Per-ecosystem grammar, 64-char limit, bad text 422 in release/range/scan/yank: E test_S6_valid_versions_*, test_S6_invalid_versions_422_on_release, test_S6_a_version_of_another_ecosystem_*, test_S6_plain_rejects_*, test_S6_length_limit_64, test_S6_range_bounds_use_the_advisory_ecosystem, test_S6_bad_scan_version_422_*
- Order per ecosystem (wren pre-release/numeric>alnum/build ignored; heron epoch/zero padding/suffix kinds; crane tilde/epoch/revision/runs): E test_S9_S10_S11_ordering_chain[wren|heron|crane], test_S11_crane_tilde_and_epoch_in_ranges, test_S9_wren_build_metadata_ignored_in_range
- Same version when neither is older: duplicate release 409, scan/yank by equal text, range containment, bounds equal -> 422: E test_S7_*, test_S6_range_with_bounds_equal_by_order_is_422
- Records keep text as written (release, ranges, scan text, plan upgrade): E test_S8_records_keep_text_as_written, test_S7_scan_by_equal_version_text_*, test_S12_plan_upgrade_*names_release_as_released

## Plans
- Shared slot for wren/heron/crane same package+version; plain one slot each; different versions/ecosystems separate; rules 3/4 count slots: E test_S12_same_package_same_version_shares_one_slot[3 ecos], test_S12_plain_upgrades_take_a_slot_each, test_S12_different_versions_or_ecosystems_*, test_S12_slots_never_exceeded_*, test_S12_rule4_shared_slot_is_free_*, test_S12_slots_zero_and_one_per_deployment_package
- Target newer by ecosystem order (not text), same-version-as-running is no upgrade, pre-release target: E test_S12_upgrade_target_is_newer_*, test_S12_no_upgrade_to_same_version_*, test_S12_prerelease_target_*
- Stage-1 rules 3/4 randomised checker: A test_R3_R4_randomised_rules (plain)
- §14 starting-policy quality: not a test target (strategist/inspector world runs)

## Yanks
- shape, optional ecosystem, equal-version spelling, answer as released: E test_S13_yank_shape_*
- unknown_release, already_yanked (also by other spelling), separate per ecosystem: E test_S13_unknown_release_and_already_yanked
- validation, callers (401/403), order (422 before stale before state): E test_S13_bad_yank_body_422, test_S13_callers_and_check_order
- Idempotency (required, replay, reuse, refusal replay, replay before stale, scope): E test_S13_idempotency_*; after export/import: test_S13_S14_replays_survive_export_import
- stale_time / day raise only on 200: E test_S13_stale_time_and_day_semantics
- No plan upgrade to yanked (heron, plain), from the yank on; scan may still report yanked; yank leaves exposures and running packages: E test_S13_yanked_release_never_chosen_*, test_S13_all_closing_versions_yanked_*, test_S13_yank_only_blocks_that_ecosystem, test_S13_yank_plan_effect_applies_from_the_yank_not_before, test_S13_plain_yank_blocks_plain_upgrade_target, test_S13_yank_does_not_touch_*
- survives export/import: E test_S13_yank_survives_export_import

## Freezes
- shape, ops and team, from/until/day validation: E test_S14_freeze_shape_ops_and_team, test_S14_validation
- 404 unknown / other team's, callers, order: E test_S14_unknown_and_other_teams_deployment_404, test_S14_callers_and_order
- stale_time and day raise, idempotency (team key scope, token rotation): E test_S14_stale_and_day_raise, test_S14_idempotency
- frozen every day from..until inclusive, union of freezes, overrides windows, does not widen windows, frozen deployment does not use slots, exposures untouched: E test_S14_frozen_deployment_gets_no_upgrade_*, test_S14_multiple_freezes_union_*, test_S14_freeze_overrides_windows_*, test_S14_freeze_does_not_widen_windows, test_S14_frozen_deployment_does_not_use_up_slots, test_S12_yanked_and_frozen_together_*
- survives export/import: E test_S14_freeze_survives_export_import

## Upgrade (stage-1 import)
- Stage-1 export imported; all plain; quarter continues (exposures, summary, day, plans, tokens); replays repeat exactly with no ecosystem added; foreign/garbage doc 422 and nothing changes: E test_S15_stage1_export_is_imported_and_replays_repeat_exactly, test_S15_stage1_import_continues_the_quarter_with_plans, test_S15_stage1_export_with_garbage_changes_nothing, test_S15_foreign_document_still_422
- Stage-2 export/import round trip: E test_S3_stage2_export_import_roundtrip_with_ecosystems

## Dashboard
- GET /dashboard no token, HTML, own host only, linked assets served, no fleet data in page: D test_X4_dashboard_served_*, *_ignores_a_bad_or_foreign_token_header, *_page_has_no_data_in_it, test_X4_no_external_hosts_referenced, test_X4_linked_assets_are_served_without_a_token, test_X4_b_page_only_talks_to_its_own_host
- data-testids (inputs, buttons, summary-*, select with 5 options, rows and the 4 row fields): D test_X4_every_required_testid_*, test_X4_ecosystem_select_options_in_page, test_X4_b_initial_state_hides_fleet, test_X4_b_ecosystem_select_options_and_filtering, test_X4_b_rows_fields_and_states, test_X4_b_due_is_a_plain_integer_*
- before open nothing visible; wrong/team/feed/scanner/empty token -> error and no fleet; error clears and returns: D test_X4_b_initial_state_hides_fleet, test_X4_b_wrong_token_shows_error_and_no_fleet[5], test_X4_b_error_clears_after_a_good_token_*
- summary equals GET /summary, plain integers: D test_X4_b_ops_token_shows_summary_matching_api, test_X4_b_summary_numbers_are_plain_decimal_integers_*
- first 50 rows in API order as children of `exposures`; state exploited > overdue > open: D test_X4_b_only_first_50_rows, test_X4_b_rows_are_children_of_exposures_in_api_order, test_X4_b_exploited_wins_over_overdue
- refresh keeps token and filter and shows new data; refresh re-reads with the token now in the field: D test_X4_b_refresh_keeps_token_and_filter_*, test_X4_b_refresh_after_token_loses_ops_shows_error
- empty fleet, filtered-empty, two Opens no duplicate rows, phone width: D test_X4_b_empty_ecosystem_shows_no_rows_and_no_error, test_X4_b_enter_key_*, test_X4_b_layout_is_usable_on_a_phone_width
- Visual quality / presentable states: inspector screenshots (not a testable sentence)

## Carry-over
- Every stage-1 requirement still holds with ecosystem:plain fields: stage-2 copies of test_core, test_api, test_api_ui (S19); perf and 50 concurrency: test_load.py (ui-smith)

## Not covered by a black-box test (reason)
- "State survives a kill -9" in stage 2: test_core restart tests need RESTART_CMD; run by inspector/prover.
- Plan quality vs §14 baseline: judged by world runs, not API tests.
