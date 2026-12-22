# Stage 3 coverage map (testsmith-backup)

Every sentence of `notes/stage-3/spec.md` and ledger T1-T15 maps to a test in `stage-3/tests/test_dep_api.py` (D = that file, unless another file is named). Run live against codesmith 6f4b942: 2839 passed, 14 skipped (dashboard excluded here; run separately). Gap tests added in this pass: T8 (fewest-upgrades set), T14 (volume).

## Requirements (requires)
| Spec sentence | Tests |
|---|---|
| A release may carry `requires`, up to 10 | test_T1_up_to_ten_requirements, test_T1_eleven_requirements_422, test_T1_requires_must_be_a_list |
| Each names another package of the same ecosystem and a range | test_T1_requirement_package_names_are_same_ecosystem_only, test_T1_bad_requires_422 (unknown/ecosystem key, missing keys, wrong types) |
| Without `requires`, requires nothing; record always shows `requires`, `[]` | test_T1_release_record_always_shows_requires, test_T1_requires_kept_as_written |
| Ranges as in §3 in the ecosystem's order | test_T1_requirement_ranges_are_in_the_releases_ecosystem[plain/wren/heron/crane], test_T1_requirement_range_bounds_equal_by_order_are_422 |
| Other package than own, at most once per release | test_T1_bad_requires_422 (self, duplicate) |
| Named package need not have a release | test_T1_required_package_need_not_exist_or_be_released |
| Replay/key reuse with requires (T2) | test_T2_replay_and_reuse_with_requires, test_T2_replay_after_later_day_and_after_export_import, test_T1_duplicate_release_conflict_even_with_other_requires, test_T1_check_order_requires_422_before_stale_and_conflict |
| "requires" = release of the run version lists it; "holds" = run at a version in range | test_T4_requires_come_from_the_release_of_the_running_version, test_T4_requires_resolve_by_equal_version_not_text, test_T4_listed_requirement_counts_even_when_it_does_not_hold |

## Top-level / via
| Spec sentence | Tests |
|---|---|
| Top-level when no other run package requires it | test_T4_top_level_package_reaches_itself_only, test_T4_requirement_on_a_package_not_run_is_ignored, test_T4_requirement_of_a_package_the_deployment_does_not_run_is_ignored |
| Every exposure gains `via` | test_T4_every_exposure_has_via_list_of_strings, test_T5_exposure_opened_by_publication_has_via, test_T5_via_in_listing_filters_and_team_views |
| Reached by following requirements among run packages, including itself when top-level | test_T4_chain_via_the_top, test_T4_diamond_has_no_repeats |
| Package names, package order, no repeats | test_T4_two_clients_in_package_order, test_T4_via_is_in_string_order, test_T4_diamond_has_no_repeats |
| Empty when no top-level reaches it (cycles) | test_T4_cycle_without_top_level_gives_empty_via, test_T4_cycle_with_an_entry_point_terminates, test_T4_self_cycle_via_two_hops_and_mixed_entries |
| Ecosystems separate; via follows rescans (T5) | test_T4_ecosystems_are_separate_packages_for_via, test_T5_via_follows_rescans_but_not_opened_day_or_fix_by, test_T5_deployment_record_is_unchanged_by_requires |

## Plans
| Spec sentence | Tests |
|---|---|
| Rule 3: requirements of and on upgraded packages hold after upgrades together | test_T6_library_alone_is_not_allowed_when_a_client_requires_the_old_range, test_T6_client_alone_is_not_allowed_when_its_new_version_needs_a_newer_library, test_T6_library_alone_is_allowed_when_requirements_still_hold, test_T6_upgrading_two_together_makes_the_requirement_hold, test_T6_requirement_on_an_unrun_package_does_not_block |
| Rule 4: fewer than slots only when no allowed set would close an open exposure | test_T7_rule_4_uses_up_to_the_needed_slots_when_a_set_exists, test_T6_spec_example_fewer_slots_keep_rule_3 |
| Upgrades on one day carried out at the same time | test_T6_upgrading_two_together_makes_the_requirement_hold, test_T6_plan_changes_nothing_until_the_scan_and_then_the_exposure_closes |
| Worked example (api/worker/libz; 3 slots; libz 2.0.0 breaks worker; 2 slots may leave open) | test_T6_spec_example_three_slots_closes_the_exposure, ..._more_slots_same_plan_and_libz_2_is_forbidden, ..._fewer_slots_keep_rule_3[0,1,2] |
| Shared slots non-plain / one slot each plain; yank, freeze, window still apply | test_T7_non_plain_sets_share_slots_across_deployments, test_T7_plain_sets_take_one_slot_each_across_deployments, test_T6_yanked_member_of_a_set_blocks_the_set, test_T6_frozen_and_window_still_apply_to_sets, test_T6_one_upgrade_per_deployment_and_package_with_requirements |

## Starting policy (T8)
| Spec sentence | Tests |
|---|---|
| Upgrade added only when rule 3 allows; oldest version that closes and rule 3 allows | test_T6_target_is_the_oldest_closing_version_that_rule_3_allows |
| Exposure no such version closes is passed over; walk again after adding | test_T8_set_with_fewest_upgrades_and_walk_again (+ plans with several exposures in test_T7_*) |
| When a walk adds nothing, take first exposure a set would close; set with fewest upgrades | test_T8_set_with_fewest_upgrades_and_walk_again (exactly 2 upgrades, no bystander package), test_T6_spec_example_three_slots_closes_the_exposure |
| Tie between equally small sets | Unspecified by the spec; deliberately not asserted |

## Reading the past
| Spec sentence | Tests |
|---|---|
| `as_of` integer 0..highest day, else 422 validation_failed, after limit/after | test_T9_bad_as_of_is_422_on_all_three_endpoints, test_T9_bounds_are_zero_and_the_highest_day, test_T9_422_comes_after_limit_and_after_checks_and_every_error_is_422, duplicate-as_of cases in the same tests |
| End of that day, after every request with day ≤ as_of, nothing later | test_T9_exposures_open_at_the_end_of_that_day, test_T9_events_of_the_same_day_all_count, test_T9_same_day_open_and_close_is_not_open_at_the_end_of_that_day, test_T11_as_of_is_a_prefix_of_the_day_ordered_history_across_ecosystems |
| Version and via they had then | test_T9_version_and_via_are_those_of_that_day |
| exploited = exploited_day ≤ as_of; overdue = as_of > fix_by | test_T9_exploited_and_overdue_are_worked_out_for_as_of |
| Summary day = as_of; counts and risk with weights on that day | test_T9_summary_as_of_counts_and_risk_use_that_day, test_T9_risk_weight_uses_criticality_as_of_that_day, test_T9_as_of_on_summary_is_ops_only, test_T9_as_of_highest_day_equals_the_present_view |
| Other query parameters apply as without as_of | test_T9_other_parameters_apply_with_as_of, test_T15_as_of_exposures_keep_the_ecosystem_ordering_and_fields |
| Reading the past changes nothing | test_T9_reading_the_past_changes_nothing |
| Deployments `as_of`: criticality, windows, latest scan up to that day, `last_scan_day` (null when none); same rule | test_T10_deployment_as_of_criticality_windows_packages_and_scan_day, test_T10_scan_day_is_the_day_of_that_scan_not_as_of_and_empty_scans_count, test_T10_deployment_as_of_access_rules, test_T10_deployment_view_without_as_of_is_unchanged |

## Upgrades (import/export)
| Spec sentence | Tests |
|---|---|
| Stage-2 export imports; releases require nothing; ecosystems kept; quarter continues | test_T12_stage2_import_replays_exactly_and_continues, test_T12_stage2_import_quarter_continues_with_plans_and_requirements |
| Responses completed before the export repeated exactly | test_T12_stage2_import_replays_exactly_and_continues |
| After a stage-2 import `as_of` below the highest recorded day is 422 | test_T12_as_of_after_a_stage2_import_has_a_lower_bound |
| Garbage documents change nothing | test_T12_garbage_stage2_document_changes_nothing |
| Stage-3 export/import keeps requires, via, history | test_T13_stage3_roundtrip_keeps_requires_via_and_all_history, test_T13_requires_still_drive_via_and_plans_after_import |
| Stage-1 export still imports | stage-2/3 `test_eco_api.py` stage-1 fixture (test_S* import tests) |

## Ledger-only items
- T14 (perf): test_T14_plans_and_as_of_reads_at_volume_stay_under_a_second (30 deployments x 30 wren packages, 10 requires each, 12 days of history; plan and every as_of read < 1 s). Planner-internal 0.25 s budget is not black-box checkable; strategist/ui-smith own it.
- T15 (old suites/dashboard): old suites updated for `requires`/`via` (7baa768); test_T15_stage2_shapes_still_hold_with_the_new_fields; dashboard tests unchanged.

## Last spec re-read
No sentence found without a test other than the two noted (tie-break between equal-size sets is unspecified; the 0.25 s internal planner budget).
