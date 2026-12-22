# Stage 4 coverage map (testsmith-backup)

Tests: `stage-4/tests/test_rev_api.py` (R = this file; 119 tests). Validation and error-order matrices are in `test_rev_validation.py` (codesmith-backup, not mine). Run live against main 1f586f7: test_rev_api 117 passed, 2 skipped (restart tests need `RESTART_CMD`). Old suites updated for the new always-present fields (`amended_day`, `withdrawn_day`, `accepted_until`, late-scan days).

## Amendments and withdrawals
| Spec sentence | Tests |
|---|---|
| Amendment carries `day` and at least one of ranges / severity; from then on the advisory has the new values | test_U1_amendment_changes_severity_only..., ..._ranges_only..., ..._with_both_and_amended_day_is_the_last_amendment |
| Withdrawal carries `day` only; from then on exposes nothing | test_U32_withdrawal_closes_at_its_day..., test_U32_withdrawn_advisory_exposes_nothing_even_after_new_scans... |
| Both take an Idempotency-Key as §12 | test_U1_amendment_and_withdrawal_replay_exactly, test_U1_same_key_is_scoped_per_caller_and_per_path, test_gap_completed_responses_are_never_rewritten_by_later_amendments |
| Amending, withdrawing, flagging a withdrawn advisory is 409 withdrawn | test_U3_withdrawn_advisory_cannot_be_amended_withdrawn_or_flagged, test_U3_withdrawn_check_is_made_before_already_exploited_and_before_publication |
| Record shows current ranges/severity and always `amended_day`, `withdrawn_day` | test_U4_published_advisory_always_shows_amended_and_withdrawn_day, U1 tests (GET equals response) |
| Day rule (§3) applies to amendments/withdrawals | test_U5_amendment_and_withdrawal_follow_the_day_rule, test_U5_failed_amendment_changes_nothing |

## Exploits found late
| Spec sentence | Tests |
|---|---|
| `since` integer 0..flag day, else 422 | test_U6_since_bounds_are_published_day_and_the_flag_day_inclusive, test_U6_since_zero_with_publication_day_zero, test_U6_bad_since_is_422_and_nothing_changes |
| `since` before `published_day` is 409 before_publication | test_U6_since_before_publication_is_409_before_publication |
| `exploited_day` becomes `since`, else the flag's `day` | test_U6_since_sets_exploited_day_and_without_it_the_flag_day, test_U6_second_flag_is_still_already_exploited_and_the_order_of_state_errors |
| Reads by day reflect the earlier exploited day | test_U7_since_reaches_back_into_earlier_days_reads, test_gap_since_with_as_of_and_known_together |

## Exposures over time
| Spec sentence | Tests |
|---|---|
| Requests ordered by day, same day by acceptance | test_U38_same_day_sequence_of_scan_amendments_and_withdrawal_applies_in_acceptance_order, test_U38_scan_after_withdrawal_on_the_same_day_exposes_nothing, test_U14_scans_of_equal_day_the_later_accepted_wins |
| Deployment runs what its last scan up to the moment reported | test_U14_late_scan_changes_what_runs_only_until_the_later_scan, test_U37_late_scan_can_remove_the_past_exposure_but_not_the_current_one |
| Advisory ranges/severity of last amendment up to the moment; nothing before publication or after withdrawal | test_U8_ranges_of_the_amendment_apply_from_the_amendment_not_to_earlier_moments, test_U9_advisory_covers_nothing_before_its_publication_even_for_a_late_scan, test_U32_* |
| Exposure from the moment rule 2 holds until it stops; `opened_day` is its first moment's day | test_U9_closing_and_holding_again_is_a_new_exposure..., test_U38_close_and_rehold_inside_one_day_is_a_new_exposure, test_U14_late_scan_moves_opened_day_back_when_it_continues_the_same_state, test_U32_widening_*, test_gap_amendment_that_removes_then_re_adds_coverage_makes_a_new_exposure, test_gap_amendment_back_to_original_ranges_through_a_different_range_set_is_one_exposure |
| Rule 5: fix_by = opened_day + days for severity on the day read | test_U10_severity_amendment_moves_fix_by_by_the_day_read, test_U10_every_severity_band_after_an_amendment, test_U10_risk_uses_severity_on_the_day_read, test_U10_amendment_to_severity_changes_overdue_counts_by_day |
| Open exposure = holds now; reading the past shows late scans | test_U12_late_scan_shows_in_the_as_of_summary_of_those_days, test_U14_late_scan_moves_opened_day_back..., test_U9_publication_opens_exposure_on_publication_day_when_already_scanned |

## Late scans
| Spec sentence | Tests |
|---|---|
| Scan day up to 14 below the highest; lower is 409 stale_time | test_U13_scan_may_be_14_days_below_the_highest_day_and_no_lower, test_gap_late_scan_exactly_at_the_limit_with_other_deployments_scans_in_between, test_U13_late_scan_below_first_day_is_fine_when_the_gap_is_small |
| Every other request keeps §3 | test_U13_every_other_request_keeps_the_strict_day_rule (+ U3/U5/U20/U21 stale tests) |
| Repeats recognised before stale_time | test_U13_repeat_of_an_old_scan_is_recognised_before_stale_time |
| Late scan changes what runs only until the later scan; `last_scan_day` is the highest scan day | test_U14_*, test_U15_a_late_scan_does_not_move_the_highest_day, test_gap_late_scan_with_the_same_day_as_an_existing_scan_of_that_deployment |
| (D17) unknown_release against releases accepted so far | test_U16_unknown_release_is_checked_against_all_releases_accepted_so_far |

## Reading what was known
| Spec sentence | Tests |
|---|---|
| `known` with `as_of`: from as_of to highest day; else or without as_of 422; after `as_of` | test_U17_known_bounds_and_requires_as_of[exposures,summary], test_U34_known_is_not_accepted_on_the_deployment... (ruled: ignored on deployments) |
| As if only requests accepted before the first request with day > known were made | test_U18_known_excludes_late_scans_accepted_after_a_later_day_request, test_U18_known_excludes_amendments_flags_and_changes_made_after_the_cut, test_U18_known_cuts_exactly_at_the_first_request_with_a_later_day, test_U18_rejected_requests_do_not_cut_the_prefix, test_U18_known_includes_late_acceptances_of_the_requests_before_the_cut_only, test_U18_known_below_the_late_scan_day_cut_keeps_the_past_as_it_was_known |
| known = highest day equals plain as_of; reads change nothing; other params apply; team views | test_U18_known_equal_to_highest_day_is_the_plain_as_of_view, test_U18_known_reads_do_not_change_anything, test_U18_known_applies_the_other_exposure_parameters, test_U17_team_view_with_known, test_gap_known_on_summary_matches_known_on_exposures_for_every_cut |

## Accepted risk
| Spec sentence | Tests |
|---|---|
| POST /acceptances shape, `until` ≥ `day`, raises highest day | test_U20_acceptance_shape_and_it_raises_the_highest_day, test_U20_team_may_accept_own_deployment_ops_any_and_other_callers_are_forbidden |
| Unknown / other team's deployment 404; no open exposure (incl. unknown advisory) 409 not_exposed; idempotent | test_U21_unknown_or_foreign_deployment_is_404_and_comes_before_not_exposed, test_U21_not_exposed_unknown_advisory_closed_exposure_and_no_exposure, test_U36_withdrawn_advisory_gives_not_exposed, test_U21_stale_time_comes_before_not_exposed, test_U20_acceptance_idempotency |
| Accepted on a day when from ≤ day ≤ until; `accepted_until` is the highest until covering the day read, else null | test_U22_accepted_until_overdue_and_weight_by_day_read, test_U22_acceptance_covers_from_to_until_inclusive_and_expires, test_U36_several_acceptances_highest_until_among_those_covering_the_day, test_U22_exposure_reads_always_carry_accepted_until_and_team_views_too, test_U22_acceptance_in_the_future_reaches_back_in_no_way |
| Accepted: not overdue, weight 0; exposure stays open | test_U35_accepted_exposure_stays_open_and_exploited_counts_but_risk_and_overdue_exclude_it, test_gap_accepted_exposure_remains_in_the_dashboardless_listing_filters |
| Acceptance per pair covers a later exposure; withdrawn advisory with acceptances | test_U23_acceptance_belongs_to_the_pair_and_covers_a_later_exposure_instance, test_gap_acceptance_then_amendment_that_closes_and_reopens_keeps_covering_the_pair, test_gap_withdrawn_advisory_with_acceptances_shows_nothing_but_keeps_the_past |
| Rule 4 does not count an exposure accepted on the plan's day; starting policy leaves it off | test_U24_an_accepted_exposure_gets_no_upgrade_on_the_plans_day, test_U24_not_accepted_on_the_plan_day_is_planned_normally, test_U24_acceptance_boundaries_on_the_plans_day_are_inclusive, test_U24_fewer_slots_than_needed_are_not_spent_on_accepted_exposures |

## Upgrades that fail
| Spec sentence | Tests |
|---|---|
| Deployment keeps what it ran; the scanner reports only changes | test_U25_an_upgrade_not_carried_out_changes_nothing_and_can_be_planned_again, test_U24_acceptance_does_not_stop_an_upgrade_that_a_later_scan_applies |

## Upgrades (import/export)
| Spec sentence | Tests |
|---|---|
| Stage-3 export imports; advisories never amended or withdrawn; no acceptances; quarter continues; responses repeated exactly | test_U26_stage3_import_replays_exactly_and_adds_no_new_fields_to_stored_responses, test_U26_stage3_import_quarter_continues_with_the_new_features |
| After it, a scan before the highest day is 409 stale_time; `known` below is 422 | test_U27_scan_below_the_documents_highest_day_is_stale_after_a_stage3_import, test_U19_known_must_be_at_least_the_documents_highest_day |
| Stage-1/stage-2 exports still import; stage-2 `as_of` floor still holds | test_gap_older_exports_import_replay_exactly_and_continue[stage-1,stage-2], test_gap_stage2_import_keeps_the_as_of_and_known_floors |
| Garbage documents change nothing | test_U26_garbage_documents_change_nothing |
| Export v4 round trip (reads, replays, known order); restart | test_U28_export_import_round_trip_restores_every_read_and_replay, test_U28_round_trip_keeps_acceptance_order_for_known_reads_and_same_day_ties, test_U28_state_replays_and_known_reads_survive_a_hard_restart*, test_U28_late_scan_order_and_acceptances_survive_restart* (*needs RESTART_CMD) |

## Starting policy
Covered by the plan tests in the Accepted-risk and failed-upgrade sections plus the stage-3 policy tests (test_dep_api T6-T8, unchanged and passing).

## Ledger-only items
- U30 volume: test_U30_volume_every_new_operation_stays_under_a_second (300 deployments x 30 packages, 600 advisories, 3000 releases, 180 days; every new operation, `known` reads and a plan under 1 s). The 0.25 s planner budget is not black-box checkable.
- U29/U31: old suites and dashboard pass unchanged except the added fields.

## Last spec re-read
Gaps found and filled by test_gap_*: remove-then-re-add coverage, acceptance with a withdrawn advisory, equal-day late scan, `known` on summary versus exposures, completed responses never rewritten, `since` together with `known`, stage-1/stage-2 imports. No service bug found. Not asserted because the spec leaves it open: which of two equal-size upgrade sets a plan picks, and `known` on a deployment read (ruled: ignored).
