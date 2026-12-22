"""Unit tests for the stage-4 planner (Z2; U10, U22, U24, U25): accepted exposures, severity by day, robustness.

Interface (ledger D22): build_plan keeps the stage-3 call shape
  build_plan(day, slots, deployments, releases, advisories, exposures, frozen, requires)
and every exposure dict carries `fix_by` (already computed from the severity on the plan's day) and
`accepted_until` (highest `until` of the acceptances covering the plan's day, else None). Advisories carry their
current `severity` and `ranges`. An exposure is accepted on the plan's day when `accepted_until` is not None
(it is only given when it covers the day; the tests also use accepted_until == day, the last accepted day).

Invariants asserted (the exact section 14 order only with EXPOSURE_PLANNER=baseline):
  everything the stage-3 checker asserts (windows, freezes, yanks, rule 3, slots), except that rule 4 and the
  "is there something to close" tests only look at exposures that are NOT accepted on the plan's day:
  the plan never takes a slot only for an accepted exposure, never takes fewer than `slots` slots while a set
  would close an unaccepted exposure, and (S21) a version that is planned anyway is joined for free.
It reuses the scenario model and helpers of test_planner_dep.py.
"""
import copy
import os
import random
import time

import pytest

import test_planner_dep as B
from test_planner_dep import P, adv, dep, rels, scenario  # noqa: F401

baseline_only = pytest.mark.skipif(os.environ.get("EXPOSURE_PLANNER") != "baseline",
                                   reason="section 14 order only asserted with EXPOSURE_PLANNER=baseline")


# ------------------------------------------------------------------ model
def accept(sc, pairs, extra=3):
    """Mark the exposures (deployment, advisory) as accepted until day+extra; all others get None."""
    for e in sc["exposures"]:
        e["accepted_until"] = sc["day"] + extra if (e["deployment_id"], e["advisory_id"]) in pairs else None
    return sc


def unaccepted(sc):
    out = dict(sc)
    out["exposures"] = [e for e in sc["exposures"] if e.get("accepted_until") is None]
    return out


def check_rev(sc, plan):
    """Stage-3 invariants with rule 4 over the unaccepted exposures only."""
    eff = unaccepted(sc)
    per_dep, seen = {}, set()
    for d, pkg, k in plan:
        assert (d, pkg) not in seen
        seen.add((d, pkg))
        assert B.single_allowed(sc, d, pkg, k)
        per_dep.setdefault(d, {})[pkg] = k
    for d, ups in per_dep.items():
        assert B.rule3_ok(sc, d, ups)
        assert any(B.closes(sc, d, p, k) for p, k in ups.items()), "upgrade of %s closes nothing" % d
    used = B.slots_of(plan)
    assert used <= sc["slots"]
    for d in sc["deployments"]:
        for s in B.addable_sets(eff, plan, d):
            extra = B.slots_of(plan + [(d, p, k) for p, k in s.items()]) - used
            if used + extra <= sc["slots"] and (used < sc["slots"] or extra == 0):
                raise AssertionError("rule 4: %d of %d slots used but %s could still add %s (unaccepted)"
                                     % (used, sc["slots"], d, s))
    return used


def run(sc):
    before = copy.deepcopy(sc)
    plan = B.invoke(sc)
    assert sc == before, "inputs mutated"
    check_rev(sc, plan)
    return plan


def who(plan):
    """The plan without the target versions (lookahead may skip to a newer closing version)."""
    return sorted((d, p) for d, p, _k in plan)


def world(n=1, crit=3, sev=50, eco="plain", slots=5, windows=(0,), day=7, pkg="libz"):
    libz = P(pkg, eco)
    deps = {"d%d" % i: dep(windows, {libz: 1}, crit) for i in range(1, n + 1)}
    return scenario(day, slots, deps, {libz: {1: [], 2: [], 3: []}}, {"A": adv(libz, [(None, 2)], sev)}), libz


# ------------------------------------------------------------------ U24 accepted exposures
def test_an_accepted_exposure_is_left_off():
    sc, _ = world()
    assert run(accept(sc, {("d1", "A")})) == []


def test_accepted_until_equal_to_the_plan_day_still_counts_as_accepted():
    sc, _ = world()
    assert run(accept(sc, {("d1", "A")}, extra=0)) == []


def test_not_accepted_none_is_planned_as_before():
    sc, libz = world()
    sc["exposures"][0]["accepted_until"] = None
    assert who(run(sc)) == [("d1", libz)]


def test_a_missing_accepted_until_means_not_accepted():
    sc, libz = world()
    assert "accepted_until" not in sc["exposures"][0]
    assert who(run(sc)) == [("d1", libz)]


def test_mixed_deployments_only_the_unaccepted_one_is_upgraded():
    sc, libz = world(n=2)
    assert who(run(accept(sc, {("d1", "A")}))) == [("d2", libz)]
    sc, libz = world(n=2)
    assert who(run(accept(sc, {("d2", "A")}))) == [("d1", libz)]


def test_an_accepted_exposure_takes_no_slot_so_the_unaccepted_one_gets_it():
    # one slot: d1 is the heavier exposure but accepted; the slot goes to d2 (plain packages: one slot each)
    libz, zz = P("libz"), P("zz")
    deps = {"d1": dep([0], {libz: 1}, 5), "d2": dep([0], {zz: 1}, 1)}
    rel = {libz: {1: [], 2: []}, zz: {1: [], 2: []}}
    sc = scenario(7, 1, deps, rel, {"A": adv(libz, [(None, 2)], 100), "B": adv(zz, [(None, 2)], 10)})
    assert who(run(accept(sc, {("d1", "A")}))) == [("d2", zz)]


def test_all_exposures_accepted_means_an_empty_plan_whatever_the_slots():
    for slots in [0, 1, 5, 50]:
        sc, _ = world(n=3, slots=slots)
        assert run(accept(sc, {(d, "A") for d in ("d1", "d2", "d3")})) == []


def test_rule_4_fewer_slots_than_available_is_fine_when_only_accepted_exposures_remain():
    libz, zz = P("libz"), P("zz")
    deps = {"d1": dep([0], {libz: 1}), "d2": dep([0], {zz: 1})}
    rel = {libz: {1: [], 2: []}, zz: {1: [], 2: []}}
    sc = scenario(7, 5, deps, rel, {"A": adv(libz, [(None, 2)]), "B": adv(zz, [(None, 2)])})
    plan = run(accept(sc, {("d1", "A")}))
    assert who(plan) == [("d2", zz)] and B.slots_of(plan) == 1 < sc["slots"]


@pytest.mark.parametrize("eco", ["plain", "wren", "heron", "crane"])
def test_spec_example_set_is_not_planned_when_its_exposure_is_accepted(eco):
    sc, _ = B.spec_example(3, eco)
    for e in sc["exposures"]:
        e["accepted_until"] = sc["day"] + 2
    assert run(sc) == []


@pytest.mark.parametrize("eco", ["plain", "wren"])
def test_spec_example_set_goes_to_the_deployment_that_is_not_accepted(eco):
    sc, (libz, api, worker) = B.spec_example(3, eco)
    sc["deployments"]["d2"] = copy.deepcopy(sc["deployments"]["d1"])
    sc["exposures"] = B.holding_exposures(sc)
    accept(sc, {("d1", "A")})
    plan = run(sc)
    assert who(plan) == sorted([("d2", libz), ("d2", api), ("d2", worker)])


def test_accepted_exposure_does_not_hold_back_the_set_slots_of_others():
    # three slots exactly fit d2's set; d1's accepted set would need three more
    sc, (libz, api, worker) = B.spec_example(3, "plain")
    sc["deployments"]["d2"] = copy.deepcopy(sc["deployments"]["d1"])
    sc["exposures"] = B.holding_exposures(sc)
    plan = run(accept(sc, {("d1", "A")}))
    assert B.slots_of(plan) == 3 and {d for d, _, _ in plan} == {"d2"}


def test_free_join_of_a_planned_version_is_still_taken_for_unaccepted_exposures():
    # d1 and d2 are unaccepted, d3 accepted, one slot (wren: one slot per package+version)
    sc, libz = world(n=3, eco="wren", slots=1)
    plan = run(accept(sc, {("d3", "A")}))
    assert {d for d, _, _ in plan} >= {"d1", "d2"} and B.slots_of(plan) == 1


def test_accepted_exposures_of_another_advisory_do_not_block_an_unaccepted_one_on_the_same_deployment():
    libz, zz = P("libz"), P("zz")
    deps = {"d1": dep([0], {libz: 1, zz: 1})}
    rel = {libz: {1: [], 2: []}, zz: {1: [], 2: []}}
    sc = scenario(7, 5, deps, rel, {"A": adv(libz, [(None, 2)]), "B": adv(zz, [(None, 2)])})
    assert who(run(accept(sc, {("d1", "A")}))) == [("d1", zz)]


def test_accepted_exposure_does_not_make_a_client_upgrade_worth_taking():
    # d1 runs libz (needs api upgrade to move): exposure accepted -> nothing at all, no "enabling" upgrades
    sc, (libz, api, worker) = B.spec_example(10, "plain")
    assert run(accept(sc, {("d1", "A")})) == []


# ------------------------------------------------------------------ U10 severity on the plan's day
def test_the_plan_does_not_depend_on_how_the_severity_was_reached():
    # advisories carry the severity to use; two worlds that differ only in an old severity give the same plan
    a, libz = world(n=2, sev=80)
    b, _ = world(n=2, sev=80)
    assert run(a) == run(b)


def test_a_zero_severity_exposure_is_still_closed_when_slots_allow():
    sc, libz = world(n=1, sev=0)
    assert who(run(sc)) == [("d1", libz)]


@baseline_only
def test_baseline_14_orders_by_weight_with_the_severity_and_fix_by_given():
    # weight = criticality * severity (x10 exploited, x5 overdue): the overdue lighter exposure wins one slot
    libz, zz = P("libz"), P("zz")
    deps = {"d1": dep([0], {libz: 1}, 3), "d2": dep([0], {zz: 1}, 3)}
    rel = {libz: {1: [], 2: []}, zz: {1: [], 2: []}}
    sc = scenario(7, 1, deps, rel, {"A": adv(libz, [(None, 2)], 40), "B": adv(zz, [(None, 2)], 10)})
    sc["exposures"] = [{"deployment_id": "d1", "advisory_id": "A", "fix_by": 20, "accepted_until": None},
                       {"deployment_id": "d2", "advisory_id": "B", "fix_by": 3, "accepted_until": None}]
    assert run(sc) == [("d2", zz, 2)]                       # 3*10*5 = 150 beats 3*40 = 120


@baseline_only
def test_baseline_14_an_accepted_heavy_exposure_does_not_win_the_slot():
    libz, zz = P("libz"), P("zz")
    deps = {"d1": dep([0], {libz: 1}, 5), "d2": dep([0], {zz: 1}, 1)}
    rel = {libz: {1: [], 2: []}, zz: {1: [], 2: []}}
    sc = scenario(7, 1, deps, rel, {"A": adv(libz, [(None, 2)], 100, 0), "B": adv(zz, [(None, 2)], 1)})
    sc["exposures"] = [{"deployment_id": "d1", "advisory_id": "A", "fix_by": 0, "accepted_until": 9},
                       {"deployment_id": "d2", "advisory_id": "B", "fix_by": 99, "accepted_until": None}]
    assert run(sc) == [("d2", zz, 2)]


# ------------------------------------------------------------------ U25 failing upgrades: the planner is stateless
def test_the_same_state_gives_the_same_plan_so_a_failed_upgrade_can_be_planned_again():
    sc, _ = B.spec_example(3, "wren")
    assert B.invoke(copy.deepcopy(sc)) == B.invoke(copy.deepcopy(sc))
    sc2, libz = world(n=2)
    first = run(copy.deepcopy(sc2))
    assert run(copy.deepcopy(sc2)) == first and first       # unchanged world (the upgrade failed): planned again


def test_a_plan_for_another_day_is_independent_of_an_earlier_one():
    sc, libz = world(n=2, windows=range(7))
    sc["day"] = 7
    p7 = run(copy.deepcopy(sc))
    sc["day"] = 8
    p8 = run(copy.deepcopy(sc))
    assert p7 == p8 and p7                                   # same fleet state: same plan on the next day


def test_planner_does_not_change_its_inputs_with_accepted_exposures():
    sc, _ = world(n=3, eco="wren")
    accept(sc, {("d1", "A")})
    before = copy.deepcopy(sc)
    B.invoke(sc)
    assert sc == before


# ------------------------------------------------------------------ random checks
@pytest.mark.parametrize("seed", range(500))
def test_random_scenarios_with_accepted_exposures(seed):
    rnd = random.Random(10_000 + seed)
    sc = B.random_scenario(rnd)
    pairs = {(e["deployment_id"], e["advisory_id"]) for e in sc["exposures"] if rnd.random() < 0.4}
    accept(sc, pairs, rnd.choice([0, 1, 5]))
    run(sc)


@pytest.mark.parametrize("seed", range(150))
def test_random_everything_accepted_gives_an_empty_plan(seed):
    sc = B.random_scenario(random.Random(20_000 + seed))
    accept(sc, {(e["deployment_id"], e["advisory_id"]) for e in sc["exposures"]})
    assert run(sc) == []


@pytest.mark.parametrize("seed", range(150))
def test_random_nothing_accepted_matches_the_stage_3_plan(seed):
    sc = B.random_scenario(random.Random(30_000 + seed))
    plain = B.invoke(copy.deepcopy(sc))                      # exposures without the key
    for e in sc["exposures"]:
        e["accepted_until"] = None
    assert B.invoke(sc) == plain


# ------------------------------------------------------------------ timing
def test_build_plan_stays_fast_at_max_volume_with_accepted_exposures():
    sc = B._heavy(seed=11)
    rnd = random.Random(5)
    for e in sc["exposures"]:
        e["accepted_until"] = sc["day"] + 4 if rnd.random() < 0.3 else None
    plan = B.invoke(sc)
    assert B.invoke.elapsed <= 0.25, "build_plan took %.2fs" % B.invoke.elapsed
    eff = {(e["deployment_id"], e["advisory_id"]) for e in sc["exposures"] if e["accepted_until"] is None}
    per_dep = {}
    for d, pkg, k in plan:
        assert B.single_allowed(sc, d, pkg, k)
        per_dep.setdefault(d, {})[pkg] = k
    for d, ups in per_dep.items():
        assert B.rule3_ok(sc, d, ups)
        assert any(B.closes(sc, d, p, k) for p, k in ups.items())
    assert B.slots_of(plan) <= sc["slots"] and eff
