"""Unit tests for app.planner.build_plan (W3, requirements R3, R4, R25-R27).

Plan invariants are checked by a brute-force checker (not by the exact section 14 order),
so a better policy still passes.  The tests marked ``baseline_14`` assert the section 14
starting policy exactly; they run only when EXPOSURE_PLANNER=baseline.

Data shapes (see ledger):
  vtuple      (major, minor, patch)
  deployments {id: {"criticality": int, "windows": [0..6], "packages": {pkg: vtuple}}}
  releases    {pkg: sorted list of vtuple}
  advisories  {id: {"package", "ranges": [(intro|None, fixed|None)], "severity",
                    "likelihood", "exploited_day": int|None}}
  exposures   [{"deployment_id", "advisory_id", "fix_by"}]   (open exposures)
"""
import copy
import os
import random

import pytest

from app.planner import build_plan


# ----------------------------------------------------------------- helpers
def in_range(v, rng):
    intro, fixed = rng
    return (intro is None or v >= intro) and (fixed is None or v < fixed)


def in_any(v, ranges):
    return any(in_range(v, r) for r in ranges)


def dep(windows, packages, criticality=1):
    return {"criticality": criticality, "windows": list(windows), "packages": dict(packages)}


def adv(package, ranges, severity=50, exploited_day=None, likelihood=0):
    return {"package": package, "ranges": list(ranges), "severity": severity,
            "likelihood": likelihood, "exploited_day": exploited_day}


def exp(d, a, fix_by=1000):
    return {"deployment_id": d, "advisory_id": a, "fix_by": fix_by}


def allowed_targets(day, deployments, releases, d, pkg):
    """Targets rule 3 allows for (d, pkg), ignoring the slot limit."""
    info = deployments[d]
    if day % 7 not in info["windows"] or pkg not in info["packages"]:
        return []
    run = info["packages"][pkg]
    return [v for v in releases.get(pkg, []) if tuple(v) > tuple(run)]


def closing_targets(day, deployments, releases, advisories, exposures, d, pkg):
    """Allowed targets for (d, pkg) that close at least one open exposure."""
    out = []
    for v in allowed_targets(day, deployments, releases, d, pkg):
        for e in exposures:
            a = advisories[e["advisory_id"]]
            if e["deployment_id"] == d and a["package"] == pkg and not in_any(tuple(v), a["ranges"]):
                out.append(v)
                break
    return out


def check_plan(day, slots, deployments, releases, advisories, exposures, plan):
    """Assert rules 3 and 4 and 'every upgrade closes an open exposure'."""
    assert isinstance(plan, list)
    assert len(plan) <= slots
    seen = set()
    for item in plan:
        d, pkg, v = item
        v = tuple(v)
        assert (d, pkg) not in seen, "more than one upgrade for (deployment, package)"
        seen.add((d, pkg))
        assert d in deployments
        assert day % 7 in deployments[d]["windows"], "deployment not in window"
        assert pkg in deployments[d]["packages"], "package not run by deployment"
        assert v in [tuple(x) for x in releases.get(pkg, [])], "target not released"
        assert v > tuple(deployments[d]["packages"][pkg]), "target not newer"
        assert any(
            e["deployment_id"] == d and advisories[e["advisory_id"]]["package"] == pkg
            and not in_any(v, advisories[e["advisory_id"]]["ranges"])
            for e in exposures
        ), "upgrade closes no open exposure"
    if len(plan) < slots:
        for d in deployments:
            for pkg in deployments[d]["packages"]:
                if (d, pkg) in seen:
                    continue
                assert not closing_targets(day, deployments, releases, advisories, exposures, d, pkg), (
                    f"plan has {len(plan)}<{slots} upgrades but {d}/{pkg} can still close an exposure")


def exposures_for(deployments, advisories, rnd=None, fix_by=1000):
    out = []
    for d in sorted(deployments):
        for a in sorted(advisories):
            ad = advisories[a]
            run = deployments[d]["packages"].get(ad["package"])
            if run is not None and in_any(tuple(run), ad["ranges"]):
                out.append(exp(d, a, rnd.randint(0, 400) if rnd else fix_by))
    return out


def run(day, slots, deployments, releases, advisories, exposures=None):
    if exposures is None:
        exposures = exposures_for(deployments, advisories)
    before = copy.deepcopy((deployments, releases, advisories, exposures))
    plan = build_plan(day, slots, deployments, releases, advisories, exposures)
    assert (deployments, releases, advisories, exposures) == before, "inputs were mutated"
    check_plan(day, slots, deployments, releases, advisories, exposures, plan)
    return [(d, p, tuple(v)) for d, p, v in plan]


# --------------------------------------------------------------- hand cases
V = lambda a, b, c: (a, b, c)  # noqa: E731


def test_slots_zero_gives_empty_plan():
    deps = {"d1": dep([0], {"p": V(1, 0, 0)})}
    assert run(0, 0, deps, {"p": [V(1, 0, 0), V(1, 2, 0)]}, {"A": adv("p", [(None, V(1, 2, 0))])}) == []


def test_no_exposures_gives_empty_plan():
    deps = {"d1": dep([0], {"p": V(1, 0, 0)})}
    assert run(0, 5, deps, {"p": [V(1, 0, 0), V(2, 0, 0)]}, {}, exposures=[]) == []


def test_no_deployments():
    assert run(3, 5, {}, {}, {}, exposures=[]) == []


def test_no_newer_release_gives_empty_plan():
    deps = {"d1": dep([0], {"p": V(1, 0, 0)})}
    assert run(0, 5, deps, {"p": [V(0, 9, 0), V(1, 0, 0)]}, {"A": adv("p", [(None, V(2, 0, 0))])}) == []


def test_newer_release_still_inside_range_is_not_an_upgrade():
    deps = {"d1": dep([0], {"p": V(1, 0, 0)})}
    assert run(0, 5, deps, {"p": [V(1, 0, 0), V(1, 5, 0)]}, {"A": adv("p", [(None, V(2, 0, 0))])}) == []


def test_skips_newer_release_inside_range_and_takes_one_that_closes():
    deps = {"d1": dep([0], {"p": V(1, 0, 0)})}
    rel = {"p": [V(1, 0, 0), V(1, 1, 0), V(2, 0, 0)]}
    assert run(0, 5, deps, rel, {"A": adv("p", [(None, V(2, 0, 0))])}) == [("d1", "p", V(2, 0, 0))]


def test_fixed_bound_is_exclusive():
    deps = {"d1": dep([0], {"p": V(1, 0, 0)})}
    rel = {"p": [V(1, 0, 0), V(1, 1, 9), V(1, 2, 0)]}
    assert run(0, 1, deps, rel, {"A": adv("p", [(None, V(1, 2, 0))])}) == [("d1", "p", V(1, 2, 0))]


def test_introduced_bound_is_inclusive():
    # 1.3.0 is inside the second range (introduced inclusive), so only 1.2.0 closes.
    deps = {"d1": dep([0], {"p": V(1, 0, 0)})}
    rel = {"p": [V(1, 0, 0), V(1, 2, 0), V(1, 3, 0)]}
    adv_ = {"A": adv("p", [(V(1, 0, 0), V(1, 2, 0)), (V(1, 3, 0), None)])}
    assert run(0, 3, deps, rel, adv_) == [("d1", "p", V(1, 2, 0))]


def test_unbounded_range_never_closes():
    deps = {"d1": dep([0], {"p": V(1, 0, 0)})}
    assert run(0, 3, deps, {"p": [V(1, 0, 0), V(9, 9, 9)]}, {"A": adv("p", [(None, None)])}) == []


def test_numeric_not_lexicographic_version_order():
    deps = {"d1": dep([0], {"p": V(1, 9, 0)})}
    rel = {"p": [V(1, 9, 0), V(1, 10, 0)]}
    assert run(0, 2, deps, rel, {"A": adv("p", [(None, V(1, 10, 0))])}) == [("d1", "p", V(1, 10, 0))]


@pytest.mark.parametrize("day,expected", [
    (0, True), (7, True), (14, True), (700, True), (1, False), (6, False), (8, False), (13, False), (699, False),
])
def test_window_is_day_mod_7(day, expected):
    deps = {"d1": dep([0], {"p": V(1, 0, 0)})}
    out = run(day, 2, deps, {"p": [V(1, 0, 0), V(2, 0, 0)]}, {"A": adv("p", [(None, V(2, 0, 0))])})
    assert bool(out) is expected


def test_window_multiple_values_and_day_six():
    deps = {"d1": dep([3, 6], {"p": V(1, 0, 0)})}
    rel, a = {"p": [V(1, 0, 0), V(2, 0, 0)]}, {"A": adv("p", [(None, V(2, 0, 0))])}
    assert run(6, 1, deps, rel, a) and run(10, 1, deps, rel, a) and run(13, 1, deps, rel, a)
    assert not run(4, 1, deps, rel, a) and not run(5, 1, deps, rel, a)


def test_only_window_deployments_chosen():
    deps = {"d1": dep([1], {"p": V(1, 0, 0)}), "d2": dep([2], {"p": V(1, 0, 0)})}
    rel, a = {"p": [V(1, 0, 0), V(2, 0, 0)]}, {"A": adv("p", [(None, V(2, 0, 0))])}
    assert run(9, 5, deps, rel, a) == [("d2", "p", V(2, 0, 0))]


def test_at_most_one_upgrade_per_deployment_and_package():
    deps = {"d1": dep([0], {"p": V(1, 0, 0)})}
    rel = {"p": [V(1, 0, 0), V(1, 5, 0), V(2, 0, 0)]}
    a = {"A": adv("p", [(None, V(1, 5, 0))]), "B": adv("p", [(None, V(2, 0, 0))]), "C": adv("p", [(None, V(1, 1, 0))])}
    out = run(0, 10, deps, rel, a)
    assert len(out) == 1 and out[0][:2] == ("d1", "p")


def test_one_upgrade_per_package_but_several_packages_fill_slots():
    deps = {"d1": dep([0], {"p": V(1, 0, 0), "q": V(1, 0, 0)})}
    rel = {"p": [V(1, 0, 0), V(2, 0, 0)], "q": [V(1, 0, 0), V(2, 0, 0)]}
    a = {"A": adv("p", [(None, V(2, 0, 0))]), "B": adv("q", [(None, V(2, 0, 0))])}
    assert sorted(run(0, 2, deps, rel, a)) == [("d1", "p", V(2, 0, 0)), ("d1", "q", V(2, 0, 0))]


def test_slot_limit_respected_and_filled():
    deps = {f"d{i}": dep([0], {"p": V(1, 0, 0)}) for i in range(5)}
    rel, a = {"p": [V(1, 0, 0), V(2, 0, 0)]}, {"A": adv("p", [(None, V(2, 0, 0))])}
    assert len(run(0, 3, deps, rel, a)) == 3
    assert len(run(0, 5, deps, rel, a)) == 5
    assert len(run(0, 1000, deps, rel, a)) == 5


def test_upgrade_with_no_exposure_on_that_package_is_not_made():
    # d1 has an exposure on q only; p has newer releases but nothing exposed on p.
    deps = {"d1": dep([0], {"p": V(1, 0, 0), "q": V(1, 0, 0)})}
    rel = {"p": [V(1, 0, 0), V(2, 0, 0)], "q": [V(1, 0, 0), V(2, 0, 0)]}
    a = {"A": adv("q", [(None, V(2, 0, 0))])}
    assert run(0, 5, deps, rel, a) == [("d1", "q", V(2, 0, 0))]


def test_exposure_for_other_deployment_does_not_justify_upgrade():
    deps = {"d1": dep([0], {"p": V(1, 0, 0)}), "d2": dep([0], {"p": V(3, 0, 0)})}
    rel = {"p": [V(1, 0, 0), V(2, 0, 0), V(3, 0, 0), V(4, 0, 0)]}
    a = {"A": adv("p", [(None, V(2, 0, 0))])}
    assert run(0, 5, deps, rel, a) == [("d1", "p", V(2, 0, 0))] or \
        run(0, 5, deps, rel, a) == [("d1", "p", V(3, 0, 0))] or \
        run(0, 5, deps, rel, a) == [("d1", "p", V(4, 0, 0))]


def test_plan_items_are_triples_with_tuple_versions():
    deps = {"d1": dep([0], {"p": V(1, 0, 0)})}
    out = build_plan(0, 1, deps, {"p": [V(1, 0, 0), V(2, 0, 0)]},
                     {"A": adv("p", [(None, V(2, 0, 0))])}, [exp("d1", "A")])
    assert len(out) == 1 and len(out[0]) == 3 and tuple(out[0][2]) == V(2, 0, 0)


def test_upgrade_target_may_be_newer_than_one_that_also_closes():
    # whichever closing release is chosen, it must be released, newer, and outside the range
    deps = {"d1": dep([0], {"p": V(1, 0, 0)})}
    rel = {"p": [V(1, 0, 0), V(2, 0, 0), V(3, 0, 0)]}
    out = run(0, 1, deps, rel, {"A": adv("p", [(None, V(2, 0, 0))])})
    assert out[0][2] in (V(2, 0, 0), V(3, 0, 0))


# ------------------------------------------------------------ random checker
def random_scenario(rnd):
    pkgs = [f"p{i}" for i in range(rnd.randint(1, 4))]
    releases = {}
    for p in pkgs:
        vs = {(rnd.randint(0, 2), rnd.randint(0, 3), rnd.randint(0, 2)) for _ in range(rnd.randint(1, 8))}
        releases[p] = sorted(vs)
    deployments = {}
    for i in range(rnd.randint(0, 8)):
        run_pkgs = {p: rnd.choice(releases[p]) for p in pkgs if rnd.random() < 0.7}
        deployments[f"d{i}"] = dep(rnd.sample(range(7), rnd.randint(1, 7)), run_pkgs, rnd.randint(1, 5))
    advisories = {}
    for i in range(rnd.randint(0, 8)):
        ranges = []
        for _ in range(rnd.randint(1, 3)):
            lo = rnd.choice([None, (rnd.randint(0, 2), rnd.randint(0, 3), rnd.randint(0, 2))])
            hi = rnd.choice([None, (rnd.randint(0, 2), rnd.randint(0, 3), rnd.randint(0, 2))])
            if lo is not None and hi is not None and not lo < hi:
                lo, hi = (hi, lo) if hi < lo else (lo, None)
            ranges.append((lo, hi))
        advisories[f"A{i}"] = adv(rnd.choice(pkgs), ranges, rnd.randint(0, 100),
                                  rnd.choice([None, rnd.randint(0, 30)]), rnd.randint(0, 1000))
    return deployments, releases, advisories


@pytest.mark.parametrize("seed", range(400))
def test_random_scenarios_satisfy_rules_3_and_4(seed):
    rnd = random.Random(seed)
    deployments, releases, advisories = random_scenario(rnd)
    exposures = exposures_for(deployments, advisories, rnd)
    day = rnd.randint(0, 60)
    slots = rnd.choice([0, 1, 2, 3, 5, 10, 1000])
    run(day, slots, deployments, releases, advisories, exposures)


def test_random_large_fleet_within_limits():
    import time
    rnd = random.Random(12345)
    pkgs = [f"p{i}" for i in range(100)]
    releases = {p: [(1, m, 0) for m in range(30)] for p in pkgs}
    deployments = {f"d{i:03d}": dep(range(7), {p: (1, rnd.randint(0, 20), 0) for p in rnd.sample(pkgs, 30)}, rnd.randint(1, 5))
                   for i in range(300)}
    advisories = {f"A{i:03d}": adv(rnd.choice(pkgs), [(None, (1, rnd.randint(5, 29), 0))], rnd.randint(0, 100))
                  for i in range(600)}
    exposures = exposures_for(deployments, advisories, rnd)
    t = time.time()
    plan = build_plan(5, 1000, deployments, releases, advisories, exposures)
    assert time.time() - t < 0.8
    check_plan(5, 1000, deployments, releases, advisories, exposures, plan)


# ------------------------------------------------- section 14 (toggleable)
# Run only with EXPOSURE_PLANNER=baseline (the default planner may improve on the section 14 order).
baseline_only = pytest.mark.skipif(os.environ.get("EXPOSURE_PLANNER") != "baseline",
                                   reason="section 14 order only asserted with EXPOSURE_PLANNER=baseline")


@baseline_only
def test_baseline_14_higher_weight_first_with_one_slot():
    deps = {"d1": dep([0], {"p": V(1, 0, 0)}, criticality=1), "d2": dep([0], {"p": V(1, 0, 0)}, criticality=3)}
    rel = {"p": [V(1, 0, 0), V(1, 1, 0), V(1, 2, 0), V(1, 3, 0)]}
    a = {"A": adv("p", [(V(1, 0, 0), V(1, 2, 0))], severity=50)}
    assert run(0, 1, deps, rel, a) == [("d2", "p", V(1, 2, 0))]


@baseline_only
def test_baseline_14_target_is_oldest_release_outside_every_range():
    deps = {"d1": dep([0], {"p": V(1, 0, 0)})}
    rel = {"p": [V(1, 0, 0), V(1, 1, 0), V(1, 2, 0), V(1, 3, 0)]}
    a = {"A": adv("p", [(V(1, 0, 0), V(1, 1, 0)), (V(1, 2, 0), V(1, 3, 0))])}
    assert run(0, 5, deps, rel, a) == [("d1", "p", V(1, 1, 0))]


@baseline_only
def test_baseline_14_exploited_outranks_and_ties_break_by_ids():
    rel = {"p": [V(1, 0, 0), V(2, 0, 0)]}
    deps = {"d1": dep([0], {"p": V(1, 0, 0)}, 1), "d2": dep([0], {"p": V(1, 0, 0)}, 1)}
    a = {"A": adv("p", [(None, V(2, 0, 0))], severity=10, exploited_day=0)}
    # equal weight -> lower deployment_id first
    assert run(0, 1, deps, rel, a) == [("d1", "p", V(2, 0, 0))]
    # exploited (x10) beats an unexploited exposure of weight 5x higher criticality*severity
    deps2 = {"d1": dep([0], {"p": V(1, 0, 0), "q": V(1, 0, 0)}, 5)}
    rel2 = {"p": [V(1, 0, 0), V(2, 0, 0)], "q": [V(1, 0, 0), V(2, 0, 0)]}
    a2 = {"A": adv("p", [(None, V(2, 0, 0))], severity=20, exploited_day=0),  # 5*20*10=1000
          "B": adv("q", [(None, V(2, 0, 0))], severity=100)}                  # 5*100=500
    assert run(0, 1, deps2, rel2, a2) == [("d1", "p", V(2, 0, 0))]


@baseline_only
def test_baseline_14_overdue_multiplies_by_five_and_advisory_id_tiebreak():
    deps = {"d1": dep([0], {"p": V(1, 0, 0), "q": V(1, 0, 0)}, 1)}
    rel = {"p": [V(1, 0, 0), V(2, 0, 0)], "q": [V(1, 0, 0), V(2, 0, 0)]}
    a = {"A": adv("p", [(None, V(2, 0, 0))], severity=10), "B": adv("q", [(None, V(2, 0, 0))], severity=10)}
    # B is overdue on day 0? fix_by < day only if day>fix_by; use day 7 with fix_by 3 for B.
    ex = [exp("d1", "A", 100), exp("d1", "B", 3)]
    assert run(7, 1, deps, rel, a, ex) == [("d1", "q", V(2, 0, 0))]
    ex_tie = [exp("d1", "A", 100), exp("d1", "B", 100)]
    assert run(7, 1, deps, rel, a, ex_tie) == [("d1", "p", V(2, 0, 0))]


# ------------------------------------------- response-time at section 2 volume
def _heavy_scenario(shared_packages, seed):
    """300 deployments x 30 packages, 600 advisories, 100 releases per package, nearly everything exposed.

    shared_packages=True: all deployments run the same 30 packages and every advisory is on one of them
    (180k open exposures); False: 100 packages spread over deployments (~45k open exposures).
    """
    rnd = random.Random(seed)
    n_pkg = 30 if shared_packages else 100
    pkgs = ["p%03d" % i for i in range(n_pkg)]
    releases = {p: [(1, m, 0) for m in range(100)] for p in pkgs}
    deployments = {}
    for i in range(300):
        chosen = pkgs if shared_packages else rnd.sample(pkgs, 30)
        deployments["d%03d" % i] = dep(range(7), {p: (1, rnd.randint(0, 40), 0) for p in chosen},
                                       rnd.randint(1, 5))
    advisories = {}
    for a in range(600):
        ranges = [(None, (1, rnd.randint(50, 99), 0))]
        if rnd.random() < 0.5:
            ranges.append(((1, rnd.randint(0, 20), 0), (1, rnd.randint(21, 45), 0)))
        advisories["A%03d" % a] = adv(rnd.choice(pkgs), ranges, rnd.randint(0, 100),
                                      rnd.choice([None, 0]), rnd.randint(0, 1000))
    return deployments, releases, advisories, exposures_for(deployments, advisories, rnd)


@pytest.mark.parametrize("shared_packages", [False, True])
def test_build_plan_fast_at_max_volume(shared_packages):
    import time
    deployments, releases, advisories, exps = _heavy_scenario(shared_packages, 99)
    assert len(exps) > 30000
    t = time.perf_counter()
    plan = build_plan(5, 1000, deployments, releases, advisories, exps)
    elapsed = time.perf_counter() - t
    assert elapsed <= 0.25, "build_plan took %.2fs for %d open exposures" % (elapsed, len(exps))
    check_plan(5, 1000, deployments, releases, advisories, exps, plan)
