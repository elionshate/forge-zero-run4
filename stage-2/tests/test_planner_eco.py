"""Unit tests for the stage-2 planner (X3; S12, S18): ecosystems, shared slots, yanks, freezes.

The checker works on an abstract scenario and is independent of the planner's policy:
  package    = (ecosystem, name)
  version    = integer rank k (its sort key); each release also has a text (e.g. "2.0" / "2.0.0")
  scenario   = day, slots, deployments, releases, advisories, exposures, yanked, frozen

Only ``invoke`` knows the planner's real call shape (see notes/stage-2/interfaces.md); adapt it there.

Invariants asserted (not the exact section 14 order, which a better policy may beat):
  only window-day deployments that are not frozen on the plan day; only packages the deployment runs;
  targets are released, newer in the package's own order, and not yanked; at most one upgrade per
  (deployment, ecosystem, package); slots used <= slots (wren/heron/crane: one slot per package+version
  however many deployments, plain: one slot each); every upgrade closes an open exposure;
  rule 4: fewer slots used than `slots` only when no further allowed upgrade closes an open exposure.
Tests marked baseline_14 assert the generalised section 14 policy and run only with EXPOSURE_PLANNER=baseline.
"""
import copy
import os
import random
import time

import pytest

from app.planner import build_plan

ECOS = ("plain", "wren", "heron", "crane")
SHARED = ("wren", "heron", "crane")

baseline_only = pytest.mark.skipif(os.environ.get("EXPOSURE_PLANNER") != "baseline",
                                   reason="section 14 order only asserted with EXPOSURE_PLANNER=baseline")


# ----------------------------------------------------------------- scenario model
def in_any(k, ranges):
    return any((lo is None or k >= lo) and (hi is None or k < hi) for lo, hi in ranges)


def scenario(day, slots, deployments, releases, advisories, exposures=None, yanked=(), frozen=()):
    """deployments {id: {criticality, windows, packages{pkg: rank}}}; releases {pkg: {rank: text}};
    advisories {id: {package, ranges[(lo|None, hi|None)], severity, exploited_day|None}};
    yanked {(pkg, rank)}; frozen {deployment ids frozen on `day`}."""
    sc = dict(day=day, slots=slots, deployments=deployments, releases=releases, advisories=advisories,
              yanked=set(yanked), frozen=set(frozen))
    sc["exposures"] = exposures if exposures is not None else holding_exposures(sc)
    return sc


def holding_exposures(sc, rnd=None):
    out = []
    for d in sorted(sc["deployments"]):
        for a in sorted(sc["advisories"]):
            ad = sc["advisories"][a]
            k = sc["deployments"][d]["packages"].get(ad["package"])
            if k is not None and in_any(k, ad["ranges"]):
                out.append({"deployment_id": d, "advisory_id": a, "fix_by": rnd.randint(0, 400) if rnd else 1000})
    return out


def invoke(sc):
    """Call app.planner.build_plan with the shapes of notes/stage-2/interfaces.md; return
    [(deployment_id, package, rank)].  Deployments/advisories are passed as attribute objects (State-like)."""
    from types import SimpleNamespace as NS
    deployments = {d: NS(criticality=v["criticality"], windows=list(v["windows"]),
                         packages={p: (k, "%d.0" % k) for p, k in v["packages"].items()})
                   for d, v in sc["deployments"].items()}
    releases = {p: sorted(k for k in r if (p, k) not in sc["yanked"]) for p, r in sc["releases"].items()}
    advisories = {a: NS(ecosystem=v["package"][0], package=v["package"][1], severity=v["severity"],
                        likelihood=v["likelihood"], exploited_day=v["exploited_day"],
                        ranges=[(lo, hi, None if lo is None else "%d.0" % lo, None if hi is None else "%d.0" % hi)
                                for lo, hi in v["ranges"]])
                  for a, v in sc["advisories"].items()}
    exposures, frozen = [dict(e) for e in sc["exposures"]], set(sc["frozen"])
    t = time.perf_counter()
    plan = build_plan(sc["day"], sc["slots"], deployments, releases, advisories, exposures, frozen)
    invoke.elapsed = time.perf_counter() - t      # build_plan only, not the adapter
    return [(d, tuple(p), k) for d, p, k in plan]


# ----------------------------------------------------------------------- checker
def allowed_targets(sc, d, pkg):
    info = sc["deployments"][d]
    if sc["day"] % 7 not in info["windows"] or d in sc["frozen"] or pkg not in info["packages"]:
        return []
    run = info["packages"][pkg]
    return [k for k in sorted(sc["releases"].get(pkg, {})) if k > run and (pkg, k) not in sc["yanked"]]


def closes(sc, d, pkg, k):
    return any(e["deployment_id"] == d and sc["advisories"][e["advisory_id"]]["package"] == pkg
               and not in_any(k, sc["advisories"][e["advisory_id"]]["ranges"]) for e in sc["exposures"])


def slots_used(plan):
    used = set()
    for i, (d, pkg, k) in enumerate(plan):
        used.add((pkg, k) if pkg[0] in SHARED else ("own", i))
    return len(used)


def check(sc, plan):
    seen = set()
    for d, pkg, k in plan:
        assert (d, pkg) not in seen, "two upgrades for one (deployment, ecosystem, package)"
        seen.add((d, pkg))
        assert d in sc["deployments"] and d not in sc["frozen"], "frozen or unknown deployment"
        assert sc["day"] % 7 in sc["deployments"][d]["windows"], "deployment not in window"
        assert pkg in sc["deployments"][d]["packages"], "package not run"
        assert k in sc["releases"].get(pkg, {}), "target not released"
        assert k > sc["deployments"][d]["packages"][pkg], "target not newer"
        assert (pkg, k) not in sc["yanked"], "target yanked"
        assert closes(sc, d, pkg, k), "upgrade closes no open exposure"
    used = slots_used(plan)
    assert used <= sc["slots"], "plan uses %d slots of %d" % (used, sc["slots"])
    # S21: a non-plain (package, version) that holds a slot takes every other upgrade to it that closes an exposure
    for (pkg, k) in {(p, k) for _, p, k in plan if p[0] in SHARED}:
        for d in sc["deployments"]:
            if (d, pkg) not in seen and k in allowed_targets(sc, d, pkg) and closes(sc, d, pkg, k):
                raise AssertionError("%s/%s -> %s closes an exposure on an already-paid slot but is left out" % (d, pkg, k))
    if used < sc["slots"]:
        for d in sc["deployments"]:
            for pkg in sc["deployments"][d]["packages"]:
                if (d, pkg) in seen:
                    continue
                assert not any(closes(sc, d, pkg, k) for k in allowed_targets(sc, d, pkg)), (
                    "%d<%d slots used but %s/%s can still close an exposure" % (used, sc["slots"], d, pkg))


def run(sc):
    before = copy.deepcopy(sc)
    plan = invoke(sc)
    assert sc == before, "inputs mutated"
    check(sc, plan)
    return plan


def dep(windows, packages, crit=1):
    return {"criticality": crit, "windows": list(windows), "packages": dict(packages)}


def adv(pkg, ranges, severity=50, exploited_day=None):
    return {"package": pkg, "ranges": list(ranges), "severity": severity, "likelihood": 0,
            "exploited_day": exploited_day}


def rel(*ranks):
    return {r: "%d.0" % r for r in ranks}


H, W, C, P = ("heron", "libz"), ("wren", "libz"), ("crane", "libz"), ("plain", "libz")


# --------------------------------------------------------------------- hand cases
def test_slot_sharing_one_package_one_version_many_deployments():
    deps = {i: dep([0], {H: 1}) for i in ("d1", "d2", "d3", "d4")}
    sc = scenario(7, 1, deps, {H: rel(1, 2)}, {"A": adv(H, [(None, 2)])})
    plan = run(sc)
    assert sorted(d for d, _, _ in plan) == ["d1", "d2", "d3", "d4"] and slots_used(plan) == 1


def test_shared_slot_upgrades_are_free_even_when_all_slots_are_used():
    # slots=1: the whole heron group takes the one slot; the plain deployment cannot fit
    deps = {"d1": dep([0], {H: 1}, 5), "d2": dep([0], {H: 1}), "d3": dep([0], {H: 1}), "d4": dep([0], {P: 1})}
    adv_ = {"A": adv(H, [(None, 2)]), "B": adv(P, [(None, 2)])}
    plan = run(scenario(7, 1, deps, {H: rel(1, 2), P: rel(1, 2)}, adv_))
    assert sorted(d for d, _, _ in plan) == ["d1", "d2", "d3"]


def test_same_version_as_running_is_not_an_upgrade():
    deps = {"d1": dep([0], {H: 2}), "d2": dep([0], {H: 1})}
    sc = scenario(7, 3, deps, {H: rel(1, 2)}, {"A": adv(H, [(None, 2)])})
    assert run(sc) == [("d2", H, 2)]


def test_plain_upgrades_each_take_a_slot():
    deps = {i: dep([0], {P: 1}) for i in ("d1", "d2", "d3", "d4")}
    sc = scenario(7, 3, deps, {P: rel(1, 2)}, {"A": adv(P, [(None, 2)])})
    assert len(run(sc)) == 3


def test_two_versions_two_slots_and_other_ecosystem_is_another_package():
    deps = {"d1": dep([0], {H: 1}), "d2": dep([0], {H: 1}), "d3": dep([0], {C: 1})}
    adv_ = {"A": adv(H, [(None, 2)]), "B": adv(C, [(None, 2)])}
    sc = scenario(7, 2, deps, {H: rel(1, 2, 3), C: rel(1, 2)}, adv_)
    plan = run(sc)
    assert slots_used(plan) == 2 and {pkg for _, pkg, _ in plan} <= {H, C}
    sc = scenario(7, 1, deps, {H: rel(1, 2, 3), C: rel(1, 2)}, adv_)
    assert slots_used(run(sc)) == 1


def test_same_name_in_two_ecosystems_are_independent_packages():
    deps = {"d1": dep([0], {W: 1, C: 1})}
    sc = scenario(7, 5, deps, {W: rel(1, 2), C: rel(1)}, {"A": adv(W, [(None, 2)]), "B": adv(C, [(None, None)])})
    assert run(sc) == [("d1", W, 2)]


def test_frozen_deployment_excluded_and_others_fill_slots():
    deps = {"d1": dep([0], {P: 1}), "d2": dep([0], {P: 1})}
    sc = scenario(7, 5, deps, {P: rel(1, 2)}, {"A": adv(P, [(None, 2)])}, frozen={"d1"})
    assert run(sc) == [("d2", P, 2)]
    sc = scenario(7, 5, deps, {P: rel(1, 2)}, {"A": adv(P, [(None, 2)])}, frozen={"d1", "d2"})
    assert run(sc) == []


def test_yanked_release_not_a_target_and_next_closing_version_taken():
    deps = {"d1": dep([0], {H: 1})}
    sc = scenario(7, 1, deps, {H: rel(1, 2, 3)}, {"A": adv(H, [(None, 2)])}, yanked={(H, 2)})
    assert run(sc) == [("d1", H, 3)]
    sc = scenario(7, 1, deps, {H: rel(1, 2, 3)}, {"A": adv(H, [(None, 2)])}, yanked={(H, 2), (H, 3)})
    assert run(sc) == []


def test_yank_only_in_its_own_ecosystem():
    deps = {"d1": dep([0], {W: 1})}
    sc = scenario(7, 1, deps, {W: rel(1, 2), H: rel(1, 2)}, {"A": adv(W, [(None, 2)])}, yanked={(H, 2)})
    assert run(sc) == [("d1", W, 2)]


def test_window_day_mod_7():
    deps = {"d1": dep([3], {P: 1})}
    for day, expect in ((3, 1), (10, 1), (703, 1), (4, 0), (9, 0)):
        sc = scenario(day, 2, deps, {P: rel(1, 2)}, {"A": adv(P, [(None, 2)])})
        assert len(run(sc)) == expect


def test_slots_zero_no_exposure_no_newer_release():
    deps = {"d1": dep([0], {H: 1})}
    assert run(scenario(7, 0, deps, {H: rel(1, 2)}, {"A": adv(H, [(None, 2)])})) == []
    assert run(scenario(7, 5, deps, {H: rel(1, 2)}, {})) == []
    assert run(scenario(7, 5, deps, {H: rel(1)}, {"A": adv(H, [(None, 2)])})) == []


def test_rule_4_shared_slot_leaves_room_for_second_package():
    # one slot covers all of H's upgrades; the second slot must go to another package/version
    deps = {"d1": dep([0], {H: 1, C: 1}), "d2": dep([0], {H: 1})}
    adv_ = {"A": adv(H, [(None, 2)]), "B": adv(C, [(None, 2)])}
    plan = run(scenario(7, 2, deps, {H: rel(1, 2), C: rel(1, 2)}, adv_))
    assert len(plan) == 3 and slots_used(plan) == 2


def test_different_versions_of_one_package_split_slots_when_needed():
    # d1 can only be closed by 3 (A covers <3), d2 by 2: two versions, two slots
    deps = {"d1": dep([0], {H: 1}), "d2": dep([0], {H: 1})}
    adv_ = {"A": adv(H, [(None, 3)])}
    plan = run(scenario(7, 1, deps, {H: rel(1, 2, 3)}, adv_))
    assert slots_used(plan) == 1 and {k for _, _, k in plan} == {3}


# ------------------------------------------------------------------ random checker
def random_scenario(rnd):
    pkgs = [(rnd.choice(ECOS), "p%d" % i) for i in range(rnd.randint(1, 4))]
    pkgs = list(dict.fromkeys(pkgs))
    releases = {p: rel(*sorted(rnd.sample(range(0, 8), rnd.randint(1, 6)))) for p in pkgs}
    deployments = {}
    for i in range(rnd.randint(0, 9)):
        run_ = {p: rnd.choice(sorted(releases[p])) for p in pkgs if rnd.random() < 0.7}
        deployments["d%d" % i] = dep(rnd.sample(range(7), rnd.randint(1, 7)), run_, rnd.randint(1, 5))
    advisories = {}
    for i in range(rnd.randint(0, 9)):
        ranges = []
        for _ in range(rnd.randint(1, 3)):
            lo = rnd.choice([None, rnd.randint(0, 7)])
            hi = rnd.choice([None, rnd.randint(0, 8)])
            if lo is not None and hi is not None and not lo < hi:
                lo, hi = (hi, lo) if hi < lo else (lo, None)
            ranges.append((lo, hi))
        advisories["A%d" % i] = adv(rnd.choice(pkgs), ranges, rnd.randint(0, 100), rnd.choice([None, rnd.randint(0, 30)]))
    sc = scenario(rnd.randint(0, 60), rnd.choice([0, 1, 2, 3, 4, 6, 10, 1000]), deployments, releases, advisories)
    sc["exposures"] = holding_exposures(sc, rnd)
    sc["yanked"] = {(p, k) for p in pkgs for k in releases[p] if rnd.random() < 0.25}
    sc["frozen"] = {d for d in deployments if rnd.random() < 0.25}
    return sc


@pytest.mark.parametrize("seed", range(500))
def test_random_scenarios_satisfy_slot_rules(seed):
    run(random_scenario(random.Random(seed)))


# -------------------------------------------------------------- response time
def _heavy(shared_packages, seed=99):
    rnd = random.Random(seed)
    n_pkg = 30 if shared_packages else 100
    pkgs = [(ECOS[i % 4], "p%03d" % i) for i in range(n_pkg)]
    releases = {p: {m: "1.%d.0" % m for m in range(100)} for p in pkgs}
    deployments = {}
    for i in range(300):
        chosen = pkgs if shared_packages else rnd.sample(pkgs, 30)
        deployments["d%03d" % i] = dep(range(7), {p: rnd.randint(0, 40) for p in chosen}, rnd.randint(1, 5))
    advisories = {}
    for a in range(600):
        ranges = [(None, rnd.randint(50, 99))]
        if rnd.random() < 0.5:
            ranges.append((rnd.randint(0, 20), rnd.randint(21, 45)))
        advisories["A%03d" % a] = adv(rnd.choice(pkgs), ranges, rnd.randint(0, 100), rnd.choice([None, 0]))
    sc = scenario(5, 1000, deployments, releases, advisories)
    sc["exposures"] = holding_exposures(sc, rnd)
    sc["yanked"] = {(p, k) for p in pkgs[:10] for k in range(0, 100, 7)}
    sc["frozen"] = {"d%03d" % i for i in range(0, 300, 10)}
    return sc


@pytest.mark.parametrize("shared_packages", [False, True])
def test_build_plan_fast_at_max_volume(shared_packages):
    sc = _heavy(shared_packages)
    assert len(sc["exposures"]) > 30000
    plan = invoke(sc)
    elapsed = invoke.elapsed
    assert elapsed <= 0.25, "build_plan took %.2fs for %d open exposures" % (elapsed, len(sc["exposures"]))
    check(sc, plan)


# ------------------------------------------- generalised section 14 (toggleable)
@baseline_only
def test_baseline_14_heavier_first_oldest_closing_version_with_slot_limit():
    deps = {"d1": dep([0], {H: 1}, 1), "d2": dep([0], {H: 1}, 3)}
    sc = scenario(7, 1, deps, {H: rel(1, 2, 3, 4)}, {"A": adv(H, [(1, 3)])})   # 2 and 3? 2 in range, 3 closes
    assert run(sc) == [("d2", H, 3), ("d1", H, 3)]  # same package+version: shared slot, heavier first


@baseline_only
def test_baseline_14_passes_over_exposure_when_no_version_fits_slots():
    # slots=1: d1/H (heavier) takes slot with version 2; d2/C needs another slot -> passed over
    deps = {"d1": dep([0], {H: 1}, 5), "d2": dep([0], {C: 1}, 1)}
    adv_ = {"A": adv(H, [(None, 2)]), "B": adv(C, [(None, 2)])}
    sc = scenario(7, 1, deps, {H: rel(1, 2), C: rel(1, 2)}, adv_)
    assert run(sc) == [("d1", H, 2)]


@baseline_only
def test_baseline_14_skips_yanked_and_frozen():
    deps = {"d1": dep([0], {P: 1}, 5), "d2": dep([0], {P: 1}, 1)}
    sc = scenario(7, 5, deps, {P: rel(1, 2, 3)}, {"A": adv(P, [(None, 2)])}, yanked={(P, 2)}, frozen={"d1"})
    assert run(sc) == [("d2", P, 3)]
