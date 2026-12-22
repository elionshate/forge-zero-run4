"""Unit tests for the stage-3 planner (Y2; T6-T8, T14): requirements between packages, sets, slots.

The checker works on an abstract scenario and is independent of the planner's policy:
  package   = (ecosystem, name);  version = integer rank (its sort key)
  releases  {pkg: {rank: [(required_pkg, (lo|None, hi|None)), ...]}}   (requirements of that release; same ecosystem)
  deployments {id: {criticality, windows, packages {pkg: rank}}}
  advisories {id: {package, ranges [(lo|None, hi|None)], severity, likelihood, exploited_day|None}}
  yanked {(pkg, rank)};  frozen {deployment ids frozen on `day`}

Only ``invoke`` knows the planner's real call shape (notes/stage-3/interfaces.md); adapt it there.

Invariants asserted (not the exact section 14 order, which a better policy may beat):
  stage-2 rules (window days, not frozen, run packages, released newer non-yanked targets, <=1 upgrade per
  (deployment, package), slots used <= slots with wren/heron/crane sharing one slot per package+version);
  rule 3 (stage 3): once a deployment's upgrades are carried out together, every requirement of an upgraded
  package holds and every requirement ON an upgraded package holds;
  a deployment with upgrades has at least one upgrade that closes an open exposure (clients that only enable
  a library upgrade are fine, noise is not);
  rule 4 with SETS: the plan takes fewer than `slots` slots only when no set of upgrades of one deployment,
  which rule 3 allows to be added to the plan together (within the slots), would close an open exposure;
  (S21) a set that costs no further slot is always added.
Tests marked baseline_14 assert the stage-3 starting policy and run only with EXPOSURE_PLANNER=baseline.
"""
import collections
import copy
import itertools
import os
import random
import time

import pytest

from app.planner import build_plan

# same fields as requires.Requirement (notes/stage-3/interfaces.md); duck-typed so the tests do not import requires.py
Requirement = collections.namedtuple("Requirement", "pkg lo hi lo_text hi_text")

SHARED = ("wren", "heron", "crane")
ECOS = ("plain",) + SHARED

baseline_only = pytest.mark.skipif(os.environ.get("EXPOSURE_PLANNER") != "baseline",
                                   reason="section 14 order only asserted with EXPOSURE_PLANNER=baseline")


# ----------------------------------------------------------------- scenario model
def in_range(k, rg):
    lo, hi = rg
    return (lo is None or k >= lo) and (hi is None or k < hi)


def in_any(k, ranges):
    return any(in_range(k, r) for r in ranges)


def scenario(day, slots, deployments, releases, advisories, exposures=None, yanked=(), frozen=()):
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
    """Return the plan as [(deployment_id, package, rank)].  ADAPT HERE to the real build_plan shape."""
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
    requires = {(p, k): tuple(Requirement(rp, rg[0], rg[1], None, None) for rp, rg in reqs)
                for p, r in sc["releases"].items() for k, reqs in r.items() if reqs}
    exposures, frozen = [dict(e) for e in sc["exposures"]], set(sc["frozen"])
    t = time.perf_counter()
    plan = build_plan(sc["day"], sc["slots"], deployments, releases, advisories, exposures, frozen, requires)
    invoke.elapsed = time.perf_counter() - t      # build_plan only, not the adapter
    return [(d, tuple(p), k) for d, p, k in plan]


# ------------------------------------------------------------- rule helpers
def requirements(sc, pkg, rank):
    return sc["releases"].get(pkg, {}).get(rank, [])


def rule3_ok(sc, d, ups):
    """Post-plan state of deployment d with the upgrades `ups` {pkg: rank} carried out together."""
    post = dict(sc["deployments"][d]["packages"])
    post.update(ups)

    def holds(rp, rg):
        return rp in post and in_range(post[rp], rg)
    for p in ups:                                              # requirements of an upgraded package
        for rp, rg in requirements(sc, p, post[p]):
            if not holds(rp, rg):
                return False
    for q in post:                                             # requirements ON an upgraded package
        for rp, rg in requirements(sc, q, post[q]):
            if rp in ups and not holds(rp, rg):
                return False
    return True


def single_allowed(sc, d, pkg, k):
    info = sc["deployments"][d]
    return (sc["day"] % 7 in info["windows"] and d not in sc["frozen"] and pkg in info["packages"]
            and k in sc["releases"].get(pkg, {}) and k > info["packages"][pkg] and (pkg, k) not in sc["yanked"])


def closes(sc, d, pkg, k):
    return any(e["deployment_id"] == d and sc["advisories"][e["advisory_id"]]["package"] == pkg
               and not in_any(k, sc["advisories"][e["advisory_id"]]["ranges"]) for e in sc["exposures"])


def slots_of(items):
    """items: iterable of (d, pkg, rank) -> slots used."""
    used = set()
    for i, (d, pkg, k) in enumerate(items):
        used.add((pkg, k) if pkg[0] in SHARED else ("own", i))
    return len(used)


def addable_sets(sc, plan, d):
    """All non-empty sets {pkg: rank} for deployment d that rule 3 allows to be added to the plan together
    (with d's upgrades already in the plan) and that contain an upgrade closing an open exposure."""
    already = {p: k for dd, p, k in plan if dd == d}
    info = sc["deployments"][d]
    if sc["day"] % 7 not in info["windows"] or d in sc["frozen"]:
        return
    cands = []
    for pkg in sorted(info["packages"]):
        if pkg in already:
            continue
        opts = [k for k in sorted(sc["releases"].get(pkg, {})) if single_allowed(sc, d, pkg, k)]
        if opts:
            cands.append((pkg, opts))
    for choice in itertools.product(*[[None] + o for _, o in cands]):
        s = {p: k for (p, _), k in zip(cands, choice) if k is not None}
        if not s:
            continue
        if not rule3_ok(sc, d, {**already, **s}):
            continue
        if not any(closes(sc, d, p, k) for p, k in s.items()):
            continue
        yield s


def check(sc, plan):
    seen, per_dep = set(), {}
    for d, pkg, k in plan:
        assert (d, pkg) not in seen, "two upgrades for one (deployment, package)"
        seen.add((d, pkg))
        assert single_allowed(sc, d, pkg, k), "upgrade %s/%s -> %s not allowed (window/freeze/yank/release/newer)" % (d, pkg, k)
        per_dep.setdefault(d, {})[pkg] = k
    for d, ups in per_dep.items():
        assert rule3_ok(sc, d, ups), "rule 3: requirements do not hold after %s's upgrades %s" % (d, ups)
        assert any(closes(sc, d, p, k) for p, k in ups.items()), "deployment %s upgraded without closing any exposure" % d
    used = slots_of(plan)
    assert used <= sc["slots"], "plan uses %d slots of %d" % (used, sc["slots"])
    for d in sc["deployments"]:
        for s in addable_sets(sc, plan, d):
            extra = slots_of(plan + [(d, p, k) for p, k in s.items()]) - used
            if used + extra <= sc["slots"] and (used < sc["slots"] or extra == 0):
                raise AssertionError("rule 4: %d of %d slots used but %s could still add %s" % (used, sc["slots"], d, s))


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


def rels(*ranks, **reqs):
    return {r: [] for r in ranks}


P = lambda n, e="plain": (e, n)   # noqa: E731


# ------------------------------------------------- the spec's api / worker / libz example
def spec_example(slots, eco="plain", day=7):
    libz, api, worker = P("libz", eco), P("api", eco), P("worker", eco)
    releases = {
        libz: {1: [], 2: [], 3: []},                                        # 1.0.0, 1.1.0, 2.0.0
        api: {1: [(libz, (None, 2))], 2: [(libz, (2, None))]},               # 1.0.0 needs libz<1.1.0; 2.0.0 needs libz>=1.1.0
        worker: {1: [(libz, (None, 2))], 2: [(libz, (2, 3))]},               # 2.0.0 needs 1.1.0<=libz<2.0.0
    }
    deps = {"d1": dep([0], {libz: 1, api: 1, worker: 1}, 3)}
    return scenario(day, slots, deps, releases, {"A": adv(libz, [(None, 2)])}), (libz, api, worker)


@pytest.mark.parametrize("eco", ["plain", "wren", "heron", "crane"])
def test_spec_example_three_slots_move_clients_and_libz_together(eco):
    sc, (libz, api, worker) = spec_example(3, eco)
    plan = run(sc)
    assert sorted(plan) == sorted([("d1", libz, 2), ("d1", api, 2), ("d1", worker, 2)])   # libz 2.0.0 would break worker


@pytest.mark.parametrize("slots", [0, 1, 2])
def test_spec_example_fewer_slots_than_the_set_needs_may_stay_open(slots):
    sc, (libz, api, worker) = spec_example(slots)
    assert run(sc) == []          # no set fits: libz alone breaks both clients; clients alone need libz 1.1.0


def test_spec_example_more_slots_do_not_add_anything_else():
    sc, (libz, api, worker) = spec_example(10)
    assert len(run(sc)) == 3


def test_spec_example_outside_window_or_frozen_nothing():
    sc, _ = spec_example(3, day=8)
    assert run(sc) == []
    sc, _ = spec_example(3)
    sc["frozen"] = {"d1"}
    assert run(sc) == []


def test_spec_example_yanked_libz_blocks_the_set():
    sc, _ = spec_example(3)
    sc["yanked"] = {(P("libz"), 2)}
    assert run(sc) == []


# --------------------------------------------------------------------- hand cases
def test_requirement_on_a_package_the_deployment_does_not_run_blocks_the_upgrade():
    libz, other = P("libz"), P("zlib")
    rel = {libz: {1: [], 2: [(other, (None, None))]}}
    sc = scenario(7, 5, {"d1": dep([0], {libz: 1})}, rel, {"A": adv(libz, [(None, 2)])})
    assert run(sc) == []


def test_requirement_satisfied_by_a_package_run_unchanged_allows_the_upgrade():
    libz, other = P("libz"), P("zlib")
    rel = {libz: {1: [], 2: [(other, (1, 3))]}, other: {1: [], 2: []}}
    sc = scenario(7, 5, {"d1": dep([0], {libz: 1, other: 2})}, rel, {"A": adv(libz, [(None, 2)])})
    assert run(sc) == [("d1", libz, 2)]


def test_requirement_on_upgraded_package_by_unchanged_client_blocks_it():
    # client 1.0.0 (not upgraded: no newer release) requires libz < 2; libz upgrade to 2 would break it
    libz, client = P("libz"), P("client")
    rel = {libz: {1: [], 2: []}, client: {1: [(libz, (None, 2))]}}
    sc = scenario(7, 5, {"d1": dep([0], {libz: 1, client: 1})}, rel, {"A": adv(libz, [(None, 2)])})
    assert run(sc) == []


def test_requirements_between_unchanged_packages_are_not_checked():
    # client does not hold its requirement today, but neither client nor libz-it-requires is upgraded
    libz, client, other = P("libz"), P("client"), P("other")
    rel = {libz: {1: [], 2: []}, client: {1: [(other, (5, None))]}, other: {1: []}}
    sc = scenario(7, 5, {"d1": dep([0], {libz: 1, client: 1, other: 1})}, rel, {"A": adv(libz, [(None, 2)])})
    assert run(sc) == [("d1", libz, 2)]


def test_requirements_of_other_ecosystem_package_with_same_name_do_not_count():
    libz_w, libz_h, app = P("libz", "wren"), P("libz", "heron"), P("app", "wren")
    rel = {libz_w: {1: [], 2: []}, libz_h: {1: []}, app: {1: [(libz_w, (None, 2))]}}
    deps = {"d1": dep([0], {libz_w: 1, libz_h: 1, app: 1})}
    assert run(scenario(7, 5, deps, rel, {"A": adv(libz_w, [(None, 2)])})) == []


def test_set_needs_distinct_slots_and_shared_slot_counts_once():
    # two deployments move the same wren client and library: 2 slots in total, not 4
    libz, app = P("libz", "wren"), P("app", "wren")
    rel = {libz: {1: [], 2: []}, app: {1: [(libz, (None, 2))], 2: [(libz, (2, None))]}}
    deps = {"d1": dep([0], {libz: 1, app: 1}), "d2": dep([0], {libz: 1, app: 1})}
    sc = scenario(7, 2, deps, rel, {"A": adv(libz, [(None, 2)])})
    plan = run(sc)
    assert len(plan) == 4 and slots_of(plan) == 2


def test_set_picks_which_deployment_fits_when_slots_are_short():
    libz, api = P("libz"), P("api")
    rel = {libz: {1: [], 2: []}, api: {1: [(libz, (None, 2))], 2: [(libz, (2, None))]}}
    deps = {"d1": dep([0], {libz: 1, api: 1}, 5), "d2": dep([0], {libz: 1}, 1)}      # d2 needs one slot only
    sc = scenario(7, 1, deps, rel, {"A": adv(libz, [(None, 2)])})
    assert run(sc) == [("d2", libz, 2)]


def test_slots_zero_no_exposure_no_newer_release():
    sc, _ = spec_example(0)
    assert run(sc) == []
    libz = P("libz")
    assert run(scenario(7, 5, {"d1": dep([0], {libz: 1})}, {libz: {1: [], 2: []}}, {})) == []
    assert run(scenario(7, 5, {"d1": dep([0], {libz: 1})}, {libz: {1: []}}, {"A": adv(libz, [(None, 2)])})) == []


# -------------------------------------------------------------- random checker
def random_scenario(rnd):
    eco = rnd.choice(ECOS)
    names = ["p%d" % i for i in range(rnd.randint(1, 4))]
    pkgs = [(eco, n) for n in names]
    if rnd.random() < 0.3:
        pkgs.append((rnd.choice(ECOS), "x"))
    releases = {}
    for p in pkgs:
        releases[p] = {}
        for k in sorted(rnd.sample(range(0, 6), rnd.randint(1, 4))):
            reqs = []
            for rp in rnd.sample([q for q in pkgs if q != p and q[0] == p[0]], 0) if False else []:
                pass
            same = [q for q in pkgs if q != p and q[0] == p[0]]
            for rp in rnd.sample(same, rnd.randint(0, min(2, len(same)))):
                lo = rnd.choice([None, rnd.randint(0, 5)])
                hi = rnd.choice([None, rnd.randint(0, 6)])
                if lo is not None and hi is not None and not lo < hi:
                    lo, hi = (hi, lo) if hi < lo else (lo, None)
                reqs.append((rp, (lo, hi)))
            releases[p][k] = reqs
    deployments = {}
    for i in range(rnd.randint(1, 3)):
        run_ = {p: rnd.choice(sorted(releases[p])) for p in pkgs if rnd.random() < 0.8}
        deployments["d%d" % i] = dep(rnd.sample(range(7), rnd.randint(2, 7)), run_, rnd.randint(1, 5))
    advisories = {}
    for i in range(rnd.randint(0, 4)):
        lo = rnd.choice([None, rnd.randint(0, 3)])
        hi = rnd.randint(1, 6)
        if lo is not None and lo >= hi:
            lo = None
        advisories["A%d" % i] = adv(rnd.choice(pkgs), [(lo, hi)], rnd.randint(0, 100), rnd.choice([None, rnd.randint(0, 30)]))
    sc = scenario(rnd.randint(0, 20), rnd.choice([0, 1, 2, 3, 4, 6, 10]), deployments, releases, advisories)
    sc["exposures"] = holding_exposures(sc, rnd)
    sc["yanked"] = {(p, k) for p in pkgs for k in releases[p] if rnd.random() < 0.15}
    sc["frozen"] = {d for d in deployments if rnd.random() < 0.15}
    return sc


@pytest.mark.parametrize("seed", range(600))
def test_random_scenarios_satisfy_rules_3_and_4_with_sets(seed):
    run(random_scenario(random.Random(seed)))


# -------------------------------------------------------------- response time
def _heavy(seed=7):
    """300 deployments x 30 packages, 600 advisories, 3000 releases (100 packages x 30), up to 10 requirements per
    release (same ecosystem), a good part of the fleet exposed."""
    rnd = random.Random(seed)
    pkgs = [(ECOS[i % 4], "p%03d" % i) for i in range(100)]
    by_eco = {e: [p for p in pkgs if p[0] == e] for e in ECOS}
    releases = {}
    for p in pkgs:
        releases[p] = {}
        for m in range(30):
            others = [q for q in by_eco[p[0]] if q != p]
            reqs = []
            for rp in rnd.sample(others, rnd.randint(0, 10)):
                reqs.append((rp, (rnd.choice([None, rnd.randint(0, 10)]), rnd.choice([None, rnd.randint(20, 29)]))))
            releases[p][m] = reqs
    deployments = {}
    for i in range(300):
        deployments["d%03d" % i] = dep(range(7), {p: rnd.randint(0, 15) for p in rnd.sample(pkgs, 30)}, rnd.randint(1, 5))
    advisories = {}
    for a in range(600):
        advisories["A%03d" % a] = adv(rnd.choice(pkgs), [(None, rnd.randint(12, 28))], rnd.randint(0, 100),
                                      rnd.choice([None, 0]))
    sc = scenario(5, 1000, deployments, releases, advisories)
    sc["exposures"] = holding_exposures(sc, rnd)
    sc["yanked"] = {(p, k) for p in pkgs[:10] for k in range(0, 30, 7)}
    sc["frozen"] = {"d%03d" % i for i in range(0, 300, 10)}
    return sc


def test_build_plan_fast_at_max_volume_with_requirements():
    sc = _heavy()
    assert len(sc["exposures"]) > 10000
    plan = invoke(sc)
    elapsed = invoke.elapsed
    assert elapsed <= 0.25, "build_plan took %.2fs for %d open exposures" % (elapsed, len(sc["exposures"]))
    # cheap structural checks only (the brute-force rule 4 check is exponential): rule 3 per deployment and slots
    per_dep = {}
    for d, pkg, k in plan:
        assert single_allowed(sc, d, pkg, k)
        per_dep.setdefault(d, {})[pkg] = k
    for d, ups in per_dep.items():
        assert rule3_ok(sc, d, ups)
    assert slots_of(plan) <= sc["slots"]


# ------------------------------------------- stage-3 section 14 (toggleable)
@baseline_only
def test_baseline_14_adds_set_with_fewest_upgrades_when_walk_adds_nothing():
    # libz 1 -> only reachable together with client: set {client->2, libz->2}, 2 upgrades
    libz, client = P("libz"), P("client")
    rel = {libz: {1: [], 2: []}, client: {1: [(libz, (None, 2))], 2: [(libz, (2, None))]}}
    sc = scenario(7, 5, {"d1": dep([0], {libz: 1, client: 1})}, rel, {"A": adv(libz, [(None, 2)])})
    assert sorted(run(sc)) == [("d1", client, 2), ("d1", libz, 2)]


@baseline_only
def test_baseline_14_single_upgrade_preferred_over_set_and_target_is_oldest_allowed():
    libz = P("libz")
    rel = {libz: {1: [], 2: [], 3: [], 4: []}}
    sc = scenario(7, 5, {"d1": dep([0], {libz: 1})}, rel, {"A": adv(libz, [(None, 3)])})
    assert run(sc) == [("d1", libz, 3)]


@baseline_only
def test_baseline_14_oldest_version_that_rule_3_allows():
    # libz 2 closes but a client (unchanged) requires libz < 2... client has no newer release: 3 is not allowed either,
    # so nothing; with client requirement < 4 the oldest allowed closing version is 3
    libz, client = P("libz"), P("client")
    rel = {libz: {1: [], 2: [], 3: [], 4: []}, client: {1: [(libz, (None, 4))]}}
    sc = scenario(7, 5, {"d1": dep([0], {libz: 1, client: 1})}, rel, {"A": adv(libz, [(None, 2)])})
    assert run(sc) == [("d1", libz, 2)]


@baseline_only
def test_baseline_14_walks_again_after_an_upgrade_and_heavier_exposure_first():
    a, b = P("a"), P("b")
    rel = {a: {1: [], 2: []}, b: {1: [], 2: []}}
    deps = {"d1": dep([0], {a: 1}, 1), "d2": dep([0], {b: 1}, 5)}
    adv_ = {"A": adv(a, [(None, 2)]), "B": adv(b, [(None, 2)])}
    assert run(scenario(7, 1, deps, rel, adv_)) == [("d2", b, 2)]
    assert run(scenario(7, 2, deps, rel, adv_)) == [("d2", b, 2), ("d1", a, 2)]
