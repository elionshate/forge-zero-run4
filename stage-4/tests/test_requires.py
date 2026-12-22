"""Y1 tests for app/requires.py (T1, T3, T4, T6; ledger D13, D14). Pure: no server.

API (notes/stage-3/interfaces.md section 1):
  Requirement(pkg, lo, hi, lo_text, hi_text)          pkg = (eco, name) of the required package
  validate_requires(eco, lst, package=None) -> list[Requirement]   ValueError when invalid
  requirement_view(r) -> {"package", "range": {"introduced", "fixed"}}
  inside(r, key); needs(reqs, packages); holds(r, packages); top_level(reqs, packages); via_map(reqs, packages)
  check_upgrade_set(reqs, packages, upgrades); oldest_allowed(...); closing_sets(...)
reqs = {(pkg, key): tuple[Requirement]}; packages = {pkg: (key, text)}.
The randomized tests compare against reference implementations written here from the spec text only.
"""
import itertools
import random

import pytest

from app import requires as R
from app import versions

P = "plain"


def key(text, eco=P):
    return versions.parse(eco, text)


def pk(name, eco=P):
    return (eco, name)


def req(name, lo=None, hi=None, eco=P):
    return R.Requirement(pk(name, eco), key(lo, eco) if lo else None, key(hi, eco) if hi else None, lo, hi)


def run(eco=P, **pkgs):
    return {pk(n, eco): (key(t, eco), t) for n, t in pkgs.items()}


def rel(name, version, *requirements, eco=P):
    return ((pk(name, eco), key(version, eco)), tuple(requirements))


def reqs_of(*items):
    return dict(items)


def spec(name, introduced=None, fixed=None):
    return {"package": name, "range": {"introduced": introduced, "fixed": fixed}}


# ---------------------------------------------------------------- T1 validation

def test_empty_list_is_valid():
    assert list(R.validate_requires(P, [], "app")) == []


def test_one_requirement_is_normalised_with_pkg_keys_and_texts():
    out = R.validate_requires("wren", [spec("libz", "1.2.0", "2.0.0")], "app")
    assert len(out) == 1
    r = out[0]
    assert r.pkg == ("wren", "libz")
    assert r.lo == versions.parse("wren", "1.2.0") and r.hi == versions.parse("wren", "2.0.0")
    assert (r.lo_text, r.hi_text) == ("1.2.0", "2.0.0")


def test_open_ended_bounds_are_none():
    a, b = R.validate_requires(P, [spec("a", None, "2.0.0"), spec("b", "1.0.0", None)], "app")
    assert a.lo is None and a.lo_text is None and a.hi_text == "2.0.0"
    assert b.hi is None and b.hi_text is None and b.lo_text == "1.0.0"


def test_order_is_kept_and_validation_works_without_package_argument():
    out = R.validate_requires(P, [spec("zz"), spec("aa"), spec("mm")])
    assert [r.pkg[1] for r in out] == ["zz", "aa", "mm"]


def test_ten_requirements_is_the_most():
    ten = [spec("p%d" % i, "1.0.0", "2.0.0") for i in range(10)]
    assert len(R.validate_requires(P, ten, "app")) == 10
    with pytest.raises(ValueError):
        R.validate_requires(P, ten + [spec("p10", "1.0.0", "2.0.0")], "app")


def test_ranges_are_read_in_the_ecosystem_order():
    # heron: 1.10 is newer than 1.9
    out = R.validate_requires("heron", [spec("libz", "1.9", "1.10")], "app")
    assert out[0].lo < out[0].hi
    with pytest.raises(ValueError):
        R.validate_requires("heron", [spec("libz", "1.10", "1.9")], "app")


@pytest.mark.parametrize("bad", [
    None, {}, "x", 5, (spec("a"),),
    [None], ["a"], [5], [[]],
    [{"range": {"introduced": None, "fixed": None}}],                       # missing package
    [{"package": "a"}],                                                      # missing range
    [{"package": "a", "range": {"introduced": "1.0.0"}}],                    # fixed missing
    [{"package": "a", "range": {"fixed": "2.0.0"}}],                         # introduced missing
    [{"package": "a", "range": {"introduced": None, "fixed": None, "x": 1}}],
    [{"package": "a", "range": None}],
    [{"package": "a", "range": "1.0.0"}],
    [{"package": "a", "range": []}],
    [{"package": "a", "range": {"introduced": 1, "fixed": None}}],
    [{"package": "a", "range": {"introduced": "x.y", "fixed": None}}],       # not a plain version
    [{"package": "a", "range": {"introduced": "2.0.0", "fixed": "1.0.0"}}],  # reversed
    [{"package": "a", "range": {"introduced": "1.0.0", "fixed": "1.0.0"}}],  # equal
    [{"package": "a", "range": {"introduced": None, "fixed": None}, "extra": 1}],
    [{"package": "a", "ecosystem": "plain", "range": {"introduced": None, "fixed": None}}],   # D13
    [{"package": "A", "range": {"introduced": None, "fixed": None}}],        # bad name
    [{"package": "", "range": {"introduced": None, "fixed": None}}],
    [{"package": 5, "range": {"introduced": None, "fixed": None}}],
    [{"package": None, "range": {"introduced": None, "fixed": None}}],
    [{"package": ["a"], "range": {"introduced": None, "fixed": None}}],
    [spec("a"), spec("a")],                                                  # twice
    [spec("a", "1.0.0", "2.0.0"), spec("a", "3.0.0", "4.0.0")],              # twice, other ranges
    [spec("app")],                                                           # its own package
])
def test_invalid_requires(bad):
    with pytest.raises(ValueError):
        R.validate_requires(P, bad, "app")


def test_own_package_is_only_refused_with_the_name_given():
    assert R.validate_requires(P, [spec("app")], "other")[0].pkg == pk("app")


def test_versions_of_another_ecosystem_are_not_valid():
    # a plain text "1.2.3" is not a heron/crane/wren version of its own kind only where those orders refuse it
    with pytest.raises(ValueError):
        R.validate_requires("wren", [spec("a", "not a version", None)], "app")


def test_requirement_view_shows_the_ranges_as_written():
    r = R.validate_requires("heron", [spec("libz", "1.9", "1.10"), spec("o", None, "3.0")], "app")
    assert R.requirement_view(r[0]) == {"package": "libz", "range": {"introduced": "1.9", "fixed": "1.10"}}
    assert R.requirement_view(r[1]) == {"package": "o", "range": {"introduced": None, "fixed": "3.0"}}


# ---------------------------------------------------------------- inside / holds (T3)

def test_inside_is_introduced_inclusive_and_fixed_exclusive():
    r = req("libz", "1.2.0", "2.0.0")
    assert not R.inside(r, key("1.1.9"))
    assert R.inside(r, key("1.2.0"))
    assert R.inside(r, key("1.9.9"))
    assert not R.inside(r, key("2.0.0"))
    assert not R.inside(r, key("3.0.0"))


def test_inside_open_bounds():
    assert R.inside(req("l", None, "2.0.0"), key("0.0.1"))
    assert not R.inside(req("l", None, "2.0.0"), key("2.0.0"))
    assert R.inside(req("l", "1.0.0", None), key("99.0.0"))
    assert not R.inside(req("l", "1.0.0", None), key("0.9.0"))
    assert R.inside(req("l"), key("5.0.0"))


def test_holds_needs_the_package_to_be_run_and_in_range():
    r = req("libz", "1.2.0", "2.0.0")
    assert R.holds(r, run(libz="1.5.0", app="1.0.0"))
    assert not R.holds(r, run(libz="2.0.0"))
    assert not R.holds(r, run(libz="1.1.0"))
    assert not R.holds(r, run(app="1.0.0"))        # not run at all
    assert not R.holds(r, {})


def test_holds_compares_by_ecosystem_order_not_text():
    r = req("libz", "1.9", "1.10", eco="heron")
    assert R.holds(r, run("heron", libz="1.9.5"))
    assert not R.holds(r, run("heron", libz="1.10"))


def test_needs_lists_what_the_release_of_each_running_version_requires():
    a_req = req("libz", None, "1.1.0")
    reqs = reqs_of(rel("api", "1.0.0", a_req), rel("api", "2.0.0", req("libz", "1.1.0")))
    pk_run = run(api="1.0.0", libz="1.0.0")
    n = R.needs(reqs, pk_run)
    assert tuple(n.get(pk("api"), ())) == (a_req,)
    assert not n.get(pk("libz"))
    pk_run2 = run(api="2.0.0", libz="1.0.0")
    assert tuple(R.needs(reqs, pk_run2)[pk("api")]) == (req("libz", "1.1.0"),)


def test_needs_of_a_release_without_requires_is_empty():
    n = R.needs({}, run(api="1.0.0"))
    assert not n.get(pk("api"))


def test_requirement_may_name_a_package_the_deployment_does_not_run():
    reqs = reqs_of(rel("api", "1.0.0", req("ghost")))
    pk_run = run(api="1.0.0")
    assert R.top_level(reqs, pk_run) == {pk("api")}
    assert R.via_map(reqs, pk_run) == {pk("api"): ["api"]}
    assert not R.holds(req("ghost"), pk_run)


# ---------------------------------------------------------------- T4 top_level / via

def test_no_requirements_everything_is_top_level_and_via_itself():
    pk_run = run(a="1.0.0", b="1.0.0")
    assert R.top_level({}, pk_run) == {pk("a"), pk("b")}
    assert R.via_map({}, pk_run) == {pk("a"): ["a"], pk("b"): ["b"]}


def test_chain_via_reaches_down_but_only_top_is_top_level():
    reqs = reqs_of(rel("app", "1.0.0", req("mid")), rel("mid", "1.0.0", req("leaf")))
    pk_run = run(app="1.0.0", mid="1.0.0", leaf="1.0.0")
    assert R.top_level(reqs, pk_run) == {pk("app")}
    assert R.via_map(reqs, pk_run) == {pk("app"): ["app"], pk("mid"): ["app"], pk("leaf"): ["app"]}


def test_diamond_names_each_top_level_once_in_name_order():
    reqs = reqs_of(rel("worker", "1.0.0", req("libz")), rel("api", "1.0.0", req("libz", None, "1.1.0")),
                   rel("api2", "1.0.0", req("api")))
    pk_run = run(worker="1.0.0", api="1.0.0", api2="1.0.0", libz="1.0.0")
    assert R.top_level(reqs, pk_run) == {pk("worker"), pk("api2")}
    v = R.via_map(reqs, pk_run)
    assert v[pk("libz")] == ["api2", "worker"]
    assert v[pk("api")] == ["api2"]
    assert v[pk("worker")] == ["worker"]
    assert v[pk("api2")] == ["api2"]


def test_requirement_counts_for_top_level_even_when_its_range_does_not_hold():
    reqs = reqs_of(rel("api", "1.0.0", req("libz", "5.0.0")))      # libz runs 1.0.0: does not hold
    pk_run = run(api="1.0.0", libz="1.0.0")
    assert R.top_level(reqs, pk_run) == {pk("api")}
    assert R.via_map(reqs, pk_run)[pk("libz")] == ["api"]


def test_cycle_with_no_top_level_has_empty_via():
    reqs = reqs_of(rel("a", "1.0.0", req("b")), rel("b", "1.0.0", req("a")))
    pk_run = run(a="1.0.0", b="1.0.0")
    assert R.top_level(reqs, pk_run) == set()
    assert R.via_map(reqs, pk_run) == {pk("a"): [], pk("b"): []}


def test_cycle_hanging_below_a_top_level_is_reached():
    reqs = reqs_of(rel("t", "1.0.0", req("a")), rel("a", "1.0.0", req("b")), rel("b", "1.0.0", req("a")))
    pk_run = run(t="1.0.0", a="1.0.0", b="1.0.0")
    assert R.top_level(reqs, pk_run) == {pk("t")}
    assert R.via_map(reqs, pk_run) == {pk("t"): ["t"], pk("a"): ["t"], pk("b"): ["t"]}


def test_a_package_in_a_cycle_is_not_top_level_even_with_a_top_level_elsewhere():
    reqs = reqs_of(rel("a", "1.0.0", req("b")), rel("b", "1.0.0", req("a")), rel("c", "1.0.0", req("a")))
    pk_run = run(a="1.0.0", b="1.0.0", c="1.0.0")
    assert R.top_level(reqs, pk_run) == {pk("c")}
    assert R.via_map(reqs, pk_run) == {pk("a"): ["c"], pk("b"): ["c"], pk("c"): ["c"]}


def test_via_uses_the_release_of_the_running_version():
    reqs = reqs_of(rel("api", "1.0.0", req("libz")))                # 2.0.0 requires nothing
    assert R.via_map(reqs, run(api="1.0.0", libz="1.0.0"))[pk("libz")] == ["api"]
    assert R.via_map(reqs, run(api="2.0.0", libz="1.0.0"))[pk("libz")] == ["libz"]


def test_via_is_per_ecosystem_package_pair():
    reqs = reqs_of(rel("app", "1.0.0", req("libz", eco="wren"), eco="wren"))
    pk_run = {**run("wren", app="1.0.0", libz="1.0.0"), **run(P, libz="1.0.0")}
    v = R.via_map(reqs, pk_run)
    assert v[("wren", "libz")] == ["app"]
    assert v[(P, "libz")] == ["libz"]


# ---------------------------------------------------------------- T6 rule 3 (spec example)

def example():
    """libz, api and worker at 1.0.0; both clients require libz below 1.1.0; api 2.0.0 requires libz >= 1.1.0;
    worker 2.0.0 requires libz from 1.1.0 up to, but excluding, 2.0.0; libz releases 1.0.0, 1.1.0, 2.0.0."""
    reqs = reqs_of(
        rel("api", "1.0.0", req("libz", None, "1.1.0")), rel("worker", "1.0.0", req("libz", None, "1.1.0")),
        rel("api", "2.0.0", req("libz", "1.1.0")), rel("worker", "2.0.0", req("libz", "1.1.0", "2.0.0")))
    releases = {pk("libz"): [key("1.0.0"), key("1.1.0"), key("2.0.0")],
                pk("api"): [key("1.0.0"), key("2.0.0")], pk("worker"): [key("1.0.0"), key("2.0.0")]}
    return reqs, run(libz="1.0.0", api="1.0.0", worker="1.0.0"), releases


def up(**kw):
    return {pk(n): key(v) for n, v in kw.items()}


def test_example_both_clients_and_libz_together_is_allowed():
    reqs, packages, _ = example()
    assert R.check_upgrade_set(reqs, packages, up(api="2.0.0", worker="2.0.0", libz="1.1.0"))


def test_example_libz_alone_breaks_the_clients_requirement_on_it():
    reqs, packages, _ = example()
    assert not R.check_upgrade_set(reqs, packages, up(libz="1.1.0"))
    assert not R.check_upgrade_set(reqs, packages, up(libz="2.0.0"))


def test_example_a_client_alone_breaks_its_own_requirement():
    reqs, packages, _ = example()
    assert not R.check_upgrade_set(reqs, packages, up(api="2.0.0"))
    assert not R.check_upgrade_set(reqs, packages, up(worker="2.0.0"))
    assert not R.check_upgrade_set(reqs, packages, up(api="2.0.0", worker="2.0.0"))


def test_example_libz_2_breaks_the_worker():
    reqs, packages, _ = example()
    assert not R.check_upgrade_set(reqs, packages, up(api="2.0.0", worker="2.0.0", libz="2.0.0"))


def test_example_one_client_and_libz_still_breaks_the_other_client():
    reqs, packages, _ = example()
    assert not R.check_upgrade_set(reqs, packages, up(api="2.0.0", libz="1.1.0"))
    assert not R.check_upgrade_set(reqs, packages, up(worker="2.0.0", libz="1.1.0"))


def test_requirements_among_unchanged_packages_are_not_checked():
    # api runs 1.0.0 whose requirement on libz does not hold now; upgrading `other` must still be allowed
    reqs = reqs_of(rel("api", "1.0.0", req("libz", "9.0.0")), rel("other", "2.0.0"))
    packages = run(api="1.0.0", libz="1.0.0", other="1.0.0")
    assert R.check_upgrade_set(reqs, packages, up(other="2.0.0"))


def test_requirement_of_an_upgraded_package_on_a_package_not_run_does_not_hold():
    reqs = reqs_of(rel("api", "2.0.0", req("ghost")))
    assert not R.check_upgrade_set(reqs, run(api="1.0.0"), up(api="2.0.0"))


def test_requirement_on_an_upgraded_package_by_a_package_not_upgraded_is_checked():
    reqs = reqs_of(rel("api", "1.0.0", req("libz", None, "2.0.0")))
    packages = run(api="1.0.0", libz="1.0.0")
    assert not R.check_upgrade_set(reqs, packages, up(libz="2.0.0"))
    assert R.check_upgrade_set(reqs, packages, up(libz="1.5.0"))


def test_requirement_by_a_package_the_deployment_does_not_run_is_ignored():
    reqs = reqs_of(rel("stranger", "1.0.0", req("libz", None, "1.1.0")))
    assert R.check_upgrade_set(reqs, run(libz="1.0.0"), up(libz="2.0.0"))


def test_upgrading_into_a_release_without_requires_is_allowed():
    reqs = reqs_of(rel("api", "1.0.0", req("libz")))
    assert R.check_upgrade_set(reqs, run(api="1.0.0", libz="1.0.0"), up(api="2.0.0"))


def test_the_requirement_is_read_with_the_ecosystem_order():
    reqs = reqs_of(rel("api", "1.0", req("libz", None, "1.10", eco="heron"), eco="heron"))
    packages = run("heron", api="1.0", libz="1.2")
    assert R.check_upgrade_set(reqs, packages, {pk("libz", "heron"): key("1.9", "heron")})
    assert not R.check_upgrade_set(reqs, packages, {pk("libz", "heron"): key("1.10", "heron")})


# ---------------------------------------------------------------- oldest_allowed / closing_sets

def test_oldest_allowed_skips_versions_rule_3_forbids():
    reqs = reqs_of(rel("api", "1.0.0", req("libz", None, "3.0.0")))
    packages = run(api="1.0.0", libz="1.0.0")
    releases = {pk("libz"): [key(v) for v in ("1.0.0", "1.5.0", "2.0.0", "3.0.0", "4.0.0")],
                pk("api"): [key("1.0.0")]}
    assert R.oldest_allowed(reqs, packages, releases, pk("libz"), lambda k: True) == key("1.5.0")
    assert R.oldest_allowed(reqs, packages, releases, pk("libz"), lambda k: k >= key("2.0.0")) == key("2.0.0")
    assert R.oldest_allowed(reqs, packages, releases, pk("libz"), lambda k: k >= key("3.0.0")) is None


def test_oldest_allowed_only_looks_at_newer_releases():
    packages = run(libz="2.0.0")
    releases = {pk("libz"): [key("1.0.0"), key("2.0.0")]}
    assert R.oldest_allowed({}, packages, releases, pk("libz"), lambda k: True) is None


def test_oldest_allowed_is_none_when_a_client_pins_the_package():
    reqs, packages, releases = example()
    assert R.oldest_allowed(reqs, packages, releases, pk("libz"), lambda k: k >= key("1.1.0")) is None


def test_closing_sets_for_the_example_is_the_three_package_set():
    reqs, packages, releases = example()
    sets = R.closing_sets(reqs, packages, releases, pk("libz"), lambda k: k >= key("1.1.0"))
    assert sets == [up(libz="1.1.0", api="2.0.0", worker="2.0.0")]


def test_closing_sets_respects_max_size():
    reqs, packages, releases = example()
    assert R.closing_sets(reqs, packages, releases, pk("libz"), lambda k: k >= key("1.1.0"), max_size=2) == []


def test_closing_sets_single_upgrade_when_nothing_pins():
    packages = run(libz="1.0.0")
    releases = {pk("libz"): [key("1.0.0"), key("1.1.0"), key("2.0.0")]}
    sets = R.closing_sets({}, packages, releases, pk("libz"), lambda k: k >= key("1.1.0"))
    assert sets[0] == up(libz="1.1.0")
    assert all(len(s) == 1 for s in sets)
    assert sets == [up(libz="1.1.0"), up(libz="2.0.0")]


def test_closing_sets_fewest_upgrades_first_and_minimal():
    # libz 2.0.0 is pinned by api 1.0.0 (needs libz < 2); api 1.5.0 would allow it but libz 1.5.0 closes with
    # nothing else: the one-upgrade set must come before the two-upgrade set.
    reqs = reqs_of(rel("api", "1.0.0", req("libz", None, "2.0.0")), rel("api", "1.5.0", req("libz", "1.0.0")))
    packages = run(libz="1.0.0", api="1.0.0")
    releases = {pk("libz"): [key("1.0.0"), key("1.5.0"), key("2.0.0")], pk("api"): [key("1.0.0"), key("1.5.0")]}
    sets = R.closing_sets(reqs, packages, releases, pk("libz"), lambda k: k >= key("1.5.0"))
    sizes = [len(s) for s in sets]
    assert sizes == sorted(sizes)
    assert sets[0] == up(libz="1.5.0")
    assert up(libz="2.0.0", api="1.5.0") in sets
    for s in sets:
        assert R.check_upgrade_set(reqs, packages, s)
        for t in sets:                       # minimal: no returned set contains another returned set
            if s is not t:
                assert not (set(s.items()) < set(t.items()))


def test_closing_sets_none_when_the_pin_cannot_move():
    reqs = reqs_of(rel("api", "1.0.0", req("libz", None, "2.0.0")))
    packages = run(libz="1.0.0", api="1.0.0")
    releases = {pk("libz"): [key("1.0.0"), key("2.0.0")], pk("api"): [key("1.0.0")]}
    assert R.closing_sets(reqs, packages, releases, pk("libz"), lambda k: k >= key("2.0.0")) == []


# ---------------------------------------------------------------- randomized against references

NAMES = ["a", "b", "c", "d", "e"]
VERS = ["1.0.0", "2.0.0", "3.0.0"]


def ref_inside(r, k):
    return (r.lo is None or r.lo <= k) and (r.hi is None or k < r.hi)


def ref_reach(reqs, packages):
    edges = {p: [] for p in packages}
    for p, (k, _) in packages.items():
        for r in reqs.get((p, k), ()):
            if r.pkg in packages:
                edges[p].append(r.pkg)
    required = {q for qs in edges.values() for q in qs}
    tops = sorted(p for p in packages if p not in required)
    via = {p: set() for p in packages}
    for t in tops:
        seen, stack = {t}, [t]
        while stack:
            x = stack.pop()
            for y in edges[x]:
                if y not in seen:
                    seen.add(y)
                    stack.append(y)
        for p in seen:
            via[p].add(t[1])
    return set(tops), {p: sorted(v) for p, v in via.items()}


def ref_check(reqs, packages, upgrades):
    post = {p: (upgrades.get(p, k), None) for p, (k, _) in packages.items()}

    def holds(r):
        return r.pkg in post and ref_inside(r, post[r.pkg][0])
    for p, k in upgrades.items():
        if not all(holds(r) for r in reqs.get((p, k), ())):
            return False
    for q, (k, _) in post.items():
        for r in reqs.get((q, k), ()):
            if r.pkg in upgrades and not holds(r):
                return False
    return True


def random_world(rnd):
    names = rnd.sample(NAMES, rnd.randint(2, 5))
    reqs = {}
    for n in NAMES:
        for v in VERS:
            if rnd.random() < 0.7:
                targets = rnd.sample([m for m in NAMES if m != n], rnd.randint(0, 3))
                lst = []
                for m in targets:
                    lo = rnd.choice([None] + VERS[:2])
                    hi = rnd.choice([None] + VERS[1:])
                    if lo and hi and key(lo) >= key(hi):
                        lo = None
                    lst.append(req(m, lo, hi))
                if lst:
                    reqs[(pk(n), key(v))] = tuple(lst)
    packages = {pk(n): (key(rnd.choice(VERS)), "x") for n in names}
    return reqs, packages


def test_random_top_level_and_via_match_the_reference():
    rnd = random.Random(31)
    for _ in range(400):
        reqs, packages = random_world(rnd)
        tops, via = ref_reach(reqs, packages)
        assert set(R.top_level(reqs, packages)) == tops
        got = R.via_map(reqs, packages)
        assert {p: list(v) for p, v in got.items()} == via


def test_random_check_upgrade_set_matches_the_reference():
    rnd = random.Random(32)
    n = 0
    for _ in range(500):
        reqs, packages = random_world(rnd)
        run_pkgs = sorted(packages)
        chosen = rnd.sample(run_pkgs, rnd.randint(1, len(run_pkgs)))
        upgrades = {p: key(rnd.choice(VERS)) for p in chosen}
        want = ref_check(reqs, packages, upgrades)
        n += want
        assert R.check_upgrade_set(reqs, packages, upgrades) == want, (reqs, packages, upgrades)
    assert 20 < n < 480        # the generator exercises both outcomes


def test_random_closing_sets_agree_with_a_brute_force_search():
    rnd = random.Random(33)
    checked = 0
    for _ in range(120):
        reqs, packages = random_world(rnd)
        releases = {pk(n): [key(v) for v in VERS] for n in NAMES}
        target = rnd.choice(sorted(packages))
        cur = packages[target][0]
        thresh = key(rnd.choice(VERS[1:]))

        def accept(k, t=thresh):
            return k >= t
        got = R.closing_sets(reqs, packages, releases, target, accept, max_size=len(packages))
        # brute force: every assignment of newer releases to a subset of run packages that contains the target
        others = [p for p in sorted(packages) if p != target]
        want = []
        for size in range(0, len(others) + 1):
            for subset in itertools.combinations(others, size):
                members = [target, *subset]
                options = [[k for k in releases[p] if k > packages[p][0]] for p in members]
                for combo in itertools.product(*options):
                    s = dict(zip(members, combo))
                    if accept(s[target]) and ref_check(reqs, packages, s):
                        want.append(s)
        want_min = [s for s in want if not any(set(t.items()) < set(s.items()) for t in want)]
        key_of = lambda s: sorted(s.items())
        assert sorted(map(key_of, got)) == sorted(map(key_of, want_min)), (reqs, packages, target, thresh)
        sizes = [len(s) for s in got]
        assert sizes == sorted(sizes)
        checked += bool(got)
        del cur
    assert checked > 10
