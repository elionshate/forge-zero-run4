"""Y3 black-box tests: requirements on releases, `via` on exposures, plans with requirements, `as_of`
reads, stage-2 import, stage-3 export/import (stage-3 spec).

Run: BASE_URL=http://127.0.0.1:8000 pytest stage-3/tests/test_dep_api.py
The stage-2 import tests start the stage-2 service from <repo>/stage-2 (skipped when absent).
"""
import itertools
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import quote

import pytest

from http_helpers import (DEFAULT_DEPS, DEFAULT_TEAMS, FEED, OPS, SCAN, T1, T2, call, err, reset,
                          reset_body)

_n = itertools.count()


@pytest.fixture(autouse=True)
def fresh():
    reset()
    yield


def uniq(prefix="p"):
    return f"{prefix}{next(_n)}"


def rng(i, f):
    return {"introduced": i, "fixed": f}


def req(pkg, i=None, f=None):
    return {"package": pkg, "range": rng(i, f)}


def cur():
    return call("GET", "/summary", OPS)[1]["day"]


def rel(eco, pkg, ver, day=None, requires=None, expect=201, raw_requires=False):
    b = {"package": pkg, "version": ver, "day": cur() if day is None else day}
    if eco is not None:
        b["ecosystem"] = eco
    if requires is not None or raw_requires:
        b["requires"] = requires
    r = call("POST", "/releases", FEED, b)
    assert r[0] == expect, (r, b)
    return r


def adv(aid, eco, pkg, ranges, sev=75, day=None, expect=201):
    b = {"advisory_id": aid, "package": pkg, "ranges": ranges, "severity": sev, "likelihood": 1,
         "day": cur() if day is None else day}
    if eco is not None:
        b["ecosystem"] = eco
    r = call("POST", "/advisories", FEED, b)
    assert r[0] == expect, (r, b)
    return r


def scan(dep, entries, day=None, expect=200):
    d = cur() if day is None else day
    pk = []
    for e, p, v in entries:
        x = {"package": p, "version": v}
        if e is not None:
            x["ecosystem"] = e
        pk.append(x)
    r = call("POST", f"/deployments/{dep}/scans", SCAN, {"day": d, "packages": pk})
    assert r[0] == expect, (r, pk)
    return r


def exps(qs="", token=OPS):
    r = call("GET", "/exposures" + qs, token)
    assert r[0] == 200, r
    return r[1]["exposures"]


def plan(day, slots):
    return call("POST", "/plans", OPS, {"day": day, "slots": slots})


def all_days(n=2):
    return [{"deployment_id": f"d{i}", "team_id": "t1", "criticality": 3, "windows": list(range(7))}
            for i in range(1, n + 1)]


def vt(v):
    return tuple(int(x) for x in v.split("."))


# ================================================================ T1 / T2 requires on releases
def test_T1_release_record_always_shows_requires():
    s, b = call("POST", "/releases", FEED, {"package": "app", "version": "1.0.0", "day": 0})
    assert s == 201 and b == {"release": {"ecosystem": "plain", "package": "app", "version": "1.0.0", "day": 0,
                                          "requires": []}}
    s, b = call("POST", "/releases", FEED, {"package": "app", "version": "1.0.1", "day": 0, "requires": []})
    assert s == 201 and b["release"]["requires"] == []


def test_T1_requires_kept_as_written():
    reqs = [req("libz", "1.2.0", "2.0.0"), req("other", None, "3.0.0"), req("third", "0.1.0", None), req("any")]
    s, b = call("POST", "/releases", FEED, {"ecosystem": "wren", "package": "app", "version": "2.1.0", "day": 3,
                                            "requires": [{"package": "libz", "range": rng("1.2.0", "2.0.0")}]})
    assert s == 201
    assert b == {"release": {"ecosystem": "wren", "package": "app", "version": "2.1.0", "day": 3,
                             "requires": [{"package": "libz", "range": rng("1.2.0", "2.0.0")}]}}
    r = rel("wren", "app2", "1.0.0-rc.1+b", requires=[req("a-1", "1.0.0-alpha", "1.0.0"), req("b2"),
                                                       req("c", None, "2.0.0+x"), req("d", "1.0.0", None)])
    assert r[1]["release"]["requires"] == [req("a-1", "1.0.0-alpha", "1.0.0"), req("b2"),
                                           req("c", None, "2.0.0+x"), req("d", "1.0.0", None)]
    r = rel(None, "app3", "1.0.0", requires=reqs)
    assert r[1]["release"]["requires"] == reqs


@pytest.mark.parametrize("n", [1, 5, 10])
def test_T1_up_to_ten_requirements(n):
    r = rel(None, "app", "1.0.0", requires=[req(f"dep{i}") for i in range(n)])
    assert len(r[1]["release"]["requires"]) == n


def test_T1_eleven_requirements_422():
    err(call("POST", "/releases", FEED, {"package": "app", "version": "1.0.0", "day": 0,
                                         "requires": [req(f"dep{i}") for i in range(11)]}),
        422, "validation_failed")
    rel(None, "app", "1.0.0", requires=[req(f"dep{i}") for i in range(10)])    # nothing was stored by the 422


BAD_REQUIRES = {
    "own package": [req("app", "1.0.0", None)],
    "duplicate package": [req("libz", "1.0.0", "2.0.0"), req("libz", "3.0.0", "4.0.0")],
    "ecosystem key": [{"ecosystem": "plain", "package": "libz", "range": rng(None, None)}],
    "extra key in item": [{"package": "libz", "range": rng(None, None), "x": 1}],
    "extra key in range": [{"package": "libz", "range": {"introduced": None, "fixed": None, "x": 1}}],
    "no range": [{"package": "libz"}],
    "no package": [{"range": rng(None, None)}],
    "range missing fixed": [{"package": "libz", "range": {"introduced": "1.0.0"}}],
    "range missing introduced": [{"package": "libz", "range": {"fixed": "1.0.0"}}],
    "empty range obj": [{"package": "libz", "range": {}}],
    "range not object": [{"package": "libz", "range": "1.0.0"}],
    "range null": [{"package": "libz", "range": None}],
    "bad package name": [req("Libz")],
    "bad package name 2": [req("-libz")],
    "empty package": [req("")],
    "package not a string": [{"package": 5, "range": rng(None, None)}],
    "bad version": [req("libz", "1.0", None)],
    "bad version fixed": [req("libz", None, "x.y.z")],
    "introduced == fixed": [req("libz", "1.0.0", "1.0.0")],
    "introduced > fixed": [req("libz", "2.0.0", "1.0.0")],
    "item not object": ["libz"],
    "item null": [None],
    "item list": [["libz"]],
    "version non-string": [req("libz", 1, None)],
    "version too long": [req("libz", "1.0.0" + "0" * 70, None)],
}


@pytest.mark.parametrize("name", sorted(BAD_REQUIRES))
def test_T1_bad_requires_422(name):
    err(call("POST", "/releases", FEED, {"package": "app", "version": "1.0.0", "day": 0,
                                         "requires": BAD_REQUIRES[name]}), 422, "validation_failed")
    # the refusal stored nothing: the same version can still be released
    rel(None, "app", "1.0.0")


@pytest.mark.parametrize("value", [None, "x", 5, {}, {"package": "libz", "range": rng(None, None)}, True, 1.5])
def test_T1_requires_must_be_a_list(value):
    err(call("POST", "/releases", FEED, {"package": "app", "version": "1.0.0", "day": 0, "requires": value}),
        422, "validation_failed")


@pytest.mark.parametrize("eco,bad,good", [
    ("heron", ["1.0.0-rc.1", "2.0a", "v1"], [("0!1", "2.0.post1"), ("1", "1.0.1")]),
    ("crane", ["", "a1", "1.0000000000"], [("1:0.1", None), (None, "1.2-3")]),
    ("wren", ["1.0", "1.0.0-01", "1.0.0-"], [("1.0.0-rc.1", "1.0.0"), (None, "2.0.0+b")]),
])
def test_T1_requirement_ranges_are_in_the_releases_ecosystem(eco, bad, good):
    for v in bad:
        err(call("POST", "/releases", FEED, {"ecosystem": eco, "package": "app", "version": "1.0.0" if eco == "wren"
                                             else "1.0", "day": 0, "requires": [req("libz", v, None)]}),
            422, "validation_failed")
    for i, (lo, hi) in enumerate(good):
        rel(eco, f"app{i}", "1.0.0" if eco == "wren" else "1.0", requires=[req("libz", lo, hi)])


@pytest.mark.parametrize("eco,lo,hi", [("heron", "2.0", "2.0.0"), ("heron", "1", "1.0"), ("crane", "1.2", "1.2-0"),
                                       ("crane", "1.2", "1.02"), ("wren", "1.0.0+a", "1.0.0+b")])
def test_T1_requirement_range_bounds_equal_by_order_are_422(eco, lo, hi):
    err(call("POST", "/releases", FEED, {"ecosystem": eco, "package": "app", "version": "1.0.0" if eco == "wren"
                                         else "1.0", "day": 0, "requires": [req("libz", lo, hi)]}),
        422, "validation_failed")


def test_T1_required_package_need_not_exist_or_be_released():
    r = rel("heron", "app", "1.0", requires=[req("ghost", "1.0", "2.0")])
    assert r[1]["release"]["requires"][0]["package"] == "ghost"
    # releasing the ghost later is fine, in its own ecosystem
    rel("heron", "ghost", "1.5")


def test_T1_requirement_package_names_are_same_ecosystem_only():
    # the same name may be required by releases in different ecosystems; the own-package rule is per release
    rel("wren", "app", "1.0.0", requires=[req("libz")])
    rel("heron", "app", "1.0", requires=[req("libz")])
    rel("heron", "libz", "1.0", requires=[req("app")])


def test_T1_duplicate_release_conflict_even_with_other_requires():
    rel("heron", "app", "2.0", requires=[req("libz")])
    err(call("POST", "/releases", FEED, {"ecosystem": "heron", "package": "app", "version": "2.0.0", "day": 0,
                                         "requires": [req("other")]}), 409, "already_released")
    err(call("POST", "/releases", FEED, {"ecosystem": "heron", "package": "app", "version": "2.0", "day": 0}),
        409, "already_released")


def test_T1_check_order_requires_422_before_stale_and_conflict():
    rel(None, "app", "1.0.0", day=10)
    err(call("POST", "/releases", FEED, {"package": "app", "version": "1.0.0", "day": 1,
                                         "requires": [req("app")]}), 422, "validation_failed")
    err(call("POST", "/releases", FEED, {"package": "app", "version": "1.0.0", "day": 1,
                                         "requires": [req("libz")]}), 409, "stale_time")


def test_T2_replay_and_reuse_with_requires():
    body = {"package": "app", "version": "1.0.0", "day": 1, "requires": [req("libz", "1.0.0", "2.0.0")]}
    r1 = call("POST", "/releases", FEED, body, key="rq1")
    assert r1[0] == 201 and call("POST", "/releases", FEED, body, key="rq1") == r1
    err(call("POST", "/releases", FEED, dict(body, requires=[req("libz", "1.0.0", "2.1.0")]), key="rq1"),
        409, "idempotency_key_reuse")
    err(call("POST", "/releases", FEED, dict(body, requires=[]), key="rq1"), 409, "idempotency_key_reuse")
    body2 = dict(body, version="1.0.1")
    del body2["requires"]
    r2 = call("POST", "/releases", FEED, body2, key="rq2")
    assert r2[1]["release"]["requires"] == []
    assert call("POST", "/releases", FEED, body2, key="rq2") == r2


def test_T2_replay_after_later_day_and_after_export_import():
    body = {"package": "app", "version": "1.0.0", "day": 1, "requires": [req("libz")]}
    r1 = call("POST", "/releases", FEED, body, key="rq")
    rel(None, "later", "1.0.0", day=30)
    assert call("POST", "/releases", FEED, body, key="rq") == r1
    s, doc = call("GET", "/_test/export")
    reset()
    assert call("POST", "/_test/import", body=doc)[0] == 204
    assert call("POST", "/releases", FEED, body, key="rq") == r1


# ================================================================ T3 / T4 via
def dep_world(deps):
    """deps: list of (eco, pkg, version, requires). Releases all, returns None."""
    for eco, pkg, ver, requires in deps:
        rel(eco, pkg, ver, requires=requires)


def via_of(pkg, eco=None, dep="d1", advisory="A"):
    out = {(e["advisory_id"], e["ecosystem"], e["package"]): e for e in exps(f"?deployment_id={dep}")}
    return out[(advisory, eco or "plain", pkg)]["via"]


def exposed_all(pkgs, eco=None, dep="d1"):
    """open an exposure for each package with its own advisory id `A-<pkg>`"""
    for p in pkgs:
        adv(f"A-{p}", eco, p, [rng(None, None)], sev=10)
    return {e["package"]: e["via"] for e in exps(f"?deployment_id={dep}")}


def test_T4_every_exposure_has_via_list_of_strings():
    dep_world([(None, "libz", "1.0.0", None)])
    adv("A", None, "libz", [rng(None, None)])
    scan("d1", [(None, "libz", "1.0.0")])
    e = exps()[0]
    assert e["via"] == ["libz"]
    assert set(e) == {"deployment_id", "advisory_id", "ecosystem", "package", "version", "via", "opened_day",
                      "fix_by", "exploited", "overdue", "accepted_until"}


def test_T4_top_level_package_reaches_itself_only():
    dep_world([(None, "libz", "1.0.0", None), (None, "other", "1.0.0", None)])
    scan("d1", [(None, "libz", "1.0.0"), (None, "other", "1.0.0")])
    assert exposed_all(["libz", "other"]) == {"libz": ["libz"], "other": ["other"]}


def test_T4_chain_via_the_top():
    dep_world([(None, "app", "1.0.0", [req("mid")]), (None, "mid", "1.0.0", [req("libz")]),
               (None, "libz", "1.0.0", None)])
    scan("d1", [(None, "app", "1.0.0"), (None, "mid", "1.0.0"), (None, "libz", "1.0.0")])
    assert exposed_all(["app", "mid", "libz"]) == {"app": ["app"], "mid": ["app"], "libz": ["app"]}


def test_T4_two_clients_in_package_order():
    dep_world([(None, "worker", "1.0.0", [req("libz")]), (None, "api", "1.0.0", [req("libz")]),
               (None, "libz", "1.0.0", None)])
    scan("d1", [(None, "worker", "1.0.0"), (None, "api", "1.0.0"), (None, "libz", "1.0.0")])
    assert exposed_all(["libz"])["libz"] == ["api", "worker"]


def test_T4_via_is_in_string_order():
    names = ["b1", "a2", "0x", "a-1", "a"]
    dep_world([(None, n, "1.0.0", [req("libz")]) for n in names] + [(None, "libz", "1.0.0", None)])
    scan("d1", [(None, n, "1.0.0") for n in names] + [(None, "libz", "1.0.0")])
    assert exposed_all(["libz"])["libz"] == sorted(names)


def test_T4_diamond_has_no_repeats():
    dep_world([(None, "app", "1.0.0", [req("a"), req("b")]), (None, "a", "1.0.0", [req("libz")]),
               (None, "b", "1.0.0", [req("libz")]), (None, "libz", "1.0.0", None)])
    scan("d1", [(None, p, "1.0.0") for p in ["app", "a", "b", "libz"]])
    assert exposed_all(["libz"])["libz"] == ["app"]


def test_T4_cycle_without_top_level_gives_empty_via():
    dep_world([(None, "a", "1.0.0", [req("b")]), (None, "b", "1.0.0", [req("a")])])
    scan("d1", [(None, "a", "1.0.0"), (None, "b", "1.0.0")])
    assert exposed_all(["a", "b"]) == {"a": [], "b": []}


def test_T4_cycle_with_an_entry_point_terminates():
    dep_world([(None, "top", "1.0.0", [req("a")]), (None, "a", "1.0.0", [req("b")]),
               (None, "b", "1.0.0", [req("a")])])
    scan("d1", [(None, "top", "1.0.0"), (None, "a", "1.0.0"), (None, "b", "1.0.0")])
    assert exposed_all(["a", "b", "top"]) == {"a": ["top"], "b": ["top"], "top": ["top"]}


def test_T4_self_cycle_via_two_hops_and_mixed_entries():
    dep_world([(None, "x", "1.0.0", [req("y")]), (None, "y", "1.0.0", [req("x")]),
               (None, "t", "1.0.0", [req("y")])])
    scan("d1", [(None, "x", "1.0.0"), (None, "y", "1.0.0"), (None, "t", "1.0.0")])
    assert exposed_all(["x", "y"]) == {"x": ["t"], "y": ["t"]}


def test_T4_listed_requirement_counts_even_when_it_does_not_hold():
    dep_world([(None, "api", "1.0.0", [req("libz", "2.0.0", None)]), (None, "libz", "1.0.0", None)])
    scan("d1", [(None, "api", "1.0.0"), (None, "libz", "1.0.0")])
    assert exposed_all(["libz"])["libz"] == ["api"]      # api requires libz (listed), though 1.0.0 is outside


def test_T4_requirement_on_a_package_not_run_is_ignored():
    dep_world([(None, "app", "1.0.0", [req("ghost")]), (None, "libz", "1.0.0", None)])
    scan("d1", [(None, "app", "1.0.0"), (None, "libz", "1.0.0")])
    assert exposed_all(["app", "libz"]) == {"app": ["app"], "libz": ["libz"]}


def test_T4_requirement_of_a_package_the_deployment_does_not_run_is_ignored():
    dep_world([(None, "app", "1.0.0", [req("libz")]), (None, "libz", "1.0.0", None)])
    scan("d1", [(None, "libz", "1.0.0")])           # app is not run here
    assert exposed_all(["libz"])["libz"] == ["libz"]


def test_T4_requires_come_from_the_release_of_the_running_version():
    dep_world([(None, "app", "1.0.0", [req("libz")]), (None, "app", "2.0.0", None),
               (None, "libz", "1.0.0", None)])
    scan("d1", [(None, "app", "2.0.0"), (None, "libz", "1.0.0")])
    assert exposed_all(["libz"])["libz"] == ["libz"]
    scan("d1", [(None, "app", "1.0.0"), (None, "libz", "1.0.0")])
    assert via_of("libz", advisory="A-libz") == ["app"]


def test_T4_requires_resolve_by_equal_version_not_text():
    rel("heron", "app", "2.0.0", requires=[req("libz")])
    rel("heron", "libz", "1.0")
    scan("d1", [("heron", "app", "2.0"), ("heron", "libz", "1.0")])       # runs "2.0": equal to released "2.0.0"
    adv("A", "heron", "libz", [rng(None, None)])
    assert via_of("libz", "heron") == ["app"]


def test_T4_ecosystems_are_separate_packages_for_via():
    rel("heron", "app", "1.0", requires=[req("libz")])
    rel("heron", "libz", "1.0")
    rel("wren", "libz", "1.0.0")
    scan("d1", [("heron", "app", "1.0"), ("heron", "libz", "1.0"), ("wren", "libz", "1.0.0")])
    adv("AH", "heron", "libz", [rng(None, None)])
    adv("AW", "wren", "libz", [rng(None, None)])
    by = {(e["ecosystem"], e["package"]): e["via"] for e in exps()}
    assert by == {("heron", "libz"): ["app"], ("wren", "libz"): ["libz"]}


def test_T5_via_follows_rescans_but_not_opened_day_or_fix_by():
    dep_world([(None, "app", "1.0.0", [req("libz")]), (None, "libz", "1.0.0", None)])
    adv("A", None, "libz", [rng(None, None)], sev=95)
    scan("d1", [(None, "libz", "1.0.0")], 2)
    e = exps()[0]
    assert (e["via"], e["opened_day"], e["fix_by"]) == (["libz"], 2, 9)
    scan("d1", [(None, "app", "1.0.0"), (None, "libz", "1.0.0")], 4)
    e = exps()[0]
    assert (e["via"], e["opened_day"], e["fix_by"]) == (["app"], 2, 9)
    scan("d1", [(None, "libz", "1.0.0")], 5)
    assert exps()[0]["via"] == ["libz"] and exps()[0]["opened_day"] == 2


def test_T5_exposure_opened_by_publication_has_via():
    dep_world([(None, "app", "1.0.0", [req("libz")]), (None, "libz", "1.0.0", None)])
    scan("d1", [(None, "app", "1.0.0"), (None, "libz", "1.0.0")])
    adv("A", None, "libz", [rng(None, None)], day=3)
    e = exps()[0]
    assert e["via"] == ["app"] and e["opened_day"] == 3


def test_T5_via_in_listing_filters_and_team_views():
    dep_world([(None, "app", "1.0.0", [req("libz")]), (None, "libz", "1.0.0", None)])
    scan("d1", [(None, "app", "1.0.0"), (None, "libz", "1.0.0")])
    scan("d3", [(None, "libz", "1.0.0")])
    adv("A", None, "libz", [rng(None, None)])
    assert [(e["deployment_id"], e["via"]) for e in exps()] == [("d1", ["app"]), ("d3", ["libz"])]
    assert [e["via"] for e in exps("", T1)] == [["app"]]
    assert [e["via"] for e in exps("", T2)] == [["libz"]]
    assert exps("?ecosystem=plain&limit=1")[0]["via"] == ["app"]


def test_T5_deployment_record_is_unchanged_by_requires():
    dep_world([(None, "app", "1.0.0", [req("libz")]), (None, "libz", "1.0.0", None)])
    r = scan("d1", [(None, "app", "1.0.0"), (None, "libz", "1.0.0")])
    assert set(r[1]["deployment"]) == {"deployment_id", "team_id", "criticality", "windows", "packages",
                                       "last_scan_day"}


# ================================================================ T6 / T7 plans with requirements
EXAMPLE = [
    (None, "libz", "1.0.0", None), (None, "libz", "1.1.0", None), (None, "libz", "2.0.0", None),
    (None, "api", "1.0.0", [req("libz", None, "1.1.0")]), (None, "worker", "1.0.0", [req("libz", None, "1.1.0")]),
    (None, "api", "2.0.0", [req("libz", "1.1.0", None)]), (None, "worker", "2.0.0", [req("libz", "1.1.0", "2.0.0")]),
]


def example_world(n=1, eco=None):
    """libz, api, worker at 1.0.0; advisory on libz below 1.1.0; windows every day."""
    reset(deployments=all_days(n))
    for e, p, v, r in EXAMPLE:
        rel(eco, p, v, requires=r)
    adv("A1", eco, "libz", [rng(None, "1.1.0")], sev=80)
    for i in range(1, n + 1):
        scan(f"d{i}", [(eco, "libz", "1.0.0"), (eco, "api", "1.0.0"), (eco, "worker", "1.0.0")])


def ups_by_dep(p):
    out = {}
    for u in p["plan"]["upgrades"]:
        out.setdefault(u["deployment_id"], {})[u["package"]] = u["version"]
    return out


def test_T6_spec_example_three_slots_closes_the_exposure():
    example_world()
    s, b = plan(7, 3)
    assert s == 201
    assert ups_by_dep(b) == {"d1": {"api": "2.0.0", "worker": "2.0.0", "libz": "1.1.0"}}
    assert len(b["plan"]["upgrades"]) == 3


def test_T6_spec_example_more_slots_same_plan_and_libz_2_is_forbidden():
    example_world()
    s, b = plan(7, 50)
    assert ups_by_dep(b) == {"d1": {"api": "2.0.0", "worker": "2.0.0", "libz": "1.1.0"}}


@pytest.mark.parametrize("slots", [0, 1, 2])
def test_T6_spec_example_fewer_slots_keep_rule_3(slots):
    example_world()
    s, b = plan(7, slots)
    assert s == 201
    ups = ups_by_dep(b).get("d1", {})
    assert len(b["plan"]["upgrades"]) <= slots
    # whatever was chosen must satisfy rule 3 for the whole set carried out together
    run = {"libz": "1.0.0", "api": "1.0.0", "worker": "1.0.0"}
    assert post_state_ok(run, ups)
    assert ups.get("libz") != "2.0.0"


def post_state_ok(run, ups):
    """Requirement table of EXAMPLE (plain): every requirement of an upgraded package holds, and every
    requirement on an upgraded package holds, after the set is carried out together."""
    table = {(p, v): r for _, p, v, r in EXAMPLE}
    after = dict(run)
    after.update(ups)

    def holds(rq):
        v = after.get(rq["package"])
        if v is None:
            return False
        lo, hi = rq["range"]["introduced"], rq["range"]["fixed"]
        return (lo is None or vt(v) >= vt(lo)) and (hi is None or vt(v) < vt(hi))
    for pkg in ups:                                            # requirements of an upgraded package
        for rq in table.get((pkg, after[pkg])) or []:
            if not holds(rq):
                return False
    for pkg, ver in after.items():                              # requirements on an upgraded package
        for rq in table.get((pkg, ver)) or []:
            if rq["package"] in ups and not holds(rq):
                return False
    return True


def test_T6_library_alone_is_not_allowed_when_a_client_requires_the_old_range():
    example_world()
    s, b = plan(7, 1)
    # libz -> 1.1.0 alone would break api 1.0.0 / worker 1.0.0 (they require libz below 1.1.0)
    assert b["plan"]["upgrades"] == []


def test_T6_client_alone_is_not_allowed_when_its_new_version_needs_a_newer_library():
    example_world()
    s, b = plan(7, 2)
    ups = ups_by_dep(b).get("d1", {})
    assert "api" not in ups or "libz" in ups     # api 2.0.0 requires libz >= 1.1.0, which does not hold alone
    assert "worker" not in ups or "libz" in ups
    assert ups == {}                             # and no pair of the three upgrades fits in two slots


def test_T6_library_alone_is_allowed_when_requirements_still_hold():
    reset(deployments=all_days(1))
    for e, p, v, r in [(None, "libz", "1.0.0", None), (None, "libz", "1.1.0", None), (None, "libz", "2.0.0", None),
                       (None, "api", "1.0.0", [req("libz", None, "2.0.0")])]:
        rel(e, p, v, requires=r)
    adv("A1", None, "libz", [rng(None, "1.1.0")])
    scan("d1", [(None, "libz", "1.0.0"), (None, "api", "1.0.0")])
    s, b = plan(7, 1)
    assert b["plan"]["upgrades"] == [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz",
                                      "version": "1.1.0"}]


def test_T6_target_is_the_oldest_closing_version_that_rule_3_allows():
    reset(deployments=all_days(1))
    for p, v, r in [("libz", "1.0.0", None), ("libz", "1.1.0", None), ("libz", "1.5.0", None),
                    ("libz", "2.0.0", None), ("api", "1.0.0", [req("libz", "1.2.0", "2.0.0")])]:
        rel(None, p, v, requires=r)
    adv("A1", None, "libz", [rng(None, "1.1.0")])
    # api 1.0.0 requires libz in [1.2.0, 2.0.0): but libz runs 1.0.0 -> requirement does not hold now.
    scan("d1", [(None, "libz", "1.0.0"), (None, "api", "1.0.0")])
    s, b = plan(7, 1)
    ups = ups_by_dep(b).get("d1", {})
    # 1.1.0 would close the exposure but does not satisfy api's requirement; 1.5.0 does
    assert ups == {"libz": "1.5.0"}


def test_T6_requirement_on_an_unrun_package_does_not_block():
    reset(deployments=all_days(1))
    rel(None, "libz", "1.0.0")
    rel(None, "libz", "1.1.0", requires=[req("ghost", "1.0.0", None)])
    adv("A1", None, "libz", [rng(None, "1.1.0")])
    scan("d1", [(None, "libz", "1.0.0")])
    # the new libz requires ghost, which the deployment does not run: that requirement cannot hold
    s, b = plan(7, 3)
    assert b["plan"]["upgrades"] == []


def test_T6_upgrading_two_together_makes_the_requirement_hold():
    reset(deployments=all_days(1))
    rel(None, "lib", "1.0.0")
    rel(None, "lib", "2.0.0")
    rel(None, "app", "1.0.0")
    rel(None, "app", "2.0.0", requires=[req("lib", "2.0.0", None)])
    adv("A1", None, "app", [rng(None, "2.0.0")])
    scan("d1", [(None, "app", "1.0.0"), (None, "lib", "1.0.0")])
    assert plan(7, 1)[1]["plan"]["upgrades"] == []                  # app alone needs lib >= 2.0.0
    s, b = plan(8, 2)
    assert ups_by_dep(b) == {"d1": {"app": "2.0.0", "lib": "2.0.0"}}


def test_T7_rule_4_uses_up_to_the_needed_slots_when_a_set_exists():
    example_world()
    for slots in [3, 4, 10]:
        reset(deployments=all_days(1))
        example_world()
        s, b = plan(7, slots)
        assert ups_by_dep(b) == {"d1": {"api": "2.0.0", "worker": "2.0.0", "libz": "1.1.0"}}, slots


def test_T7_non_plain_sets_share_slots_across_deployments():
    reset(deployments=all_days(2))
    for p, v, r in [("libz", "1.0.0", None), ("libz", "1.1.0", None), ("libz", "2.0.0", None),
                    ("api", "1.0.0", [req("libz", None, "1.1.0")]), ("worker", "1.0.0", [req("libz", None, "1.1.0")]),
                    ("api", "2.0.0", [req("libz", "1.1.0", None)]),
                    ("worker", "2.0.0", [req("libz", "1.1.0", "2.0.0")])]:
        rel("wren", p, v, requires=r)
    adv("A1", "wren", "libz", [rng(None, "1.1.0")], sev=80)
    for d in ["d1", "d2"]:
        scan(d, [("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0"), ("wren", "worker", "1.0.0")])
    s, b = plan(7, 3)
    got = ups_by_dep(b)
    assert got == {"d1": {"api": "2.0.0", "worker": "2.0.0", "libz": "1.1.0"},
                   "d2": {"api": "2.0.0", "worker": "2.0.0", "libz": "1.1.0"}}
    assert len(b["plan"]["upgrades"]) == 6      # six upgrades, three slots


def test_T7_plain_sets_take_one_slot_each_across_deployments():
    example_world(n=2)
    s, b = plan(7, 3)
    got = ups_by_dep(b)
    assert len(b["plan"]["upgrades"]) == 3 and len(got) == 1          # one deployment's set, three slots
    reset(deployments=all_days(2))
    example_world(n=2)
    s, b = plan(7, 6)
    assert len(ups_by_dep(b)) == 2 and len(b["plan"]["upgrades"]) == 6


def test_T6_yanked_member_of_a_set_blocks_the_set():
    example_world()
    assert call("POST", "/yanks", FEED, {"package": "api", "version": "2.0.0", "day": 2})[0] == 200
    s, b = plan(7, 10)
    assert b["plan"]["upgrades"] == []


def test_T6_frozen_and_window_still_apply_to_sets():
    reset(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]}])
    for e, p, v, r in EXAMPLE:
        rel(e, p, v, requires=r)
    adv("A1", None, "libz", [rng(None, "1.1.0")])
    scan("d1", [(None, "libz", "1.0.0"), (None, "api", "1.0.0"), (None, "worker", "1.0.0")])
    call("POST", "/freezes", OPS, {"deployment_id": "d1", "from": 7, "until": 7, "day": 3})
    assert plan(4, 10)[1]["plan"]["upgrades"] == []        # outside the window
    assert plan(7, 10)[1]["plan"]["upgrades"] == []        # frozen
    assert len(plan(14, 10)[1]["plan"]["upgrades"]) == 3


def test_T6_plan_changes_nothing_until_the_scan_and_then_the_exposure_closes():
    example_world()
    s, b = plan(7, 3)
    assert len(exps()) == 1
    scan("d1", [(None, "libz", "1.1.0"), (None, "api", "2.0.0"), (None, "worker", "2.0.0")], 7)
    assert exps() == []


def test_T6_one_upgrade_per_deployment_and_package_with_requirements():
    example_world(n=2)
    s, b = plan(7, 20)
    seen = [(u["deployment_id"], u["package"]) for u in b["plan"]["upgrades"]]
    assert len(seen) == len(set(seen))
    for u in b["plan"]["upgrades"]:
        assert set(u) == {"deployment_id", "ecosystem", "package", "version"}


# ================================================================ T9 / T10 / T11 as_of
def timeline():
    """Day-by-day history used by the as_of tests. Highest day ends at 12."""
    reset(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
                       {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [1]},
                       {"deployment_id": "d3", "team_id": "t2", "criticality": 5, "windows": [0, 3, 5]}])
    for v in ["1.0.0", "1.0.5", "1.1.0"]:
        rel(None, "libz", v, day=0)
    rel(None, "app", "1.0.0", day=0, requires=[req("libz")])
    rel(None, "app", "2.0.0", day=0)
    adv("A1", None, "libz", [rng(None, "1.1.0")], sev=95, day=1)               # fix_by = opened + 7
    scan("d1", [(None, "libz", "1.0.0")], 2)                                    # opens at 2
    scan("d3", [(None, "libz", "1.0.0")], 2)                                    # opens at 2 (fix_by 9)
    assert call("POST", "/deployments/d1/changes", OPS, {"day": 3, "criticality": 5, "windows": [1]})[0] == 200
    assert call("POST", "/advisories/A1/exploited", FEED, {"day": 4})[0] == 200
    scan("d1", [(None, "libz", "1.1.0")], 6)                                    # closes at 6
    scan("d3", [(None, "libz", "1.0.5")], 7)                                    # version change, stays open
    scan("d3", [(None, "app", "1.0.0"), (None, "libz", "1.0.5")], 8)            # via becomes ["app"]
    scan("d1", [(None, "libz", "1.0.0")], 10)                                   # reopens at 10 (new exposure)
    rel(None, "tick", "1.0.0", day=12)                                          # highest day 12


def ex_asof(day, extra="", token=OPS):
    r = call("GET", f"/exposures?as_of={day}{extra}", token)
    assert r[0] == 200, r
    return r[1]["exposures"]


def sm_asof(day):
    r = call("GET", f"/summary?as_of={day}", OPS)
    assert r[0] == 200, r
    return r[1]


def dp_asof(dep, day, token=OPS):
    r = call("GET", f"/deployments/{dep}?as_of={day}", token)
    assert r[0] == 200, r
    return r[1]["deployment"]


@pytest.mark.parametrize("bad", ["-1", "13", "x", "", "1.5", "01", "+1", "1e1", "true", "null", "999999999999",
                                 "%201", "1%20", "0x1"])
def test_T9_bad_as_of_is_422_on_all_three_endpoints(bad):
    timeline()
    for path in ["/exposures", "/summary", "/deployments/d1"]:
        err(call("GET", f"{path}?as_of={bad}", OPS), 422, "validation_failed")


def test_T9_bounds_are_zero_and_the_highest_day():
    timeline()
    assert ex_asof(0) == [] and sm_asof(0)["day"] == 0
    assert sm_asof(12)["day"] == 12
    err(call("GET", "/summary?as_of=13", OPS), 422, "validation_failed")


def test_T9_422_comes_after_limit_and_after_checks_and_every_error_is_422():
    timeline()
    err(call("GET", "/exposures?limit=0&as_of=99", OPS), 422, "validation_failed")
    err(call("GET", "/exposures?after=x&as_of=2", OPS), 422, "validation_failed")
    err(call("GET", "/exposures?limit=5&after=d1/A1&as_of=-3", OPS), 422, "validation_failed")


def test_T9_as_of_on_summary_is_ops_only():
    timeline()
    err(call("GET", "/summary?as_of=2", T1), 403, "forbidden")
    err(call("GET", "/summary?as_of=bad", T1), 403, "forbidden")
    err(call("GET", "/summary?as_of=2", None), 401, "unauthenticated")


def test_T9_exposures_open_at_the_end_of_that_day():
    timeline()
    assert ex_asof(1) == []
    got2 = ex_asof(2)
    assert [(e["deployment_id"], e["opened_day"], e["fix_by"]) for e in got2] == [("d1", 2, 9), ("d3", 2, 9)]
    assert all(e["via"] == ["libz"] and e["version"] in ("1.0.0",) for e in got2)
    assert ex_asof(5) == got2 or [e["deployment_id"] for e in ex_asof(5)] == ["d1", "d3"]
    assert [e["deployment_id"] for e in ex_asof(6)] == ["d3"]               # d1 closed at 6 (end of day 6)
    assert [e["deployment_id"] for e in ex_asof(9)] == ["d3"]
    assert [e["deployment_id"] for e in ex_asof(10)] == ["d1", "d3"]        # d1 reopened at 10
    e10 = {e["deployment_id"]: e for e in ex_asof(10)}
    assert (e10["d1"]["opened_day"], e10["d1"]["fix_by"]) == (10, 17)
    assert [e["deployment_id"] for e in ex_asof(12)] == ["d1", "d3"]


def test_T9_exploited_and_overdue_are_worked_out_for_as_of():
    timeline()
    by = {e["deployment_id"]: e for e in ex_asof(3)}
    assert by["d3"]["exploited"] is False and by["d3"]["overdue"] is False
    by = {e["deployment_id"]: e for e in ex_asof(4)}
    assert by["d3"]["exploited"] is True                                       # exploited_day 4 <= as_of 4
    assert {e["deployment_id"]: e["overdue"] for e in ex_asof(9)} == {"d3": False}      # 9 > 9 is false
    assert {e["deployment_id"]: e["overdue"] for e in ex_asof(10)} == {"d1": False, "d3": True}  # d3: 10 > 9
    # the present view agrees where it should
    assert {e["deployment_id"]: e["overdue"] for e in exps()} == {"d1": False, "d3": True}
    assert all(e["exploited"] for e in ex_asof(12))


def test_T9_version_and_via_are_those_of_that_day():
    timeline()
    v = {d: {e["deployment_id"]: (e["version"], e["via"]) for e in ex_asof(d)} for d in (6, 7, 8, 12)}
    assert v[6]["d3"] == ("1.0.0", ["libz"])
    assert v[7]["d3"] == ("1.0.5", ["libz"])
    assert v[8]["d3"] == ("1.0.5", ["app"])
    assert v[12]["d3"] == ("1.0.5", ["app"])


def test_T9_summary_as_of_counts_and_risk_use_that_day():
    timeline()
    assert sm_asof(1) == {"day": 1, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
    # day 2: d1 crit 3, d3 crit 5, severity 95, not exploited, not overdue
    assert sm_asof(2) == {"day": 2, "open_exposures": 2, "overdue": 0, "exploited_open": 0,
                          "risk": 3 * 95 + 5 * 95}
    # day 3: d1 criticality changed to 5 at the end of day 3
    assert sm_asof(3)["risk"] == 5 * 95 + 5 * 95
    # day 4: exploited from day 4
    assert sm_asof(4) == {"day": 4, "open_exposures": 2, "overdue": 0, "exploited_open": 2,
                          "risk": (5 * 95 + 5 * 95) * 10}
    assert sm_asof(6) == {"day": 6, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 5 * 95 * 10}
    assert sm_asof(9)["overdue"] == 0 and sm_asof(9)["risk"] == 5 * 95 * 10
    assert sm_asof(10)["overdue"] == 1                                         # d3 only; d1 reopened
    assert sm_asof(10)["risk"] == 5 * 95 * 10 * 5 + 5 * 95 * 10                # d3 overdue x5, d1 criticality 5
    assert sm_asof(12)["day"] == 12


def test_T9_as_of_highest_day_equals_the_present_view():
    timeline()
    assert sm_asof(12) == call("GET", "/summary", OPS)[1]
    assert ex_asof(12) == exps()
    for d in ["d1", "d2", "d3"]:
        assert dp_asof(d, 12) == call("GET", f"/deployments/{d}", OPS)[1]["deployment"]


def test_T9_same_day_open_and_close_is_not_open_at_the_end_of_that_day():
    reset()
    rel(None, "libz", "1.0.0")
    rel(None, "libz", "1.1.0")
    adv("A1", None, "libz", [rng(None, "1.1.0")], day=1)
    scan("d1", [(None, "libz", "1.0.0")], 2)
    scan("d1", [(None, "libz", "1.1.0")], 2)
    rel(None, "tick", "1.0.0", day=3)
    assert ex_asof(2) == [] and ex_asof(1) == [] and ex_asof(3) == []
    assert sm_asof(2)["open_exposures"] == 0


def test_T9_events_of_the_same_day_all_count():
    reset()
    rel(None, "libz", "1.0.0")
    scan("d1", [(None, "libz", "1.0.0")], 2)
    adv("A1", None, "libz", [rng(None, None)], day=2)                           # opens at 2 after the scan
    assert call("POST", "/advisories/A1/exploited", FEED, {"day": 2})[0] == 200
    e = ex_asof(2)
    assert len(e) == 1 and e[0]["exploited"] is True and e[0]["opened_day"] == 2
    assert ex_asof(1) == []


def test_T9_other_parameters_apply_with_as_of():
    timeline()
    assert [e["deployment_id"] for e in ex_asof(10, "&deployment_id=d3")] == ["d3"]
    assert ex_asof(10, "&ecosystem=wren") == []
    assert [e["deployment_id"] for e in ex_asof(10, "&ecosystem=plain")] == ["d1", "d3"]
    r = call("GET", "/exposures?as_of=10&limit=1", OPS)[1]
    assert [e["deployment_id"] for e in r["exposures"]] == ["d1"] and r["has_more"] is True
    r = call("GET", "/exposures?as_of=10&after=d1/A1", OPS)[1]
    assert [e["deployment_id"] for e in r["exposures"]] == ["d3"] and r["has_more"] is False
    assert [e["deployment_id"] for e in ex_asof(10, "", T1)] == ["d1"]           # team scope
    assert [e["deployment_id"] for e in ex_asof(10, "", T2)] == ["d3"]
    err(call("GET", "/exposures?as_of=10&deployment_id=nope", OPS), 404, "not_found")
    err(call("GET", "/exposures?as_of=10&deployment_id=d3", T1), 404, "not_found")
    err(call("GET", "/exposures?as_of=10&bogus=1", OPS), 422, "validation_failed")
    err(call("GET", "/exposures?as_of=10&as_of=11", OPS), 422, "validation_failed")      # duplicate parameter
    err(call("GET", "/summary?as_of=10&as_of=10", OPS), 422, "validation_failed")


def test_T9_reading_the_past_changes_nothing():
    timeline()
    before = (call("GET", "/summary", OPS)[1], exps())
    for d in range(0, 13):
        sm_asof(d)
        ex_asof(d)
    assert (call("GET", "/summary", OPS)[1], exps()) == before
    err(call("POST", "/releases", FEED, {"package": "z", "version": "1.0.0", "day": 11}), 409, "stale_time")
    assert call("POST", "/releases", FEED, {"package": "z", "version": "1.0.0", "day": 12})[0] == 201


def test_T9_risk_weight_uses_criticality_as_of_that_day():
    reset(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [0]}])
    rel(None, "libz", "1.0.0")
    adv("A1", None, "libz", [rng(None, None)], sev=10, day=1)
    scan("d1", [(None, "libz", "1.0.0")], 1)
    for day, c in [(3, 2), (5, 4)]:
        assert call("POST", "/deployments/d1/changes", OPS, {"day": day, "criticality": c})[0] == 200
    assert [sm_asof(d)["risk"] for d in range(1, 6)] == [10, 10, 20, 20, 40]


def test_T10_deployment_as_of_criticality_windows_packages_and_scan_day():
    timeline()
    d = dp_asof("d1", 1)
    assert d["criticality"] == 3 and d["windows"] == [0, 3] and d["packages"] == [] and d["last_scan_day"] is None
    d = dp_asof("d1", 2)
    assert d["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
    assert d["last_scan_day"] == 2 and d["criticality"] == 3 and d["windows"] == [0, 3]
    d = dp_asof("d1", 3)
    assert d["criticality"] == 5 and d["windows"] == [1] and d["last_scan_day"] == 2
    d = dp_asof("d1", 5)
    assert d["last_scan_day"] == 2 and d["packages"][0]["version"] == "1.0.0"
    d = dp_asof("d1", 6)
    assert d["packages"][0]["version"] == "1.1.0" and d["last_scan_day"] == 6
    d = dp_asof("d1", 9)
    assert d["packages"][0]["version"] == "1.1.0" and d["last_scan_day"] == 6
    d = dp_asof("d1", 10)
    assert d["packages"][0]["version"] == "1.0.0" and d["last_scan_day"] == 10


def test_T10_scan_day_is_the_day_of_that_scan_not_as_of_and_empty_scans_count():
    reset()
    rel(None, "libz", "1.0.0")
    scan("d1", [(None, "libz", "1.0.0")], 2)
    scan("d1", [], 4)
    rel(None, "tick", "1.0.0", day=9)
    assert dp_asof("d1", 3)["last_scan_day"] == 2 and len(dp_asof("d1", 3)["packages"]) == 1
    assert dp_asof("d1", 4)["packages"] == [] and dp_asof("d1", 4)["last_scan_day"] == 4
    assert dp_asof("d1", 9)["last_scan_day"] == 4


def test_T10_deployment_as_of_access_rules():
    timeline()
    assert dp_asof("d1", 3, T1)["deployment_id"] == "d1"
    err(call("GET", "/deployments/d3?as_of=3", T1), 404, "not_found")
    err(call("GET", "/deployments/zzz?as_of=3", OPS), 404, "not_found")
    err(call("GET", "/deployments/d1?as_of=3", SCAN), 403, "forbidden")
    err(call("GET", "/deployments/d1?as_of=99", T1), 422, "validation_failed")
    err(call("GET", "/deployments/zzz?as_of=99", OPS), 404, "not_found")      # path ids before the query


def test_T10_deployment_view_without_as_of_is_unchanged():
    timeline()
    d = call("GET", "/deployments/d1", OPS)[1]["deployment"]
    assert d["criticality"] == 5 and d["windows"] == [1] and d["last_scan_day"] == 10


def test_T11_as_of_is_a_prefix_of_the_day_ordered_history_across_ecosystems():
    reset()
    rel("heron", "libz", "1.0")
    rel("wren", "libz", "1.0.0")
    adv("AH", "heron", "libz", [rng(None, None)], day=1)
    scan("d1", [("heron", "libz", "1.0")], 2)
    adv("AW", "wren", "libz", [rng(None, None)], day=3)
    scan("d1", [("heron", "libz", "1.0"), ("wren", "libz", "1.0.0")], 4)
    assert [e["advisory_id"] for e in ex_asof(2)] == ["AH"]
    assert [e["advisory_id"] for e in ex_asof(3)] == ["AH"]
    assert [e["advisory_id"] for e in ex_asof(4)] == ["AH", "AW"]
    assert [e["opened_day"] for e in ex_asof(4)] == [2, 4]
    assert [e["advisory_id"] for e in ex_asof(4, "&ecosystem=wren")] == ["AW"]


# ================================================================ T12 / T13 import and export
def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Svc:
    def __init__(self, port, proc):
        self.base = f"http://127.0.0.1:{port}"
        self.proc = proc

    def call(self, method, path, token=None, body=None, key=None):
        h = {}
        if token:
            h["Authorization"] = "Bearer " + token
        if body is not None:
            h["Content-Type"] = "application/json"
        if key:
            h["Idempotency-Key"] = key
        rq = urllib.request.Request(self.base + path, data=json.dumps(body).encode() if body is not None else None,
                                    method=method, headers=h)
        try:
            with urllib.request.urlopen(rq, timeout=5) as r:
                t = r.read().decode()
                return r.status, json.loads(t) if t else None
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode())


STAGE2 = Path(__file__).resolve().parents[2] / "stage-2"


@pytest.fixture()
def stage2():
    if not (STAGE2 / "app" / "main.py").exists():
        pytest.skip("stage-2 service source not found")
    port = free_port()
    env = dict(os.environ, PORT=str(port), DATA_DIR=tempfile.mkdtemp())
    proc = subprocess.Popen([sys.executable, str(STAGE2 / "app" / "main.py")], cwd=str(STAGE2), env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    svc = Svc(port, proc)
    try:
        for _ in range(100):
            try:
                if svc.call("GET", "/health")[0] == 200:
                    break
            except Exception:
                time.sleep(0.1)
        else:
            pytest.fail("stage-2 service did not start")
        yield svc
    finally:
        proc.terminate()
        try:
            proc.wait(5)
        except Exception:
            proc.kill()


def stage2_history(s2):
    assert s2.call("POST", "/_test/reset", body=reset_body())[0] == 204
    log = []

    def post(path, tok, body, key):
        r = s2.call("POST", path, tok, body, key)
        log.append((path, tok, body, key, r))
        return r
    for e, v in [("heron", "1.0"), ("heron", "2.0"), (None, "1.0.0")]:
        b = {"package": "libz", "version": v, "day": 0}
        if e:
            b["ecosystem"] = e
        assert post("/releases", FEED, b, f"r-{e}-{v}")[0] == 201
    assert post("/advisories", FEED, {"advisory_id": "A1", "ecosystem": "heron", "package": "libz",
                                      "ranges": [rng(None, "2.0")], "severity": 95, "likelihood": 5, "day": 1},
                "adv1")[0] == 201
    assert post("/deployments/d1/scans", SCAN, {"day": 2, "packages": [
        {"ecosystem": "heron", "package": "libz", "version": "1.0"}]}, "scan1")[0] == 200
    assert post("/advisories/A1/exploited", FEED, {"day": 3}, "exp1")[0] == 200
    assert post("/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 4}, "y1")[0] == 200
    assert post("/freezes", OPS, {"deployment_id": "d1", "from": 20, "until": 21, "day": 5}, "f1")[0] == 201
    assert post("/plans", OPS, {"day": 7, "slots": 3}, "p7")[0] == 201
    assert post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 7}, "dup")[0] == 409
    return log


def test_T12_stage2_import_replays_exactly_and_continues(stage2):
    log = stage2_history(stage2)
    summary2 = stage2.call("GET", "/summary", OPS)[1]
    exp2 = stage2.call("GET", "/exposures", OPS)[1]["exposures"]
    s, doc = stage2.call("GET", "/_test/export")
    assert s == 200
    reset()
    assert call("POST", "/_test/import", body=doc)[0] == 204
    for path, tok, body, key, first in log:
        assert call("POST", path, tok, body, key=key) == first, path        # no requires/via injected
    assert call("GET", "/summary", OPS)[1] == summary2
    now = exps()
    assert [(e["deployment_id"], e["advisory_id"], e["opened_day"], e["fix_by"], e["exploited"], e["version"])
            for e in now] == [(e["deployment_id"], e["advisory_id"], e["opened_day"], e["fix_by"], e["exploited"],
                               e["version"]) for e in exp2]
    assert all("via" in e for e in now)
    err(plan(7, 1), 409, "already_planned")
    err(call("POST", "/releases", FEED, {"package": "z", "version": "1.0.0", "day": 6}), 409, "stale_time")
    # releases from the old service require nothing; new ones carry requires
    r = call("POST", "/releases", FEED, {"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 8})
    assert r[0] == 201 and r[1]["release"]["requires"] == []
    err(call("POST", "/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 8}),
        409, "already_yanked")


def test_T12_as_of_after_a_stage2_import_has_a_lower_bound(stage2):
    stage2_history(stage2)
    s, doc = stage2.call("GET", "/_test/export")
    reset()
    assert call("POST", "/_test/import", body=doc)[0] == 204
    highest = call("GET", "/summary", OPS)[1]["day"]
    assert highest == 7
    for d in [0, 1, 6]:
        err(call("GET", f"/summary?as_of={d}", OPS), 422, "validation_failed")
        err(call("GET", f"/exposures?as_of={d}", OPS), 422, "validation_failed")
        err(call("GET", f"/deployments/d1?as_of={d}", OPS), 422, "validation_failed")
    err(call("GET", f"/summary?as_of={highest + 1}", OPS), 422, "validation_failed")
    assert call("GET", f"/summary?as_of={highest}", OPS)[1] == call("GET", "/summary", OPS)[1]
    assert ex_asof(highest) == exps()
    assert dp_asof("d1", highest) == call("GET", "/deployments/d1", OPS)[1]["deployment"]
    # history made after the import is readable too
    rel(None, "libz", "1.0.1", day=9)
    assert call("GET", "/summary?as_of=9", OPS)[1]["day"] == 9
    assert call("GET", "/summary?as_of=8", OPS)[1]["day"] == 8
    err(call("GET", "/summary?as_of=6", OPS), 422, "validation_failed")


def test_T12_stage2_import_quarter_continues_with_plans_and_requirements(stage2):
    stage2_history(stage2)
    s, doc = stage2.call("GET", "/_test/export")
    reset()
    call("POST", "/_test/import", body=doc)
    rel("heron", "app", "1.0", requires=[req("libz", None, "3.0")])
    rel("heron", "libz", "3.0", day=8)
    scan("d1", [("heron", "libz", "1.0"), ("heron", "app", "1.0")], 9)
    e = [x for x in exps() if x["advisory_id"] == "A1"][0]
    assert e["via"] == ["app"] and e["opened_day"] == 2


def test_T12_garbage_stage2_document_changes_nothing(stage2):
    stage2_history(stage2)
    s, doc = stage2.call("GET", "/_test/export")
    rel(None, "keep", "1.0.0")
    bad = dict(doc)
    for k in list(bad):
        bad[k] = "garbage"
        break
    err(call("POST", "/_test/import", body=bad), 422, "validation_failed")
    err(call("POST", "/releases", FEED, {"package": "keep", "version": "1.0.0", "day": 0}), 409, "already_released")


def snapshot(days):
    out = {}
    for d in days:
        out[d] = (call("GET", f"/exposures?as_of={d}", OPS)[1], call("GET", f"/summary?as_of={d}", OPS)[1],
                  call("GET", f"/deployments/d1?as_of={d}", OPS)[1], call("GET", f"/deployments/d3?as_of={d}", OPS)[1])
    return out


def test_T13_stage3_roundtrip_keeps_requires_via_and_all_history():
    timeline()
    body = {"package": "libx", "version": "1.0.0", "day": 12, "requires": [req("libz", "1.0.0", "2.0.0")]}
    r1 = call("POST", "/releases", FEED, body, key="rx")
    before = snapshot(range(0, 13))
    present = (call("GET", "/summary", OPS)[1], exps())
    s, doc = call("GET", "/_test/export")
    assert s == 200
    reset()
    assert call("POST", "/_test/import", body=doc)[0] == 204
    assert snapshot(range(0, 13)) == before
    assert (call("GET", "/summary", OPS)[1], exps()) == present
    assert call("POST", "/releases", FEED, body, key="rx") == r1
    assert r1[1]["release"]["requires"] == [req("libz", "1.0.0", "2.0.0")]
    assert call("GET", "/_test/export")[1] == doc
    err(call("GET", "/summary?as_of=13", OPS), 422, "validation_failed")


def test_T13_requires_still_drive_via_and_plans_after_import():
    example_world()
    s, doc = call("GET", "/_test/export")
    before = exps()
    reset()
    assert call("POST", "/_test/import", body=doc)[0] == 204
    assert exps() == before
    s, b = plan(7, 3)
    assert ups_by_dep(b) == {"d1": {"api": "2.0.0", "worker": "2.0.0", "libz": "1.1.0"}}


# ================================================================ carry-over
def test_T15_stage2_shapes_still_hold_with_the_new_fields():
    r = call("POST", "/releases", FEED, {"ecosystem": "crane", "package": "libz", "version": "1.2-3", "day": 0})
    assert r[1]["release"] == {"ecosystem": "crane", "package": "libz", "version": "1.2-3", "day": 0, "requires": []}
    r = call("POST", "/yanks", FEED, {"ecosystem": "crane", "package": "libz", "version": "1.2-3", "day": 1})
    assert r[1] == {"yank": {"ecosystem": "crane", "package": "libz", "version": "1.2-3", "day": 1}}
    r = call("POST", "/freezes", OPS, {"deployment_id": "d1", "from": 2, "until": 3, "day": 2})
    assert r[1] == {"freeze": {"deployment_id": "d1", "from": 2, "until": 3, "day": 2}}


def test_T15_as_of_exposures_keep_the_ecosystem_ordering_and_fields():
    timeline()
    e = ex_asof(10)[0]
    assert list(e) == ["deployment_id", "advisory_id", "ecosystem", "package", "version", "via", "opened_day",
                       "fix_by", "exploited", "overdue", "accepted_until"] or set(e) == {
        "deployment_id", "advisory_id", "ecosystem", "package", "version", "via", "opened_day", "fix_by",
        "exploited", "overdue", "accepted_until"}


# ================================================================ T8 policy and T14 volume (gap tests)
def test_T8_set_with_fewest_upgrades_and_walk_again():
    reset(deployments=all_days(1))
    rel(None, "libz", "1.0.0", day=0)
    rel(None, "libz", "1.1.0", day=0)
    rel(None, "libz", "1.2.0", day=0)
    rel(None, "api", "1.0.0", day=0, requires=[req("libz", None, "1.1.0")])
    rel(None, "api", "1.1.0", day=0, requires=[req("libz", "1.1.0", "1.2.0")])
    rel(None, "api", "2.0.0", day=0, requires=[req("libz", "1.2.0", None)])
    rel(None, "other", "1.0.0", day=0)
    rel(None, "other", "2.0.0", day=0)
    adv("A1", None, "libz", [rng(None, "1.1.0")], sev=80, day=0)
    scan("d1", [(None, "libz", "1.0.0"), (None, "api", "1.0.0"), (None, "other", "1.0.0")], 0)
    s, b = plan(0, 10)
    assert s == 201
    ups = ups_by_dep(b).get("d1", {})
    assert len(b["plan"]["upgrades"]) == 2          # libz and api only, never "other"
    assert set(ups) == {"libz", "api"}
    assert (ups["libz"], ups["api"]) in [("1.1.0", "1.1.0"), ("1.2.0", "2.0.0")]
    scan("d1", [(None, "libz", ups["libz"]), (None, "api", ups["api"]), (None, "other", "1.0.0")], 0)
    assert exps() == []


def _volume_world(ndeps=30, npk=30, days=12):
    deps = [{"deployment_id": f"v{i}", "team_id": "t1", "criticality": 3, "windows": list(range(7))}
            for i in range(ndeps)]
    reset(deployments=deps)
    names = [f"pk{j:02d}" for j in range(npk)]
    for j, n in enumerate(names):
        for v in ("1.0.0", "2.0.0"):
            rs = [req(names[k], None, None) for k in range(j + 1, min(npk, j + 11))]
            rel("wren", n, v, day=0, requires=rs)
    adv("V1", "wren", names[-1], [rng(None, "2.0.0")], sev=90, day=0)
    for d in range(days + 1):
        for i in range(ndeps):
            if (i + d) % 4 == 0 or d == 0:
                scan(f"v{i}", [("wren", n, "1.0.0") for n in names], d)
    return names


def test_T14_plans_and_as_of_reads_at_volume_stay_under_a_second():
    names = _volume_world()
    t = time.time()
    s, b = plan(13, 40)
    assert s == 201 and time.time() - t < 1.0
    for as_of in (0, 6, 12):
        t = time.time()
        r = call("GET", f"/exposures?as_of={as_of}&limit=200", OPS)
        assert r[0] == 200 and time.time() - t < 1.0
        assert all(e["via"] == [names[0]] or e["via"] == ["pk00"] for e in r[1]["exposures"])
        t = time.time()
        assert call("GET", f"/summary?as_of={as_of}", OPS)[0] == 200 and time.time() - t < 1.0
        t = time.time()
        assert call("GET", f"/deployments/v1?as_of={as_of}", OPS)[0] == 200 and time.time() - t < 1.0
