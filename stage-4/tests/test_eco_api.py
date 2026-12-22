"""X2 black-box tests: ecosystems, shared slots, yanks, freezes, stage-1 import (stage-2 spec).

Run: BASE_URL=http://127.0.0.1:8000 pytest stage-2/tests/test_eco_api.py
Needs the stage-1 service source at <repo>/stage-1 only for the stage-1 import tests (skipped if absent).
"""
import itertools
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import pytest

from http_helpers import (DEFAULT_DEPS, DEFAULT_TEAMS, FEED, OPS, SCAN, T1, T2, call, err, reset,
                          reset_body)

ECOS = ["plain", "wren", "heron", "crane"]
_n = itertools.count()


@pytest.fixture(autouse=True)
def fresh():
    reset()
    yield


def uniq(prefix="p"):
    return f"{prefix}{next(_n)}"


def rng(i, f):
    return {"introduced": i, "fixed": f}


def cur():
    """The highest accepted day (days must never go backwards)."""
    return call("GET", "/summary", OPS)[1]["day"]


def rel(eco, pkg, ver, day=None, expect=201):
    b = {"package": pkg, "version": ver, "day": cur() if day is None else day}
    if eco is not None:
        b["ecosystem"] = eco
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


def scan(dep, entries, day, expect=200):
    """entries: list of (eco_or_None, pkg, ver)."""
    pk = []
    for e, p, v in entries:
        d = {"package": p, "version": v}
        if e is not None:
            d["ecosystem"] = e
        pk.append(d)
    r = call("POST", f"/deployments/{dep}/scans", SCAN, {"day": day, "packages": pk})
    assert r[0] == expect, (r, pk)
    return r


def exps(qs="", token=OPS):
    r = call("GET", "/exposures" + qs, token)
    assert r[0] == 200, r
    return r[1]["exposures"]


def plan(day, slots):
    return call("POST", "/plans", OPS, {"day": day, "slots": slots})


def all_days_deps(n=4, team="t1"):
    return [{"deployment_id": f"d{i}", "team_id": team, "criticality": 3, "windows": list(range(7))}
            for i in range(1, n + 1)]


def reset_deps(n=4):
    reset(deployments=all_days_deps(n))


# ================================================================ S1 / S2 / S3 ecosystem plumbing
def test_S1_default_ecosystem_is_plain_and_field_always_emitted():
    s, b = call("POST", "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0})
    assert s == 201 and b == {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0, "requires": []}}
    s, b = call("POST", "/releases", FEED, {"ecosystem": "plain", "package": "libz", "version": "1.0.1", "day": 0})
    assert s == 201 and b["release"]["ecosystem"] == "plain"


@pytest.mark.parametrize("eco", ["wren", "heron", "crane"])
def test_S3_release_carries_ecosystem_as_given(eco):
    ver = "2.0.0" if eco == "wren" else "2.0"
    s, b = call("POST", "/releases", FEED, {"ecosystem": eco, "package": "libz", "version": ver, "day": 0})
    assert s == 201 and b["release"]["ecosystem"] == eco


BAD_ECO = ["Wren", "", "npm", 5, None, ["plain"], True, {"a": 1}, "plain ", "PLAIN"]


@pytest.mark.parametrize("eco", BAD_ECO, ids=repr)
def test_S1_bad_ecosystem_422_on_release_advisory_scan_yank(eco):
    err(call("POST", "/releases", FEED, {"ecosystem": eco, "package": "libz", "version": "1.0.0", "day": 0}),
        422, "validation_failed")
    err(call("POST", "/advisories", FEED, {"advisory_id": "A1", "ecosystem": eco, "package": "libz",
                                           "ranges": [rng(None, None)], "severity": 1, "likelihood": 1, "day": 0}),
        422, "validation_failed")
    err(call("POST", "/deployments/d1/scans", SCAN, {"day": 0, "packages": [
        {"ecosystem": eco, "package": "libz", "version": "1.0.0"}]}), 422, "validation_failed")
    err(call("POST", "/yanks", FEED, {"ecosystem": eco, "package": "libz", "version": "1.0.0", "day": 0}),
        422, "validation_failed")


@pytest.mark.parametrize("eco", ["Wren", "", "npm", "plain,wren", "1", "heron "])
def test_S5_bad_exposure_filter_422(eco):
    from urllib.parse import quote
    err(call("GET", "/exposures?ecosystem=" + quote(eco), OPS), 422, "validation_failed")


def test_S2_same_name_in_two_ecosystems_are_two_packages():
    rel("wren", "libz", "1.0.0")
    rel("crane", "libz", "1.0")      # same name, other ecosystem: no clash
    rel("heron", "libz", "1.0")
    rel(None, "libz", "1.0.0")
    # but a duplicate inside an ecosystem is a clash
    rel("wren", "libz", "1.0.0", expect=409)
    rel("crane", "libz", "1.0", expect=409)
    rel(None, "libz", "1.0.0", expect=409)
    rel("plain", "libz", "1.0.0", expect=409)


def test_S2_release_of_one_ecosystem_is_unknown_in_another():
    rel("wren", "libz", "1.0.0")
    scan("d1", [("crane", "libz", "1.0")], 1, expect=409)
    scan("d1", [(None, "libz", "1.0.0")], 1, expect=409)
    r = scan("d1", [("wren", "libz", "1.0.0")], 1)
    assert r[1]["deployment"]["packages"] == [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]


def test_S2_deployment_runs_same_name_in_two_ecosystems_and_scan_dup_per_ecosystem():
    rel("wren", "libz", "1.0.0")
    rel("crane", "libz", "1.0")
    r = scan("d1", [("wren", "libz", "1.0.0"), ("crane", "libz", "1.0")], 1)
    assert [(p["ecosystem"], p["package"]) for p in r[1]["deployment"]["packages"]] == [
        ("crane", "libz"), ("wren", "libz")]
    # a package twice in ONE ecosystem is a duplicate, whatever the version text
    err(call("POST", "/deployments/d1/scans", SCAN, {"day": 1, "packages": [
        {"ecosystem": "crane", "package": "libz", "version": "1.0"},
        {"ecosystem": "crane", "package": "libz", "version": "1.0"}]}), 422, "validation_failed")
    err(call("POST", "/deployments/d1/scans", SCAN, {"day": 1, "packages": [
        {"package": "libz", "version": "1.0.0"}, {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]}),
        422, "validation_failed")


def test_S4_packages_ordered_by_ecosystem_then_package_string_order():
    entries = [("wren", "a", "1.0.0"), ("plain", "b", "1.0.0"), ("heron", "z", "1.0"), ("crane", "b", "1.0"),
               ("crane", "a", "1.0"), ("plain", "a", "1.0.0"), ("heron", "a-1", "1.0"), ("heron", "a", "1.0")]
    for e, p, v in entries:
        rel(e, p, v)
    r = scan("d1", entries, 1)
    got = [(p["ecosystem"], p["package"]) for p in r[1]["deployment"]["packages"]]
    assert got == sorted((e, p) for e, p, _ in entries)
    got2 = call("GET", "/deployments/d1", OPS)[1]["deployment"]["packages"]
    assert got2 == r[1]["deployment"]["packages"]


def test_S3_advisory_and_exposure_and_deployment_carry_ecosystem():
    rel("heron", "libz", "1.9")
    r = adv("A1", "heron", "libz", [rng("1.0", "2.0")], sev=95, day=1)
    assert r[1]["advisory"] == {"advisory_id": "A1", "ecosystem": "heron", "package": "libz",
                                "ranges": [rng("1.0", "2.0")], "severity": 95, "likelihood": 1,
                                "published_day": 1, "exploited_day": None, "amended_day": None, "withdrawn_day": None}
    scan("d1", [("heron", "libz", "1.9")], 2)
    e = exps()
    assert e == [{"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "heron", "package": "libz",
                  "version": "1.9", "opened_day": 2, "fix_by": 9, "exploited": False, "overdue": False, "via": ["libz"], "accepted_until": None}]
    assert call("GET", "/advisories/A1", OPS)[1]["advisory"]["ecosystem"] == "heron"
    assert call("GET", "/deployments/d1", OPS)[1]["deployment"]["packages"] == [
        {"ecosystem": "heron", "package": "libz", "version": "1.9"}]


def test_S2_advisory_only_exposes_its_own_ecosystem():
    for e, v in [("wren", "1.0.0"), ("crane", "1.0"), ("heron", "1.0"), (None, "1.0.0")]:
        rel(e, "libz", v)
    scan("d1", [("wren", "libz", "1.0.0"), ("crane", "libz", "1.0")], 1)
    scan("d2", [("heron", "libz", "1.0")], 1)
    scan("d3", [(None, "libz", "1.0.0")], 1)
    adv("A1", "wren", "libz", [rng(None, None)])
    got = [(e["deployment_id"], e["ecosystem"]) for e in exps()]
    assert got == [("d1", "wren")]
    adv("A2", "crane", "libz", [rng(None, None)])
    adv("A3", None, "libz", [rng(None, None)])
    got = [(e["deployment_id"], e["advisory_id"], e["ecosystem"]) for e in exps()]
    assert got == [("d1", "A1", "wren"), ("d1", "A2", "crane"), ("d3", "A3", "plain")]


def test_S2_publication_opens_exposure_per_ecosystem_only():
    rel("wren", "libz", "1.0.0")
    rel("crane", "libz", "1.0")
    scan("d1", [("wren", "libz", "1.0.0"), ("crane", "libz", "1.0")], 1)
    adv("A1", "crane", "libz", [rng(None, None)], sev=50, day=4)
    e = exps()
    assert len(e) == 1 and e[0]["ecosystem"] == "crane" and e[0]["opened_day"] == 4


def test_S5_ecosystem_filter_with_order_and_cursor():
    for e, v in [("wren", "1.0.0"), ("crane", "1.0"), ("heron", "1.0"), (None, "1.0.0")]:
        rel(e, "libz", v)
        adv(f"A-{e or 'default'}", e, "libz", [rng(None, None)])
    for d in ["d1", "d2", "d3"]:
        scan(d, [("wren", "libz", "1.0.0"), ("crane", "libz", "1.0"), ("heron", "libz", "1.0"),
                 (None, "libz", "1.0.0")], 1)
    assert len(exps()) == 12
    for e in ECOS:
        got = exps(f"?ecosystem={e}")
        assert [x["deployment_id"] for x in got] == ["d1", "d2", "d3"]
        assert all(x["ecosystem"] == e for x in got)
    assert [x["deployment_id"] for x in exps("?ecosystem=wren&limit=2")] == ["d1", "d2"]
    r = call("GET", "/exposures?ecosystem=wren&limit=2", OPS)[1]
    assert r["has_more"] is True
    r = call("GET", "/exposures?ecosystem=wren&after=d1/A-wren", OPS)[1]
    assert [x["deployment_id"] for x in r["exposures"]] == ["d2", "d3"] and r["has_more"] is False
    assert [x["deployment_id"] for x in exps("?ecosystem=heron&deployment_id=d2")] == ["d2"]
    # team scope still applies
    assert [(x["deployment_id"], x["ecosystem"]) for x in exps("?ecosystem=heron", T2)] == [("d3", "heron")]
    assert exps("?ecosystem=heron&deployment_id=d3", T2)[0]["deployment_id"] == "d3"
    assert [x["deployment_id"] for x in exps("?ecosystem=heron", T1)] == ["d1", "d2"]


def test_S5_empty_ecosystem_param_is_422():
    err(call("GET", "/exposures?ecosystem=", OPS), 422, "validation_failed")


# ================================================================ S6-S11 versions
VALID = {
    "plain": ["0.0.0", "1.2.3", "999999999.999999999.999999999"],
    "wren": ["0.0.0", "1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7", "1.0.0-0", "1.0.0-0a",
             "1.0.0-a-b", "1.0.0+001", "1.0.0--", "1.0.0+-", "1.0.0-alpha.1.beta", "1.0.0-999999999"],
    "heron": ["2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0", "0", "1.2.3.4.5", "0!1", "2.0a0",
              "2.0b10", "10", "999999999!999999999.0"],
    "crane": ["1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1", "0", "1.02", "1.0-00", "1.a~", "1~", "9a",
              "1.2-abc", "0:1", "000000001", "1.999999999", "1.2-000000001"],
}
INVALID = {
    "plain": ["1.0", "1.0.0-rc1", "01.0.0", "1.0.0.0", "", "v1.0.0", " 1.0.0", "1.0.0 ", 5, None],
    "wren": ["1.0", "1.0.0-", "1.0.0+", "1.0.0-01", "1.0.0-a..b", "01.0.0", "1.0.0-a_b", "1.0.0.0", "v1.0.0",
             "1.0.0-rc.1+", "1.0.0 ", "1.0.0-1234567890", "1.0.1000000000", "1.0.0-.a", "1.0.0-a.", "", 1,
             "1.0.0-rc.01", "1.0.0+a..b", "1.0.0+a_b", "-1.0.0"],
    "heron": ["", "1.2.3.4.5.6", "2.0a", "2.0.rc1", "2.0rc", "v2.0", "2.0-1", "2.0.post", "2.0a1.post1",
              "2.0.dev", "!1.0", "1!", "01.0", "1..0", "2.0 ", "1.0.1000000000", "2.0rc01", "2.0.1a",
              "1!2!3", "a1", "2.0+local", "2.0.post1.dev1", "1.0.", ".1"],
    "crane": ["", "a1", "-1", "1-", "1:", "1:2:3", "1.2-3-4", ":1", "1 2", "1_2", "1.0000000000",
              "1.2-1234567890", "1.2!3", "1.2-", "~1", "1.2:3", "a:1", "-", "1.2/3", 5],
}


@pytest.mark.parametrize("eco", ["wren", "heron", "crane", "plain"])
def test_S6_valid_versions_accepted_and_kept_as_written(eco):
    for i, v in enumerate(VALID[eco]):
        r = rel(None if eco == "plain" else eco, f"v{i}", v)
        assert r[1]["release"]["version"] == v and r[1]["release"]["ecosystem"] == eco


@pytest.mark.parametrize("eco", ["wren", "heron", "crane", "plain"])
def test_S6_invalid_versions_422_on_release(eco):
    for v in INVALID[eco]:
        err(call("POST", "/releases", FEED, {"ecosystem": eco, "package": "libz", "version": v, "day": 0}),
            422, "validation_failed")


@pytest.mark.parametrize("eco", ["wren", "heron", "crane"])
def test_S6_a_version_of_another_ecosystem_is_not_valid(eco):
    wrong = {"wren": "2.0", "heron": "1.0.0-rc.1", "crane": "v1.0"}[eco]
    err(call("POST", "/releases", FEED, {"ecosystem": eco, "package": "libz", "version": wrong, "day": 0}),
        422, "validation_failed")


def test_S6_plain_rejects_other_ecosystems_forms():
    for v in ["1.0", "1.0.0-rc.1", "1!2.0", "1.0.0+b"]:
        err(call("POST", "/releases", FEED, {"package": "libz", "version": v, "day": 0}), 422, "validation_failed")


def test_S6_length_limit_64():
    ok_wren = "1.0.0-" + "a" * 58            # 64 chars
    ok_crane = "1" + "a" * 63               # 64 chars
    assert len(ok_wren) == 64 and len(ok_crane) == 64
    rel("wren", "libz", ok_wren)
    rel("crane", "libz", ok_crane)
    for e, v in [("wren", "1.0.0-" + "a" * 59), ("crane", "1" + "a" * 64)]:
        err(call("POST", "/releases", FEED, {"ecosystem": e, "package": "libz", "version": v, "day": 0}),
            422, "validation_failed")
    # same limit in ranges, scans and yanks
    err(call("POST", "/advisories", FEED, {"advisory_id": "A", "ecosystem": "crane", "package": "libz",
                                           "ranges": [rng("1" + "a" * 64, None)], "severity": 1,
                                           "likelihood": 1, "day": 0}), 422, "validation_failed")
    err(call("POST", "/deployments/d1/scans", SCAN, {"day": 0, "packages": [
        {"ecosystem": "crane", "package": "libz", "version": "1" + "a" * 64}]}), 422, "validation_failed")
    err(call("POST", "/yanks", FEED, {"ecosystem": "crane", "package": "libz", "version": "1" + "a" * 64, "day": 0}),
        422, "validation_failed")
    adv("A1", "crane", "libz", [rng(None, ok_crane)])
    scan("d1", [("crane", "libz", ok_crane)], 1)


def test_S6_range_bounds_use_the_advisory_ecosystem():
    err(call("POST", "/advisories", FEED, {"advisory_id": "A", "ecosystem": "heron", "package": "libz",
                                           "ranges": [rng("1.0.0-rc.1", None)], "severity": 1, "likelihood": 1,
                                           "day": 0}), 422, "validation_failed")
    err(call("POST", "/advisories", FEED, {"advisory_id": "A", "package": "libz",
                                           "ranges": [rng("1.0", None)], "severity": 1, "likelihood": 1,
                                           "day": 0}), 422, "validation_failed")
    adv("A1", "wren", "libz", [rng("1.0.0-rc.1", "1.0.0+b")])
    adv("A2", "heron", "libz", [rng("0!1", "2.0.post1")])
    adv("A3", "crane", "libz", [rng("1:1.2-3", None)])


def test_S6_bad_scan_version_422_per_entry_ecosystem():
    rel("heron", "libz", "2.0")
    err(call("POST", "/deployments/d1/scans", SCAN, {"day": 1, "packages": [
        {"ecosystem": "wren", "package": "libz", "version": "2.0"}]}), 422, "validation_failed")


# ordering chains: ascending; every consecutive pair is checked via ranges
CHAINS = {
    "wren": ["1.0.0-alpha", "1.0.0-alpha.beta", "1.0.0-alpha.1", "1.0.0-beta", "1.0.0-beta.2",
             "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.10.0", "2.0.0"],
    "heron": ["2.0.dev0", "2.0a1", "2.0a2", "2.0b1", "2.0rc1", "2.0", "2.0.post1", "2.0.1", "2.1", "10.0",
              "1!0.1"],
    "crane": ["1.0~rc1", "1.0~rc1-1", "1.0", "1.0-1", "1.0a", "1.0.1", "1.0+dfsg", "1.1", "1.2", "1.10", "1:0.1"],
}
EQUALS = {
    "wren": [("1.0.0+a", "1.0.0+b"), ("1.0.0-rc.1+x", "1.0.0-rc.1"), ("1.0.0", "1.0.0+build.5")],
    "heron": [("2.0", "2.0.0"), ("2.0", "2.0.0.0.0"), ("1", "1.0"), ("0!1.0", "1.0"), ("1.2.dev3", "1.2.0.dev3")],
    "crane": [("1.2", "1.2-0"), ("1.2", "1.02"), ("1.2", "0:1.2"), ("1.0", "1.0-00"), ("1.2~a", "1.2~a-0"),
              ("1.002-01", "1.2-1")],
}


def exposed_when_running(eco, running, bound):
    """True when `running` is older than `bound` (via a (None, bound) range)."""
    pkg = uniq("o")
    aid = uniq("A")
    d = cur()
    r1 = call("POST", "/releases", FEED, {"ecosystem": eco, "package": pkg, "version": running, "day": d})
    assert r1[0] in (201, 409)
    call("POST", "/releases", FEED, {"ecosystem": eco, "package": pkg, "version": bound, "day": d})
    adv(aid, eco, pkg, [rng(None, bound)])
    scan("d1", [(eco, pkg, running)], d)
    return len(exps("?deployment_id=d1")) == 1


def exposed_from(eco, running, intro):
    """True when `running` >= intro (via a (intro, None) range)."""
    pkg = uniq("o")
    d = cur()
    call("POST", "/releases", FEED, {"ecosystem": eco, "package": pkg, "version": running, "day": d})
    adv(uniq("A"), eco, pkg, [rng(intro, None)])
    scan("d1", [(eco, pkg, running)], d)
    return len(exps("?deployment_id=d1")) == 1


@pytest.mark.parametrize("eco", ["wren", "heron", "crane"])
def test_S9_S10_S11_ordering_chain(eco):
    chain = CHAINS[eco]
    for a, b in zip(chain, chain[1:]):
        assert exposed_when_running(eco, a, b), f"{eco}: {a} should be older than {b}"
        assert not exposed_when_running(eco, b, a), f"{eco}: {b} should not be older than {a}"
        assert not exposed_when_running(eco, a, a), f"{eco}: {a} is not older than itself"
        assert exposed_from(eco, b, a), f"{eco}: {b} >= {a}"
        assert not exposed_from(eco, a, b), f"{eco}: {a} < {b}"


@pytest.mark.parametrize("eco", ["wren", "heron", "crane"])
def test_S7_same_version_written_differently(eco):
    for a, b in EQUALS[eco]:
        assert not exposed_when_running(eco, a, b), (eco, a, b)
        assert not exposed_when_running(eco, b, a), (eco, b, a)
        assert exposed_from(eco, a, b), (eco, a, b)      # a >= b
        assert exposed_from(eco, b, a), (eco, b, a)


@pytest.mark.parametrize("eco", ["wren", "heron", "crane"])
def test_S7_duplicate_release_by_same_version_is_409(eco):
    for a, b in EQUALS[eco]:
        pkg = uniq("d")
        rel(eco, pkg, a)
        rel(eco, pkg, b, expect=409)
        err(call("POST", "/releases", FEED, {"ecosystem": eco, "package": pkg, "version": b, "day": 0}),
            409, "already_released")


@pytest.mark.parametrize("eco", ["wren", "heron", "crane"])
def test_S6_range_with_bounds_equal_by_order_is_422(eco):
    for a, b in EQUALS[eco]:
        err(call("POST", "/advisories", FEED, {"advisory_id": uniq("A"), "ecosystem": eco, "package": "libz",
                                               "ranges": [rng(a, b)], "severity": 1, "likelihood": 1, "day": 0}),
            422, "validation_failed")
    a, b = CHAINS[eco][1], CHAINS[eco][0]
    err(call("POST", "/advisories", FEED, {"advisory_id": uniq("A"), "ecosystem": eco, "package": "libz",
                                           "ranges": [rng(a, b)], "severity": 1, "likelihood": 1, "day": 0}),
        422, "validation_failed")


def test_S7_scan_by_equal_version_text_finds_the_release_and_keeps_scan_text():
    rel("heron", "libz", "2.0.0")
    adv("A1", "heron", "libz", [rng(None, "3.0")])
    r = scan("d1", [("heron", "libz", "2.0")], 1)
    assert r[1]["deployment"]["packages"] == [{"ecosystem": "heron", "package": "libz", "version": "2.0"}]
    e = exps()
    assert len(e) == 1 and e[0]["version"] == "2.0"
    rel("crane", "c", "1.2")
    scan("d2", [("crane", "c", "1.2-0")], 1)
    assert call("GET", "/deployments/d2", OPS)[1]["deployment"]["packages"][0]["version"] == "1.2-0"
    rel("wren", "w", "1.0.0+a")
    scan("d3", [("wren", "w", "1.0.0+zzz")], 1)
    assert call("GET", "/deployments/d3", OPS)[1]["deployment"]["packages"][0]["version"] == "1.0.0+zzz"


def test_S8_records_keep_text_as_written():
    r = rel("heron", "libz", "2.0.0")
    assert r[1]["release"]["version"] == "2.0.0"
    a = adv("A1", "heron", "libz", [rng("1.0.0", "2.0"), rng("0!3", None)])
    assert a[1]["advisory"]["ranges"] == [rng("1.0.0", "2.0"), rng("0!3", None)]
    assert call("GET", "/advisories/A1", OPS)[1]["advisory"]["ranges"] == [rng("1.0.0", "2.0"), rng("0!3", None)]


def test_S7_range_containment_uses_order_not_text():
    rel("heron", "libz", "1.5")
    rel("heron", "libz", "2.0")
    adv("A1", "heron", "libz", [rng("1.0.0.0", "2.0.0")])
    scan("d1", [("heron", "libz", "1.5.0")], 1)
    assert len(exps()) == 1
    scan("d1", [("heron", "libz", "2.0")], 2)        # == fixed: outside
    assert exps() == []


def test_S9_wren_build_metadata_ignored_in_range():
    rel("wren", "libz", "1.0.0+x")
    adv("A1", "wren", "libz", [rng("1.0.0", "1.0.1")])
    scan("d1", [("wren", "libz", "1.0.0+x")], 1)
    assert len(exps()) == 1
    scan("d1", [], 2)
    adv("A2", "wren", "libz", [rng("1.0.0+q", "1.0.0+r")], expect=422)


def test_S11_crane_tilde_and_epoch_in_ranges():
    rel("crane", "libz", "1.0~rc1")
    rel("crane", "libz", "1.0")
    adv("A1", "crane", "libz", [rng(None, "1.0")])
    scan("d1", [("crane", "libz", "1.0~rc1")], 1)
    assert len(exps()) == 1
    scan("d1", [("crane", "libz", "1.0")], 2)
    assert exps() == []


# ================================================================ S12 plan slots
def exposed_world(eco, versions, fixed, n_deps=3, pkg="libz"):
    """n deployments running versions[0]; advisory fixed at `fixed`."""
    for v in versions:
        rel(eco, pkg, v)
    adv(uniq("A"), eco, pkg, [rng(None, fixed)])
    for i in range(1, n_deps + 1):
        scan(f"d{i}", [(eco, pkg, versions[0])], 1)


@pytest.mark.parametrize("eco,vs", [("wren", ["1.0.0", "2.0.0"]), ("heron", ["1.0", "2.0"]),
                                    ("crane", ["1.0", "2.0"])])
def test_S12_same_package_same_version_shares_one_slot(eco, vs):
    reset_deps(4)
    exposed_world(eco, vs, vs[1], n_deps=4)
    s, b = plan(10, 1)
    assert s == 201
    ups = b["plan"]["upgrades"]
    assert sorted(u["deployment_id"] for u in ups) == ["d1", "d2", "d3", "d4"]
    assert {(u["ecosystem"], u["package"], u["version"]) for u in ups} == {(eco, "libz", vs[1])}


def test_S12_plain_upgrades_take_a_slot_each():
    reset_deps(4)
    exposed_world("plain", ["1.0.0", "2.0.0"], "2.0.0", n_deps=4)
    for slots, want in [(1, 1), (2, 2), (3, 3)]:
        reset_deps(4)
        exposed_world("plain", ["1.0.0", "2.0.0"], "2.0.0", n_deps=4)
        s, b = plan(10, slots)
        assert len(b["plan"]["upgrades"]) == want
    reset_deps(4)
    exposed_world("plain", ["1.0.0", "2.0.0"], "2.0.0", n_deps=4)
    assert len(plan(10, 50)[1]["plan"]["upgrades"]) == 4


def test_S12_different_versions_or_ecosystems_take_separate_slots():
    reset_deps(4)
    # heron libz: d1,d2 -> 2.0 ; d3 runs 1.5 and an advisory only closed by 2.1
    for v in ["1.0", "1.5", "2.0", "2.1"]:
        rel("heron", "libz", v)
    adv("A1", "heron", "libz", [rng(None, "2.0")])
    adv("A2", "heron", "libz", [rng("1.5", "2.1")], sev=10)
    scan("d1", [("heron", "libz", "1.0")], 1)
    scan("d2", [("heron", "libz", "1.0")], 1)
    scan("d3", [("heron", "libz", "1.5")], 1)
    rel("crane", "libz", "1.0")
    rel("crane", "libz", "2.0")
    adv("A3", "crane", "libz", [rng(None, "2.0")])
    scan("d4", [("crane", "libz", "1.0")], 1)
    s, b = plan(10, 3)
    ups = b["plan"]["upgrades"]
    groups = {(u["ecosystem"], u["package"], u["version"]) for u in ups}
    # every exposure is closed within 3 slots (a plan may use fewer slots by moving d1, d2 and d3 to 2.1)
    assert len(groups) <= 3
    by = {(u["deployment_id"], u["ecosystem"]): u["version"] for u in ups}
    assert set(by) == {("d1", "heron"), ("d2", "heron"), ("d3", "heron"), ("d4", "crane")}
    assert by[("d3", "heron")] == "2.1"                          # only 2.1 closes both A1 and A2 on d3
    assert by[("d1", "heron")] in ("2.0", "2.1") and by[("d2", "heron")] in ("2.0", "2.1")
    assert by[("d4", "crane")] == "2.0"
    s, b = call("POST", "/plans", OPS, {"day": 11, "slots": 2})
    # nothing opens until a scan; day 11 plan repeats the same exposures: at most 2 slots used
    ups = b["plan"]["upgrades"]
    groups = {(u["ecosystem"], u["package"], u["version"]) for u in ups}
    assert len(groups) <= 2


def test_S12_slots_never_exceeded_even_with_many_deployments():
    reset_deps(4)
    for e, vs in [("wren", ["1.0.0", "2.0.0"]), ("heron", ["1.0", "2.0"]), ("crane", ["1.0", "2.0"])]:
        for v in vs:
            rel(e, "libz", v)
        adv(uniq("A"), e, "libz", [rng(None, vs[1])])
    for i in range(1, 5):
        scan(f"d{i}", [("wren", "libz", "1.0.0"), ("heron", "libz", "1.0"), ("crane", "libz", "1.0")], 1)
    s, b = plan(10, 2)
    ups = b["plan"]["upgrades"]
    groups = {(u["ecosystem"], u["package"], u["version"]) for u in ups}
    assert len(groups) == 2 and len(ups) == 8       # two groups full of 4 deployments each
    seen = {(u["deployment_id"], u["ecosystem"], u["package"]) for u in ups}
    assert len(seen) == len(ups)


def test_S12_rule4_shared_slot_is_free_to_fill_when_slots_exhausted():
    reset_deps(3)
    exposed_world("heron", ["1.0", "2.0"], "2.0", n_deps=3)
    assert len(plan(10, 1)[1]["plan"]["upgrades"]) == 3     # all three ride one slot


def test_S12_slots_zero_and_one_per_deployment_package():
    reset_deps(2)
    exposed_world("wren", ["1.0.0", "1.5.0", "2.0.0"], "2.0.0", n_deps=2)
    adv(uniq("A"), "wren", "libz", [rng(None, "1.5.0")])
    assert plan(10, 0)[1]["plan"]["upgrades"] == []
    reset_deps(2)
    exposed_world("wren", ["1.0.0", "1.5.0", "2.0.0"], "2.0.0", n_deps=2)
    adv(uniq("A"), "wren", "libz", [rng(None, "1.5.0")])
    ups = plan(10, 5)[1]["plan"]["upgrades"]
    assert sorted((u["deployment_id"], u["package"]) for u in ups) == [("d1", "libz"), ("d2", "libz")]


def test_S12_plan_upgrade_is_in_ecosystem_order_and_names_release_as_released():
    reset_deps(1)
    rel("heron", "libz", "1.0")
    rel("heron", "libz", "2.0.0")
    adv("A1", "heron", "libz", [rng(None, "2.0")])      # 2.0.0 == 2.0, outside the range
    scan("d1", [("heron", "libz", "1.0")], 1)
    ups = plan(10, 3)[1]["plan"]["upgrades"]
    assert ups == [{"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "2.0.0"}]
    reset_deps(1)
    rel("crane", "libz", "1.0")
    rel("crane", "libz", "2:0.1-0")
    adv("A1", "crane", "libz", [rng(None, "2:0.1")])
    scan("d1", [("crane", "libz", "1.0")], 1)
    assert plan(10, 3)[1]["plan"]["upgrades"][0]["version"] == "2:0.1-0"


def test_S12_upgrade_target_is_newer_by_ecosystem_order_not_text():
    reset_deps(1)
    for v in ["1.9", "1.10"]:
        rel("crane", "libz", v)
    adv("A1", "crane", "libz", [rng(None, "1.10")])
    scan("d1", [("crane", "libz", "1.9")], 1)
    ups = plan(10, 3)[1]["plan"]["upgrades"]
    assert ups == [{"deployment_id": "d1", "ecosystem": "crane", "package": "libz", "version": "1.10"}]


def test_S12_no_upgrade_to_same_version_written_differently():
    reset_deps(1)
    rel("heron", "libz", "2.0")
    rel("heron", "libz", "2.1")
    adv("A1", "heron", "libz", [rng("2.0.0", "2.1")])
    scan("d1", [("heron", "libz", "2.0.0.0")], 1)
    ups = plan(10, 3)[1]["plan"]["upgrades"]
    assert ups == [{"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "2.1"}]


def test_S12_prerelease_target_chosen_when_it_is_the_oldest_closing():
    reset_deps(1)
    for v in ["1.0.0", "2.0.0-rc.1", "2.0.0"]:
        rel("wren", "libz", v)
    adv("A1", "wren", "libz", [rng(None, "2.0.0-rc.1")])
    scan("d1", [("wren", "libz", "1.0.0")], 1)
    ups = plan(10, 3)[1]["plan"]["upgrades"]
    assert len(ups) == 1 and ups[0]["version"] in ("2.0.0-rc.1", "2.0.0")


# ================================================================ S13 yanks
def yank(eco, pkg, ver, day=0, key="auto", token=FEED):
    b = {"package": pkg, "version": ver, "day": day}
    if eco is not None:
        b["ecosystem"] = eco
    return call("POST", "/yanks", token, b, key=key)


def test_S13_yank_shape_and_equal_version_and_as_released():
    rel("heron", "libz", "2.0")
    s, b = yank("heron", "libz", "2.0.0", 9)
    assert s == 200 and b == {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 9}}
    rel(None, "libz", "1.0.0")
    s, b = yank(None, "libz", "1.0.0", 9)
    assert s == 200 and b["yank"] == {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 9}
    rel("wren", "w", "1.0.0+a")
    s, b = yank("wren", "w", "1.0.0+b", 10)
    assert s == 200 and b["yank"]["version"] == "1.0.0+a"


def test_S13_unknown_release_and_already_yanked():
    err(yank("heron", "libz", "2.0"), 409, "unknown_release")
    rel("heron", "libz", "2.0")
    err(yank("wren", "libz", "2.0.0"), 409, "unknown_release")      # other ecosystem
    err(yank("heron", "libz", "2.1"), 409, "unknown_release")
    assert yank("heron", "libz", "2.0")[0] == 200
    err(yank("heron", "libz", "2.0"), 409, "already_yanked")
    err(yank("heron", "libz", "2.0.0"), 409, "already_yanked")      # same version, other spelling
    rel("crane", "libz", "2.0")
    assert yank("crane", "libz", "2.0")[0] == 200                   # other ecosystem is separate


@pytest.mark.parametrize("body", [
    {"package": "libz", "version": "2.0"},                 # no day
    {"package": "libz", "day": 1}, {"version": "2.0", "day": 1},
    {"package": "libz", "version": "2.0", "day": -1}, {"package": "libz", "version": "2.0", "day": "1"},
    {"package": "libz", "version": "2.0", "day": 1, "x": 1},
    {"package": "Libz", "version": "2.0", "day": 1}, {"package": "libz", "version": "bad!", "day": 1},
    [], "x",
])
def test_S13_bad_yank_body_422(body):
    rel("heron", "libz", "2.0")
    err(call("POST", "/yanks", FEED, dict(body) if isinstance(body, dict) else body, key="k"), 422,
        "validation_failed")


def test_S13_callers_and_check_order():
    rel(None, "libz", "1.0.0")
    b = {"package": "libz", "version": "1.0.0", "day": 1}
    err(call("POST", "/yanks", None, b), 401, "unauthenticated")
    err(call("POST", "/yanks", "nope", b), 401, "unauthenticated")
    for tok in [OPS, SCAN, T1]:
        err(call("POST", "/yanks", tok, b), 403, "forbidden")
    err(call("POST", "/yanks", OPS, {"junk": 1}), 403, "forbidden")
    err(call("POST", "/yanks", FEED, {"junk": 1}), 422, "validation_failed")
    # body 422 beats stale beats state conflict
    rel(None, "other", "1.0.0", day=20)
    err(call("POST", "/yanks", FEED, {"package": "libz", "version": "bad", "day": 1}), 422, "validation_failed")
    err(yank(None, "libz", "1.0.0", 1), 409, "stale_time")
    err(yank(None, "nope", "1.0.0", 25), 409, "unknown_release")


def test_S13_idempotency_key_required_replay_reuse_scope():
    rel("heron", "libz", "2.0")
    b = {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 3}
    err(call("POST", "/yanks", FEED, b, key=None), 422, "validation_failed")
    err(call("POST", "/yanks", FEED, b, key=""), 422, "validation_failed")
    err(call("POST", "/yanks", FEED, b, key="k" * 201), 422, "validation_failed")
    r1 = call("POST", "/yanks", FEED, b, key="yk")
    assert r1[0] == 200 and call("POST", "/yanks", FEED, b, key="yk") == r1
    err(call("POST", "/yanks", FEED, dict(b, day=4), key="yk"), 409, "idempotency_key_reuse")
    err(call("POST", "/releases", FEED, {"package": "z", "version": "1.0.0", "day": 3}, key="yk"),
        409, "idempotency_key_reuse")
    # a refusal is replayed too, and a replay beats stale_time
    r2 = call("POST", "/yanks", FEED, b, key="yk2")
    assert r2[0] == 409 and r2[1]["error"]["code"] == "already_yanked"
    rel(None, "later", "1.0.0", day=40)
    assert call("POST", "/yanks", FEED, b, key="yk") == r1
    assert call("POST", "/yanks", FEED, b, key="yk2") == r2
    # keys are per caller
    r3 = call("POST", "/plans", OPS, {"day": 41, "slots": 1}, key="yk")
    assert r3[0] == 201


def test_S13_stale_time_and_day_semantics():
    rel("heron", "libz", "2.0", day=10)
    err(yank("heron", "libz", "2.0", 9), 409, "stale_time")
    assert yank("heron", "libz", "2.0", 10)[0] == 200
    rel("heron", "libz", "3.0", day=10)
    assert call("GET", "/summary", OPS)[1]["day"] == 10
    assert yank("heron", "libz", "3.0", 15)[0] == 200
    assert call("GET", "/summary", OPS)[1]["day"] == 15
    rel("heron", "libz", "4.0", day=14, expect=409)        # day went to 15 with the yank
    # a refused yank does not raise the day
    err(yank("heron", "nope", "1.0", 99), 409, "unknown_release")
    assert call("GET", "/summary", OPS)[1]["day"] == 15


def test_S13_yanked_release_never_chosen_by_plan_and_scan_may_still_report_it():
    reset_deps(1)
    for v in ["1.0", "2.0", "2.1"]:
        rel("heron", "libz", v)
    adv("A1", "heron", "libz", [rng(None, "2.0")])
    scan("d1", [("heron", "libz", "1.0")], 1)
    assert yank("heron", "libz", "2.0", 2)[0] == 200
    ups = plan(7, 3)[1]["plan"]["upgrades"]
    assert ups == [{"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "2.1"}]
    # a scan may still report the yanked release
    r = scan("d1", [("heron", "libz", "2.0")], 8)
    assert r[1]["deployment"]["packages"][0]["version"] == "2.0"


def test_S13_all_closing_versions_yanked_means_no_upgrade():
    reset_deps(1)
    for v in ["1.0", "2.0"]:
        rel("heron", "libz", v)
    adv("A1", "heron", "libz", [rng(None, "2.0")])
    scan("d1", [("heron", "libz", "1.0")], 1)
    yank("heron", "libz", "2.0", 2)
    assert plan(7, 3)[1]["plan"]["upgrades"] == []


def test_S13_yank_does_not_touch_exposures_or_running_packages():
    reset_deps(1)
    for v in ["1.0", "2.0"]:
        rel("heron", "libz", v)
    adv("A1", "heron", "libz", [rng(None, "2.0")])
    scan("d1", [("heron", "libz", "1.0")], 1)
    before = exps()
    yank("heron", "libz", "1.0", 2)
    assert exps() == before
    assert call("GET", "/deployments/d1", OPS)[1]["deployment"]["packages"][0]["version"] == "1.0"


def test_S13_yank_only_blocks_that_ecosystem():
    reset_deps(1)
    for e in ["heron", "crane"]:
        for v in ["1.0", "2.0"]:
            rel(e, "libz", v)
        adv(uniq("A"), e, "libz", [rng(None, "2.0")])
    scan("d1", [("heron", "libz", "1.0"), ("crane", "libz", "1.0")], 1)
    yank("heron", "libz", "2.0", 2)
    ups = plan(7, 5)[1]["plan"]["upgrades"]
    assert [(u["ecosystem"], u["version"]) for u in ups] == [("crane", "2.0")]


def test_S13_yank_plan_effect_applies_from_the_yank_not_before():
    reset_deps(1)
    for v in ["1.0", "2.0"]:
        rel("heron", "libz", v)
    adv("A1", "heron", "libz", [rng(None, "2.0")])
    scan("d1", [("heron", "libz", "1.0")], 1)
    assert len(plan(7, 3)[1]["plan"]["upgrades"]) == 1      # day 7, before the yank
    yank("heron", "libz", "2.0", 8)
    assert plan(14, 3)[1]["plan"]["upgrades"] == []


# ================================================================ S14 freezes
def freeze(dep, frm, until, day, token=OPS, key="auto"):
    return call("POST", "/freezes", token, {"deployment_id": dep, "from": frm, "until": until, "day": day}, key=key)


def test_S14_freeze_shape_ops_and_team():
    s, b = freeze("d1", 12, 15, 10)
    assert s == 201 and b == {"freeze": {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}}
    s, b = freeze("d2", 12, 12, 12, token=T1)
    assert s == 201 and b["freeze"]["from"] == 12 == b["freeze"]["until"]
    s, b = freeze("d1", 13, 14, 13, token=T1)
    assert s == 201


def test_S14_validation():
    for body in [
        {"deployment_id": "d1", "from": 9, "until": 15, "day": 10},        # from < day
        {"deployment_id": "d1", "from": 12, "until": 11, "day": 10},       # until < from
        {"deployment_id": "d1", "from": -1, "until": 5, "day": 0},
        {"deployment_id": "d1", "from": 1.5, "until": 5, "day": 0},
        {"deployment_id": "d1", "from": "1", "until": 5, "day": 0},
        {"deployment_id": "d1", "from": True, "until": 5, "day": 0},
        {"deployment_id": "d1", "from": 1, "until": 5},
        {"deployment_id": "d1", "from": 1, "day": 0},
        {"deployment_id": "d1", "until": 5, "day": 0},
        {"from": 1, "until": 5, "day": 0},
        {"deployment_id": "d1", "from": 1, "until": 5, "day": 0, "x": 1},
        {"deployment_id": 5, "from": 1, "until": 5, "day": 0},
        {"deployment_id": "bad id", "from": 1, "until": 5, "day": 0},
        [], "x",
    ]:
        err(call("POST", "/freezes", OPS, body), 422, "validation_failed")
    assert freeze("d1", 10, 10, 10)[0] == 201                 # from == day, until == from
    assert call("GET", "/summary", OPS)[1]["day"] == 10


def test_S14_unknown_and_other_teams_deployment_404():
    err(freeze("zzz", 1, 2, 0), 404, "not_found")
    err(freeze("zzz", 1, 2, 0, token=T1), 404, "not_found")
    err(freeze("d3", 1, 2, 0, token=T1), 404, "not_found")        # t2's deployment
    err(freeze("d1", 1, 2, 0, token=T2), 404, "not_found")
    assert freeze("d3", 1, 2, 0, token=T2)[0] == 201
    assert freeze("d3", 1, 2, 0, token=OPS)[0] == 201             # ops may freeze any


def test_S14_callers_and_order():
    b = {"deployment_id": "d1", "from": 1, "until": 2, "day": 0}
    err(call("POST", "/freezes", None, b), 401, "unauthenticated")
    err(call("POST", "/freezes", "nope", b), 401, "unauthenticated")
    err(call("POST", "/freezes", FEED, b), 403, "forbidden")
    err(call("POST", "/freezes", SCAN, b), 403, "forbidden")
    err(call("POST", "/freezes", FEED, {"junk": 1}), 403, "forbidden")
    # path/ids (404) before body (422)?  the deployment id is in the body; body validation first
    err(call("POST", "/freezes", OPS, {"deployment_id": "zzz", "from": 1}), 422, "validation_failed")
    err(call("POST", "/freezes", OPS, {"deployment_id": "zzz", "from": 1, "until": 2, "day": 0}), 404, "not_found")


def test_S14_stale_and_day_raise():
    rel(None, "libz", "1.0.0", day=10)
    err(freeze("d1", 12, 13, 9), 409, "stale_time")
    s, _ = freeze("d1", 12, 13, 11)
    assert s == 201 and call("GET", "/summary", OPS)[1]["day"] == 11
    err(freeze("d1", 12, 13, 10), 409, "stale_time")
    err(freeze("zzz", 12, 13, 0), 404, "not_found")      # 404 beats stale


def test_S14_idempotency():
    b = {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}
    err(call("POST", "/freezes", OPS, b, key=None), 422, "validation_failed")
    err(call("POST", "/freezes", T1, b, key=None), 422, "validation_failed")
    r1 = call("POST", "/freezes", OPS, b, key="fk")
    assert r1[0] == 201 and call("POST", "/freezes", OPS, b, key="fk") == r1
    err(call("POST", "/freezes", OPS, dict(b, until=16), key="fk"), 409, "idempotency_key_reuse")
    r2 = call("POST", "/freezes", T1, b, key="fk")        # a team's key scope is its own
    assert r2[0] == 201 and call("POST", "/freezes", T1, b, key="fk") == r2
    rel(None, "libz", "1.0.0", day=50)
    assert call("POST", "/freezes", OPS, b, key="fk") == r1       # replay beats stale_time
    # a rotated team token keeps the team's keys
    assert call("POST", "/tokens", OPS, {"team_id": "t1", "token": "t1-new", "day": 51})[0] == 200
    assert call("POST", "/freezes", "t1-new", b, key="fk") == r2


def frozen_world():
    reset(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
                       {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]}])
    for v in ["1.0", "2.0"]:
        rel("heron", "libz", v)
    adv("A1", "heron", "libz", [rng(None, "2.0")])
    scan("d1", [("heron", "libz", "1.0")], 1)
    scan("d2", [("heron", "libz", "1.0")], 1)


def test_S14_frozen_deployment_gets_no_upgrade_on_frozen_days_inclusive():
    frozen_world()
    assert freeze("d1", 5, 7, 2)[0] == 201
    for day, expect_d1 in [(4, True), (5, False), (6, False), (7, False), (8, True)]:
        ups = plan(day, 10)[1]["plan"]["upgrades"]
        deps = sorted(u["deployment_id"] for u in ups)
        assert ("d1" in deps) == expect_d1, (day, deps)
        assert "d2" in deps


def test_S14_multiple_freezes_union_and_team_freeze_counts():
    frozen_world()
    assert freeze("d1", 5, 5, 2)[0] == 201
    assert freeze("d1", 9, 10, 3, token=T1)[0] == 201
    got = {}
    for day in [4, 5, 6, 9, 10, 11]:
        ups = plan(day, 10)[1]["plan"]["upgrades"]
        got[day] = "d1" in {u["deployment_id"] for u in ups}
    assert got == {4: True, 5: False, 6: True, 9: False, 10: False, 11: True}


def test_S14_freeze_overrides_windows_and_does_not_touch_exposures():
    frozen_world()
    before = exps()
    freeze("d1", 5, 9, 2)
    assert exps() == before
    s, b = plan(6, 10)
    assert [u["deployment_id"] for u in b["plan"]["upgrades"]] == ["d2"]


def test_S14_frozen_deployment_does_not_use_up_slots():
    frozen_world()
    freeze("d1", 5, 5, 2)
    ups = plan(5, 1)[1]["plan"]["upgrades"]
    assert [u["deployment_id"] for u in ups] == ["d2"]


def test_S14_freeze_survives_export_import():
    frozen_world()
    freeze("d1", 5, 5, 2)
    s, doc = call("GET", "/_test/export")
    assert s == 200
    reset()
    assert call("POST", "/_test/import", body=doc)[0] == 204
    ups = plan(5, 10)[1]["plan"]["upgrades"]
    assert [u["deployment_id"] for u in ups] == ["d2"]


def test_S13_yank_survives_export_import():
    frozen_world()
    rel("heron", "libz", "2.1")
    yank("heron", "libz", "2.0", 2)
    s, doc = call("GET", "/_test/export")
    reset()
    assert call("POST", "/_test/import", body=doc)[0] == 204
    ups = plan(7, 3)[1]["plan"]["upgrades"]
    assert ups and all(u["version"] == "2.1" for u in ups)
    err(yank("heron", "libz", "2.0", 8), 409, "already_yanked")


def test_S3_stage2_export_import_roundtrip_with_ecosystems():
    for e, v in [("wren", "1.0.0+a"), ("crane", "1.2-0"), ("heron", "2.0.0"), (None, "1.0.0")]:
        rel(e, "libz", v)
    adv("A1", "crane", "libz", [rng(None, "1.3")])
    scan("d1", [("crane", "libz", "1.2-0"), ("wren", "libz", "1.0.0+a")], 2)
    freeze("d1", 5, 6, 3)
    yank("wren", "libz", "1.0.0", 4)
    plan(8, 2)
    s, doc = call("GET", "/_test/export")
    snap = (exps(), call("GET", "/summary", OPS)[1], call("GET", "/deployments/d1", OPS)[1])
    reset()
    assert call("POST", "/_test/import", body=doc)[0] == 204
    assert (exps(), call("GET", "/summary", OPS)[1], call("GET", "/deployments/d1", OPS)[1]) == snap
    assert call("GET", "/_test/export")[1] == doc
    err(plan(8, 1), 409, "already_planned")


def test_S15_foreign_document_still_422():
    rel(None, "libz", "1.0.0")
    snap = exps()
    for doc in [{}, [], {"foo": 1}, {"teams": "x"}]:
        err(call("POST", "/_test/import", raw=json.dumps(doc)), 422, "validation_failed")
    assert call("GET", "/summary", OPS)[1]["day"] == 0
    err(call("POST", "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0}), 409, "already_released")


# ================================================================ S15 import of a stage-1 export
STAGE1 = Path(__file__).resolve().parents[2] / "stage-1"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Stage1:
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
        req = urllib.request.Request(self.base + path, data=json.dumps(body).encode() if body is not None else None,
                                     method=method, headers=h)
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                t = r.read().decode()
                return r.status, json.loads(t) if t else None
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode())


@pytest.fixture()
def stage1():
    if not (STAGE1 / "app" / "main.py").exists():
        pytest.skip("stage-1 service source not found")
    port = free_port()
    data = tempfile.mkdtemp()
    env = dict(os.environ, PORT=str(port), DATA_DIR=data)
    proc = subprocess.Popen([sys.executable, str(STAGE1 / "app" / "main.py")], cwd=str(STAGE1), env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    svc = Stage1(port, proc)
    try:
        for _ in range(100):
            try:
                if svc.call("GET", "/health")[0] == 200:
                    break
            except Exception:
                time.sleep(0.1)
        else:
            pytest.fail("stage-1 service did not start")
        yield svc
    finally:
        proc.terminate()
        try:
            proc.wait(5)
        except Exception:
            proc.kill()


def test_S15_stage1_export_is_imported_and_replays_repeat_exactly(stage1):
    s1 = stage1
    assert s1.call("POST", "/_test/reset", body=reset_body())[0] == 204
    plain = []

    def post(path, tok, body, key):
        r = s1.call("POST", path, tok, body, key)
        plain.append((path, tok, body, key, r))
        return r

    for v in ["1.0.0", "1.1.0", "2.0.0"]:
        assert post("/releases", FEED, {"package": "libz", "version": v, "day": 0}, f"r{v}")[0] == 201
    assert post("/advisories", FEED, {"advisory_id": "A1", "package": "libz", "ranges": [rng(None, "2.0.0")],
                                      "severity": 95, "likelihood": 5, "day": 1}, "adv1")[0] == 201
    assert post("/deployments/d1/scans", SCAN, {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
                "scan1")[0] == 200
    assert post("/deployments/d3/scans", SCAN, {"day": 2, "packages": [{"package": "libz", "version": "1.1.0"}]},
                "scan3")[0] == 200
    assert post("/advisories/A1/exploited", FEED, {"day": 3}, "exp1")[0] == 200
    assert post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 3}, "dup")[0] == 409
    assert post("/deployments/d1/changes", OPS, {"day": 4, "criticality": 5}, "chg1")[0] == 200
    assert post("/tokens", OPS, {"team_id": "t1", "token": "t1-new", "day": 5}, "tok1")[0] == 200
    plan_r = post("/plans", OPS, {"day": 7, "slots": 5}, "plan7")
    assert plan_r[0] == 201
    s1_exps = s1.call("GET", "/exposures", OPS)[1]
    s1_sum = s1.call("GET", "/summary", OPS)[1]
    s, doc = s1.call("GET", "/_test/export")
    assert s == 200

    reset()
    assert call("POST", "/_test/import", body=doc)[0] == 204
    # every response completed before the export repeats exactly, with no ecosystem added
    for path, tok, body, key, first in plain:
        got = call("POST", path, tok, body, key=key)
        assert got == first, (path, got, first)
    # state continues: same exposures (now in the stage-2 shape), summary, day, plan day, tokens
    now = exps()
    assert [(e["deployment_id"], e["advisory_id"], e["opened_day"], e["fix_by"], e["exploited"], e["version"])
            for e in now] == [(e["deployment_id"], e["advisory_id"], e["opened_day"], e["fix_by"], e["exploited"],
                               e["version"]) for e in s1_exps["exposures"]]
    assert all(e["ecosystem"] == "plain" for e in now)
    assert call("GET", "/summary", OPS)[1] == s1_sum
    err(plan(7, 1), 409, "already_planned")
    err(call("POST", "/releases", FEED, {"package": "z", "version": "1.0.0", "day": 6}), 409, "stale_time")
    err(call("GET", "/deployments/d1", T1), 401, "unauthenticated")
    assert call("GET", "/deployments/d1", "t1-new")[0] == 200
    err(call("POST", "/tokens", OPS, {"team_id": "t2", "token": T1, "day": 8}), 409, "token_taken")
    # new records in stage-2 shape; packages are plain; ecosystems work next to them
    r = call("GET", "/deployments/d1", OPS)[1]["deployment"]
    assert r["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
    s, b = call("POST", "/releases", FEED, {"package": "libz", "version": "3.0.0", "day": 8})
    assert s == 201 and b["release"]["ecosystem"] == "plain"
    assert call("POST", "/releases", FEED, {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 8})[0] == 201


def test_S15_stage1_import_continues_the_quarter_with_plans(stage1):
    s1 = stage1
    assert s1.call("POST", "/_test/reset", body=reset_body())[0] == 204
    for v in ["1.0.0", "2.0.0"]:
        s1.call("POST", "/releases", FEED, {"package": "libz", "version": v, "day": 0}, f"r{v}")
    s1.call("POST", "/advisories", FEED, {"advisory_id": "A1", "package": "libz", "ranges": [rng(None, "2.0.0")],
                                          "severity": 50, "likelihood": 5, "day": 1}, "a1")
    s1.call("POST", "/deployments/d1/scans", SCAN, {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s1")
    s, doc = s1.call("GET", "/_test/export")
    reset()
    assert call("POST", "/_test/import", body=doc)[0] == 204
    s, b = plan(3, 5)
    assert s == 201
    assert b["plan"]["upgrades"] == [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz",
                                      "version": "2.0.0"}]
    scan("d1", [(None, "libz", "2.0.0")], 3)
    assert exps() == []


def test_S15_stage1_export_with_garbage_changes_nothing(stage1):
    s1 = stage1
    assert s1.call("POST", "/_test/reset", body=reset_body())[0] == 204
    s, doc = s1.call("GET", "/_test/export")
    rel(None, "keep", "1.0.0")
    bad = dict(doc)
    for k in list(bad):
        bad[k] = "garbage"
        break
    err(call("POST", "/_test/import", body=bad), 422, "validation_failed")
    err(call("POST", "/releases", FEED, {"package": "keep", "version": "1.0.0", "day": 0}), 409, "already_released")


# ================================================================ misc carry-over with ecosystems
def test_S19_check_order_with_ecosystem_fields():
    err(call("POST", "/releases", None, {"ecosystem": "bad"}), 401, "unauthenticated")
    err(call("POST", "/releases", OPS, {"ecosystem": "bad"}), 403, "forbidden")
    err(call("POST", "/releases", FEED, {"ecosystem": "bad", "package": "a", "version": "1.0.0", "day": 0}),
        422, "validation_failed")
    rel("wren", "a", "1.0.0", day=5)
    err(call("POST", "/releases", FEED, {"ecosystem": "wren", "package": "a", "version": "1.0.0", "day": 1}),
        409, "stale_time")
    rel("wren", "a", "1.0.0", day=6, expect=409)


def test_S19_exposure_lifecycle_in_non_plain_ecosystem():
    for v in ["1.0.0", "1.1.0"]:
        rel("wren", "libz", v)
    adv("A1", "wren", "libz", [rng(None, "1.1.0")], sev=95, day=1)
    scan("d1", [("wren", "libz", "1.0.0")], 2)
    e = exps()[0]
    assert (e["opened_day"], e["fix_by"]) == (2, 9)
    scan("d1", [("wren", "libz", "1.1.0")], 3)
    assert exps() == []
    scan("d1", [("wren", "libz", "1.0.0")], 20)
    e = exps()[0]
    assert (e["opened_day"], e["fix_by"]) == (20, 27)
    call("POST", "/advisories/A1/exploited", FEED, {"day": 21})
    s = call("GET", "/summary", OPS)[1]
    assert s["exploited_open"] == 1 and s["risk"] == 3 * 95 * 10


def test_S19_summary_counts_across_ecosystems():
    for e, v in [("wren", "1.0.0"), ("crane", "1.0"), ("heron", "1.0"), (None, "1.0.0")]:
        rel(e, "libz", v)
        adv(uniq("A"), e, "libz", [rng(None, None)], sev=10)
    scan("d1", [("wren", "libz", "1.0.0"), ("crane", "libz", "1.0"), ("heron", "libz", "1.0"),
                (None, "libz", "1.0.0")], 1)
    s = call("GET", "/summary", OPS)[1]
    assert s["open_exposures"] == 4 and s["risk"] == 4 * 3 * 10


def test_S3_plan_upgrade_object_has_exactly_the_documented_fields():
    reset_deps(1)
    exposed_world("crane", ["1.0", "2.0"], "2.0", n_deps=1)
    ups = plan(10, 2)[1]["plan"]["upgrades"]
    assert ups and set(ups[0]) == {"deployment_id", "ecosystem", "package", "version"}
    rel("heron", "libz", "9.0")
    assert set(yank("heron", "libz", "9.0", 11)[1]["yank"]) == {"ecosystem", "package", "version", "day"}
    assert set(freeze("d1", 12, 13, 11)[1]["freeze"]) == {"deployment_id", "from", "until", "day"}


# ---------------------------------------------------------------- stage-2 close-out: "what no check asked"
def test_S13_plain_yank_blocks_plain_upgrade_target():
    reset_deps(1)
    for v in ["1.0.0", "2.0.0", "2.1.0"]:
        rel(None, "libz", v)
    adv("A1", None, "libz", [rng(None, "2.0.0")])
    scan("d1", [(None, "libz", "1.0.0")], 1)
    assert yank(None, "libz", "2.0.0", 2)[0] == 200
    ups = plan(7, 3)[1]["plan"]["upgrades"]
    assert ups == [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "2.1.0"}]


def test_S13_S14_replays_survive_export_import():
    rel("heron", "libz", "2.0")
    yb = {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 3}
    fb = {"deployment_id": "d1", "from": 5, "until": 6, "day": 4}
    y1 = call("POST", "/yanks", FEED, yb, key="yk-i")
    f1 = call("POST", "/freezes", OPS, fb, key="fk-i")
    assert y1[0] == 200 and f1[0] == 201
    s, doc = call("GET", "/_test/export")
    reset()
    assert call("POST", "/_test/import", body=doc)[0] == 204
    assert call("POST", "/yanks", FEED, yb, key="yk-i") == y1
    assert call("POST", "/freezes", OPS, fb, key="fk-i") == f1
    err(call("POST", "/yanks", FEED, dict(yb, day=9), key="yk-i"), 409, "idempotency_key_reuse")


def test_S14_freeze_does_not_widen_windows():
    reset(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [1]}])
    for v in ["1.0", "2.0"]:
        rel("heron", "libz", v)
    adv("A1", "heron", "libz", [rng(None, "2.0")])
    scan("d1", [("heron", "libz", "1.0")], 1)
    freeze("d1", 2, 3, 1)
    assert plan(3, 5)[1]["plan"]["upgrades"] == []        # frozen and outside the windows
    assert plan(4, 5)[1]["plan"]["upgrades"] == []        # not frozen, still outside the windows
    assert len(plan(8, 5)[1]["plan"]["upgrades"]) == 1    # day 8 mod 7 == 1, not frozen


def test_S12_yanked_and_frozen_together_leave_the_plan_empty_but_valid():
    frozen_world()
    yank("heron", "libz", "2.0", 2)
    freeze("d1", 5, 5, 2)
    freeze("d2", 5, 5, 2)
    s, b = plan(5, 4)
    assert s == 201 and b["plan"]["upgrades"] == []
