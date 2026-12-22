"""W4 black-box API tests (R14-R28 + the endpoint parts of R7, R11, R12, R29).

Run: BASE_URL=http://127.0.0.1:8000 pytest stage-1/tests/test_api.py
Tests are named after ledger requirement IDs; spec section numbers are in comments.
"""
import random

import pytest

from http_helpers import (FEED, OPS, SCAN, T1, T2, advisory, call, err, exposures, libz_world,
                          release, reset, rng, scan)


@pytest.fixture(autouse=True)
def fresh():
    reset()
    yield

# ---------------------------------------------------------------- R14 auth (spec §5)
ADV = {"advisory_id": "A1", "package": "libz", "ranges": [rng("1.0.0", "1.2.0")],
       "severity": 75, "likelihood": 120, "day": 3}

ENDPOINTS = [
    ("POST", "/releases", {"package": "a", "version": "1.0.0", "day": 0}, FEED),
    ("POST", "/advisories", dict(ADV), FEED),
    ("POST", "/advisories/A1/exploited", {"day": 0}, FEED),
    ("POST", "/deployments/d1/scans", {"day": 0, "packages": []}, SCAN),
    ("POST", "/deployments/d1/changes", {"day": 0, "criticality": 2}, OPS),
    ("POST", "/plans", {"day": 0, "slots": 1}, OPS),
    ("GET", "/advisories/A1", None, OPS),
    ("GET", "/deployments/d1", None, OPS),
    ("GET", "/exposures", None, OPS),
    ("GET", "/summary", None, OPS),
]


@pytest.mark.parametrize("m,p,b,_", ENDPOINTS)
def test_R14_missing_or_unknown_token_401(m, p, b, _):
    err(call(m, p, None, b), 401, "unauthenticated")
    err(call(m, p, "nope", b), 401, "unauthenticated")
    err(call(m, p, None, b, headers={"Authorization": "Basic " + OPS}), 401, "unauthenticated")


@pytest.mark.parametrize("m,p,b,allowed", ENDPOINTS)
def test_R14_wrong_caller_403(m, p, b, allowed):
    for tok in [FEED, SCAN, OPS, T1]:
        if tok == allowed:
            continue
        if m == "GET" and p in ("/deployments/d1", "/exposures") and tok == T1:
            continue  # a team may read its own deployments and exposures
        err(call(m, p, tok, b), 403, "forbidden")


def test_R14_403_beats_404_and_422():
    err(call("POST", "/deployments/zzz/scans", FEED, {"junk": 1}), 403, "forbidden")
    err(call("POST", "/advisories/ZZ/exploited", SCAN, {"junk": 1}), 403, "forbidden")


def test_R14_health_needs_no_token():
    assert call("GET", "/health")[0] == 200


def test_R14_team_other_team_deployment_404_not_403():
    err(call("GET", "/deployments/d3", T1), 404, "not_found")
    s, b = call("GET", "/deployments/d1", T1)
    assert s == 200 and b["deployment"]["deployment_id"] == "d1"


def test_R14_ops_reads_all_deployments():
    for d in ["d1", "d2", "d3"]:
        assert call("GET", f"/deployments/{d}", OPS)[0] == 200


# ---------------------------------------------------------------- R16 releases (§6, §3 versions)
def test_R16_release_created():
    s, b = call("POST", "/releases", FEED, {"package": "libz", "version": "1.2.0", "day": 0})
    assert s == 201
    assert b == {"release": {"ecosystem": "plain", "package": "libz", "version": "1.2.0", "day": 0, "requires": []}}


def test_R16_duplicate_release_409_other_pairs_fine():
    release("libz", "1.2.0")
    err(call("POST", "/releases", FEED, {"package": "libz", "version": "1.2.0", "day": 1}),
        409, "already_released")
    release("libz", "1.2.1")
    release("other", "1.2.0")


@pytest.mark.parametrize("ver", ["1.2", "01.2.3", "1.2.3.4", " 1.2.3", "+1.2.3", "1.2.3 ", "v1.2.3",
                                 "1.2.-3", "1.2.1000000000", "a.b.c", "", "1.2.3-rc1", "1..3", 1,
                                 None, "1.02.3", "1.2.03"])
def test_R16_bad_version_422(ver):
    err(call("POST", "/releases", FEED, {"package": "libz", "version": ver, "day": 0}),
        422, "validation_failed")


@pytest.mark.parametrize("ver", ["0.0.0", "999999999.999999999.999999999", "10.0.0"])
def test_R16_good_version_edges(ver):
    assert call("POST", "/releases", FEED, {"package": "libz", "version": ver, "day": 0})[0] == 201


@pytest.mark.parametrize("pkg", ["Libz", "-libz", "", "a" * 65, "lib_z", "lib z", 5, None])
def test_R16_bad_package_name_422(pkg):
    err(call("POST", "/releases", FEED, {"package": pkg, "version": "1.0.0", "day": 0}),
        422, "validation_failed")


def test_R16_good_package_names():
    for p in ["a", "0a", "a-b-c", "a" * 64]:
        release(p, "1.0.0")


@pytest.mark.parametrize("body", [
    {"package": "a", "version": "1.0.0"},
    {"package": "a", "version": "1.0.0", "day": -1},
    {"package": "a", "version": "1.0.0", "day": "1"},
    {"package": "a", "version": "1.0.0", "day": 1.5},
    {"package": "a", "version": "1.0.0", "day": True},
    {"package": "a", "version": "1.0.0", "day": 0, "extra": 1},
    {"version": "1.0.0", "day": 0},
    [], "x",
])
def test_R16_bad_body_422(body):
    err(call("POST", "/releases", FEED, body), 422, "validation_failed")


def test_R16_malformed_json_422():
    err(call("POST", "/releases", FEED, raw="{not json"), 422, "validation_failed")


def test_R16_numeric_version_compare():
    # 1.10.0 is newer than 1.9.0: fixed at 1.10.0 covers 1.9.0 but not 1.10.0
    release("libz", "1.9.0")
    release("libz", "1.10.0")
    advisory("A1", "libz", [rng("1.0.0", "1.10.0")])
    scan("d1", [("libz", "1.9.0")], 1)
    assert len(exposures()["exposures"]) == 1
    scan("d1", [("libz", "1.10.0")], 2)
    assert exposures()["exposures"] == []


# ---------------------------------------------------------------- R17 advisories (§7, §3 ranges)
def test_R17_create_shape_without_release():
    s, b = call("POST", "/advisories", FEED, ADV)
    assert s == 201
    assert b == {"advisory": {"advisory_id": "A1", "ecosystem": "plain", "package": "libz",
                              "ranges": [rng("1.0.0", "1.2.0")], "severity": 75,
                              "likelihood": 120, "published_day": 3, "exploited_day": None, "amended_day": None, "withdrawn_day": None}}


def test_R17_duplicate_409():
    advisory("A1", "libz", [rng(None, None)])
    err(call("POST", "/advisories", FEED, dict(ADV, day=5)), 409, "already_exists")


@pytest.mark.parametrize("mut", [
    {"ranges": []}, {"ranges": [rng("1.0.0", "1.2.0")] * 11}, {"ranges": "x"},
    {"ranges": [{"introduced": "1.0.0"}]}, {"ranges": [{"fixed": "1.0.0"}]},
    {"ranges": [{"introduced": "1.0.0", "fixed": "2.0.0", "x": 1}]},
    {"ranges": [rng("1.2.0", "1.2.0")]}, {"ranges": [rng("1.3.0", "1.2.0")]},
    {"ranges": [rng("1.x", None)]}, {"ranges": [rng(None, "01.0.0")]}, {"ranges": [None]},
    {"severity": -1}, {"severity": 101}, {"severity": 1.5}, {"severity": "5"}, {"severity": True},
    {"likelihood": -1}, {"likelihood": 1001}, {"likelihood": 0.5},
    {"advisory_id": ""}, {"advisory_id": "a b"}, {"advisory_id": "x" * 65},
    {"package": "Bad"}, {"day": -2}, {"unknown": 1},
])
def test_R17_bad_advisory_422(mut):
    err(call("POST", "/advisories", FEED, dict(ADV, **mut)), 422, "validation_failed")


def test_R17_missing_field_422():
    for k in ADV:
        b = dict(ADV)
        del b[k]
        err(call("POST", "/advisories", FEED, b), 422, "validation_failed")


def test_R17_limits_accepted():
    advisory("L1", "libz", [rng(None, None)] * 10, sev=0, lik=0)
    advisory("L2", "libz", [rng(None, None)], sev=100, lik=1000)
    advisory("x" * 64, "libz", [rng("0.0.0", None)])
    advisory("a.b:c_d-1", "libz", [rng(None, "9.9.9")])


def test_R17_open_ended_ranges():
    libz_world()
    advisory("A1", "libz", [rng("1.1.0", None)])
    advisory("A2", "libz", [rng(None, "1.1.0")])
    advisory("A3", "libz", [rng(None, None)])
    scan("d1", [("libz", "1.0.0")], 1)
    assert [e["advisory_id"] for e in exposures()["exposures"]] == ["A2", "A3"]
    scan("d1", [("libz", "1.1.0")], 2)
    assert [e["advisory_id"] for e in exposures()["exposures"]] == ["A1", "A3"]


def test_R17_boundaries_introduced_inclusive_fixed_exclusive():
    libz_world()
    advisory("A1", "libz", [rng("1.1.0", "1.2.0")])
    for v, n in [("1.0.0", 0), ("1.1.0", 1), ("1.2.0", 0)]:
        scan("d1", [("libz", v)], 1)
        assert len(exposures()["exposures"]) == n, v


def test_R17_multiple_ranges_any_matches():
    libz_world()
    advisory("A1", "libz", [rng("1.0.0", "1.1.0"), rng("1.2.0", "1.3.0")])
    for v, n in [("1.0.0", 1), ("1.1.0", 0), ("1.2.0", 1), ("1.3.0", 0)]:
        scan("d1", [("libz", v)], 1)
        assert len(exposures()["exposures"]) == n, v


def test_R17_publication_opens_exposure_for_scanned_deployment():
    libz_world()
    scan("d1", [("libz", "1.0.0")], 2)
    advisory("A1", "libz", [rng("1.0.0", "1.2.0")], sev=95, day=5)
    ex = exposures()["exposures"]
    assert ex == [{"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "libz", "version": "1.0.0",
                   "opened_day": 5, "fix_by": 12, "exploited": False, "overdue": False, "via": ["libz"], "accepted_until": None}]


# ---------------------------------------------------------------- R18 exploited / GET advisory (§7)
def test_R18_exploited_flow():
    advisory("A1", "libz", [rng(None, None)], day=1)
    s, b = call("POST", "/advisories/A1/exploited", FEED, {"day": 9})
    assert s == 200 and b["advisory"]["exploited_day"] == 9 and b["advisory"]["published_day"] == 1
    err(call("POST", "/advisories/A1/exploited", FEED, {"day": 10}), 409, "already_exploited")
    s, b = call("GET", "/advisories/A1", OPS)
    assert s == 200 and b["advisory"]["exploited_day"] == 9


def test_R18_unknown_404_and_bad_body_422():
    err(call("POST", "/advisories/ZZ/exploited", FEED, {"day": 1}), 404, "not_found")
    err(call("POST", "/advisories/ZZ/exploited", FEED, {"bogus": 1}), 404, "not_found")
    advisory("A1", "libz", [rng(None, None)])
    for body in [{}, {"day": -1}, {"day": "1"}, {"day": 1, "x": 2}, []]:
        err(call("POST", "/advisories/A1/exploited", FEED, body), 422, "validation_failed")


def test_R18_get_unknown_404_team_403():
    err(call("GET", "/advisories/ZZ", OPS), 404, "not_found")
    advisory("A1", "libz", [rng(None, None)])
    err(call("GET", "/advisories/A1", T1), 403, "forbidden")


def test_R18_exploited_sets_exposure_flag():
    libz_world()
    advisory("A1", "libz", [rng(None, None)])
    scan("d1", [("libz", "1.0.0")], 1)
    assert exposures()["exposures"][0]["exploited"] is False
    call("POST", "/advisories/A1/exploited", FEED, {"day": 4})
    e = exposures()["exposures"][0]
    assert e["exploited"] is True and e["opened_day"] == 1


# ---------------------------------------------------------------- R19 scans (§8)
def test_R19_scan_replaces_and_sorts_and_sets_last_scan_day():
    libz_world()
    release("zlib", "2.0.0")
    d = scan("d1", [("zlib", "2.0.0"), ("libz", "1.0.0")], 4)
    assert d["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
                             {"ecosystem": "plain", "package": "zlib", "version": "2.0.0"}]
    assert d["last_scan_day"] == 4
    d = scan("d1", [("libz", "1.1.0")], 5)
    assert d["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.1.0"}]
    d = scan("d1", [], 6)
    assert d["packages"] == [] and d["last_scan_day"] == 6


def test_R19_scan_response_shape():
    s, b = call("POST", "/deployments/d1/scans", SCAN, {"day": 4, "packages": []})
    assert s == 200
    assert b == {"deployment": {"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                                "windows": [0, 3], "packages": [], "last_scan_day": 4}}


def test_R19_duplicate_package_422():
    libz_world()
    for vs in [("1.0.0", "1.1.0"), ("1.0.0", "1.0.0")]:
        err(call("POST", "/deployments/d1/scans", SCAN, {"day": 1, "packages": [
            {"package": "libz", "version": vs[0]}, {"package": "libz", "version": vs[1]}]}),
            422, "validation_failed")


def test_R19_unknown_release_409_changes_nothing():
    libz_world()
    scan("d1", [("libz", "1.0.0")], 1)
    err(call("POST", "/deployments/d1/scans", SCAN, {"day": 2, "packages": [
        {"package": "libz", "version": "1.1.0"}, {"package": "libz2", "version": "1.0.0"}]}),
        409, "unknown_release")
    err(call("POST", "/deployments/d1/scans", SCAN, {"day": 2, "packages": [
        {"package": "libz", "version": "9.9.9"}]}), 409, "unknown_release")
    d = call("GET", "/deployments/d1", OPS)[1]["deployment"]
    assert d["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}] and d["last_scan_day"] == 1


@pytest.mark.parametrize("body", [
    {"day": 1}, {"packages": []}, {"day": 1, "packages": "x"},
    {"day": 1, "packages": [{"package": "libz"}]},
    {"day": 1, "packages": [{"package": "libz", "version": "bad"}]},
    {"day": 1, "packages": [{"package": "libz", "version": "1.0.0", "x": 1}]},
    {"day": 1, "packages": [], "x": 1},
    {"day": 1, "packages": ["libz"]},
])
def test_R19_bad_scan_body_422(body):
    libz_world()
    err(call("POST", "/deployments/d1/scans", SCAN, body), 422, "validation_failed")


def test_R19_unknown_deployment_404_before_body():
    err(call("POST", "/deployments/zzz/scans", SCAN, {"day": 1, "packages": []}), 404, "not_found")
    err(call("POST", "/deployments/zzz/scans", SCAN, {"bad": 1}), 404, "not_found")


def test_R19_scan_30_packages():
    pk = []
    for i in range(30):
        release(f"p{i}", "1.0.0")
        pk.append((f"p{i}", "1.0.0"))
    d = scan("d1", pk, 1)
    assert [p["package"] for p in d["packages"]] == sorted(p for p, _ in pk)


def test_R19_close_then_reopen_is_new_exposure():
    libz_world()
    advisory("A1", "libz", [rng("1.0.0", "1.2.0")], sev=75)
    scan("d1", [("libz", "1.0.0")], 2)
    e = exposures()["exposures"][0]
    assert e["opened_day"] == 2 and e["fix_by"] == 32
    scan("d1", [("libz", "1.2.0")], 3)
    assert exposures()["exposures"] == []
    scan("d1", [("libz", "1.1.0")], 10)
    e = exposures()["exposures"][0]
    assert e["opened_day"] == 10 and e["fix_by"] == 40


def test_R19_dropping_package_closes_exposure():
    libz_world()
    advisory("A1", "libz", [rng(None, None)])
    scan("d1", [("libz", "1.0.0")], 2)
    scan("d1", [], 3)
    assert exposures()["exposures"] == []


def test_R19_rescan_same_state_keeps_exposure():
    libz_world()
    advisory("A1", "libz", [rng(None, None)])
    scan("d1", [("libz", "1.0.0")], 2)
    scan("d1", [("libz", "1.0.0")], 8)
    e = exposures()["exposures"][0]
    assert e["opened_day"] == 2 and e["fix_by"] == 32


def test_R19_D2_version_change_inside_range_keeps_opened_day():
    libz_world()
    advisory("A1", "libz", [rng("1.0.0", "1.3.0")])
    scan("d1", [("libz", "1.0.0")], 2)
    scan("d1", [("libz", "1.1.0")], 6)
    e = exposures()["exposures"][0]
    assert e["opened_day"] == 2 and e["version"] == "1.1.0"


def test_R19_stale_scan_409_changes_nothing_equal_day_ok():
    libz_world()
    scan("d1", [("libz", "1.0.0")], 20)
    err(call("POST", "/deployments/d1/scans", SCAN, {"day": 5, "packages": []}), 409, "stale_time")   # > 14 below
    assert call("GET", "/deployments/d1", OPS)[1]["deployment"]["packages"] != []
    assert call("POST", "/deployments/d1/scans", SCAN, {"day": 20, "packages": []})[0] == 200


# ---------------------------------------------------------------- R20 GET deployment (§8)
def test_R20_before_first_scan():
    s, b = call("GET", "/deployments/d1", T1)
    assert s == 200
    assert b == {"deployment": {"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                                "windows": [0, 3], "packages": [], "last_scan_day": None}}


def test_R20_unknown_404_scanner_feed_403():
    err(call("GET", "/deployments/zzz", OPS), 404, "not_found")
    err(call("GET", "/deployments/zzz", T1), 404, "not_found")
    err(call("GET", "/deployments/d1", SCAN), 403, "forbidden")
    err(call("GET", "/deployments/d1", FEED), 403, "forbidden")


def test_R20_package_order_is_string_order():
    names = ["b", "a1", "a", "a-1", "0z"]
    for p in names:
        release(p, "1.0.0")
    d = scan("d1", [(p, "1.0.0") for p in names], 1)
    assert [p["package"] for p in d["packages"]] == sorted(names)


# ---------------------------------------------------------------- R21 changes (§8)
def test_R21_change_updates_record():
    s, b = call("POST", "/deployments/d1/changes", OPS, {"day": 20, "criticality": 5, "windows": [1, 4]})
    assert s == 200
    d = b["deployment"]
    assert d["criticality"] == 5 and d["windows"] == [1, 4]
    d = call("GET", "/deployments/d1", T1)[1]["deployment"]
    assert d["criticality"] == 5 and d["windows"] == [1, 4]


def test_R21_change_one_field():
    s, b = call("POST", "/deployments/d1/changes", OPS, {"day": 1, "criticality": 1})
    assert s == 200 and b["deployment"]["criticality"] == 1 and b["deployment"]["windows"] == [0, 3]
    s, b = call("POST", "/deployments/d1/changes", OPS, {"day": 1, "windows": [6]})
    assert s == 200 and b["deployment"]["windows"] == [6] and b["deployment"]["criticality"] == 1


@pytest.mark.parametrize("body", [
    {"day": 1}, {"criticality": 2}, {"day": 1, "criticality": 0}, {"day": 1, "criticality": 6},
    {"day": 1, "criticality": 2.5}, {"day": 1, "criticality": True},
    {"day": 1, "windows": []}, {"day": 1, "windows": [7]}, {"day": 1, "windows": [-1]},
    {"day": 1, "windows": [1, 1]}, {"day": 1, "windows": "1"}, {"day": 1, "windows": [1.5]},
    {"day": 1, "criticality": 2, "x": 1},
])
def test_R21_bad_change_422_nothing_changes(body):
    err(call("POST", "/deployments/d1/changes", OPS, body), 422, "validation_failed")
    d = call("GET", "/deployments/d1", OPS)[1]["deployment"]
    assert d["criticality"] == 3 and d["windows"] == [0, 3]


def test_R21_unknown_deployment_404():
    err(call("POST", "/deployments/zzz/changes", OPS, {"day": 1, "criticality": 2}), 404, "not_found")


def test_R21_change_does_not_move_fix_by():
    libz_world()
    advisory("A1", "libz", [rng(None, None)], sev=75)
    scan("d1", [("libz", "1.0.0")], 2)
    call("POST", "/deployments/d1/changes", OPS, {"day": 5, "criticality": 1})
    e = exposures()["exposures"][0]
    assert e["opened_day"] == 2 and e["fix_by"] == 32


def test_R21_change_affects_risk():
    libz_world()
    advisory("A1", "libz", [rng(None, None)], sev=10)
    scan("d1", [("libz", "1.0.0")], 2)   # criticality 3
    assert call("GET", "/summary", OPS)[1]["risk"] == 30
    call("POST", "/deployments/d1/changes", OPS, {"day": 4, "criticality": 5})
    assert call("GET", "/summary", OPS)[1]["risk"] == 50


def test_R21_stale_change_409():
    call("POST", "/deployments/d1/changes", OPS, {"day": 9, "criticality": 2})
    err(call("POST", "/deployments/d1/changes", OPS, {"day": 8, "criticality": 4}), 409, "stale_time")
    assert call("GET", "/deployments/d1", OPS)[1]["deployment"]["criticality"] == 2


def test_R21_changed_windows_used_by_plan():
    libz_world()
    advisory("A1", "libz", [rng(None, "1.2.0")])
    scan("d1", [("libz", "1.0.0")], 1)
    call("POST", "/deployments/d1/changes", OPS, {"day": 2, "windows": [4]})
    s, b = call("POST", "/plans", OPS, {"day": 3, "slots": 5})   # 3 no longer in windows
    assert s == 201 and b["plan"]["upgrades"] == []
    s, b = call("POST", "/plans", OPS, {"day": 4, "slots": 5})
    assert s == 201 and len(b["plan"]["upgrades"]) == 1


# ---------------------------------------------------------------- R22 exposure object (§9)
@pytest.mark.parametrize("sev,off", [(100, 7), (90, 7), (89, 30), (70, 30), (69, 90), (40, 90),
                                     (39, 180), (0, 180)])
def test_R22_fix_by_offsets(sev, off):
    libz_world()
    advisory("A1", "libz", [rng(None, None)], sev=sev)
    scan("d1", [("libz", "1.0.0")], 4)
    assert exposures()["exposures"] == [
        {"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "libz", "version": "1.0.0",
         "opened_day": 4, "fix_by": 4 + off, "exploited": False, "overdue": False, "via": ["libz"], "accepted_until": None}]


def test_R22_overdue_strictly_after_fix_by():
    libz_world()
    advisory("A1", "libz", [rng(None, None)], sev=95)
    scan("d1", [("libz", "1.0.0")], 0)       # fix_by 7
    release("q", "1.0.0", 7)
    assert exposures()["exposures"][0]["overdue"] is False
    release("q", "1.0.1", 8)
    assert exposures()["exposures"][0]["overdue"] is True


# ---------------------------------------------------------------- R23 open/close (§9)
def test_R23_publication_day_is_opened_day_not_scan_day():
    libz_world()
    scan("d1", [("libz", "1.0.0")], 1)
    advisory("A1", "libz", [rng(None, None)], sev=50, day=6)
    e = exposures()["exposures"][0]
    assert e["opened_day"] == 6 and e["fix_by"] == 96


def test_R23_only_matching_deployments():
    libz_world()
    advisory("A1", "libz", [rng(None, "1.2.0")])
    scan("d1", [("libz", "1.0.0")], 1)
    scan("d3", [("libz", "1.1.0")], 2)
    scan("d2", [("libz", "1.2.0")], 3)
    ex = exposures()["exposures"]
    assert [(e["deployment_id"], e["version"]) for e in ex] == [("d1", "1.0.0"), ("d3", "1.1.0")]


def test_R23_other_package_not_exposed():
    release("libz", "1.0.0")
    release("other", "1.0.0")
    advisory("A1", "libz", [rng(None, None)])
    scan("d1", [("other", "1.0.0")], 1)
    assert exposures()["exposures"] == []


# ---------------------------------------------------------------- R24 listing (§9)
def build_many():
    release("p", "1.0.0")
    for i in range(1, 4):
        advisory(f"A{i}", "p", [rng(None, None)], sev=10 * i)
    advisory("B1", "p", [rng(None, None)])
    for d in ["d1", "d2", "d3"]:
        scan(d, [("p", "1.0.0")], 1)


def keys(r):
    return [(e["deployment_id"], e["advisory_id"]) for e in r["exposures"]]


ALL12 = [(d, a) for d in ["d1", "d2", "d3"] for a in ["A1", "A2", "A3", "B1"]]


def test_R24_order_and_scope():
    build_many()
    r = exposures()
    assert keys(r) == ALL12 and r["has_more"] is False
    assert keys(exposures(T1)) == [k for k in ALL12 if k[0] in ("d1", "d2")]
    assert keys(exposures(T2)) == [k for k in ALL12 if k[0] == "d3"]


def test_R24_filter_deployment():
    build_many()
    assert keys(exposures(OPS, "?deployment_id=d2")) == [("d2", a) for a in ["A1", "A2", "A3", "B1"]]
    err(call("GET", "/exposures?deployment_id=zzz", OPS), 404, "not_found")
    err(call("GET", "/exposures?deployment_id=d3", T1), 404, "not_found")
    assert keys(exposures(T1, "?deployment_id=d1"))[0] == ("d1", "A1")


def test_R24_pagination_walk():
    build_many()
    seen, after, pages = [], None, 0
    while True:
        r = exposures(OPS, "?limit=5" + (f"&after={after}" if after else ""))
        assert len(r["exposures"]) <= 5
        seen += keys(r)
        pages += 1
        if not r["has_more"]:
            break
        assert len(r["exposures"]) == 5
        after = "/".join(keys(r)[-1])
    assert pages == 3 and seen == ALL12


def test_R24_exact_page_has_more_false():
    build_many()
    r = exposures(OPS, "?limit=12")
    assert len(r["exposures"]) == 12 and r["has_more"] is False
    r = exposures(OPS, "?limit=11")
    assert len(r["exposures"]) == 11 and r["has_more"] is True


def test_R24_after_exclusive_and_need_not_exist():
    build_many()
    assert keys(exposures(OPS, "?after=d1/A2"))[0] == ("d1", "A3")
    assert keys(exposures(OPS, "?after=d1/A2x"))[0] == ("d1", "A3")
    assert exposures(OPS, "?after=zzz/zzz") == {"exposures": [], "has_more": False}


def test_R24_after_for_team():
    build_many()
    assert keys(exposures(T1, "?after=d1/B1"))[0] == ("d2", "A1")
    assert keys(exposures(T2, "?after=d1/B1"))[0] == ("d3", "A1")


@pytest.mark.parametrize("qs", ["?limit=0", "?limit=501", "?limit=-1", "?limit=abc", "?limit=",
                                "?limit=1.5", "?after=d1", "?after=d1/", "?after=/A1",
                                "?after=d1/A1/x", "?after=d%201/A1", "?after=", "?bogus=1"])
def test_R24_bad_query_422(qs):
    build_many()
    err(call("GET", "/exposures" + qs, OPS), 422, "validation_failed")


def test_R24_limit_500_accepted():
    assert exposures(OPS, "?limit=500") == {"exposures": [], "has_more": False}


def test_R24_default_limit_100():
    release("p", "1.0.0")
    for i in range(110):
        advisory(f"A{i:03d}", "p", [rng(None, None)])
    scan("d1", [("p", "1.0.0")], 1)
    r = exposures()
    assert len(r["exposures"]) == 100 and r["has_more"] is True
    r2 = exposures(OPS, "?after=d1/A099")
    assert len(r2["exposures"]) == 10 and r2["has_more"] is False


def test_R24_codepoint_order():
    release("p", "1.0.0")
    ids = ["a", "B", "_x", "1", "Z", "a.b", "a-b"]
    for a in ids:
        advisory(a, "p", [rng(None, None)])
    scan("d1", [("p", "1.0.0")], 1)
    assert [e["advisory_id"] for e in exposures()["exposures"]] == sorted(ids)


def test_R24_feed_scanner_forbidden():
    err(call("GET", "/exposures", FEED), 403, "forbidden")
    err(call("GET", "/exposures", SCAN), 403, "forbidden")


# ---------------------------------------------------------------- R28 summary / weight (§11)
def test_R28_summary_empty():
    assert call("GET", "/summary", OPS) == (200, {"day": 0, "open_exposures": 0, "overdue": 0,
                                                  "exploited_open": 0, "risk": 0})


def test_R28_summary_weights():
    libz_world()
    advisory("A1", "libz", [rng(None, None)], sev=50)    # fix_by = opened + 90
    advisory("A2", "libz", [rng(None, None)], sev=95)    # fix_by = opened + 7
    scan("d1", [("libz", "1.0.0")], 0)                   # crit 3
    scan("d3", [("libz", "1.0.0")], 0)                   # crit 5
    s = call("GET", "/summary", OPS)[1]
    assert s == {"day": 0, "open_exposures": 4, "overdue": 0, "exploited_open": 0,
                 "risk": 3 * 50 + 3 * 95 + 5 * 50 + 5 * 95}
    call("POST", "/advisories/A1/exploited", FEED, {"day": 3})
    s = call("GET", "/summary", OPS)[1]
    assert s["day"] == 3 and s["exploited_open"] == 2 and s["overdue"] == 0
    assert s["risk"] == 3 * 50 * 10 + 3 * 95 + 5 * 50 * 10 + 5 * 95
    release("zz", "1.0.0", 8)    # day 8 > fix_by 7 of A2 exposures
    s = call("GET", "/summary", OPS)[1]
    assert s["day"] == 8 and s["overdue"] == 2 and s["open_exposures"] == 4
    assert s["risk"] == 3 * 50 * 10 + 3 * 95 * 5 + 5 * 50 * 10 + 5 * 95 * 5


def test_R28_day_follows_highest_accepted_day_only_on_success():
    release("a", "1.0.0", 5)
    assert call("GET", "/summary", OPS)[1]["day"] == 5
    call("POST", "/releases", FEED, {"package": "a", "version": "1.0.0", "day": 9})   # 409
    call("POST", "/releases", FEED, {"package": "a", "version": "bad", "day": 9})     # 422
    call("POST", "/releases", FEED, {"package": "a", "version": "1.0.1", "day": 4})   # stale
    assert call("GET", "/summary", OPS)[1]["day"] == 5


def test_R28_closed_exposures_not_counted():
    libz_world()
    advisory("A1", "libz", [rng(None, "1.1.0")], sev=20)
    scan("d1", [("libz", "1.0.0")], 1)
    scan("d1", [("libz", "1.1.0")], 2)
    s = call("GET", "/summary", OPS)[1]
    assert s["open_exposures"] == 0 and s["risk"] == 0 and s["day"] == 2


# ---------------------------------------------------------------- R7 stale / days (§3)
def test_R7_stale_refused_nothing_changed():
    release("a", "1.0.0", day=10)
    err(call("POST", "/releases", FEED, {"package": "a", "version": "1.0.1", "day": 9}),
        409, "stale_time")
    err(call("POST", "/deployments/d1/scans", SCAN,
             {"day": 10, "packages": [{"package": "a", "version": "1.0.1"}]}), 409, "unknown_release")
    assert call("POST", "/releases", FEED, {"package": "a", "version": "1.0.2", "day": 10})[0] == 201


def test_R7_validation_before_stale():
    release("a", "1.0.0", day=10)
    err(call("POST", "/releases", FEED, {"package": "a", "version": "bad", "day": 1}),
        422, "validation_failed")


def test_R7_stale_before_state_conflicts():
    release("a", "1.0.0", day=30)
    err(call("POST", "/releases", FEED, {"package": "a", "version": "1.0.0", "day": 1}),
        409, "stale_time")
    advisory("A1", "a", [rng(None, None)], day=30)
    err(call("POST", "/advisories", FEED, dict(ADV, advisory_id="A1", day=1)), 409, "stale_time")
    err(call("POST", "/deployments/d1/scans", SCAN,
             {"day": 1, "packages": [{"package": "zz", "version": "1.0.0"}]}), 409, "stale_time")
    err(call("POST", "/advisories/A1/exploited", FEED, {"day": 1}), 409, "stale_time")


def test_R7_state_error_does_not_raise_day():
    release("a", "1.0.0", day=2)
    err(call("POST", "/deployments/d1/scans", SCAN,
             {"day": 50, "packages": [{"package": "nope", "version": "1.0.0"}]}), 409, "unknown_release")
    assert call("POST", "/releases", FEED, {"package": "a", "version": "1.0.1", "day": 3})[0] == 201


def test_R7_reset_clears_day():
    release("a", "1.0.0", day=30)
    reset()
    assert call("POST", "/releases", FEED, {"package": "a", "version": "1.0.0", "day": 0})[0] == 201
    assert call("GET", "/summary", OPS)[1]["day"] == 0


# ---------------------------------------------------------------- R25-R27 plans (§10, §1.3/1.4)
def plan(day, slots):
    return call("POST", "/plans", OPS, {"day": day, "slots": slots})


def vt(v):
    return tuple(map(int, v.split(".")))


def test_R25_basic_shape():
    libz_world()
    advisory("A1", "libz", [rng("1.0.0", "1.2.0")])
    scan("d1", [("libz", "1.0.0")], 1)
    s, b = plan(3, 12)
    assert s == 201 and b["plan"]["day"] == 3 and b["plan"]["slots"] == 12
    ups = b["plan"]["upgrades"]
    assert len(ups) == 1 and set(ups[0]) == {"deployment_id", "ecosystem", "package", "version"}
    assert ups[0]["deployment_id"] == "d1" and ups[0]["package"] == "libz"
    assert ups[0]["version"] in ("1.2.0", "1.3.0")


def test_R25_slots_zero_empty():
    libz_world()
    advisory("A1", "libz", [rng(None, "1.2.0")])
    scan("d1", [("libz", "1.0.0")], 1)
    s, b = plan(3, 0)
    assert s == 201 and b["plan"]["upgrades"] == []


@pytest.mark.parametrize("slots", [-1, 1001, 1.5, "3", None, True])
def test_R25_bad_slots_422(slots):
    err(call("POST", "/plans", OPS, {"day": 1, "slots": slots}), 422, "validation_failed")


def test_R25_bad_body_422():
    for body in [{"day": 1}, {"slots": 1}, {"day": 1, "slots": 1, "x": 1}, {"day": -1, "slots": 1}, []]:
        err(call("POST", "/plans", OPS, body), 422, "validation_failed")


def test_R25_slots_1000_ok():
    assert plan(1, 1000)[0] == 201


def test_R25_already_planned_409():
    assert plan(3, 1)[0] == 201
    err(plan(3, 5), 409, "already_planned")
    assert plan(4, 1)[0] == 201


def test_R25_refused_plan_does_not_consume_day():
    err(plan(2, 5000), 422, "validation_failed")
    assert plan(2, 1)[0] == 201


def test_R25_plan_raises_highest_day_and_is_subject_to_stale():
    plan(8, 1)
    assert call("GET", "/summary", OPS)[1]["day"] == 8
    err(plan(7, 1), 409, "stale_time")
    err(call("POST", "/releases", FEED, {"package": "a", "version": "1.0.0", "day": 7}), 409, "stale_time")


def test_R3_window_respected():
    libz_world()
    advisory("A1", "libz", [rng(None, "1.2.0")])
    scan("d2", [("libz", "1.0.0")], 1)         # d2 windows [1]
    assert plan(2, 5)[1]["plan"]["upgrades"] == []
    assert plan(8, 5)[1]["plan"]["upgrades"] != []     # 8 mod 7 == 1


def test_R3_only_running_packages_and_released_newer():
    libz_world()
    release("zlib", "1.0.0")
    advisory("A1", "libz", [rng(None, "1.3.0")])
    advisory("A2", "zlib", [rng(None, None)])           # unfixable
    scan("d1", [("libz", "1.0.0"), ("zlib", "1.0.0")], 1)
    ups = plan(3, 10)[1]["plan"]["upgrades"]
    assert [(u["package"], u["version"]) for u in ups] == [("libz", "1.3.0")]


def test_R3_no_downgrade_or_same_version():
    libz_world()
    advisory("A1", "libz", [rng("1.3.0", None)])
    scan("d1", [("libz", "1.3.0")], 1)
    assert plan(3, 10)[1]["plan"]["upgrades"] == []


def test_R3_one_per_deployment_package():
    libz_world()
    advisory("A1", "libz", [rng(None, "1.2.0")])
    advisory("A2", "libz", [rng(None, "1.3.0")])
    scan("d1", [("libz", "1.0.0")], 1)
    ups = plan(3, 10)[1]["plan"]["upgrades"]
    assert len(ups) == 1 and ups[0]["version"] in ("1.2.0", "1.3.0")   # one per (deployment, package)


def test_R4_fill_when_room_and_cap_when_not():
    release("p", "1.0.0")
    release("p", "2.0.0")
    advisory("A1", "p", [rng(None, "2.0.0")])
    for d in ["d1", "d3"]:
        scan(d, [("p", "1.0.0")], 1)
    assert len(plan(3, 1)[1]["plan"]["upgrades"]) == 1
    ups = plan(7, 5)[1]["plan"]["upgrades"]
    assert {u["deployment_id"] for u in ups} == {"d1", "d3"}


def test_R4_limited_slots_take_heavier_exposure():
    release("p", "1.0.0")
    release("p", "2.0.0")
    advisory("A1", "p", [rng(None, "2.0.0")], sev=60)
    scan("d1", [("p", "1.0.0")], 1)   # crit 3
    scan("d3", [("p", "1.0.0")], 1)   # crit 5, heavier
    assert [u["deployment_id"] for u in plan(7, 1)[1]["plan"]["upgrades"]] == ["d3"]


def test_R4_exploited_weighs_more():
    release("p", "1.0.0")
    release("p", "2.0.0")
    release("q", "1.0.0")
    release("q", "2.0.0")
    advisory("A1", "p", [rng(None, "2.0.0")], sev=80)
    advisory("A2", "q", [rng(None, "2.0.0")], sev=20)
    scan("d1", [("p", "1.0.0"), ("q", "1.0.0")], 1)
    call("POST", "/advisories/A2/exploited", FEED, {"day": 2})   # 600 vs 240
    assert [u["package"] for u in plan(7, 1)[1]["plan"]["upgrades"]] == ["q"]


def test_R26_plan_changes_nothing_until_scan():
    libz_world()
    advisory("A1", "libz", [rng(None, "1.2.0")])
    scan("d1", [("libz", "1.0.0")], 1)
    plan(3, 5)
    assert call("GET", "/deployments/d1", OPS)[1]["deployment"]["packages"] == [
        {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
    assert len(exposures()["exposures"]) == 1
    scan("d1", [("libz", "1.3.0")], 3)
    assert exposures()["exposures"] == []


def test_R27_no_useless_upgrades():
    libz_world()
    advisory("A1", "libz", [rng(None, "1.1.0")])
    scan("d1", [("libz", "1.2.0")], 1)     # not exposed
    assert plan(3, 5)[1]["plan"]["upgrades"] == []


def test_R27_target_released_and_outside_all_ranges():
    release("p", "1.0.0")
    release("p", "1.5.0")
    release("p", "2.0.0")
    advisory("A1", "p", [rng(None, "1.5.0"), rng("2.0.0", "3.0.0")])
    scan("d1", [("p", "1.0.0")], 1)
    ups = plan(3, 5)[1]["plan"]["upgrades"]
    assert [(u["package"], u["version"]) for u in ups] == [("p", "1.5.0")]


def test_R27_unfixable_exposure_leaves_slots_unused():
    release("p", "1.0.0")
    advisory("A1", "p", [rng(None, None)])
    scan("d1", [("p", "1.0.0")], 1)
    assert plan(3, 5)[1]["plan"]["upgrades"] == []


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_R3_R4_randomised_rules(seed):
    rnd = random.Random(seed)
    pkgs = [f"p{i}" for i in range(6)]
    vers = ["1.0.0", "1.1.0", "1.2.0", "1.10.0", "2.0.0"]
    for p in pkgs:
        for v in vers:
            release(p, v)
    for i in range(10):
        a, b = sorted(rnd.sample(range(len(vers)), 2))
        advisory(f"A{i}", rnd.choice(pkgs), [rng(vers[a], vers[b])], sev=rnd.randint(0, 100))
    deps = {}
    for d, windows in [("d1", [0, 3]), ("d2", [1]), ("d3", [0, 3, 5])]:
        run = {p: rnd.choice(vers) for p in rnd.sample(pkgs, 4)}
        scan(d, sorted(run.items()), 1)
        deps[d] = (windows, run)
    for day in range(7, 14):
        slots = rnd.randint(0, 4)
        s, b = plan(day, slots)
        assert s == 201
        ups = b["plan"]["upgrades"]
        assert len(ups) <= slots
        taken = set()
        for u in ups:
            k = (u["deployment_id"], u["package"])
            assert k not in taken
            taken.add(k)
            windows, run = deps[u["deployment_id"]]
            assert day % 7 in windows and u["package"] in run
            assert u["version"] in vers and vt(u["version"]) > vt(run[u["package"]])
        if len(ups) < slots:
            for e in exposures(OPS, "?limit=500")["exposures"]:
                windows, _ = deps[e["deployment_id"]]
                if day % 7 not in windows or (e["deployment_id"], e["package"]) in taken:
                    continue
                a = call("GET", f"/advisories/{e['advisory_id']}", OPS)[1]["advisory"]
                for v in vers:
                    if vt(v) <= vt(e["version"]):
                        continue
                    inside = any((r["introduced"] is None or vt(v) >= vt(r["introduced"]))
                                 and (r["fixed"] is None or vt(v) < vt(r["fixed"]))
                                 for r in a["ranges"])
                    assert inside, f"day {day}: closable exposure {e} unplanned with free slots"


# ---------------------------------------------------------------- R29 idempotency on these endpoints (§12)
def test_R29_replays_return_first_response():
    b = {"package": "a", "version": "1.0.0", "day": 1}
    r1 = call("POST", "/releases", FEED, b, key="k-rel")
    assert r1[0] == 201 and call("POST", "/releases", FEED, b, key="k-rel") == r1
    r3 = call("POST", "/plans", OPS, {"day": 2, "slots": 1}, key="k-pl")
    assert r3[0] == 201 and call("POST", "/plans", OPS, {"day": 2, "slots": 1}, key="k-pl") == r3
    sb = {"day": 3, "packages": [{"package": "a", "version": "1.0.0"}]}
    r5 = call("POST", "/deployments/d1/scans", SCAN, sb, key="k-sc")
    assert r5[0] == 200 and call("POST", "/deployments/d1/scans", SCAN, sb, key="k-sc") == r5
    a1 = call("POST", "/advisories", FEED, dict(ADV, day=4), key="ka")
    assert a1[0] == 201 and call("POST", "/advisories", FEED, dict(ADV, day=4), key="ka") == a1
    e1 = call("POST", "/advisories/A1/exploited", FEED, {"day": 5}, key="ke")
    assert e1[0] == 200 and call("POST", "/advisories/A1/exploited", FEED, {"day": 5}, key="ke") == e1
    c1 = call("POST", "/deployments/d1/changes", OPS, {"day": 6, "criticality": 4}, key="kc")
    assert c1[0] == 200 and call("POST", "/deployments/d1/changes", OPS, {"day": 6, "criticality": 4},
                                 key="kc") == c1


def test_R29_replay_of_first_response_survives_later_day_advance():
    b = {"package": "a", "version": "1.0.0", "day": 1}
    r1 = call("POST", "/releases", FEED, b, key="k1")
    release("b", "1.0.0", 20)
    assert call("POST", "/releases", FEED, b, key="k1") == r1


def test_R29_replay_of_refusal_same_refusal():
    release("a", "1.0.0")
    b = {"package": "a", "version": "1.0.0", "day": 1}
    r1 = call("POST", "/releases", FEED, b, key="kr")
    assert r1[0] == 409
    assert call("POST", "/releases", FEED, b, key="kr") == r1


def test_R29_reuse_different_body_or_path_409():
    b = {"package": "a", "version": "1.0.0", "day": 1}
    call("POST", "/releases", FEED, b, key="kx")
    err(call("POST", "/releases", FEED, dict(b, version="1.0.1"), key="kx"), 409, "idempotency_key_reuse")
    call("POST", "/plans", OPS, {"day": 2, "slots": 1}, key="ky")
    err(call("POST", "/deployments/d1/changes", OPS, {"day": 2, "criticality": 2}, key="ky"),
        409, "idempotency_key_reuse")


def test_R29_key_missing_or_invalid_422():
    b = {"package": "a", "version": "1.0.0", "day": 1}
    err(call("POST", "/releases", FEED, b, key=None), 422, "validation_failed")
    err(call("POST", "/releases", FEED, b, key=""), 422, "validation_failed")
    err(call("POST", "/releases", FEED, b, key="k" * 201), 422, "validation_failed")
    assert call("POST", "/releases", FEED, b, key="k" * 200)[0] == 201


def test_R29_keys_scoped_per_caller():
    r1 = call("POST", "/releases", FEED, {"package": "a", "version": "1.0.0", "day": 1}, key="same")
    r2 = call("POST", "/plans", OPS, {"day": 2, "slots": 1}, key="same")
    assert r1[0] == 201 and r2[0] == 201


# ---------------------------------------------------------------- R12 / R11 (§4)
def test_R12_order_token_perm_path_body():
    err(call("POST", "/deployments/zzz/scans", None, {"bad": 1}), 401, "unauthenticated")
    err(call("POST", "/deployments/zzz/scans", OPS, {"bad": 1}), 403, "forbidden")
    err(call("POST", "/deployments/zzz/scans", SCAN, {"bad": 1}), 404, "not_found")
    err(call("POST", "/deployments/d1/scans", SCAN, {"bad": 1}), 422, "validation_failed")


def test_R12_body_422_before_key_reuse():
    call("POST", "/releases", FEED, {"package": "a", "version": "1.0.1", "day": 11}, key="kk")
    err(call("POST", "/releases", FEED, {"package": "a", "version": "bad", "day": 1}, key="kk"),
        422, "validation_failed")


def test_R11_unknown_path_id_with_odd_chars_404():
    err(call("GET", "/deployments/has%20space", OPS), 404, "not_found")


# ---------------------------------------------------------------- coverage gap tests (stage-1 close-out)
def test_R5_exploit_flag_does_not_move_fix_by_or_opened_day():
    # §1 rule 5: fix-by is set when the exposure opens and never changes
    libz_world()
    advisory("A1", "libz", [rng(None, None)], sev=75)
    scan("d1", [("libz", "1.0.0")], 2)
    before = exposures()["exposures"][0]
    call("POST", "/advisories/A1/exploited", FEED, {"day": 9})
    after = exposures()["exposures"][0]
    assert (after["opened_day"], after["fix_by"]) == (before["opened_day"], before["fix_by"]) == (2, 32)


def test_R5_scan_of_other_package_keeps_open_exposure_fix_by():
    libz_world()
    release("other", "1.0.0")
    advisory("A1", "libz", [rng(None, None)], sev=95)
    scan("d1", [("libz", "1.0.0")], 2)
    scan("d1", [("libz", "1.0.0"), ("other", "1.0.0")], 5)
    e = exposures()["exposures"][0]
    assert e["opened_day"] == 2 and e["fix_by"] == 9


def test_R1_only_scan_changes_what_runs():
    # §1 rule 1: releases, advisories, changes and plans never change a deployment's packages
    libz_world()
    advisory("A1", "libz", [rng(None, "1.2.0")])
    scan("d1", [("libz", "1.0.0")], 1)
    release("libz", "1.4.0", 2)
    advisory("A2", "libz", [rng(None, None)], day=2)
    call("POST", "/deployments/d1/changes", OPS, {"day": 3, "criticality": 1})
    plan(3, 5)
    assert call("GET", "/deployments/d1", OPS)[1]["deployment"]["packages"] == [
        {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]


def test_R9_exposure_closes_on_scan_day_and_summary_reflects_it():
    libz_world()
    advisory("A1", "libz", [rng(None, "1.2.0")], sev=30)
    scan("d1", [("libz", "1.0.0")], 1)
    assert call("GET", "/summary", OPS)[1]["open_exposures"] == 1
    scan("d1", [("libz", "1.2.0")], 4)
    assert call("GET", "/summary", OPS)[1]["open_exposures"] == 0
