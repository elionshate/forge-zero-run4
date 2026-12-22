"""Black-box HTTP tests for the domain + plan endpoints (W4; R7, R11, R12, R14-R29).

Run against a live service:  BASE_URL=http://127.0.0.1:8000 python -m pytest tests/test_api.py
Each test starts from POST /_test/reset (deployments d1[t1,crit3,win 0,3], d2[t1,crit1,win 1],
d3[t2,crit5,win all]).  Skipped when /health is unreachable unless REQUIRE_SERVER=1.
"""
import os

import pytest

from api_helpers import (TOK, advisory, call, change, exploited, exposures, plan, release, reset, rng, scan,
                         server_up, summary)

pytestmark = pytest.mark.skipif(
    not server_up() and not os.environ.get("REQUIRE_SERVER"), reason="service not reachable at BASE_URL")


@pytest.fixture(autouse=True)
def fresh():
    reset()


def err(resp, status, code):
    s, b = resp
    assert s == status, (s, b)
    assert b["error"]["code"] == code and isinstance(b["error"]["message"], str)


def setup_basic(sev=50):
    """p 1.0.0 / 1.1.0 / 2.0.0 released; advisory A covers everything older than 2.0.0."""
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        assert release("p", v)[0] == 201
    assert advisory("A", "p", [rng(None, "2.0.0")], severity=sev)[0] == 201


# ------------------------------------------------------------------ releases
def test_release_created_shape():
    assert release("libz", "1.2.0", 0) == (201, {"release": {"ecosystem": "plain", "package": "libz", "version": "1.2.0", "day": 0, "requires": []}})


def test_release_duplicate_and_numeric_versions():
    assert release("libz", "1.9.0")[0] == 201
    assert release("libz", "1.10.0")[0] == 201
    err(release("libz", "1.9.0"), 409, "already_released")
    assert release("other", "1.9.0")[0] == 201


@pytest.mark.parametrize("ver", ["1.2", "01.2.3", "1.2.3.4", " 1.2.3", "+1.2.3", "1.2.x", "", "1.2.3 ",
                                 "1234567890.0.0", "v1.2.3", 123, None, ["1.2.3"], "-1.0.0"])
def test_release_bad_version_422(ver):
    err(release("libz", ver), 422, "validation_failed")


@pytest.mark.parametrize("pkg", ["", "Libz", "-lib", "a" * 65, "lib_z", 5, None, "li bz"])
def test_release_bad_package_422(pkg):
    err(release(pkg, "1.0.0"), 422, "validation_failed")


def test_release_version_edges_ok():
    assert release("libz", "0.0.0")[0] == 201
    assert release("libz", "999999999.999999999.999999999")[0] == 201
    assert release("a" * 64, "1.0.0")[0] == 201


def test_release_body_validation():
    for body in ({"package": "p", "version": "1.0.0"}, {"package": "p", "version": "1.0.0", "day": -1},
                 {"package": "p", "version": "1.0.0", "day": "0"}, {"package": "p", "version": "1.0.0", "day": True},
                 {"package": "p", "version": "1.0.0", "day": 0, "extra": 1}, [], "x"):
        err(call("POST", "/releases", body, TOK["feed"]), 422, "validation_failed")
    err(call("POST", "/releases", raw="{not json", token=TOK["feed"]), 422, "validation_failed")


def test_release_auth_order():
    body = {"package": "p", "version": "1.0.0", "day": 0}
    err(call("POST", "/releases", body), 401, "unauthenticated")
    err(call("POST", "/releases", body, "nope"), 401, "unauthenticated")
    for who in ("scanner", "ops", "t1"):
        err(call("POST", "/releases", body, TOK[who]), 403, "forbidden")
    err(call("POST", "/releases", {"bad": 1}, TOK["ops"]), 403, "forbidden")      # 403 beats 422
    err(call("POST", "/releases", {"bad": 1}), 401, "unauthenticated")           # 401 beats 422


def test_stale_time_and_equal_day_allowed():
    assert release("p", "1.0.0", 10)[0] == 201
    err(release("p", "1.1.0", 9), 409, "stale_time")
    assert release("p", "1.1.0", 10)[0] == 201
    assert summary()[1]["day"] == 10


def test_validation_before_stale_and_stale_before_state():
    assert release("p", "1.0.0", 10)[0] == 201
    err(call("POST", "/releases", {"package": "p", "version": "bad", "day": 1}, TOK["feed"]), 422, "validation_failed")
    err(release("p", "1.0.0", 1), 409, "stale_time")          # duplicate AND stale -> stale
    err(release("p", "1.0.0", 10), 409, "already_released")


def test_failed_request_does_not_raise_day():
    assert release("p", "1.0.0", 0)[0] == 201
    err(release("p", "1.0.0", 50), 409, "already_released")
    assert summary()[1]["day"] == 0
    assert release("p", "1.1.0", 1)[0] == 201


# ---------------------------------------------------------------- idempotency
def test_idempotency_repeat_returns_first_response():
    r1 = release("p", "1.0.0", 0, key="same-key")
    r2 = release("p", "1.0.0", 0, key="same-key")
    assert r1[0] == 201 and r1 == r2
    err(release("p", "1.0.0", 0), 409, "already_released")


def test_idempotency_reuse_with_other_body_or_path():
    assert release("p", "1.0.0", 0, key="k1")[0] == 201
    err(release("p", "1.1.0", 0, key="k1"), 409, "idempotency_key_reuse")
    err(advisory("A", "p", [rng()], key="k1"), 409, "idempotency_key_reuse")


def test_idempotency_repeat_of_refusal_and_retry_after_stale():
    assert release("p", "1.0.0", 5)[0] == 201
    first = release("p", "1.0.0", 5, key="dup")
    err(first, 409, "already_released")
    assert release("p", "1.0.0", 5, key="dup") == first
    ok = release("p", "1.1.0", 5, key="old")
    assert ok[0] == 201
    assert release("p", "1.2.0", 20)[0] == 201
    assert release("p", "1.1.0", 5, key="old") == ok          # recognised before stale_time


def test_idempotency_key_required_and_valid():
    body = {"package": "p", "version": "1.0.0", "day": 0}
    err(call("POST", "/releases", body, TOK["feed"], key=None), 422, "validation_failed")
    err(call("POST", "/releases", body, TOK["feed"], key=""), 422, "validation_failed")
    err(call("POST", "/releases", body, TOK["feed"], key="k" * 201), 422, "validation_failed")
    assert call("POST", "/releases", body, TOK["feed"], key="k" * 200)[0] == 201


def test_idempotency_keys_scoped_per_caller():
    assert release("p", "1.0.0", 0, key="shared")[0] == 201
    assert scan("d1", [], 0, key="shared")[0] == 200


def test_plan_idempotent_repeat_does_not_conflict():
    setup_basic()
    scan("d1", [("p", "1.0.0")], 0)
    r1 = plan(7, 3, key="pk")
    assert r1[0] == 201
    assert plan(7, 3, key="pk") == r1
    err(plan(7, 3), 409, "already_planned")


# ----------------------------------------------------------------- advisories
def test_advisory_created_and_get():
    ranges = [rng("1.0.0", "1.2.0"), rng(None, "0.5.0")]
    s, b = advisory("A1", "libz", ranges, 75, 120, 3)
    expect = {"advisory_id": "A1", "ecosystem": "plain", "package": "libz", "ranges": ranges, "severity": 75, "likelihood": 120,
              "published_day": 3, "exploited_day": None, "amended_day": None, "withdrawn_day": None}
    assert (s, b) == (201, {"advisory": expect})
    assert call("GET", "/advisories/A1", token=TOK["ops"]) == (200, {"advisory": expect})


def test_advisory_duplicate_and_auth():
    assert advisory("A1", "libz", [rng()])[0] == 201
    err(advisory("A1", "other", [rng()]), 409, "already_exists")
    err(call("GET", "/advisories/A1", token=TOK["t1"]), 403, "forbidden")
    err(call("GET", "/advisories/A1", token=TOK["feed"]), 403, "forbidden")
    err(call("GET", "/advisories/A1"), 401, "unauthenticated")
    err(call("GET", "/advisories/NOPE", token=TOK["ops"]), 404, "not_found")


@pytest.mark.parametrize("ranges", [
    [], [rng()] * 11, [rng("1.2.0", "1.2.0")], [rng("1.3.0", "1.2.0")], [{"introduced": "1.0.0"}],
    [{"introduced": "1.0.0", "fixed": None, "x": 1}], [rng("1.0", None)], "1.0.0", [None], [["1.0.0", None]],
])
def test_advisory_bad_ranges(ranges):
    err(advisory("A1", "libz", ranges), 422, "validation_failed")


def test_advisory_ten_ranges_ok_and_open_range_ok():
    assert advisory("A1", "libz", [rng("1.%d.0" % i, "1.%d.5" % i) for i in range(10)])[0] == 201
    assert advisory("A2", "libz", [rng(None, None)])[0] == 201


@pytest.mark.parametrize("field,value", [("severity", -1), ("severity", 101), ("severity", 1.5), ("severity", True),
                                         ("severity", "5"), ("likelihood", -1), ("likelihood", 1001),
                                         ("likelihood", None), ("advisory_id", ""), ("advisory_id", "a b"),
                                         ("advisory_id", "x" * 65), ("package", "Bad"), ("day", -1)])
def test_advisory_field_validation(field, value):
    body = {"advisory_id": "A1", "package": "libz", "ranges": [rng()], "severity": 50, "likelihood": 10, "day": 0}
    body[field] = value
    err(call("POST", "/advisories", body, TOK["feed"]), 422, "validation_failed")


def test_advisory_limits_ok_and_extra_field_rejected():
    assert advisory("A1", "libz", [rng()], 0, 0)[0] == 201
    assert advisory("A2", "libz", [rng()], 100, 1000)[0] == 201
    assert advisory("a:b_c.d-e" + "x" * 50, "libz", [rng()])[0] == 201
    body = {"advisory_id": "A3", "package": "libz", "ranges": [rng()], "severity": 5, "likelihood": 5, "day": 0,
            "extra": 1}
    err(call("POST", "/advisories", body, TOK["feed"]), 422, "validation_failed")


def test_exploited_flow():
    advisory("A1", "libz", [rng()], day=2)
    s, b = exploited("A1", 9)
    assert s == 200 and b["advisory"]["exploited_day"] == 9 and b["advisory"]["published_day"] == 2
    err(exploited("A1", 10), 409, "already_exploited")
    err(exploited("NOPE", 10), 404, "not_found")
    assert call("GET", "/advisories/A1", token=TOK["ops"])[1]["advisory"]["exploited_day"] == 9
    err(call("POST", "/advisories/A1/exploited", {"day": 11}, TOK["ops"]), 403, "forbidden")
    err(call("POST", "/advisories/A1/exploited", {"day": "x"}, TOK["feed"]), 422, "validation_failed")
    err(call("POST", "/advisories/A1/exploited", {"day": 11, "x": 1}, TOK["feed"]), 422, "validation_failed")


def test_exploited_unknown_id_404_before_body_422_and_stale_refusal():
    err(call("POST", "/advisories/NOPE/exploited", {"day": "x"}, TOK["feed"]), 404, "not_found")
    advisory("A1", "libz", [rng()], day=5)
    err(exploited("A1", 4), 409, "stale_time")
    assert call("GET", "/advisories/A1", token=TOK["ops"])[1]["advisory"]["exploited_day"] is None


# ---------------------------------------------------------------------- scans
def test_scan_replaces_everything_and_shape():
    for v in ("1.0.0", "1.1.0"):
        release("p", v)
    release("q", "2.0.0")
    s, b = scan("d1", [("q", "2.0.0"), ("p", "1.0.0")], 4)
    assert s == 200
    assert b == {"deployment": {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3],
                                "packages": [{"ecosystem": "plain", "package": "p", "version": "1.0.0"},
                                             {"ecosystem": "plain", "package": "q", "version": "2.0.0"}], "last_scan_day": 4}}
    s, b = scan("d1", [("p", "1.1.0")], 5)
    assert b["deployment"]["packages"] == [{"ecosystem": "plain", "package": "p", "version": "1.1.0"}]
    s, b = scan("d1", [], 6)
    assert s == 200 and b["deployment"]["packages"] == [] and b["deployment"]["last_scan_day"] == 6


def test_get_deployment_before_scan_and_visibility():
    s, b = call("GET", "/deployments/d1", token=TOK["t1"])
    assert s == 200 and b["deployment"]["last_scan_day"] is None and b["deployment"]["packages"] == []
    assert call("GET", "/deployments/d1", token=TOK["ops"])[0] == 200
    err(call("GET", "/deployments/d1", token=TOK["t2"]), 404, "not_found")
    err(call("GET", "/deployments/nope", token=TOK["t2"]), 404, "not_found")
    err(call("GET", "/deployments/nope", token=TOK["ops"]), 404, "not_found")
    err(call("GET", "/deployments/d1", token=TOK["scanner"]), 403, "forbidden")
    err(call("GET", "/deployments/d1", token=TOK["feed"]), 403, "forbidden")
    err(call("GET", "/deployments/d1"), 401, "unauthenticated")


def test_scan_errors():
    release("p", "1.0.0")
    err(scan("d1", [("p", "1.0.0"), ("p", "1.0.0")]), 422, "validation_failed")
    err(scan("d1", [("p", "9.9.9")]), 409, "unknown_release")
    err(scan("d1", [("nope", "1.0.0")]), 409, "unknown_release")
    err(scan("nope", [("p", "1.0.0")]), 404, "not_found")
    s = TOK["scanner"]
    err(call("POST", "/deployments/d1/scans", {"day": 0, "packages": [{"package": "p"}]}, s), 422, "validation_failed")
    err(call("POST", "/deployments/d1/scans",
             {"day": 0, "packages": [{"package": "p", "version": "1.0.0", "x": 1}]}, s), 422, "validation_failed")
    err(call("POST", "/deployments/d1/scans", {"day": 0, "packages": "p"}, s), 422, "validation_failed")
    err(call("POST", "/deployments/d1/scans", {"day": 0, "packages": [], "extra": 1}, s), 422, "validation_failed")
    err(call("POST", "/deployments/d1/scans", {"day": 0, "packages": []}, TOK["ops"]), 403, "forbidden")
    err(call("POST", "/deployments/nope/scans", {"day": 0, "packages": []}, TOK["ops"]), 403, "forbidden")
    err(call("POST", "/deployments/nope/scans", {"packages": 5}, s), 404, "not_found")
    assert call("GET", "/deployments/d1", token=TOK["ops"])[1]["deployment"]["packages"] == []


def test_failed_scan_keeps_previous_packages_and_exposures():
    setup_basic()
    assert scan("d1", [("p", "1.0.0")], 1)[0] == 200
    err(scan("d1", [("p", "1.1.0"), ("p", "2.0.0")], 2), 422, "validation_failed")
    err(scan("d1", [("p", "1.1.0"), ("zz", "1.0.0")], 2), 409, "unknown_release")
    d = call("GET", "/deployments/d1", token=TOK["ops"])[1]["deployment"]
    assert d["packages"] == [{"ecosystem": "plain", "package": "p", "version": "1.0.0"}] and d["last_scan_day"] == 1
    assert len(exposures()[1]["exposures"]) == 1


# -------------------------------------------------------------------- changes
def test_change_updates_record():
    s, b = change("d1", 5, criticality=5, windows=[1, 4])
    assert s == 200
    assert b["deployment"] == {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [1, 4],
                               "packages": [], "last_scan_day": None}
    assert change("d1", 6, criticality=2)[1]["deployment"]["windows"] == [1, 4]
    assert change("d1", 7, windows=[6])[1]["deployment"]["criticality"] == 2
    assert call("GET", "/deployments/d1", token=TOK["t1"])[1]["deployment"]["windows"] == [6]


@pytest.mark.parametrize("fields", [{}, {"criticality": 0}, {"criticality": 6}, {"criticality": "3"},
                                    {"criticality": True}, {"windows": []}, {"windows": [7]}, {"windows": [1, 1]},
                                    {"windows": [-1]}, {"windows": "1"}, {"windows": [1.5]},
                                    {"criticality": 3, "other": 1}])
def test_change_validation(fields):
    err(change("d1", 1, **fields), 422, "validation_failed")


def test_change_auth_and_unknown():
    for who in ("t1", "scanner", "feed"):
        err(call("POST", "/deployments/d1/changes", {"day": 1, "criticality": 2}, TOK[who]), 403, "forbidden")
    err(change("nope", 1, criticality=2), 404, "not_found")
    err(call("POST", "/deployments/d1/changes", {"criticality": 2}, TOK["ops"]), 422, "validation_failed")


def test_change_does_not_move_fix_by_but_changes_weight():
    setup_basic(sev=50)
    scan("d1", [("p", "1.0.0")], 0)
    before = exposures()[1]["exposures"][0]
    assert summary()[1]["risk"] == 3 * 50
    change("d1", 1, criticality=5)
    after = exposures()[1]["exposures"][0]
    assert after["fix_by"] == before["fix_by"] == 90 and after["opened_day"] == 0
    assert summary()[1]["risk"] == 5 * 50


# ------------------------------------------------------------------ exposures
@pytest.mark.parametrize("sev,days", [(0, 180), (39, 180), (40, 90), (69, 90), (70, 30), (89, 30), (90, 7), (100, 7)])
def test_fix_by_buckets(sev, days):
    release("p", "1.0.0", 0)
    advisory("A", "p", [rng()], severity=sev, day=0)
    scan("d1", [("p", "1.0.0")], 4)
    e = exposures()[1]["exposures"][0]
    assert e["opened_day"] == 4 and e["fix_by"] == 4 + days


def test_exposure_shape_and_open_on_scan():
    release("libz", "1.0.0")
    advisory("A1", "libz", [rng("1.0.0", "1.2.0")], severity=75, day=0)
    scan("d1", [("libz", "1.0.0")], 4)
    assert exposures() == (200, {"exposures": [{"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
                                                 "version": "1.0.0", "opened_day": 4, "fix_by": 34,
                                                 "exploited": False, "overdue": False, "via": ["libz"], "accepted_until": None}], "has_more": False})


def test_exposure_opens_on_advisory_publication_day():
    release("p", "1.0.0")
    scan("d1", [("p", "1.0.0")], 2)
    assert exposures()[1]["exposures"] == []
    advisory("A", "p", [rng(None, "1.1.0")], severity=95, day=6)
    e = exposures()[1]["exposures"]
    assert len(e) == 1 and e[0]["opened_day"] == 6 and e[0]["fix_by"] == 13


def test_range_edges_introduced_inclusive_fixed_exclusive():
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        release("p", v)
    advisory("A", "p", [rng("1.1.0", "1.2.0")])
    scan("d1", [("p", "1.0.0")], 0)
    scan("d2", [("p", "1.1.0")], 0)
    scan("d3", [("p", "1.2.0")], 0)
    assert [e["deployment_id"] for e in exposures()[1]["exposures"]] == ["d2"]


def test_multiple_ranges_and_other_package_not_exposed():
    for v in ("1.0.0", "2.0.0", "3.0.0"):
        release("p", v)
    release("q", "1.0.0")
    advisory("A", "p", [rng("1.0.0", "1.5.0"), rng("3.0.0", None)])
    scan("d1", [("p", "2.0.0"), ("q", "1.0.0")], 0)
    scan("d2", [("p", "3.0.0")], 0)
    scan("d3", [("p", "1.0.0")], 0)
    assert [e["deployment_id"] for e in exposures()[1]["exposures"]] == ["d2", "d3"]


def test_scan_closes_exposure_and_reopen_is_new_exposure():
    setup_basic(sev=50)
    scan("d1", [("p", "1.0.0")], 1)
    assert exposures()[1]["exposures"][0]["opened_day"] == 1
    scan("d1", [("p", "2.0.0")], 3)
    assert exposures()[1]["exposures"] == []
    scan("d1", [("p", "1.1.0")], 8)
    e = exposures()[1]["exposures"]
    assert len(e) == 1 and e[0]["opened_day"] == 8 and e[0]["fix_by"] == 98 and e[0]["version"] == "1.1.0"
    scan("d1", [], 9)
    assert exposures()[1]["exposures"] == []


def test_exposure_continuous_across_version_change_keeps_opened_day_and_fix_by():
    setup_basic(sev=50)
    scan("d1", [("p", "1.0.0")], 1)
    scan("d1", [("p", "1.1.0")], 5)
    e = exposures()[1]["exposures"][0]
    assert e["version"] == "1.1.0" and e["opened_day"] == 1 and e["fix_by"] == 91


def test_exploited_and_overdue_flags():
    release("p", "1.0.0")
    advisory("A", "p", [rng()], severity=90)
    scan("d1", [("p", "1.0.0")], 0)  # fix_by 7
    e = exposures()[1]["exposures"][0]
    assert e["exploited"] is False and e["overdue"] is False
    exploited("A", 3)
    assert exposures()[1]["exposures"][0]["exploited"] is True
    release("p", "1.0.1", 7)  # day 7 == fix_by: not overdue
    assert exposures()[1]["exposures"][0]["overdue"] is False
    release("p", "1.0.2", 8)
    e = exposures()[1]["exposures"][0]
    assert e["overdue"] is True and e["fix_by"] == 7 and e["exploited"] is True


def test_exploited_flag_does_not_move_fix_by():
    release("p", "1.0.0")
    advisory("A", "p", [rng()], severity=50)
    scan("d1", [("p", "1.0.0")], 0)
    exploited("A", 5)
    assert exposures()[1]["exposures"][0]["fix_by"] == 90


def test_exposures_scoping_per_team_and_auth():
    release("p", "1.0.0")
    advisory("A", "p", [rng()])
    for d in ("d1", "d2", "d3"):
        scan(d, [("p", "1.0.0")], 0)
    assert [e["deployment_id"] for e in exposures("ops")[1]["exposures"]] == ["d1", "d2", "d3"]
    assert [e["deployment_id"] for e in exposures("t1")[1]["exposures"]] == ["d1", "d2"]
    assert [e["deployment_id"] for e in exposures("t2")[1]["exposures"]] == ["d3"]
    err(exposures("feed"), 403, "forbidden")
    err(exposures("scanner"), 403, "forbidden")
    err(call("GET", "/exposures"), 401, "unauthenticated")
    err(call("GET", "/exposures", token="bad"), 401, "unauthenticated")


def test_exposures_order_pagination_and_filters():
    release("p", "1.0.0")
    for a in ("B", "A", "C"):
        advisory(a, "p", [rng()])
    for d in ("d3", "d1", "d2"):
        scan(d, [("p", "1.0.0")], 0)
    full = [(e["deployment_id"], e["advisory_id"]) for e in exposures()[1]["exposures"]]
    assert full == sorted(full) and len(full) == 9
    s, b = exposures("ops", "?limit=4")
    assert s == 200 and b["has_more"] is True and len(b["exposures"]) == 4
    last = b["exposures"][-1]
    s, b2 = exposures("ops", "?limit=4&after=%s/%s" % (last["deployment_id"], last["advisory_id"]))
    got = [(e["deployment_id"], e["advisory_id"]) for e in b["exposures"] + b2["exposures"]]
    assert got == full[:8] and b2["has_more"] is True
    s, b3 = exposures("ops", "?limit=4&after=d3/B")
    assert [(e["deployment_id"], e["advisory_id"]) for e in b3["exposures"]] == [("d3", "C")]
    assert b3["has_more"] is False
    assert exposures("ops", "?limit=9")[1]["has_more"] is False
    assert exposures("ops", "?limit=8")[1]["has_more"] is True
    only = exposures("ops", "?deployment_id=d2")[1]["exposures"]
    assert [e["deployment_id"] for e in only] == ["d2"] * 3
    assert exposures("ops", "?after=d9/A")[1]["exposures"] == []
    assert len(exposures("ops", "?limit=500")[1]["exposures"]) == 9


def test_exposures_query_errors():
    release("p", "1.0.0")
    err(exposures("ops", "?deployment_id=nope"), 404, "not_found")
    err(exposures("t1", "?deployment_id=d3"), 404, "not_found")
    assert exposures("t1", "?deployment_id=d1")[0] == 200
    for q in ("?limit=0", "?limit=501", "?limit=-1", "?limit=abc", "?limit=", "?after=d1", "?after=d1/A/B",
              "?after=/", "?after=d1/", "?after=/A", "?after=d1:A", "?bogus=1"):
        err(exposures("ops", q), 422, "validation_failed")


def test_exposure_string_order_is_characterwise():
    reset([{"deployment_id": i, "team_id": "t1", "criticality": 1, "windows": [0]} for i in ("d10", "d2", "D1", "d1")])
    release("p", "1.0.0")
    advisory("A10", "p", [rng()])
    advisory("A2", "p", [rng()])
    for d in ("d10", "d2", "D1", "d1"):
        scan(d, [("p", "1.0.0")], 0)
    got = [(e["deployment_id"], e["advisory_id"]) for e in exposures()[1]["exposures"]]
    assert got == sorted(got) and got[0] == ("D1", "A10") and got[2] == ("d1", "A10")


# -------------------------------------------------------------------- summary
def test_summary_empty_and_auth():
    assert summary() == (200, {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})
    err(call("GET", "/summary", token=TOK["t1"]), 403, "forbidden")
    err(call("GET", "/summary", token=TOK["feed"]), 403, "forbidden")
    err(call("GET", "/summary"), 401, "unauthenticated")


def test_summary_risk_exploited_overdue():
    release("p", "1.0.0")
    advisory("A", "p", [rng()], severity=50)       # fix_by 90 when opened day 0
    advisory("B", "p", [rng()], severity=100)      # fix_by 7
    scan("d1", [("p", "1.0.0")], 0)                # crit 3
    scan("d3", [("p", "1.0.0")], 0)                # crit 5
    assert summary()[1] == {"day": 0, "open_exposures": 4, "overdue": 0, "exploited_open": 0,
                            "risk": 3 * 50 + 3 * 100 + 5 * 50 + 5 * 100}
    exploited("B", 1)
    s = summary()[1]
    assert s["day"] == 1 and s["exploited_open"] == 2 and s["risk"] == 150 + 3000 + 250 + 5000
    release("p", "1.0.1", 8)  # day 8 > fix_by 7 of B's exposures
    s = summary()[1]
    assert s["day"] == 8 and s["overdue"] == 2 and s["exploited_open"] == 2
    assert s["risk"] == 150 + 3000 * 5 + 250 + 5000 * 5
    release("p", "1.0.2", 91)  # everything overdue
    s = summary()[1]
    assert s["overdue"] == 4 and s["risk"] == 150 * 5 + 3000 * 5 + 250 * 5 + 5000 * 5


def test_summary_ignores_closed_exposures():
    release("p", "1.0.0")
    release("p", "2.0.0")
    advisory("A", "p", [rng(None, "2.0.0")], severity=10)
    scan("d1", [("p", "1.0.0")], 0)
    assert summary()[1]["open_exposures"] == 1
    scan("d1", [("p", "2.0.0")], 1)
    assert summary()[1] == {"day": 1, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}


# ---------------------------------------------------------------------- plans
def test_plan_shape_and_basic_upgrade():
    setup_basic()
    scan("d1", [("p", "1.0.0")], 0)
    scan("d2", [("p", "1.0.0")], 0)  # d2 window is day%7==1 only: not on day 7
    assert plan(7, 5) == (201, {"plan": {"day": 7, "slots": 5,
                                         "upgrades": [{"deployment_id": "d1", "ecosystem": "plain", "package": "p", "version": "2.0.0"}]}})


def test_plan_slots_zero_and_no_exposures():
    assert plan(1, 0)[1]["plan"]["upgrades"] == []
    assert plan(2, 10)[1]["plan"]["upgrades"] == []


def test_plan_validation_and_auth():
    for body in ({"day": 1}, {"slots": 1}, {"day": 1, "slots": -1}, {"day": 1, "slots": 1001},
                 {"day": 1, "slots": "5"}, {"day": 1, "slots": True}, {"day": -1, "slots": 1},
                 {"day": 1, "slots": 1, "x": 1}):
        err(call("POST", "/plans", body, TOK["ops"]), 422, "validation_failed")
    assert plan(1, 1000)[0] == 201
    err(call("POST", "/plans", {"day": 2, "slots": 1}, TOK["feed"]), 403, "forbidden")
    err(call("POST", "/plans", {"day": 2, "slots": 1}, TOK["t1"]), 403, "forbidden")
    err(call("POST", "/plans", {"day": 2, "slots": 1}), 401, "unauthenticated")


def test_plan_one_per_day_and_stale():
    assert plan(7, 1)[0] == 201
    err(plan(7, 1), 409, "already_planned")
    err(plan(7, 2), 409, "already_planned")
    err(plan(6, 1), 409, "stale_time")
    assert plan(8, 1)[0] == 201
    assert summary()[1]["day"] == 8


def test_plan_refusal_does_not_raise_day():
    err(call("POST", "/plans", {"day": 50, "slots": 5000}, TOK["ops"]), 422, "validation_failed")
    assert summary()[1]["day"] == 0
    assert plan(7, 1)[0] == 201


def test_plan_changes_nothing_and_rule_4_slots():
    setup_basic()
    scan("d1", [("p", "1.0.0")], 0)
    scan("d3", [("p", "1.1.0")], 0)
    assert len(plan(7, 1)[1]["plan"]["upgrades"]) == 1
    assert call("GET", "/deployments/d1", token=TOK["ops"])[1]["deployment"]["packages"] == \
        [{"ecosystem": "plain", "package": "p", "version": "1.0.0"}]
    assert len(exposures()[1]["exposures"]) == 2
    ups = plan(14, 5)[1]["plan"]["upgrades"]
    assert sorted((u["deployment_id"], u["package"], u["version"]) for u in ups) == \
        [("d1", "p", "2.0.0"), ("d3", "p", "2.0.0")]


def test_plan_respects_windows_and_uses_changed_windows():
    setup_basic()
    scan("d1", [("p", "1.0.0")], 0)   # windows [0,3]
    assert plan(1, 5)[1]["plan"]["upgrades"] == []   # day 1: d1 not in window
    change("d1", 2, windows=[2])
    assert plan(2, 5)[1]["plan"]["upgrades"] == [{"deployment_id": "d1", "ecosystem": "plain", "package": "p", "version": "2.0.0"}]
    assert plan(9, 5)[1]["plan"]["upgrades"] == [{"deployment_id": "d1", "ecosystem": "plain", "package": "p", "version": "2.0.0"}]


def test_plan_only_upgrades_that_close_and_target_released_newer():
    for v in ("1.0.0", "1.5.0", "2.0.0", "3.0.0"):
        release("p", v)
    release("q", "1.0.0")
    advisory("A", "p", [rng("1.0.0", "1.6.0")])
    scan("d1", [("p", "1.0.0"), ("q", "1.0.0")], 0)   # q has no advisory; 1.5.0 does not close
    ups = plan(7, 10)[1]["plan"]["upgrades"]
    assert len(ups) == 1
    u = ups[0]
    assert (u["deployment_id"], u["package"]) == ("d1", "p") and u["version"] in ("2.0.0", "3.0.0")


def test_plan_no_closing_upgrade_available():
    release("p", "1.0.0")
    advisory("A", "p", [rng()])
    scan("d1", [("p", "1.0.0")], 0)
    assert plan(7, 5)[1]["plan"]["upgrades"] == []   # no newer release
    release("p", "2.0.0", 7)                          # newer, but the advisory covers every version
    assert plan(14, 5)[1]["plan"]["upgrades"] == []


def test_plan_one_upgrade_per_deployment_package_with_many_advisories():
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        release("p", v)
    for i, fixed in enumerate(("1.1.0", "2.0.0", "2.0.0")):
        advisory("A%d" % i, "p", [rng(None, fixed)])
    scan("d3", [("p", "1.0.0")], 0)
    ups = plan(7, 10)[1]["plan"]["upgrades"]
    assert len(ups) == 1 and ups[0]["deployment_id"] == "d3" and ups[0]["package"] == "p"


def test_plan_carried_out_then_scan_closes_exposure():
    setup_basic()
    scan("d1", [("p", "1.0.0")], 0)
    u = plan(7, 1)[1]["plan"]["upgrades"][0]
    assert scan(u["deployment_id"], [(u["package"], u["version"])], 7)[0] == 200
    assert exposures()[1]["exposures"] == []
    assert summary()[1]["open_exposures"] == 0


def test_plan_slots_limit_with_many_deployments():
    deps = [{"deployment_id": "x%02d" % i, "team_id": "t1", "criticality": 1 + i % 5, "windows": [0]}
            for i in range(12)]
    reset(deps)
    setup_basic()
    for d in deps:
        scan(d["deployment_id"], [("p", "1.0.0")], 0)
    ups = plan(7, 5)[1]["plan"]["upgrades"]
    assert len(ups) == 5 and len({(u["deployment_id"], u["package"]) for u in ups}) == 5
    assert len(plan(14, 1000)[1]["plan"]["upgrades"]) == 12


def test_plan_prefers_higher_weight_when_slots_scarce():
    setup_basic()
    scan("d1", [("p", "1.0.0")], 0)   # criticality 3
    scan("d3", [("p", "1.0.0")], 0)   # criticality 5, same advisory -> heavier
    assert plan(7, 1)[1]["plan"]["upgrades"] == [{"deployment_id": "d3", "ecosystem": "plain", "package": "p", "version": "2.0.0"}]


# ---------------------------------------------------------------- check order
def test_check_order_token_permission_path_body():
    err(call("POST", "/deployments/nope/scans", {"day": "x"}), 401, "unauthenticated")
    err(call("POST", "/deployments/nope/scans", {"day": "x"}, TOK["feed"]), 403, "forbidden")
    err(call("POST", "/deployments/nope/scans", {"day": "x"}, TOK["scanner"]), 404, "not_found")
    err(call("POST", "/deployments/d1/scans", {"day": "x"}, TOK["scanner"]), 422, "validation_failed")
    err(change("nope", 1, criticality=2), 404, "not_found")
