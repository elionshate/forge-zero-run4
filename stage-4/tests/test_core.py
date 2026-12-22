"""W1 black-box tests: service core (R6, R11-R15, R29, R30).

Run: BASE_URL=http://127.0.0.1:8000 pytest stage-1/tests/test_core.py
Optional: RESTART_CMD='<shell command that kills -9 and restarts the container>' enables restart tests.
"""
import concurrent.futures as cf
import os
import subprocess
import time

import pytest

from http_helpers import (DEFAULT_DEPS, DEFAULT_TEAMS, FEED, OPS, SCAN, T1, T2, advisory, call, err,
                          exposures, libz_world, release, reset, reset_body, rng, scan)


@pytest.fixture(autouse=True)
def fresh():
    reset()
    yield


# ---------------------------------------------------------------- R6 health / runtime
def test_R6_health_ok_without_token():
    s, _ = call("GET", "/health")
    assert s == 200


def test_R6_requests_are_fast_at_moderate_volume():
    libz_world()
    advisory("A1", "libz", [rng(None, None)])
    t = time.time()
    for _ in range(20):
        assert call("GET", "/summary", OPS)[0] == 200
    assert time.time() - t < 5


def test_R6_50_concurrent_requests():
    libz_world()
    with cf.ThreadPoolExecutor(50) as ex:
        res = list(ex.map(lambda i: call("GET", "/summary", OPS)[0], range(50)))
    assert res == [200] * 50


def test_R6_concurrent_same_release_exactly_one_201():
    def go(i):
        return call("POST", "/releases", FEED, {"package": "a", "version": "1.0.0", "day": 0})[0]
    with cf.ThreadPoolExecutor(20) as ex:
        res = list(ex.map(go, range(20)))
    assert sorted(res) == [201] + [409] * 19


def test_R6_concurrent_same_key_one_effect():
    body = {"package": "a", "version": "1.0.0", "day": 0}

    def go(i):
        return call("POST", "/releases", FEED, body, key="same-key")
    with cf.ThreadPoolExecutor(20) as ex:
        res = list(ex.map(go, range(20)))
    assert all(r == res[0] for r in res) and res[0][0] == 201


def test_R6_concurrent_plans_same_day_one_wins():
    def go(i):
        return call("POST", "/plans", OPS, {"day": 1, "slots": 1})[0]
    with cf.ThreadPoolExecutor(20) as ex:
        res = list(ex.map(go, range(20)))
    assert sorted(res) == [201] + [409] * 19


# ---------------------------------------------------------------- restart (R6, R29, R30)
RESTART = os.environ.get("RESTART_CMD")


def restart():
    subprocess.run(RESTART, shell=True, check=True, timeout=120)
    for _ in range(120):
        try:
            if call("GET", "/health")[0] == 200:
                return
        except Exception:
            pass
        time.sleep(0.5)
    raise AssertionError("service did not come back")


@pytest.mark.skipif(not RESTART, reason="RESTART_CMD not set")
def test_R6_state_and_replays_survive_hard_restart():
    libz_world()
    advisory("A1", "libz", [rng(None, None)], sev=95, day=2)
    scan("d1", [("libz", "1.0.0")], 3)
    b = {"package": "keep", "version": "1.0.0", "day": 4}
    r1 = call("POST", "/releases", FEED, b, key="rk")
    before = exposures()
    restart()
    assert exposures() == before
    assert call("POST", "/releases", FEED, b, key="rk") == r1
    err(call("POST", "/releases", FEED, {"package": "keep", "version": "1.0.0", "day": 5}),
        409, "already_released")
    err(call("POST", "/releases", FEED, {"package": "x", "version": "1.0.0", "day": 3}),
        409, "stale_time")
    assert call("GET", "/summary", OPS)[1]["day"] == 4


@pytest.mark.skipif(not RESTART, reason="RESTART_CMD not set")
def test_R6_rotated_tokens_survive_restart():
    assert call("POST", "/tokens", OPS, {"team_id": "t1", "token": "new-t1", "day": 1})[0] == 200
    restart()
    err(call("GET", "/deployments/d1", T1), 401, "unauthenticated")
    assert call("GET", "/deployments/d1", "new-t1")[0] == 200
    err(call("POST", "/tokens", OPS, {"team_id": "t1", "token": T1, "day": 2}), 409, "token_taken")


# ---------------------------------------------------------------- R11 errors
def test_R11_error_shape():
    s, b = call("GET", "/deployments/zzz", OPS)
    assert s == 404 and set(b) == {"error"} and set(b["error"]) == {"code", "message"}
    assert b["error"]["code"] == "not_found"


def test_R11_malformed_json_and_non_object():
    err(call("POST", "/releases", FEED, raw="{nope"), 422, "validation_failed")
    err(call("POST", "/releases", FEED, raw=""), 422, "validation_failed")
    err(call("POST", "/releases", FEED, raw="[]"), 422, "validation_failed")
    err(call("POST", "/releases", FEED, raw="null"), 422, "validation_failed")


def test_R11_bool_is_not_integer():
    err(call("POST", "/releases", FEED, {"package": "a", "version": "1.0.0", "day": True}),
        422, "validation_failed")


def test_R11_unknown_field_nested_422():
    libz_world()
    err(call("POST", "/deployments/d1/scans", SCAN, {"day": 1, "packages": [
        {"package": "libz", "version": "1.0.0", "extra": 1}]}), 422, "validation_failed")


def test_R11_unknown_path_ids_404():
    err(call("GET", "/deployments/zzz", OPS), 404, "not_found")
    err(call("GET", "/advisories/zzz", OPS), 404, "not_found")
    err(call("POST", "/deployments/zzz/changes", OPS, {"day": 1, "criticality": 2}), 404, "not_found")
    err(call("POST", "/advisories/zzz/exploited", FEED, {"day": 1}), 404, "not_found")


# ---------------------------------------------------------------- R12 check order
def test_R12_token_then_permission_then_path_then_body():
    err(call("POST", "/deployments/zzz/changes", None, {"x": 1}), 401, "unauthenticated")
    err(call("POST", "/deployments/zzz/changes", FEED, {"x": 1}), 403, "forbidden")
    err(call("POST", "/deployments/zzz/changes", OPS, {"x": 1}), 404, "not_found")
    err(call("POST", "/deployments/d1/changes", OPS, {"x": 1}), 422, "validation_failed")


def test_R12_missing_idempotency_key_is_checked_after_auth_and_path():
    err(call("POST", "/releases", None, {"package": "a", "version": "1.0.0", "day": 0}, key=None),
        401, "unauthenticated")
    err(call("POST", "/releases", OPS, {"package": "a", "version": "1.0.0", "day": 0}, key=None),
        403, "forbidden")
    err(call("POST", "/deployments/zzz/changes", OPS, {"day": 1, "criticality": 2}, key=None),
        404, "not_found")


def test_R12_body_then_key_reuse_then_stale_then_state():
    release("a", "1.0.0", 10)
    err(call("POST", "/releases", FEED, {"package": "a", "version": "bad", "day": 1}),
        422, "validation_failed")
    # stale beats already_released
    err(call("POST", "/releases", FEED, {"package": "a", "version": "1.0.0", "day": 1}),
        409, "stale_time")
    # key reuse beats stale
    call("POST", "/releases", FEED, {"package": "b", "version": "1.0.0", "day": 10}, key="kz")
    err(call("POST", "/releases", FEED, {"package": "b", "version": "1.0.1", "day": 1}, key="kz"),
        409, "idempotency_key_reuse")


# ---------------------------------------------------------------- R13 reset
def test_R13_reset_204_and_clears_everything():
    libz_world()
    advisory("A1", "libz", [rng(None, None)])
    scan("d1", [("libz", "1.0.0")], 5)
    call("POST", "/plans", OPS, {"day": 6, "slots": 1})
    reset()
    assert call("GET", "/summary", OPS)[1] == {"day": 0, "open_exposures": 0, "overdue": 0,
                                               "exploited_open": 0, "risk": 0}
    err(call("GET", "/advisories/A1", OPS), 404, "not_found")
    assert call("GET", "/deployments/d1", OPS)[1]["deployment"]["last_scan_day"] is None
    assert call("POST", "/plans", OPS, {"day": 0, "slots": 1})[0] == 201
    assert exposures()["exposures"] == []


def test_R13_reset_clears_idempotency_keys():
    b = {"package": "a", "version": "1.0.0", "day": 0}
    call("POST", "/releases", FEED, b, key="rk")
    reset()
    assert call("POST", "/releases", FEED, {"package": "z", "version": "1.0.0", "day": 0}, key="rk")[0] == 201


def test_R13_reset_replaces_tokens_and_rotated_history():
    call("POST", "/tokens", OPS, {"team_id": "t1", "token": "rot", "day": 1})
    reset()
    err(call("GET", "/deployments/d1", "rot"), 401, "unauthenticated")
    assert call("GET", "/deployments/d1", T1)[0] == 200
    # old rotated token is not remembered after a reset
    assert call("POST", "/tokens", OPS, {"team_id": "t1", "token": "rot", "day": 1})[0] == 200


def good_team(i):
    return {"team_id": f"t{i}", "token": f"tk{i}"}


@pytest.mark.parametrize("mut", [
    lambda b: b.pop("feed_token"), lambda b: b.pop("scanner_token"), lambda b: b.pop("ops_token"),
    lambda b: b.pop("teams"), lambda b: b.pop("deployments"),
    lambda b: b.update(extra=1),
    lambda b: b.update(feed_token=""), lambda b: b.update(ops_token=5),
    lambda b: b.update(teams=[{"team_id": "t1", "token": "a"}, {"team_id": "t1", "token": "b"}]),
    lambda b: b.update(teams=[{"team_id": "t1", "token": "a"}, {"team_id": "t2", "token": "a"}]),
    lambda b: b.update(teams=[{"team_id": "t1", "token": ""}]),
    lambda b: b.update(teams=[{"team_id": "bad id", "token": "a"}]),
    lambda b: b.update(teams=[{"team_id": "t1", "token": "a", "x": 1}]),
    lambda b: b.update(teams=[{"team_id": "t1"}]),
    lambda b: b["deployments"][0].update(team_id="nope"),
    lambda b: b["deployments"][0].update(criticality=0),
    lambda b: b["deployments"][0].update(criticality=6),
    lambda b: b["deployments"][0].update(criticality=2.5),
    lambda b: b["deployments"][0].update(criticality=True),
    lambda b: b["deployments"][0].update(windows=[]),
    lambda b: b["deployments"][0].update(windows=[7]),
    lambda b: b["deployments"][0].update(windows=[1, 1]),
    lambda b: b["deployments"][0].update(windows="1"),
    lambda b: b["deployments"][0].update(deployment_id="d2"),
    lambda b: b["deployments"][0].update(deployment_id=""),
    lambda b: b["deployments"][0].update(x=1),
    lambda b: b["deployments"][0].pop("windows"),
])
def test_R13_invalid_reset_422_changes_nothing(mut):
    libz_world()
    b = reset_body(teams=[dict(t) for t in DEFAULT_TEAMS],
                   deployments=[dict(d) for d in DEFAULT_DEPS])
    mut(b)
    err(call("POST", "/_test/reset", body=b), 422, "validation_failed")
    # old state is intact
    assert call("GET", "/deployments/d1", T1)[0] == 200
    assert call("POST", "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0})[0] == 409


STR_BAD = [[], {}, 5, None, True, 1.5, ["a"], {"a": 1}]
INT_BAD = [[], {}, None, True, 1.5, "x", [1], {"a": 1}]
LIST_BAD = [{}, 5, None, "x", True, 1.5, [1], {"a": 1}]
OBJ_BAD = [[], 5, None, "x", True, 1.5, [1]]
WIN_BAD = [{}, 5, None, "x", True, 1.5, {"a": 1}, []]

# (path, values that are invalid for that field and must give 422)
RESET_CASES = [
    (("teams",), LIST_BAD), (("deployments",), LIST_BAD),
    (("feed_token",), STR_BAD), (("scanner_token",), STR_BAD), (("ops_token",), STR_BAD),
    (("teams", 0, "team_id"), STR_BAD), (("teams", 0, "token"), STR_BAD), (("teams", 0), OBJ_BAD),
    (("deployments", 0, "deployment_id"), STR_BAD), (("deployments", 0, "team_id"), STR_BAD),
    (("deployments", 0, "criticality"), INT_BAD), (("deployments", 0, "windows"), WIN_BAD),
    (("deployments", 0, "windows", 0), INT_BAD), (("deployments", 0), OBJ_BAD),
]


def _mutated(path, value):
    import copy
    b = reset_body(teams=copy.deepcopy(DEFAULT_TEAMS), deployments=copy.deepcopy(DEFAULT_DEPS))
    tgt = b
    for k in path[:-1]:
        tgt = tgt[k]
    tgt[path[-1]] = value
    return b


@pytest.mark.parametrize("path,bad", RESET_CASES, ids=lambda x: "/".join(map(str, x)) if isinstance(x, tuple) else "bad")
def test_R13_reset_wrong_types_422_never_5xx(path, bad):
    libz_world()
    for v in bad:
        s, body = call("POST", "/_test/reset", body=_mutated(path, v))
        assert s == 422, (path, v, s, body)
        assert body["error"]["code"] == "validation_failed"
    assert call("GET", "/deployments/d1", T1)[0] == 200
    assert call("POST", "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0})[0] == 409


def test_R13_reset_non_object_422():
    err(call("POST", "/_test/reset", raw="[]"), 422, "validation_failed")
    err(call("POST", "/_test/reset", raw="oops"), 422, "validation_failed")


def test_R13_reset_empty_teams_and_deployments_ok():
    s, _ = call("POST", "/_test/reset", body=reset_body(teams=[], deployments=[]))
    assert s == 204
    err(call("GET", "/deployments/d1", OPS), 404, "not_found")


def test_R13_reset_needs_no_token_and_ignores_auth():
    assert call("POST", "/_test/reset", body=reset_body())[0] == 204


# ---------------------------------------------------------------- R14 auth
def test_R14_all_roles_distinct_and_authoritative():
    err(call("POST", "/releases", OPS, {"package": "a", "version": "1.0.0", "day": 0}), 403, "forbidden")
    err(call("POST", "/releases", SCAN, {"package": "a", "version": "1.0.0", "day": 0}), 403, "forbidden")
    err(call("POST", "/releases", T1, {"package": "a", "version": "1.0.0", "day": 0}), 403, "forbidden")
    err(call("POST", "/plans", FEED, {"day": 0, "slots": 1}), 403, "forbidden")
    err(call("POST", "/deployments/d1/scans", OPS, {"day": 0, "packages": []}), 403, "forbidden")
    err(call("POST", "/tokens", FEED, {"team_id": "t1", "token": "x", "day": 0}), 403, "forbidden")
    err(call("POST", "/tokens", T1, {"team_id": "t1", "token": "x", "day": 0}), 403, "forbidden")


def test_R14_malformed_authorization_headers_401():
    for h in ["Bearer", "Bearer ", "bearer " + OPS, OPS, "Token " + OPS, "Bearer  " + OPS]:
        err(call("GET", "/summary", None, headers={"Authorization": h}), 401, "unauthenticated")


def test_R14_teams_see_only_own():
    err(call("GET", "/deployments/d3", T1), 404, "not_found")
    err(call("GET", "/deployments/d1", T2), 404, "not_found")
    assert call("GET", "/deployments/d3", T2)[0] == 200
    err(call("GET", "/exposures?deployment_id=d3", T1), 404, "not_found")


def test_R14_unauthenticated_beats_everything_for_unknown_path_shape():
    err(call("GET", "/deployments/zzz", "bad"), 401, "unauthenticated")


def test_R14_test_endpoints_need_no_token():
    assert call("GET", "/_test/export")[0] == 200


# ---------------------------------------------------------------- R15 tokens
def test_R15_rotate_team_token():
    s, b = call("POST", "/tokens", OPS, {"team_id": "t1", "token": "new-t1", "day": 12})
    assert s == 200 and b == {"token": {"team_id": "t1", "day": 12}}
    err(call("GET", "/deployments/d1", T1), 401, "unauthenticated")
    assert call("GET", "/deployments/d1", "new-t1")[0] == 200
    err(call("GET", "/deployments/d3", "new-t1"), 404, "not_found")


def test_R15_rotate_feed_and_scanner():
    s, b = call("POST", "/tokens", OPS, {"role": "feed", "token": "feed2", "day": 1})
    assert s == 200 and "token" not in b["token"] and "feed2" not in str(b)
    err(call("POST", "/releases", FEED, {"package": "a", "version": "1.0.0", "day": 1}), 401, "unauthenticated")
    assert call("POST", "/releases", "feed2", {"package": "a", "version": "1.0.0", "day": 1})[0] == 201
    assert call("POST", "/tokens", OPS, {"role": "scanner", "token": "scan2", "day": 1})[0] == 200
    err(call("POST", "/deployments/d1/scans", SCAN, {"day": 1, "packages": []}), 401, "unauthenticated")
    assert call("POST", "/deployments/d1/scans", "scan2", {"day": 1, "packages": []})[0] == 200


def test_R15_token_taken_current_former_and_other_callers():
    call("POST", "/tokens", OPS, {"team_id": "t1", "token": "n1", "day": 1})
    for tok in [T1, T2, FEED, SCAN, OPS, "n1"]:     # "n1" is held now, T1 was held before
        err(call("POST", "/tokens", OPS, {"team_id": "t2", "token": tok, "day": 2}), 409, "token_taken")
    call("POST", "/tokens", OPS, {"team_id": "t1", "token": "n2", "day": 2})
    err(call("POST", "/tokens", OPS, {"team_id": "t1", "token": "n1", "day": 3}), 409, "token_taken")


def test_R15_unknown_team_404():
    err(call("POST", "/tokens", OPS, {"team_id": "zz", "token": "n", "day": 1}), 404, "not_found")


@pytest.mark.parametrize("body", [
    {"token": "n", "day": 1},
    {"team_id": "t1", "role": "feed", "token": "n", "day": 1},
    {"role": "ops", "token": "n", "day": 1},
    {"role": "team", "token": "n", "day": 1},
    {"role": "feed", "token": "", "day": 1},
    {"role": "feed", "token": 5, "day": 1},
    {"team_id": "t1", "token": "n"},
    {"team_id": "t1", "token": "n", "day": -1},
    {"team_id": "t1", "token": "n", "day": 1, "x": 1},
    {"team_id": 5, "token": "n", "day": 1},
    {"feed": True, "token": "n", "day": 1},
])
def test_R15_bad_body_422(body):
    err(call("POST", "/tokens", OPS, body), 422, "validation_failed")


def test_R15_unknown_team_404_before_nothing_changed():
    err(call("POST", "/tokens", OPS, {"team_id": "zz", "token": "n", "day": 5}), 404, "not_found")
    assert call("GET", "/summary", OPS)[1]["day"] == 0


def test_R15_counts_for_stale_time_and_raises_day():
    call("POST", "/tokens", OPS, {"team_id": "t1", "token": "n", "day": 9})
    assert call("GET", "/summary", OPS)[1]["day"] == 9
    err(call("POST", "/tokens", OPS, {"team_id": "t1", "token": "m", "day": 8}), 409, "stale_time")
    err(call("POST", "/releases", FEED, {"package": "a", "version": "1.0.0", "day": 8}), 409, "stale_time")


def test_R15_refused_token_request_does_not_raise_day():
    err(call("POST", "/tokens", OPS, {"team_id": "t1", "token": T2, "day": 50}), 409, "token_taken")
    assert call("GET", "/summary", OPS)[1]["day"] == 0


def test_R15_token_idempotent_replay_and_keys_survive_rotation():
    b = {"team_id": "t1", "token": "n1", "day": 3}
    r1 = call("POST", "/tokens", OPS, b, key="tk1")
    assert r1[0] == 200 and call("POST", "/tokens", OPS, b, key="tk1") == r1
    # replay is not turned into token_taken
    assert call("GET", "/deployments/d1", "n1")[0] == 200
    # ops keeps its idempotency keys when ops itself gets rotated (ops role is not rotatable: use feed)
    rel = {"package": "a", "version": "1.0.0", "day": 4}
    f1 = call("POST", "/releases", FEED, rel, key="fk")
    call("POST", "/tokens", OPS, {"role": "feed", "token": "feed2", "day": 5})
    assert call("POST", "/releases", "feed2", rel, key="fk") == f1


def test_R15_team_key_scope_survives_team_token_rotation():
    # team callers have no state-changing endpoints; key scope is checked via feed/scanner above.
    call("POST", "/tokens", OPS, {"team_id": "t1", "token": "n1", "day": 1})
    assert call("GET", "/exposures", "n1")[0] == 200


# ---------------------------------------------------------------- R29 idempotency core
def test_R29_missing_or_invalid_key_422():
    b = {"package": "a", "version": "1.0.0", "day": 0}
    for k in [None, "", "x" * 201]:
        err(call("POST", "/releases", FEED, b, key=k), 422, "validation_failed")
    assert call("POST", "/releases", FEED, b, key="x" * 200)[0] == 201


def test_R29_key_required_on_all_seven_endpoints():
    libz_world()
    advisory("A1", "libz", [rng(None, None)])
    cases = [
        ("/releases", FEED, {"package": "n", "version": "1.0.0", "day": 0}),
        ("/advisories", FEED, {"advisory_id": "A9", "package": "libz", "ranges": [rng(None, None)],
                               "severity": 1, "likelihood": 1, "day": 0}),
        ("/advisories/A1/exploited", FEED, {"day": 0}),
        ("/deployments/d1/scans", SCAN, {"day": 0, "packages": []}),
        ("/deployments/d1/changes", OPS, {"day": 0, "criticality": 2}),
        ("/tokens", OPS, {"team_id": "t1", "token": "nn", "day": 0}),
        ("/plans", OPS, {"day": 0, "slots": 1}),
    ]
    for p, tok, b in cases:
        err(call("POST", p, tok, b, key=None), 422, "validation_failed")
    # nothing changed by the refused calls
    assert call("GET", "/advisories/A1", OPS)[1]["advisory"]["exploited_day"] is None
    assert call("GET", "/deployments/d1", OPS)[1]["deployment"]["criticality"] == 3


def test_R29_replay_same_status_and_body_incl_refusals():
    b = {"package": "a", "version": "1.0.0", "day": 1}
    r1 = call("POST", "/releases", FEED, b, key="k1")
    assert call("POST", "/releases", FEED, b, key="k1") == r1
    r2 = call("POST", "/releases", FEED, b, key="k2")      # 409 already_released
    assert r2[0] == 409
    release("c", "1.0.0", 7)
    assert call("POST", "/releases", FEED, b, key="k2") == r2


def test_R29_replay_beats_stale_time():
    b = {"package": "a", "version": "1.0.0", "day": 1}
    r1 = call("POST", "/releases", FEED, b, key="k1")
    release("later", "1.0.0", 30)
    assert call("POST", "/releases", FEED, b, key="k1") == r1


def test_R29_stale_refusal_is_replayed_too():
    release("later", "1.0.0", 30)
    b = {"package": "a", "version": "1.0.0", "day": 1}
    r1 = call("POST", "/releases", FEED, b, key="ks")
    assert r1[0] == 409 and r1[1]["error"]["code"] == "stale_time"
    assert call("POST", "/releases", FEED, b, key="ks") == r1


def test_R29_replay_creates_no_second_object():
    libz_world()
    adv = {"advisory_id": "A1", "package": "libz", "ranges": [rng(None, None)], "severity": 50,
           "likelihood": 1, "day": 1}
    for _ in range(3):
        assert call("POST", "/advisories", FEED, adv, key="ak")[0] == 201
    scan("d1", [("libz", "1.0.0")], 2)
    assert len(exposures()["exposures"]) == 1
    for _ in range(3):
        assert call("POST", "/plans", OPS, {"day": 3, "slots": 1}, key="pk")[0] == 201


def test_R29_key_reuse_different_body_path_or_endpoint_409():
    b = {"package": "a", "version": "1.0.0", "day": 1}
    call("POST", "/releases", FEED, b, key="kx")
    err(call("POST", "/releases", FEED, dict(b, day=2), key="kx"), 409, "idempotency_key_reuse")
    err(call("POST", "/releases", FEED, dict(b, version="1.0.1"), key="kx"), 409, "idempotency_key_reuse")
    call("POST", "/deployments/d1/scans", SCAN, {"day": 2, "packages": []}, key="sx")
    err(call("POST", "/deployments/d2/scans", SCAN, {"day": 2, "packages": []}, key="sx"),
        409, "idempotency_key_reuse")


def test_R29_body_json_key_order_irrelevant():
    r1 = call("POST", "/releases", FEED, {"package": "a", "version": "1.0.0", "day": 1}, key="ko")
    r2 = call("POST", "/releases", FEED, {"day": 1, "version": "1.0.0", "package": "a"}, key="ko")
    assert r1 == r2


def test_R29_keys_scoped_to_caller_not_global():
    r1 = call("POST", "/releases", FEED, {"package": "a", "version": "1.0.0", "day": 1}, key="shared")
    r2 = call("POST", "/plans", OPS, {"day": 2, "slots": 1}, key="shared")
    assert r1[0] == 201 and r2[0] == 201 and r2[1].get("plan") is not None


def test_R29_replay_after_validation_failure_is_not_stored_as_reuse():
    # a 422 happens before the key stage, so the same key may be used with a valid body afterwards
    err(call("POST", "/releases", FEED, {"package": "A", "version": "1.0.0", "day": 1}, key="kv"),
        422, "validation_failed")
    assert call("POST", "/releases", FEED, {"package": "a", "version": "1.0.0", "day": 1}, key="kv")[0] == 201


# ---------------------------------------------------------------- R30 export / import
def export():
    s, b = call("GET", "/_test/export")
    assert s == 200 and b is not None
    return b


def do_import(doc):
    return call("POST", "/_test/import", body=doc)


def populate():
    libz_world()
    advisory("A1", "libz", [rng("1.0.0", "1.2.0")], sev=95, day=1)
    advisory("A2", "libz", [rng(None, None)], sev=10, day=1)
    scan("d1", [("libz", "1.0.0")], 2)
    scan("d3", [("libz", "1.1.0")], 2)
    call("POST", "/advisories/A2/exploited", FEED, {"day": 3})
    call("POST", "/deployments/d1/changes", OPS, {"day": 4, "criticality": 5, "windows": [1, 4]}, key="chg")
    call("POST", "/tokens", OPS, {"team_id": "t1", "token": "n1", "day": 5}, key="tkk")
    call("POST", "/plans", OPS, {"day": 8, "slots": 3}, key="pl")


def snapshot():
    return {
        "exp": exposures()["exposures"],
        "sum": call("GET", "/summary", OPS)[1],
        "d1": call("GET", "/deployments/d1", OPS)[1],
        "d3": call("GET", "/deployments/d3", OPS)[1],
        "a1": call("GET", "/advisories/A1", OPS)[1],
        "a2": call("GET", "/advisories/A2", OPS)[1],
    }


def test_R30_export_is_json_object_and_import_204():
    populate()
    doc = export()
    assert isinstance(doc, dict)
    assert do_import(doc)[0] == 204


def test_R30_roundtrip_restores_state_after_reset():
    populate()
    doc = export()
    snap = snapshot()
    reset()
    assert snapshot() != snap
    assert do_import(doc)[0] == 204
    assert snapshot() == snap
    assert export() == doc


def test_R30_import_replaces_current_state():
    populate()
    doc = export()
    release("extra", "1.0.0", 20)
    assert do_import(doc)[0] == 204
    assert call("GET", "/summary", OPS)[1]["day"] == 8
    assert call("POST", "/releases", FEED, {"package": "extra", "version": "1.0.0", "day": 8})[0] == 201


def test_R30_behaves_as_exporter_tokens():
    populate()
    doc = export()
    reset()
    do_import(doc)
    err(call("GET", "/deployments/d1", T1), 401, "unauthenticated")
    assert call("GET", "/deployments/d1", "n1")[0] == 200
    err(call("POST", "/tokens", OPS, {"team_id": "t2", "token": T1, "day": 9}), 409, "token_taken")


def test_R30_behaves_as_exporter_day_and_plans():
    populate()
    doc = export()
    reset()
    do_import(doc)
    err(call("POST", "/plans", OPS, {"day": 8, "slots": 1}), 409, "already_planned")
    err(call("POST", "/releases", FEED, {"package": "zz", "version": "1.0.0", "day": 7}), 409, "stale_time")
    assert call("POST", "/releases", FEED, {"package": "zz", "version": "1.0.0", "day": 8})[0] == 201


def test_R30_behaves_as_exporter_idempotent_replays():
    populate()
    b = {"package": "keep", "version": "1.0.0", "day": 9}
    r1 = call("POST", "/releases", FEED, b, key="rk")
    doc = export()
    reset()
    do_import(doc)
    assert call("POST", "/releases", FEED, b, key="rk") == r1
    err(call("POST", "/releases", FEED, dict(b, day=10), key="rk"), 409, "idempotency_key_reuse")
    r2 = call("POST", "/plans", OPS, {"day": 8, "slots": 3}, key="pl")
    assert r2[0] == 201            # replay of the original plan response


def test_R30_import_keeps_fix_by_and_opened_day_after_change():
    populate()
    doc = export()
    before = exposures()["exposures"]
    reset()
    do_import(doc)
    assert exposures()["exposures"] == before
    scan("d1", [("libz", "1.0.0")], 9)       # a rescan changes nothing for open exposures
    assert [(e["advisory_id"], e["opened_day"], e["fix_by"]) for e in exposures(OPS, "?deployment_id=d1")["exposures"]] == \
        [(e["advisory_id"], e["opened_day"], e["fix_by"]) for e in before if e["deployment_id"] == "d1"]


@pytest.mark.parametrize("doc", [
    {}, [], "x", 5, None, {"foo": "bar"}, {"teams": []},
    {"teams": "x", "deployments": []},
])
def test_R30_foreign_document_422_changes_nothing(doc):
    populate()
    snap = snapshot()
    err(call("POST", "/_test/import", raw=__import__("json").dumps(doc)), 422, "validation_failed")
    assert snapshot() == snap


def test_R30_import_malformed_json_422():
    populate()
    snap = snapshot()
    err(call("POST", "/_test/import", raw="{oops"), 422, "validation_failed")
    assert snapshot() == snap


def test_R30_tampered_export_422_or_unchanged():
    populate()
    doc = export()
    snap = snapshot()
    bad = dict(doc)
    for k in list(bad):
        bad[k] = "garbage"
        break
    s, _ = do_import(bad)
    if s == 422:
        assert snapshot() == snap
    else:
        pytest.fail(f"tampered document accepted with {s}")


def test_R30_import_empty_service_export():
    doc = export()
    populate()
    assert do_import(doc)[0] == 204
    assert call("GET", "/summary", OPS)[1] == {"day": 0, "open_exposures": 0, "overdue": 0,
                                               "exploited_open": 0, "risk": 0}
    err(call("GET", "/advisories/A1", OPS), 404, "not_found")


def test_R30_export_import_at_volume_within_10s():
    # 300 deployments x 30 packages is the spec ceiling; use a smaller slice to keep the suite fast
    deps = [{"deployment_id": f"dep{i}", "team_id": "t1", "criticality": 1 + i % 5, "windows": [i % 7]}
            for i in range(120)]
    reset(deployments=deps)
    for i in range(30):
        release(f"p{i}", "1.0.0")
        release(f"p{i}", "1.1.0")
    for i in range(30):
        advisory(f"A{i}", f"p{i}", [rng(None, "1.1.0")])
    for d in deps:
        scan(d["deployment_id"], [(f"p{i}", "1.0.0") for i in range(30)], 1)
    t = time.time()
    doc = export()
    assert do_import(doc)[0] == 204
    assert time.time() - t < 10
    assert len(exposures(OPS, "?limit=500")["exposures"]) == 500


# ---------------------------------------------------------------- chunked request bodies (HTTP hardening)
def _chunked_post(path, token, body_bytes, chunks=3, key="chunk-key"):
    import http.client
    import json as _j
    from urllib.parse import urlsplit
    u = urlsplit(os.environ.get("BASE_URL", "http://127.0.0.1:8000"))
    c = http.client.HTTPConnection(u.hostname, u.port, timeout=3)
    n = max(1, len(body_bytes) // chunks)
    parts = [body_bytes[i:i + n] for i in range(0, len(body_bytes), n)]
    c.request("POST", path, body=iter(parts), encode_chunked=True, headers={
        "Authorization": "Bearer " + token, "Content-Type": "application/json",
        "Idempotency-Key": key})
    r = c.getresponse()
    txt = r.read().decode()
    c.close()
    return r.status, (_j.loads(txt) if txt else None)


def test_R11_chunked_request_body_is_read():
    import json as _j
    body = _j.dumps({"package": "chunky", "version": "1.2.3", "day": 1}).encode()
    s, b = _chunked_post("/releases", FEED, body)
    assert s == 201, (s, b)
    assert b == {"release": {"ecosystem": "plain", "package": "chunky", "version": "1.2.3", "day": 1, "requires": []}}
    # same key + same body replays the first response (also over chunked encoding)
    assert _chunked_post("/releases", FEED, body) == (s, b)
    err(call("POST", "/releases", FEED, {"package": "chunky", "version": "1.2.3", "day": 2}),
        409, "already_released")


def test_R11_chunked_invalid_json_is_422_not_hang():
    s, b = _chunked_post("/releases", FEED, b"{not json", key="chunk-bad")
    assert s == 422 and b["error"]["code"] == "validation_failed"
