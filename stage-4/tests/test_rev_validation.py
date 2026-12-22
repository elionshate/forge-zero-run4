"""Z3 black-box tests (stage-4 spec): validation, access and error order of amendments, withdrawals,
exploited `since`, acceptances and the `known` query parameter. U1-U6, U17, U20, U21, U34.

Run: BASE_URL=http://127.0.0.1:8000 pytest stage-4/tests/test_rev_validation.py
Check order (spec section 3 / ledger): token 401 -> caller 403 -> path ids 404 -> body 422 (incl. missing
Idempotency-Key) -> repeated key (same body: first response, other body: 409 idempotency_key_reuse)
-> stale_time 409 -> state errors 409 (withdrawn, already_exploited, before_publication, not_exposed).
Effects of the operations on exposures are covered by test_rev_api.py; here only shapes and errors.
"""
import itertools
import uuid

import pytest

from http_helpers import (DEFAULT_DEPS, FEED, OPS, SCAN, T1, T2, call, err, reset)

_n = itertools.count()


def rng(i, f):
    return {"introduced": i, "fixed": f}


@pytest.fixture(autouse=True)
def fresh():
    reset()
    yield


def uniq(p="x"):
    return f"{p}{next(_n)}"


def cur():
    return call("GET", "/summary", OPS)[1]["day"]


def release(pkg, ver, eco=None, day=0):
    b = {"package": pkg, "version": ver, "day": day}
    if eco:
        b["ecosystem"] = eco
    r = call("POST", "/releases", FEED, b)
    assert r[0] == 201, r


def publish(aid="A1", pkg="libz", ranges=None, sev=75, day=0, eco=None, expect=201):
    b = {"advisory_id": aid, "package": pkg, "ranges": ranges if ranges is not None else [rng(None, "1.1.0")],
         "severity": sev, "likelihood": 3, "day": day}
    if eco:
        b["ecosystem"] = eco
    r = call("POST", "/advisories", FEED, b)
    assert r[0] == expect, r
    return r


def scan(dep, pkgs, day):
    r = call("POST", f"/deployments/{dep}/scans", SCAN,
             {"day": day, "packages": [{"package": p, "version": v} for p, v in pkgs]})
    assert r[0] == 200, r


def world(published_day=0):
    for v in ["1.0.0", "1.1.0", "1.2.0"]:
        release("libz", v)
    publish("A1", day=published_day)


def amend(aid="A1", body=None, token=FEED, key="auto"):
    return call("POST", f"/advisories/{aid}/amendments", token, body, key=key)


def withdraw(aid="A1", body=None, token=FEED, key="auto"):
    return call("POST", f"/advisories/{aid}/withdrawal", token, body, key=key)


def flag(aid="A1", body=None, token=FEED, key="auto"):
    return call("POST", f"/advisories/{aid}/exploited", token, body, key=key)


def accept(body=None, token=OPS, key="auto"):
    return call("POST", "/acceptances", token, body, key=key)


ADV_KEYS = {"advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "published_day",
            "exploited_day", "amended_day", "withdrawn_day"}


# ================================================================ U4 advisory record shape
def test_U4_published_advisory_always_carries_amended_and_withdrawn_day():
    for v in ["1.0.0"]:
        release("libz", v)
    r = publish("A1", day=2)
    a = r[1]["advisory"]
    assert a["amended_day"] is None and a["withdrawn_day"] is None
    assert ADV_KEYS <= set(a)
    s, b = call("GET", "/advisories/A1", OPS)
    assert s == 200 and b["advisory"] == a


def test_U4_flag_response_carries_both_fields():
    world()
    s, b = flag(body={"day": 1})
    assert s == 200 and b["advisory"]["amended_day"] is None and b["advisory"]["withdrawn_day"] is None
    assert b["advisory"]["exploited_day"] == 1


def test_U4_amendment_response_shape_and_current_values():
    world()
    s, b = amend(body={"day": 3, "ranges": [rng("1.0.0", "1.2.0")], "severity": 85})
    assert s == 200 and set(b) == {"advisory"}
    a = b["advisory"]
    assert ADV_KEYS <= set(a)
    assert a["ranges"] == [rng("1.0.0", "1.2.0")] and a["severity"] == 85
    assert a["amended_day"] == 3 and a["withdrawn_day"] is None
    assert a["published_day"] == 0 and a["likelihood"] == 3 and a["advisory_id"] == "A1"
    assert call("GET", "/advisories/A1", OPS)[1]["advisory"] == a


def test_U4_amendment_of_one_field_keeps_the_other():
    world()
    a = amend(body={"day": 1, "severity": 20})[1]["advisory"]
    assert a["severity"] == 20 and a["ranges"] == [rng(None, "1.1.0")]
    a = amend(body={"day": 2, "ranges": [rng("1.1.0", None)]})[1]["advisory"]
    assert a["severity"] == 20 and a["ranges"] == [rng("1.1.0", None)] and a["amended_day"] == 2


def test_U4_amended_day_is_the_last_amendment():
    world()
    amend(body={"day": 1, "severity": 20})
    amend(body={"day": 4, "severity": 30})
    assert call("GET", "/advisories/A1", OPS)[1]["advisory"]["amended_day"] == 4


def test_U4_amendment_in_the_advisory_ecosystem_order():
    release("libz", "1.9", "heron")
    release("libz", "1.10", "heron")
    publish("H1", ranges=[rng(None, "1.9")], eco="heron")
    s, b = amend("H1", {"day": 1, "ranges": [rng("1.9", "1.10")]})
    assert s == 200 and b["advisory"]["ranges"] == [rng("1.9", "1.10")] and b["advisory"]["ecosystem"] == "heron"
    err(amend("H1", {"day": 1, "ranges": [rng("1.10", "1.9")]}), 422, "validation_failed")
    err(amend("H1", {"day": 1, "ranges": [rng("1.0.0-rc.1", None)]}), 422, "validation_failed")


# ================================================================ U1 amendment validation
@pytest.mark.parametrize("body", [
    {"day": 1},                                                     # nothing to amend
    {"ranges": [rng(None, "1.1.0")]},                               # no day
    {"severity": 5},
    {},
    {"day": 1, "severity": 5, "likelihood": 3},                     # unknown field
    {"day": 1, "severity": 5, "extra": True},
    {"day": 1, "severity": 5, "advisory_id": "A1"},
    {"day": 1, "ranges": [rng(None, "1.1.0")], "ecosystem": "plain"},
    {"day": -1, "severity": 5},
    {"day": "1", "severity": 5},
    {"day": 1.0, "severity": 5},
    {"day": True, "severity": 5},
    {"day": None, "severity": 5},
    {"day": 1, "severity": -1},
    {"day": 1, "severity": 101},
    {"day": 1, "severity": 5.0},
    {"day": 1, "severity": "5"},
    {"day": 1, "severity": True},
    {"day": 1, "severity": None},
    {"day": 1, "ranges": []},
    {"day": 1, "ranges": None},
    {"day": 1, "ranges": "1.0.0"},
    {"day": 1, "ranges": {"introduced": None, "fixed": "1.1.0"}},
    {"day": 1, "ranges": [None]},
    {"day": 1, "ranges": ["1.0.0"]},
    {"day": 1, "ranges": [{"introduced": None}]},
    {"day": 1, "ranges": [{"fixed": "1.1.0"}]},
    {"day": 1, "ranges": [{"introduced": None, "fixed": "1.1.0", "x": 1}]},
    {"day": 1, "ranges": [rng("1.2.0", "1.1.0")]},                   # reversed
    {"day": 1, "ranges": [rng("1.1.0", "1.1.0")]},                   # equal
    {"day": 1, "ranges": [rng("x", None)]},
    {"day": 1, "ranges": [rng(1, None)]},
    {"day": 1, "ranges": [rng(None, "1.1.0")] * 11},                # more than 10
    {"day": 1, "severity": 5, "ranges": []},
])
def test_U1_invalid_amendment_is_422(body):
    world()
    err(amend(body=body), 422, "validation_failed")
    # nothing changed
    assert call("GET", "/advisories/A1", OPS)[1]["advisory"]["amended_day"] is None
    assert cur() == 0


@pytest.mark.parametrize("body", [None, [], "x", 5, [{"day": 1}]])
def test_U1_amendment_body_must_be_an_object(body):
    world()
    err(amend(body=body), 422, "validation_failed")


def test_U1_amendment_boundaries_are_valid():
    world()
    assert amend(body={"day": 0, "severity": 0})[0] == 200
    assert amend(body={"day": 0, "severity": 100})[0] == 200
    ten = [rng(f"1.{i}.0", f"1.{i}.5") for i in range(10)]
    assert amend(body={"day": 0, "ranges": ten})[0] == 200
    assert call("GET", "/advisories/A1", OPS)[1]["advisory"]["ranges"] == ten


def test_U1_malformed_json_is_422():
    world()
    err(call("POST", "/advisories/A1/amendments", FEED, raw="{not json"), 422, "validation_failed")
    err(call("POST", "/advisories/A1/withdrawal", FEED, raw=""), 422, "validation_failed")


# ================================================================ U1 / U2 access, ids, idempotency
@pytest.mark.parametrize("op", ["amend", "withdraw"])
def test_U1_U2_only_the_feed_may_amend_or_withdraw(op):
    world()
    body = {"day": 1, "severity": 5} if op == "amend" else {"day": 1}
    f = amend if op == "amend" else withdraw
    err(f(body=body, token=None), 401, "unauthenticated")
    err(f(body=body, token="nope"), 401, "unauthenticated")
    for t in [OPS, SCAN, T1, T2]:
        err(f(body=body, token=t), 403, "forbidden")
    assert call("GET", "/advisories/A1", OPS)[1]["advisory"]["amended_day"] is None
    assert call("GET", "/advisories/A1", OPS)[1]["advisory"]["withdrawn_day"] is None


@pytest.mark.parametrize("op", ["amend", "withdraw", "flag"])
def test_U1_U2_unknown_advisory_is_404(op):
    world()
    body = {"day": 1, "severity": 5} if op == "amend" else {"day": 1}
    f = {"amend": amend, "withdraw": withdraw, "flag": flag}[op]
    err(f("nope", body), 404, "not_found")


@pytest.mark.parametrize("op", ["amend", "withdraw", "flag"])
def test_U1_U2_forbidden_comes_before_not_found_and_not_found_before_validation(op):
    world()
    f = {"amend": amend, "withdraw": withdraw, "flag": flag}[op]
    err(f("nope", {"day": 1}, token=OPS), 403, "forbidden")
    err(f("nope", {"junk": 1}), 404, "not_found")


def test_U1_missing_or_empty_idempotency_key_is_422():
    world()
    err(amend(body={"day": 1, "severity": 5}, key=None), 422, "validation_failed")
    err(amend(body={"day": 1, "severity": 5}, key=""), 422, "validation_failed")
    err(withdraw(body={"day": 1}, key=None), 422, "validation_failed")
    assert call("GET", "/advisories/A1", OPS)[1]["advisory"]["amended_day"] is None


def test_U1_amendment_is_idempotent_and_key_reuse_is_409():
    world()
    k = uuid.uuid4().hex
    body = {"day": 2, "severity": 40}
    first = amend(body=body, key=k)
    assert first[0] == 200
    assert amend(body=body, key=k) == first
    err(amend(body={"day": 2, "severity": 41}, key=k), 409, "idempotency_key_reuse")
    err(call("POST", "/advisories/A1/withdrawal", FEED, {"day": 2}, key=k), 409, "idempotency_key_reuse")
    assert call("GET", "/advisories/A1", OPS)[1]["advisory"]["severity"] == 40
    assert cur() == 2


def test_U1_repeat_is_answered_before_stale_time_and_before_state_errors():
    world()
    k = uuid.uuid4().hex
    first = amend(body={"day": 2, "severity": 40}, key=k)
    assert call("POST", "/releases", FEED, {"package": "other", "version": "1.0.0", "day": 5})[0] == 201
    assert amend(body={"day": 2, "severity": 40}, key=k) == first            # stale now, still the first answer
    k2 = uuid.uuid4().hex
    first2 = withdraw(body={"day": 6}, key=k2)
    assert first2[0] == 200
    assert withdraw(body={"day": 6}, key=k2) == first2                       # withdrawn now, still the first answer


def test_U5_stale_amendment_or_withdrawal_is_409_and_changes_nothing():
    world()
    assert call("POST", "/releases", FEED, {"package": "other", "version": "1.0.0", "day": 5})[0] == 201
    err(amend(body={"day": 4, "severity": 40}), 409, "stale_time")
    err(withdraw(body={"day": 4}), 409, "stale_time")
    a = call("GET", "/advisories/A1", OPS)[1]["advisory"]
    assert a["severity"] == 75 and a["amended_day"] is None and a["withdrawn_day"] is None
    assert cur() == 5


def test_U5_validation_comes_before_stale_time():
    world()
    assert call("POST", "/releases", FEED, {"package": "other", "version": "1.0.0", "day": 5})[0] == 201
    err(amend(body={"day": 4}), 422, "validation_failed")
    err(withdraw(body={"day": 4, "x": 1}), 422, "validation_failed")


def test_U5_amendment_and_withdrawal_raise_the_highest_day_and_equal_day_is_fine():
    world()
    assert amend(body={"day": 7, "severity": 40})[0] == 200
    assert cur() == 7
    assert amend(body={"day": 7, "severity": 41})[0] == 200
    assert withdraw(body={"day": 9})[0] == 200
    assert cur() == 9


def test_U5_stale_time_comes_before_withdrawn():
    world()
    assert withdraw(body={"day": 5})[0] == 200
    err(amend(body={"day": 4, "severity": 5}), 409, "stale_time")
    err(withdraw(body={"day": 4}), 409, "stale_time")
    err(flag(body={"day": 4}), 409, "stale_time")
    err(amend(body={"day": 5, "severity": 5}), 409, "withdrawn")


# ================================================================ U2 withdrawal
@pytest.mark.parametrize("body", [
    {}, {"day": -1}, {"day": "1"}, {"day": 1.5}, {"day": True}, {"day": None}, {"day": 1, "severity": 5},
    {"day": 1, "ranges": [rng(None, "1.1.0")]}, {"day": 1, "x": 1}, {"severity": 5}, [], None, "x",
])
def test_U2_invalid_withdrawal_is_422(body):
    world()
    err(withdraw(body=body), 422, "validation_failed")
    assert call("GET", "/advisories/A1", OPS)[1]["advisory"]["withdrawn_day"] is None


def test_U2_withdrawal_response_and_effect_on_the_record():
    world()
    s, b = withdraw(body={"day": 3})
    assert s == 200 and set(b) == {"advisory"}
    a = b["advisory"]
    assert ADV_KEYS <= set(a) and a["withdrawn_day"] == 3 and a["amended_day"] is None
    assert a["ranges"] == [rng(None, "1.1.0")] and a["severity"] == 75
    assert call("GET", "/advisories/A1", OPS)[1]["advisory"] == a


def test_U2_withdrawal_keeps_the_amended_day():
    world()
    amend(body={"day": 1, "severity": 20})
    a = withdraw(body={"day": 2})[1]["advisory"]
    assert a["amended_day"] == 1 and a["withdrawn_day"] == 2 and a["severity"] == 20


def test_U2_withdrawal_is_idempotent():
    world()
    k = uuid.uuid4().hex
    first = withdraw(body={"day": 3}, key=k)
    assert withdraw(body={"day": 3}, key=k) == first
    err(withdraw(body={"day": 4}, key=k), 409, "idempotency_key_reuse")


# ================================================================ U3 withdrawn
def test_U3_amend_withdraw_and_flag_of_a_withdrawn_advisory_are_409_withdrawn():
    world()
    assert withdraw(body={"day": 2})[0] == 200
    err(amend(body={"day": 2, "severity": 5}), 409, "withdrawn")
    err(withdraw(body={"day": 2}), 409, "withdrawn")
    err(flag(body={"day": 2}), 409, "withdrawn")
    err(flag(body={"day": 3, "since": 1}), 409, "withdrawn")
    a = call("GET", "/advisories/A1", OPS)[1]["advisory"]
    assert a["withdrawn_day"] == 2 and a["severity"] == 75 and a["exploited_day"] is None
    assert cur() == 2                                                  # refusals raised nothing


def test_U3_validation_comes_before_withdrawn():
    world()
    withdraw(body={"day": 2})
    err(amend(body={"day": 2}), 422, "validation_failed")
    err(flag(body={"day": 2, "since": 9}), 422, "validation_failed")


def test_U3_withdrawn_comes_before_already_exploited_and_before_publication():
    release("libz", "1.0.0")
    publish("A1", day=5)
    assert flag(body={"day": 6})[0] == 200
    assert withdraw(body={"day": 7})[0] == 200
    err(flag(body={"day": 8}), 409, "withdrawn")                       # D18: withdrawn first
    publish("A2", day=8)
    assert withdraw("A2", {"day": 9})[0] == 200
    err(flag("A2", {"day": 10, "since": 1}), 409, "withdrawn")        # before_publication would also apply


# ================================================================ U6 exploited since
def test_U6_since_becomes_exploited_day():
    world()
    call("POST", "/releases", FEED, {"package": "other", "version": "1.0.0", "day": 30})
    s, b = flag(body={"day": 30, "since": 24})
    assert s == 200 and b["advisory"]["exploited_day"] == 24
    assert call("GET", "/advisories/A1", OPS)[1]["advisory"]["exploited_day"] == 24
    assert cur() == 30                                                 # the flag's day moves time, not since


def test_U6_without_since_exploited_day_is_the_flag_day():
    world()
    s, b = flag(body={"day": 4})
    assert s == 200 and b["advisory"]["exploited_day"] == 4


@pytest.mark.parametrize("since,day", [(0, 0), (0, 5), (5, 5), (3, 5)])
def test_U6_since_bounds_are_inclusive(since, day):
    world()
    s, b = flag(body={"day": day, "since": since})
    assert s == 200 and b["advisory"]["exploited_day"] == since


@pytest.mark.parametrize("since", [-1, 6, 100, "3", 3.0, 2.5, True, False, None, [3], {"d": 3}, ""])
def test_U6_invalid_since_is_422_and_changes_nothing(since):
    world()
    err(flag(body={"day": 5, "since": since}), 422, "validation_failed")
    assert call("GET", "/advisories/A1", OPS)[1]["advisory"]["exploited_day"] is None
    assert cur() == 0


def test_U6_unknown_field_next_to_since_is_422():
    world()
    err(flag(body={"day": 5, "since": 2, "x": 1}), 422, "validation_failed")


def test_U6_since_before_publication_is_409():
    release("libz", "1.0.0")
    publish("A1", day=5)
    err(flag(body={"day": 8, "since": 4}), 409, "before_publication")
    a = call("GET", "/advisories/A1", OPS)[1]["advisory"]
    assert a["exploited_day"] is None
    assert cur() == 5
    s, b = flag(body={"day": 8, "since": 5})                           # equal to published_day is fine
    assert s == 200 and b["advisory"]["exploited_day"] == 5


def test_U6_a_second_flag_is_still_409_already_exploited():
    world()
    assert flag(body={"day": 3, "since": 2})[0] == 200
    err(flag(body={"day": 4}), 409, "already_exploited")
    err(flag(body={"day": 4, "since": 1}), 409, "already_exploited")
    assert call("GET", "/advisories/A1", OPS)[1]["advisory"]["exploited_day"] == 2


def test_U6_already_exploited_comes_before_before_publication():
    release("libz", "1.0.0")
    publish("A1", day=5)
    assert flag(body={"day": 6})[0] == 200
    err(flag(body={"day": 7, "since": 1}), 409, "already_exploited")          # D18


def test_U6_check_order_token_caller_ids_body_key_stale_state():
    release("libz", "1.0.0")
    publish("A1", day=5)
    err(flag(body={"day": 6}, token=None), 401, "unauthenticated")
    err(flag(body={"day": 6}, token=OPS), 403, "forbidden")
    err(flag("nope", {"day": 6, "since": 99}), 404, "not_found")
    err(flag(body={"day": 6, "since": 9}, key=None), 422, "validation_failed")
    err(flag(body={"day": 6}, key=None), 422, "validation_failed")
    call("POST", "/releases", FEED, {"package": "other", "version": "1.0.0", "day": 10})
    err(flag(body={"day": 9, "since": 1}), 409, "stale_time")                 # stale before before_publication
    err(flag(body={"day": 9, "since": 20}), 422, "validation_failed")         # since > day is a body error
    k = uuid.uuid4().hex
    first = flag(body={"day": 10, "since": 6}, key=k)
    assert first[0] == 200
    assert flag(body={"day": 10, "since": 6}, key=k) == first                 # repeat before already_exploited
    err(flag(body={"day": 10, "since": 7}, key=k), 409, "idempotency_key_reuse")


def test_U6_flag_is_ops_unaffected_only_feed_may_flag():
    world()
    for t in [OPS, SCAN, T1, T2]:
        err(flag(body={"day": 1, "since": 0}, token=t), 403, "forbidden")


# ================================================================ U20 / U21 acceptances
def exposed():
    """d1 (t1) and d3 (t2) run libz 1.0.0, covered by A1. Highest day 2."""
    world()
    scan("d1", [("libz", "1.0.0")], 1)
    scan("d3", [("libz", "1.0.0")], 2)


def acc(dep="d1", adv="A1", until=10, day=None, token=OPS, key="auto"):
    return accept({"deployment_id": dep, "advisory_id": adv, "until": until,
                   "day": cur() if day is None else day}, token=token, key=key)


def test_U20_accept_response_shape():
    exposed()
    s, b = acc("d1", "A1", 40, day=3)
    assert s == 201 and b == {"acceptance": {"deployment_id": "d1", "advisory_id": "A1", "from": 3, "until": 40}}
    assert cur() == 3


def test_U20_team_accepts_its_own_deployment_and_ops_any():
    exposed()
    assert acc("d1", token=T1)[0] == 201
    assert acc("d3", token=T2)[0] == 201
    assert acc("d1", token=OPS)[0] == 201
    assert acc("d3", token=OPS)[0] == 201


def test_U20_until_equal_to_day_is_valid():
    exposed()
    s, b = acc("d1", until=2, day=2)
    assert s == 201 and b["acceptance"]["from"] == 2 and b["acceptance"]["until"] == 2


@pytest.mark.parametrize("patch", [
    {"until": 1}, {"until": -1}, {"until": "9"}, {"until": 9.5}, {"until": True}, {"until": None},
    {"day": -1}, {"day": "2"}, {"day": 2.0}, {"day": True}, {"day": None},
    {"deployment_id": 5}, {"deployment_id": None}, {"deployment_id": ""}, {"deployment_id": "bad id"},
    {"advisory_id": 5}, {"advisory_id": None}, {"advisory_id": ""}, {"advisory_id": ["A1"]},
    {"extra": 1}, {"since": 1}, {"from": 2},
])
def test_U20_invalid_acceptance_is_422(patch):
    exposed()
    body = {"deployment_id": "d1", "advisory_id": "A1", "until": 10, "day": 2}
    body.update(patch)
    err(accept(body), 422, "validation_failed")
    assert cur() == 2


@pytest.mark.parametrize("missing", ["deployment_id", "advisory_id", "until", "day"])
def test_U20_every_field_is_required(missing):
    exposed()
    body = {"deployment_id": "d1", "advisory_id": "A1", "until": 10, "day": 2}
    del body[missing]
    err(accept(body), 422, "validation_failed")


@pytest.mark.parametrize("body", [None, [], "x", 5, {}])
def test_U20_body_must_be_an_object_with_the_fields(body):
    exposed()
    err(accept(body), 422, "validation_failed")


def test_U20_feed_and_scanner_may_not_accept_and_tokens_are_checked():
    exposed()
    err(acc(token=None), 401, "unauthenticated")
    err(acc(token="nope"), 401, "unauthenticated")
    err(acc(token=FEED), 403, "forbidden")
    err(acc(token=SCAN), 403, "forbidden")
    err(accept({"junk": 1}, token=FEED), 403, "forbidden")           # caller before body


def test_U20_missing_idempotency_key_is_422():
    exposed()
    err(acc(key=None), 422, "validation_failed")
    err(acc(key=""), 422, "validation_failed")


def test_U20_acceptance_is_idempotent_and_key_reuse_is_409():
    exposed()
    k = uuid.uuid4().hex
    first = acc("d1", until=20, day=3, key=k)
    assert first[0] == 201
    assert acc("d1", until=20, day=3, key=k) == first
    err(acc("d1", until=21, day=3, key=k), 409, "idempotency_key_reuse")
    err(acc("d3", until=20, day=3, key=k), 409, "idempotency_key_reuse")


def test_U20_validation_comes_before_not_found_and_not_exposed():
    exposed()
    err(accept({"deployment_id": "nope", "advisory_id": "A1", "until": 1, "day": 5}), 422, "validation_failed")
    err(accept({"deployment_id": "d1", "advisory_id": "nope", "until": 1, "day": 5}), 422, "validation_failed")


def test_U21_unknown_deployment_is_404_for_ops_and_teams():
    exposed()
    err(acc("nope", token=OPS), 404, "not_found")
    err(acc("nope", token=T1), 404, "not_found")


def test_U21_another_teams_deployment_is_404_to_a_team():
    exposed()
    err(acc("d3", token=T1), 404, "not_found")
    err(acc("d1", token=T2), 404, "not_found")
    err(acc("d3", adv="nope", token=T1), 404, "not_found")             # not leaking: 404, not 409


def test_U21_not_exposed_is_409_for_unknown_advisory_or_without_open_exposure():
    exposed()
    err(acc("d1", "nope"), 409, "not_exposed")
    publish("A2", pkg="other", day=2)
    err(acc("d1", "A2"), 409, "not_exposed")                           # no exposure of d1 to A2
    err(acc("d2", "A1"), 409, "not_exposed")                           # d2 has never been scanned
    assert cur() == 2


def test_U21_a_closed_exposure_cannot_be_accepted():
    exposed()
    scan("d1", [("libz", "1.2.0")], 3)                                  # d1 leaves the range: exposure closed
    err(acc("d1", "A1"), 409, "not_exposed")
    assert acc("d3", "A1")[0] == 201


def test_U21_a_withdrawn_advisory_has_no_exposure_to_accept():
    exposed()
    withdraw(body={"day": 3})
    err(acc("d1", "A1", day=3), 409, "not_exposed")


def test_U21_stale_time_comes_before_not_exposed_and_a_stale_acceptance_changes_nothing():
    exposed()
    err(acc("d1", "A1", day=1), 409, "stale_time")
    err(acc("d1", "nope", day=1), 409, "stale_time")
    assert cur() == 2


def test_U21_a_repeat_is_answered_before_state_errors():
    exposed()
    k = uuid.uuid4().hex
    first = acc("d1", "A1", 30, day=3, key=k)
    assert first[0] == 201
    scan("d1", [("libz", "1.2.0")], 4)                                  # the exposure is gone now
    assert acc("d1", "A1", 30, day=3, key=k) == first


def test_U21_refusals_do_not_leave_a_later_day_behind():
    exposed()
    err(acc("nope", day=9), 404, "not_found")
    err(acc("d1", "nope", day=9), 409, "not_exposed")
    # a 4xx must not have advanced the highest accepted day: a day-3 request is still fine
    assert call("POST", "/releases", FEED, {"package": "other", "version": "1.0.0", "day": 3})[0] == 201


def test_U20_acceptance_response_is_the_record_for_the_pair_only():
    exposed()
    s, b = acc("d1", "A1", 12, day=2)
    assert set(b) == {"acceptance"} and set(b["acceptance"]) == {"deployment_id", "advisory_id", "from", "until"}


# ================================================================ U17 / U34 known
def known_world():
    """Highest day 6; as_of 0..6 valid."""
    world()
    scan("d1", [("libz", "1.0.0")], 2)
    scan("d3", [("libz", "1.0.0")], 3)
    assert call("POST", "/releases", FEED, {"package": "tick", "version": "1.0.0", "day": 6})[0] == 201


def get(path, qs, token=OPS):
    return call("GET", path + qs, token)


@pytest.mark.parametrize("path", ["/exposures", "/summary"])
def test_U17_known_with_as_of_between_as_of_and_highest_is_accepted(path):
    known_world()
    for qs in ["?as_of=2&known=2", "?as_of=2&known=4", "?as_of=2&known=6", "?as_of=0&known=0", "?as_of=0&known=6",
               "?as_of=6&known=6"]:
        r = get(path, qs)
        assert r[0] == 200, (qs, r)


@pytest.mark.parametrize("path", ["/exposures", "/summary"])
@pytest.mark.parametrize("qs", [
    "?known=3",                         # known without as_of
    "?as_of=3&known=2",                 # below as_of
    "?as_of=0&known=7",                 # above the highest day
    "?as_of=2&known=999999999999",
    "?as_of=2&known=-1", "?as_of=2&known=%2B4", "?as_of=2&known=04", "?as_of=2&known=00",
    "?as_of=2&known=true", "?as_of=2&known=null", "?as_of=2&known=4.0", "?as_of=2&known=4.5",
    "?as_of=2&known=", "?as_of=2&known=%204", "?as_of=2&known=4%20", "?as_of=2&known=0x4", "?as_of=2&known=1e1",
    "?as_of=2&known=4&known=4", "?as_of=2&known=4&known=5", "?as_of=2&as_of=2&known=4",
])
def test_U17_bad_known_is_422(path, qs):
    known_world()
    err(get(path, qs), 422, "validation_failed")


@pytest.mark.parametrize("path", ["/exposures", "/summary"])
def test_U17_known_is_checked_after_as_of(path):
    known_world()
    err(get(path, "?as_of=x&known=3"), 422, "validation_failed")
    err(get(path, "?as_of=9&known=3"), 422, "validation_failed")
    err(get(path, "?as_of=-1&known=3"), 422, "validation_failed")
    err(get(path, "?known=%2B3&as_of=2"), 422, "validation_failed")


def test_U17_known_is_checked_after_limit_and_after_and_ids():
    known_world()
    err(get("/exposures", "?limit=0&as_of=2&known=3"), 422, "validation_failed")
    err(get("/exposures", "?after=bad&as_of=2&known=3"), 422, "validation_failed")
    err(get("/exposures", "?deployment_id=nope&as_of=2&known=zz"), 404, "not_found")
    err(get("/exposures", "?deployment_id=d3&as_of=2&known=zz", T1), 404, "not_found")
    assert get("/exposures", "?limit=1&as_of=2&known=3")[0] == 200
    assert get("/exposures", "?after=d1/A1&as_of=3&known=6")[0] == 200
    assert get("/exposures", "?as_of=3&known=6&ecosystem=plain")[0] == 200
    assert get("/exposures", "?as_of=3&known=6&deployment_id=d1")[0] == 200


def test_U17_exposures_other_unknown_params_still_422_with_known():
    known_world()
    err(get("/exposures", "?as_of=2&known=3&bogus=1"), 422, "validation_failed")


def test_U17_summary_known_is_ops_only_and_access_comes_first():
    known_world()
    err(get("/summary", "?as_of=2&known=3", T1), 403, "forbidden")
    err(get("/summary", "?as_of=bad&known=bad", T1), 403, "forbidden")
    err(get("/summary", "?as_of=2&known=3", None), 401, "unauthenticated")
    err(get("/summary", "?as_of=2&known=3", FEED), 403, "forbidden")


def test_U17_exposures_known_is_available_to_teams_as_with_as_of():
    known_world()
    r = get("/exposures", "?as_of=3&known=6", T1)
    assert r[0] == 200 and all(e["deployment_id"] in ("d1", "d2") for e in r[1]["exposures"])
    err(get("/exposures", "?as_of=3&known=zz", T1), 422, "validation_failed")
    err(get("/exposures", "?as_of=3&known=6", T2 + "x"), 401, "unauthenticated")


def test_U17_known_with_as_of_returns_the_usual_shapes():
    known_world()
    r = get("/exposures", "?as_of=3&known=6")[1]
    assert set(r) == {"exposures", "has_more"}
    for e in r["exposures"]:
        assert {"deployment_id", "advisory_id", "ecosystem", "package", "version", "opened_day", "fix_by",
                "exploited", "overdue", "via", "accepted_until"} <= set(e)
    s = get("/summary", "?as_of=3&known=6")[1]
    assert s["day"] == 3 and set(s) == {"day", "open_exposures", "overdue", "exploited_open", "risk"}


def test_U34_known_is_ignored_by_a_single_deployment():
    # ruling: GET /deployments/{id} keeps its stage-3 behaviour and ignores unknown query parameters, known included
    known_world()
    plain = get("/deployments/d1", "")
    assert plain[0] == 200
    assert get("/deployments/d1", "?known=3") == plain
    assert get("/deployments/d1", "?known=zz") == plain
    r = get("/deployments/d1", "?as_of=3&known=3")
    assert r[0] == 200 and r[1] == get("/deployments/d1", "?as_of=3")[1]
    assert get("/deployments/d1", "?as_of=3")[0] == 200
    err(get("/deployments/nope", "?known=3"), 404, "not_found")             # path ids first
    err(get("/deployments/d3", "?known=3", T1), 404, "not_found")
    err(get("/deployments/d1", "?known=3", SCAN), 403, "forbidden")


def test_U34_duplicate_as_of_or_known_is_422_everywhere():
    known_world()
    err(get("/exposures", "?as_of=1&as_of=1"), 422, "validation_failed")
    err(get("/summary", "?as_of=1&as_of=2"), 422, "validation_failed")
    err(get("/exposures", "?as_of=1&known=2&known=2"), 422, "validation_failed")
    err(get("/summary", "?as_of=1&known=2&known=3"), 422, "validation_failed")
    err(get("/deployments/d1", "?as_of=1&as_of=1"), 422, "validation_failed")


def test_U34_without_known_the_old_behaviour_is_unchanged():
    known_world()
    assert get("/exposures", "?as_of=3")[0] == 200
    assert get("/summary", "?as_of=3")[1]["day"] == 3
    err(get("/summary", "?as_of=7"), 422, "validation_failed")
    err(get("/exposures", "?as_of=01"), 422, "validation_failed")
