"""Z1 black-box tests (stage-4 spec): amendments, withdrawals, exploited `since`, late scans, exposures by
moment, `known` reads, accepted risk, stage-3 import, export v4, restart.

Run: BASE_URL=http://127.0.0.1:8000 pytest stage-4/tests/test_rev_api.py
Validation/error-order matrices live in test_rev_validation.py; this file checks behaviour and effects.
Optional RESTART_CMD (hard restart of the service) enables the restart tests.
Fix-by days (§9): severity >= 90: 7, 70..89: 30, 40..69: 90, below 40: 180.
Weight (§11): criticality x severity (x10 exploited, x5 overdue); likelihood 1 in these tests.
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

import pytest

from http_helpers import FEED, OPS, SCAN, T1, T2, call, err, reset, reset_body

_n = itertools.count()
RESTART = os.environ.get("RESTART_CMD")


@pytest.fixture(autouse=True)
def fresh():
    reset()
    yield


def uniq(prefix="p"):
    return f"{prefix}{next(_n)}"


def rng(i, f):
    return {"introduced": i, "fixed": f}


def cur():
    return call("GET", "/summary", OPS)[1]["day"]


def tick(day):
    """Raise the highest accepted day to `day` with a harmless release."""
    r = call("POST", "/releases", FEED, {"package": uniq("tick"), "version": "1.0.0", "day": day})
    assert r[0] == 201, r


def world(deps=None):
    """libz 1.0.0..1.3.0 released on day 0; deployments d1 (t1, crit 3), d2 (t1, 2), d3 (t2, 5)."""
    reset(deployments=deps)
    for v in ["1.0.0", "1.1.0", "1.2.0", "1.3.0"]:
        r = call("POST", "/releases", FEED, {"package": "libz", "version": v, "day": 0})
        assert r[0] == 201, r


def adv(aid="A1", ranges=None, sev=75, day=1, pkg="libz", expect=201):
    b = {"advisory_id": aid, "package": pkg, "ranges": ranges if ranges is not None else [rng(None, "1.1.0")],
         "severity": sev, "likelihood": 1, "day": day}
    r = call("POST", "/advisories", FEED, b)
    assert r[0] == expect, (r, b)
    return r[1]["advisory"] if expect == 201 else r


def amend(aid="A1", day=None, ranges=None, severity=None, expect=200, key="auto"):
    b = {"day": day}
    if ranges is not None:
        b["ranges"] = ranges
    if severity is not None:
        b["severity"] = severity
    r = call("POST", f"/advisories/{aid}/amendments", FEED, b, key=key)
    assert r[0] == expect, (r, b)
    return r


def withdraw(aid="A1", day=None, expect=200):
    r = call("POST", f"/advisories/{aid}/withdrawal", FEED, {"day": day})
    assert r[0] == expect, (r, day)
    return r


def flag(aid="A1", day=None, since=None, expect=200):
    b = {"day": day}
    if since is not None:
        b["since"] = since
    r = call("POST", f"/advisories/{aid}/exploited", FEED, b)
    assert r[0] == expect, (r, b)
    return r


def scan(dep="d1", ver="1.0.0", day=None, pkg="libz", expect=200):
    pk = [{"package": pkg, "version": ver}] if ver is not None else []
    r = call("POST", f"/deployments/{dep}/scans", SCAN, {"day": day, "packages": pk})
    assert r[0] == expect, (r, dep, ver, day)
    return r


def exps(qs="", token=OPS):
    r = call("GET", "/exposures" + qs, token)
    assert r[0] == 200, r
    return r[1]["exposures"]


def summ(qs="", token=OPS):
    r = call("GET", "/summary" + qs, token)
    assert r[0] == 200, r
    return r[1]


def at(day, dep=None):
    return exps(f"?as_of={day}" + (f"&deployment_id={dep}" if dep else ""))


def adv_get(aid="A1"):
    r = call("GET", f"/advisories/{aid}", OPS)
    assert r[0] == 200, r
    return r[1]["advisory"]


def dep_at(dep, day):
    r = call("GET", f"/deployments/{dep}?as_of={day}", OPS)
    assert r[0] == 200, r
    return r[1]["deployment"]


def dep_now(dep):
    r = call("GET", f"/deployments/{dep}", OPS)
    assert r[0] == 200, r
    return r[1]["deployment"]


def view(es):
    return [(e["deployment_id"], e["opened_day"], e["fix_by"], e["version"]) for e in es]


# ================================================================ U4 advisory record
def test_U4_published_advisory_always_shows_amended_and_withdrawn_day():
    world()
    a = adv()
    assert a["amended_day"] is None and a["withdrawn_day"] is None
    assert a["published_day"] == 1 and a["exploited_day"] is None
    g = adv_get()
    assert g == a
    assert flag(day=3)[1]["advisory"]["amended_day"] is None
    assert call("GET", "/advisories/A1", OPS)[1]["advisory"]["withdrawn_day"] is None


def test_U1_amendment_changes_severity_only_and_keeps_ranges():
    world()
    adv(ranges=[rng("1.0.0", "1.2.0")], sev=75)
    s, b = amend(day=3, severity=95)
    a = b["advisory"]
    assert a["severity"] == 95 and a["ranges"] == [rng("1.0.0", "1.2.0")]
    assert a["amended_day"] == 3 and a["withdrawn_day"] is None
    assert a["published_day"] == 1 and a["likelihood"] == 1 and a["package"] == "libz"
    assert adv_get() == a


def test_U1_amendment_changes_ranges_only_and_keeps_severity():
    world()
    adv(sev=60)
    a = amend(day=3, ranges=[rng("1.1.0", "1.3.0"), rng(None, "1.0.0")])[1]["advisory"]
    assert a["severity"] == 60 and a["ranges"] == [rng("1.1.0", "1.3.0"), rng(None, "1.0.0")]
    assert a["amended_day"] == 3


def test_U1_amendment_with_both_and_amended_day_is_the_last_amendment():
    world()
    adv()
    amend(day=3, severity=95)
    a = amend(day=7, ranges=[rng(None, "1.2.0")], severity=20)[1]["advisory"]
    assert a["amended_day"] == 7 and a["severity"] == 20 and a["ranges"] == [rng(None, "1.2.0")]
    # same day twice: later one wins, amended_day stays
    a = amend(day=7, severity=45)[1]["advisory"]
    assert a["amended_day"] == 7 and a["severity"] == 45 and a["ranges"] == [rng(None, "1.2.0")]


def test_U5_amendment_and_withdrawal_follow_the_day_rule():
    world()
    adv()
    adv("A2", day=5)
    err(call("POST", "/advisories/A1/amendments", FEED, {"day": 4, "severity": 10}), 409, "stale_time")
    amend(day=9, severity=10)
    assert summ()["day"] == 9                                   # an accepted amendment raises the highest day
    err(call("POST", "/advisories/A2/withdrawal", FEED, {"day": 8}), 409, "stale_time")
    err(call("POST", "/releases", FEED, {"package": "zz", "version": "1.0.0", "day": 8}), 409, "stale_time")
    withdraw("A2", day=11)
    assert summ()["day"] == 11
    assert adv_get("A1")["severity"] == 10 and adv_get("A2")["amended_day"] is None


def test_U5_failed_amendment_changes_nothing():
    world()
    adv()
    err(call("POST", "/advisories/A1/amendments", FEED, {"day": 3}), 422, "validation_failed")
    err(call("POST", "/advisories/ZZ/amendments", FEED, {"day": 3, "severity": 5}), 404, "not_found")
    assert adv_get()["amended_day"] is None and summ()["day"] == 1


# ---------------------------------------------------------------- amendments move exposures by moment
def test_U32_narrowing_closes_at_the_amendment_day_and_earlier_days_keep_coverage():
    world()
    adv(ranges=[rng(None, "1.1.0")])                              # covers 1.0.0
    scan(day=2)                                                   # exposure opens day 2
    amend(day=4, ranges=[rng("1.1.0", "1.3.0")])                  # no longer covers 1.0.0
    tick(6)
    assert exps() == []
    assert len(at(2)) == len(at(3)) == 1
    assert at(4) == [] and at(5) == []
    assert summ("?as_of=3")["open_exposures"] == 1 and summ("?as_of=4")["open_exposures"] == 0


def test_U32_widening_opens_from_the_amendment_day():
    world()
    adv(ranges=[rng("1.2.0", "1.3.0")])                           # does not cover 1.0.0
    scan(day=2)
    assert exps() == []
    amend(day=5, ranges=[rng(None, "1.1.0")])
    e = exps()
    assert view(e) == [("d1", 5, 5 + 30, "1.0.0")]
    assert at(4) == [] and view(at(5)) == view(e)


def test_U32_widening_keeps_opened_day_when_the_package_was_already_covered():
    world()
    adv(ranges=[rng(None, "1.1.0")])
    scan(day=2)
    amend(day=6, ranges=[rng(None, "1.3.0")])                     # still covers 1.0.0 the whole time
    assert view(exps()) == [("d1", 2, 32, "1.0.0")]
    assert view(at(5)) == view(at(6)) == [("d1", 2, 32, "1.0.0")]


def test_U32_withdrawal_closes_at_its_day_and_earlier_days_still_show_it():
    world()
    adv()
    scan(day=2)
    scan("d3", day=2)
    tick(3)
    a = withdraw(day=5)[1]["advisory"]
    assert a["withdrawn_day"] == 5 and a["amended_day"] is None
    assert adv_get()["withdrawn_day"] == 5
    assert exps() == [] and at(5) == []
    assert len(at(4)) == 2 and len(at(2)) == 2
    assert summ("?as_of=4")["open_exposures"] == 2 and summ()["open_exposures"] == 0


def test_U32_withdrawn_advisory_exposes_nothing_even_after_new_scans_and_releases():
    world()
    adv()
    withdraw(day=2)
    scan(day=3)
    scan("d3", day=4)
    assert exps() == [] and summ()["open_exposures"] == 0


def test_U3_withdrawn_advisory_cannot_be_amended_withdrawn_or_flagged():
    world()
    adv()
    withdraw(day=3)
    err(call("POST", "/advisories/A1/amendments", FEED, {"day": 4, "severity": 1}), 409, "withdrawn")
    err(call("POST", "/advisories/A1/withdrawal", FEED, {"day": 4}), 409, "withdrawn")
    err(call("POST", "/advisories/A1/exploited", FEED, {"day": 4}), 409, "withdrawn")
    err(call("POST", "/advisories/A1/exploited", FEED, {"day": 4, "since": 2}), 409, "withdrawn")
    # stale_time comes before the state error; body 422 before both
    err(call("POST", "/advisories/A1/amendments", FEED, {"day": 1, "severity": 1}), 409, "stale_time")
    err(call("POST", "/advisories/A1/amendments", FEED, {"day": 4}), 422, "validation_failed")
    assert adv_get()["severity"] == 75 and adv_get()["withdrawn_day"] == 3


def test_U3_withdrawn_check_is_made_before_already_exploited_and_before_publication():
    world()
    adv(day=5)
    flag(day=6)
    withdraw(day=7)
    err(call("POST", "/advisories/A1/exploited", FEED, {"day": 8}), 409, "withdrawn")
    adv("B1", day=8)
    withdraw("B1", day=9)
    err(call("POST", "/advisories/B1/exploited", FEED, {"day": 10, "since": 1}), 409, "withdrawn")


# ---------------------------------------------------------------- severity by the day read (U10)
def test_U10_severity_amendment_moves_fix_by_by_the_day_read():
    world()
    adv(sev=75)                                                   # 30 days
    scan(day=2)
    amend(day=4, severity=95)                                     # 7 days
    tick(20)
    assert view(exps()) == [("d1", 2, 9, "1.0.0")]
    assert view(at(3)) == [("d1", 2, 32, "1.0.0")]                # severity as of day 3
    assert view(at(4)) == [("d1", 2, 9, "1.0.0")]
    assert exps()[0]["overdue"] is True and at(3)[0]["overdue"] is False and at(9)[0]["overdue"] is False
    assert at(10)[0]["overdue"] is True
    amend(day=21, severity=10)                                    # 180 days
    assert view(exps()) == [("d1", 2, 182, "1.0.0")] and exps()[0]["overdue"] is False
    assert view(at(20)) == [("d1", 2, 9, "1.0.0")] and at(20)[0]["overdue"] is True


@pytest.mark.parametrize("sev,days", [(100, 7), (90, 7), (89, 30), (70, 30), (69, 90), (40, 90), (39, 180), (0, 180)])
def test_U10_every_severity_band_after_an_amendment(sev, days):
    world()
    adv(sev=50)
    scan(day=2)
    amend(day=3, severity=sev)
    assert exps()[0]["fix_by"] == 2 + days


def test_U10_risk_uses_severity_on_the_day_read():
    world()
    adv(sev=40)
    scan(day=2)                                                    # crit 3
    amend(day=4, severity=80)
    tick(5)
    assert summ("?as_of=3")["risk"] == 3 * 40 and summ("?as_of=4")["risk"] == 3 * 80
    assert summ()["risk"] == 3 * 80


def test_U10_amendment_to_severity_changes_overdue_counts_by_day():
    world()
    adv(sev=60)                                                    # 90 days
    scan(day=2)
    tick(20)
    assert summ()["overdue"] == 0
    amend(day=21, severity=95)                                     # fix_by 9 -> overdue
    assert summ()["overdue"] == 1 and summ("?as_of=20")["overdue"] == 0 and summ("?as_of=21")["overdue"] == 1


# ---------------------------------------------------------------- idempotency (§12)
def test_U1_amendment_and_withdrawal_replay_exactly():
    world()
    adv()
    s1, b1 = amend(day=3, severity=95, key="amend-k1")
    amend_again = call("POST", "/advisories/A1/amendments", FEED, {"day": 3, "severity": 95}, key="amend-k1")
    assert amend_again == (s1, b1)
    err(call("POST", "/advisories/A1/amendments", FEED, {"day": 3, "severity": 96}, key="amend-k1"), 409,
        "idempotency_key_reuse")
    w = call("POST", "/advisories/A1/withdrawal", FEED, {"day": 5}, key="wd-k1")
    assert w[0] == 200
    assert call("POST", "/advisories/A1/withdrawal", FEED, {"day": 5}, key="wd-k1") == w
    # replays are recognised before the withdrawn / stale checks
    assert call("POST", "/advisories/A1/amendments", FEED, {"day": 3, "severity": 95}, key="amend-k1") == (s1, b1)
    err(call("POST", "/advisories/A1/withdrawal", FEED, {"day": 5}, key="wd-k2"), 409, "withdrawn")
    err(call("POST", "/advisories/A1/withdrawal", FEED, {"day": 5, "x": 1}, key="wd-k1"), 422, "validation_failed")


def test_U1_same_key_is_scoped_per_caller_and_per_path():
    world()
    adv()
    adv("A2")
    r1 = call("POST", "/advisories/A1/amendments", FEED, {"day": 3, "severity": 95}, key="same-key")
    r2 = call("POST", "/advisories/A2/amendments", FEED, {"day": 3, "severity": 95}, key="same-key")
    assert r1[0] == 200
    assert r2[0] in (200, 409)                                     # different path: reuse is a conflict or fresh
    if r2[0] == 409:
        assert r2[1]["error"]["code"] == "idempotency_key_reuse"
    else:
        assert r2[1]["advisory"]["advisory_id"] == "A2"


# ================================================================ U6/U7 exploited `since`
def test_U6_since_sets_exploited_day_and_without_it_the_flag_day():
    world()
    adv(day=3)
    adv("B1", day=3)
    b = flag("A1", day=10, since=6)[1]["advisory"]
    assert b["exploited_day"] == 6 and adv_get("A1")["exploited_day"] == 6
    assert flag("B1", day=10)[1]["advisory"]["exploited_day"] == 10


@pytest.mark.parametrize("since", [3, 10])
def test_U6_since_bounds_are_published_day_and_the_flag_day_inclusive(since):
    world()
    adv(day=3)
    assert flag(day=10, since=since)[1]["advisory"]["exploited_day"] == since


def test_U6_since_zero_with_publication_day_zero():
    world()
    adv(day=0)
    assert flag(day=4, since=0)[1]["advisory"]["exploited_day"] == 0


@pytest.mark.parametrize("since", [-1, 11, 10.5, "6", True, False, [], {}, 1e9])
def test_U6_bad_since_is_422_and_nothing_changes(since):
    world()
    adv(day=3)
    r = call("POST", "/advisories/A1/exploited", FEED, {"day": 10, "since": since})
    err(r, 422, "validation_failed")
    assert adv_get()["exploited_day"] is None and summ()["day"] == 3


def test_U6_since_before_publication_is_409_before_publication():
    world()
    adv(day=5)
    err(call("POST", "/advisories/A1/exploited", FEED, {"day": 9, "since": 4}), 409, "before_publication")
    assert adv_get()["exploited_day"] is None and summ()["day"] == 5   # failed request raised nothing
    assert flag(day=9, since=5)[1]["advisory"]["exploited_day"] == 5


def test_U6_second_flag_is_still_already_exploited_and_the_order_of_state_errors():
    world()
    adv(day=5)
    flag(day=6, since=5)
    err(call("POST", "/advisories/A1/exploited", FEED, {"day": 7}), 409, "already_exploited")
    err(call("POST", "/advisories/A1/exploited", FEED, {"day": 7, "since": 1}), 409, "already_exploited")
    err(call("POST", "/advisories/A1/exploited", FEED, {"day": 3}), 409, "stale_time")
    assert adv_get()["exploited_day"] == 5


def test_U7_since_reaches_back_into_earlier_days_reads():
    world()
    adv(sev=50)
    scan(day=4)                                                    # d1 crit 3, severity 50
    tick(12)
    assert summ()["risk"] == 3 * 50 and exps()[0]["exploited"] is False
    flag(day=12, since=6)
    assert exps()[0]["exploited"] is True
    assert at(5)[0]["exploited"] is False and at(6)[0]["exploited"] is True and at(11)[0]["exploited"] is True
    assert summ("?as_of=5") == {"day": 5, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 150}
    assert summ("?as_of=6")["exploited_open"] == 1 and summ("?as_of=6")["risk"] == 3 * 50 * 10
    assert summ()["exploited_open"] == 1 and summ()["risk"] == 1500


# ================================================================ U13-U16, U37 late scans
def late_world(high=30):
    world()
    adv(ranges=[rng("1.0.0", "1.1.0")], sev=75, day=1)            # covers exactly 1.0.0
    tick(high)


def test_U13_scan_may_be_14_days_below_the_highest_day_and_no_lower():
    late_world(30)
    scan(day=16)                                                   # 30 - 14: accepted
    err(call("POST", "/deployments/d1/scans", SCAN, {"day": 15, "packages": []}), 409, "stale_time")
    err(call("POST", "/deployments/d2/scans", SCAN, {"day": 0, "packages": []}), 409, "stale_time")
    scan("d2", day=30)
    scan("d3", day=17)


def test_U13_every_other_request_keeps_the_strict_day_rule():
    late_world(30)
    for path, tok, body in [
        ("/releases", FEED, {"package": "zz", "version": "1.0.0", "day": 29}),
        ("/advisories", FEED, {"advisory_id": "Z9", "package": "libz", "ranges": [rng(None, None)], "severity": 5,
                               "likelihood": 1, "day": 29}),
        ("/advisories/A1/amendments", FEED, {"day": 29, "severity": 5}),
        ("/advisories/A1/exploited", FEED, {"day": 29}),
        ("/deployments/d1/changes", OPS, {"day": 29, "criticality": 4}),
        ("/yanks", FEED, {"package": "libz", "version": "1.0.0", "day": 29}),
        ("/plans", OPS, {"day": 29, "slots": 1}),
    ]:
        r = call("POST", path, tok, body)
        assert r[0] == 409 and r[1]["error"]["code"] == "stale_time", (path, r)


def test_U13_repeat_of_an_old_scan_is_recognised_before_stale_time():
    late_world(30)
    r1 = call("POST", "/deployments/d1/scans", SCAN, {"day": 20, "packages": []}, key="late-k")
    assert r1[0] == 200
    tick(60)                                                       # day 20 is now 40 behind
    assert call("POST", "/deployments/d1/scans", SCAN, {"day": 20, "packages": []}, key="late-k") == r1
    err(call("POST", "/deployments/d1/scans", SCAN, {"day": 21, "packages": []}, key="late-k2"), 409, "stale_time")


def test_U15_a_late_scan_does_not_move_the_highest_day():
    late_world(30)
    scan(day=20)
    assert summ()["day"] == 30
    tick(30)                                                       # equal to highest: still fine
    err(call("POST", "/releases", FEED, {"package": "zz", "version": "1.0.0", "day": 29}), 409, "stale_time")
    assert summ()["day"] == 30


def test_U14_late_scan_changes_what_runs_only_until_the_later_scan():
    late_world(30)
    scan(ver="1.1.0", day=20)                                      # latest scan by day: nothing vulnerable
    scan(ver="1.0.0", day=17)                                      # late
    assert exps() == []                                            # day 20's scan still rules now
    assert dep_now("d1")["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.1.0"}]
    assert dep_now("d1")["last_scan_day"] == 20
    for d in (17, 18, 19):                                         # known now: it ran 1.0.0 until day 20
        e = at(d)
        assert view(e) == [("d1", 17, 47, "1.0.0")], d
    assert at(20) == []
    assert dep_at("d1", 19)["last_scan_day"] == 17
    assert dep_at("d1", 19)["packages"][0]["version"] == "1.0.0"
    assert dep_at("d1", 20)["last_scan_day"] == 20
    assert dep_at("d1", 16)["last_scan_day"] is None and dep_at("d1", 16)["packages"] == []


def test_U14_late_scan_moves_opened_day_back_when_it_continues_the_same_state():
    late_world(30)
    scan(ver="1.0.0", day=20)
    assert view(exps()) == [("d1", 20, 50, "1.0.0")]
    scan(ver="1.0.0", day=17)
    assert view(exps()) == [("d1", 17, 47, "1.0.0")]
    assert at(16) == [] and view(at(18)) == [("d1", 17, 47, "1.0.0")]
    assert summ("?as_of=18")["open_exposures"] == 1 and summ("?as_of=16")["open_exposures"] == 0


def test_U37_late_scan_can_remove_the_past_exposure_but_not_the_current_one():
    late_world(30)
    scan(ver="1.0.0", day=17)
    scan(ver="1.1.0", day=19)                                      # closed at 19
    assert exps() == [] and len(at(18)) == 1
    scan(ver="1.1.0", day=18)                                      # late, but day 19's scan still follows: runs 1.1.0 from 18
    assert at(18) == [] and len(at(17)) == 1
    assert summ("?as_of=17")["open_exposures"] == 1 and summ("?as_of=18")["open_exposures"] == 0


def test_U14_scans_of_equal_day_the_later_accepted_wins():
    late_world(30)
    scan(ver="1.0.0", day=22)
    scan(ver="1.1.0", day=22)
    assert exps() == [] and dep_now("d1")["packages"][0]["version"] == "1.1.0"
    scan(ver="1.0.0", day=22)
    assert view(exps()) == [("d1", 22, 52, "1.0.0")]
    assert dep_now("d1")["last_scan_day"] == 22


def test_U14_last_scan_day_is_the_highest_scan_day_not_the_latest_accepted():
    late_world(30)
    scan(ver="1.1.0", day=25)
    scan(ver="1.1.0", day=18)
    assert dep_now("d1")["last_scan_day"] == 25
    scan(ver="1.1.0", day=26)
    assert dep_now("d1")["last_scan_day"] == 26


def test_U14_late_scan_of_one_deployment_leaves_the_others_alone():
    late_world(30)
    scan("d3", ver="1.0.0", day=25)
    scan("d1", ver="1.0.0", day=17)
    assert sorted(view(exps())) == [("d1", 17, 47, "1.0.0"), ("d3", 25, 55, "1.0.0")]
    assert dep_now("d3")["last_scan_day"] == 25 and dep_now("d2")["last_scan_day"] is None


def test_U16_unknown_release_is_checked_against_all_releases_accepted_so_far():
    late_world(30)
    assert call("POST", "/releases", FEED, {"package": "newpkg", "version": "1.0.0", "day": 30})[0] == 201
    scan(pkg="newpkg", ver="1.0.0", day=18)                        # accepted although the release is dated later
    err(call("POST", "/deployments/d1/scans", SCAN, {"day": 20, "packages": [{"package": "newpkg", "version": "9.9.9"}]}),
        409, "unknown_release")
    assert dep_now("d1")["last_scan_day"] == 18


def test_U13_late_scan_below_first_day_is_fine_when_the_gap_is_small():
    late_world(5)
    scan(day=0)
    assert view(exps()) == [("d1", 1, 31, "1.0.0")]                # advisory published day 1, scan from day 0
    assert dep_at("d1", 0)["last_scan_day"] == 0 and at(0) == []


def test_U12_late_scan_shows_in_the_as_of_summary_of_those_days():
    late_world(30)
    scan("d1", ver="1.0.0", day=20)
    scan("d3", ver="1.0.0", day=20)
    scan("d3", ver="1.1.0", day=22)
    scan("d1", ver="1.0.0", day=17)                                # d1 now exposed from 17
    assert summ("?as_of=18") == {"day": 18, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 3 * 75}
    assert summ("?as_of=21")["open_exposures"] == 2 and summ("?as_of=21")["risk"] == (3 + 5) * 75
    assert summ("?as_of=22")["open_exposures"] == 1


# ================================================================ U9, U38 exposure instances and same-day order
def test_U9_closing_and_holding_again_is_a_new_exposure_with_a_new_opened_day():
    late_world(5)
    scan(ver="1.0.0", day=2)
    scan(ver="1.1.0", day=4)
    scan(ver="1.0.0", day=5)
    assert view(exps()) == [("d1", 5, 35, "1.0.0")]
    assert view(at(3)) == [("d1", 2, 32, "1.0.0")] and at(4) == []
    assert view(at(5)) == [("d1", 5, 35, "1.0.0")]


def test_U38_close_and_rehold_inside_one_day_is_a_new_exposure():
    late_world(5)
    scan(ver="1.0.0", day=2)
    scan(ver="1.1.0", day=5)
    scan(ver="1.0.0", day=5)
    assert view(exps()) == [("d1", 5, 35, "1.0.0")] and view(at(4)) == [("d1", 2, 32, "1.0.0")]


def test_U38_same_day_sequence_of_scan_amendments_and_withdrawal_applies_in_acceptance_order():
    late_world(5)
    scan(ver="1.0.0", day=5)
    assert len(exps()) == 1
    amend(day=5, ranges=[rng("1.1.0", "1.3.0")])                   # closes
    assert exps() == []
    amend(day=5, ranges=[rng(None, "1.1.0")])                      # holds again
    assert view(exps()) == [("d1", 5, 35, "1.0.0")]
    withdraw(day=5)
    assert exps() == [] and at(5) == []
    assert adv_get()["amended_day"] == 5 and adv_get()["withdrawn_day"] == 5


def test_U38_scan_after_withdrawal_on_the_same_day_exposes_nothing():
    late_world(5)
    withdraw(day=5)
    scan(ver="1.0.0", day=5)
    assert exps() == []


def test_U9_publication_opens_exposure_on_publication_day_when_already_scanned():
    world()
    scan(day=2)
    adv(day=4)
    assert view(exps()) == [("d1", 4, 34, "1.0.0")]
    amend(day=6, severity=95)
    assert view(exps()) == [("d1", 4, 11, "1.0.0")]


def test_U9_advisory_covers_nothing_before_its_publication_even_for_a_late_scan():
    late_world(30)
    scan(ver="1.0.0", day=16)                                      # advisory published day 1: covered from 16
    assert view(exps()) == [("d1", 16, 46, "1.0.0")]
    adv("B1", pkg="libz", ranges=[rng("1.0.0", "1.1.0")], sev=95, day=30)
    es = {e["advisory_id"]: e for e in exps()}
    assert es["B1"]["opened_day"] == 30 and es["B1"]["fix_by"] == 37     # not back-dated to the scan day
    assert at(29) and all(e["advisory_id"] == "A1" for e in at(29))


def test_U8_ranges_of_the_amendment_apply_from_the_amendment_not_to_earlier_moments():
    late_world(10)
    scan(ver="1.1.0", day=3)
    amend(day=10, ranges=[rng("1.1.0", "1.2.0")])                  # now covers 1.1.0
    assert view(exps()) == [("d1", 10, 40, "1.1.0")]
    assert at(9) == [] and len(at(10)) == 1


# ================================================================ U17-U19 `known`
def known_world():
    """Accepted order (highest day after each step in brackets):
    s1 scan d1 day 20 [20]; s2 release day 25 [25]; s3 LATE scan d3 day 21 [25]; s4 amendment day 26 [26];
    s5 flag day 27 since 22 [27]; s6 criticality change d1 day 28 [28]."""
    world()
    adv(ranges=[rng("1.0.0", "1.1.0")], sev=75, day=1)
    scan("d1", ver="1.0.0", day=20)
    tick(25)
    scan("d3", ver="1.0.0", day=21)
    amend(day=26, severity=95)
    flag(day=27, since=22)
    assert call("POST", "/deployments/d1/changes", OPS, {"day": 28, "criticality": 4})[0] == 200


def k(as_of, known, extra=""):
    return exps(f"?as_of={as_of}&known={known}{extra}")


def ks(as_of, known):
    return summ(f"?as_of={as_of}&known={known}")


def test_U18_known_excludes_late_scans_accepted_after_a_later_day_request():
    known_world()
    assert [e["deployment_id"] for e in at(22)] == ["d1", "d3"]            # as known now
    assert view(k(22, 24)) == [("d1", 20, 50, "1.0.0")]                      # s2 (day 25) cut the prefix: s3 excluded
    assert sorted(view(k(22, 25))) == [("d1", 20, 50, "1.0.0"), ("d3", 21, 51, "1.0.0")]
    assert ks(22, 24) == {"day": 22, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 3 * 75}
    assert ks(22, 25) == {"day": 22, "open_exposures": 2, "overdue": 0, "exploited_open": 0, "risk": 8 * 75}


def test_U18_known_excludes_amendments_flags_and_changes_made_after_the_cut():
    known_world()
    assert [e["exploited"] for e in k(22, 26)] == [False, False]             # flag (day 27) not yet made
    assert [e["exploited"] for e in k(22, 27)] == [True, True]               # since 22 reaches back
    assert [e["exploited"] for e in k(21, 27)] == [False, False]            # since 22: not yet exploited on day 21
    assert ks(27, 27) == {"day": 27, "open_exposures": 2, "overdue": 0, "exploited_open": 2,
                          "risk": (3 + 5) * 95 * 10}                         # amended severity 95, d1 crit 3 still
    # day 28: d1 (opened 20, severity 95, fix_by 27) is overdue, d3 (opened 21, fix_by 28) is not
    assert ks(28, 28) == {"day": 28, "open_exposures": 2, "overdue": 1, "exploited_open": 2,
                          "risk": 4 * 95 * 10 * 5 + 5 * 95 * 10}
    assert ks(27, 28)["risk"] == (3 + 5) * 95 * 10                           # criticality as of day 27 is still 3
    assert ks(26, 27)["risk"] == (3 + 5) * 95 * 10                           # severity 95 (amended day 26), exploited 22


def test_U18_known_cuts_exactly_at_the_first_request_with_a_later_day():
    known_world()
    # as_of 26 known 26: amendment (day 26) is inside the prefix, the flag (day 27) is not
    assert ks(26, 26) == {"day": 26, "open_exposures": 2, "overdue": 0, "exploited_open": 0, "risk": 8 * 95}


def test_U18_known_equal_to_highest_day_is_the_plain_as_of_view():
    known_world()
    for as_of in (0, 20, 22, 25, 27, 28):
        assert k(as_of, 28) == at(as_of)
        assert ks(as_of, 28) == summ(f"?as_of={as_of}")
    assert k(28, 28) == exps()


def test_U18_known_reads_do_not_change_anything():
    known_world()
    before = (exps(), summ(), at(22))
    for known in (22, 25, 28):
        k(22, known)
        ks(22, known)
    assert (exps(), summ(), at(22)) == before


def test_U18_known_applies_the_other_exposure_parameters():
    known_world()
    assert [e["deployment_id"] for e in k(22, 25, "&deployment_id=d3")] == ["d3"]
    assert k(22, 24, "&deployment_id=d3") == []
    assert len(k(22, 25, "&limit=1")) == 1
    assert k(22, 25, "&ecosystem=plain") == k(22, 25)
    assert k(22, 25, "&ecosystem=wren") == []


def test_U18_rejected_requests_do_not_cut_the_prefix():
    world()
    adv(ranges=[rng("1.0.0", "1.1.0")], sev=75, day=1)
    tick(20)
    err(call("POST", "/deployments/d1/scans", SCAN, {"day": 27, "packages": [{"package": "nope", "version": "1.0.0"}]}),
        409, "unknown_release")
    err(call("POST", "/releases", FEED, {"package": "bad", "day": 27}), 422, "validation_failed")
    scan("d1", ver="1.0.0", day=18)                                          # accepted after the rejected ones
    assert view(k(19, 20)) == [("d1", 18, 48, "1.0.0")]


def test_U18_known_includes_late_acceptances_of_the_requests_before_the_cut_only():
    world()
    adv(ranges=[rng("1.0.0", "1.1.0")], sev=95, day=1)
    scan("d1", ver="1.0.0", day=5)
    tick(10)
    call("POST", "/acceptances", OPS, {"deployment_id": "d1", "advisory_id": "A1", "until": 30, "day": 10})
    tick(12)
    assert k(10, 10)[0]["accepted_until"] == 30 and k(10, 11)[0]["accepted_until"] == 30
    assert k(9, 10)[0]["accepted_until"] is None                              # acceptance covers day 10 on
    assert at(10)[0]["accepted_until"] == 30
    assert k(10, 12)[0]["accepted_until"] == 30


def test_U18_known_below_the_late_scan_day_cut_keeps_the_past_as_it_was_known():
    world()
    adv(ranges=[rng("1.0.0", "1.1.0")], sev=75, day=1)
    scan("d1", ver="1.1.0", day=10)
    tick(20)
    scan("d1", ver="1.0.0", day=11)                                           # accepted late (after day 20 request)
    assert view(at(12)) == [("d1", 11, 41, "1.0.0")]
    assert k(12, 12) == [] and k(12, 19) == []                               # the late scan came after day 20's request
    assert k(12, 20) == at(12)


@pytest.mark.parametrize("path", ["/exposures", "/summary"])
def test_U17_known_bounds_and_requires_as_of(path):
    known_world()
    ok = call("GET", f"{path}?as_of=22&known=22", OPS)
    assert ok[0] == 200
    assert call("GET", f"{path}?as_of=22&known=28", OPS)[0] == 200
    for qs in ["as_of=22&known=21", "as_of=22&known=29", "known=22", "as_of=22&known=", "as_of=22&known=x",
               "as_of=22&known=22&known=23", "as_of=22&known=-1", "as_of=22&known=1.5", "as_of=22&known=%2B25"]:
        err(call("GET", f"{path}?{qs}", OPS), 422, "validation_failed")
    err(call("GET", f"{path}?as_of=99&known=99", OPS), 422, "validation_failed")      # as_of first


def test_U34_known_is_not_accepted_on_the_deployment_and_summary_is_ops_only():
    known_world()
    r = call("GET", "/deployments/d1?as_of=22&known=25", OPS)                   # ruled: ignored on deployments
    assert r == call("GET", "/deployments/d1?as_of=22", OPS) and r[0] == 200
    assert call("GET", "/summary?as_of=22&known=25", T1)[0] == 403


def test_U17_team_view_with_known():
    known_world()
    r = call("GET", "/exposures?as_of=22&known=25", T2)
    assert r[0] == 200 and [e["deployment_id"] for e in r[1]["exposures"]] == ["d3"]
    r = call("GET", "/exposures?as_of=22&known=24", T2)
    assert r[0] == 200 and r[1]["exposures"] == []


# ================================================================ U20-U24, U35, U36 accepted risk
def acc_world():
    """A1 severity 95 (7 days) covers libz 1.0.0; d1 (t1, crit 3) and d3 (t2, crit 5) run it since day 2."""
    world([{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": list(range(7))},
           {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": list(range(7))},
           {"deployment_id": "d3", "team_id": "t2", "criticality": 5, "windows": list(range(7))}])
    adv(ranges=[rng("1.0.0", "1.1.0")], sev=95, day=1)
    scan("d1", ver="1.0.0", day=2)
    scan("d3", ver="1.0.0", day=2)


def accept(dep="d1", aid="A1", until=40, day=12, token=OPS, expect=201, key="auto"):
    r = call("POST", "/acceptances", token, {"deployment_id": dep, "advisory_id": aid, "until": until, "day": day},
             key=key)
    assert r[0] == expect, r
    return r


def by_dep(es):
    return {e["deployment_id"]: e for e in es}


def test_U20_acceptance_shape_and_it_raises_the_highest_day():
    acc_world()
    s, b = accept()
    assert s == 201 and b == {"acceptance": {"deployment_id": "d1", "advisory_id": "A1", "from": 12, "until": 40}}
    assert summ()["day"] == 12
    assert accept("d1", until=13, day=13)[1]["acceptance"] == {"deployment_id": "d1", "advisory_id": "A1",
                                                                "from": 13, "until": 13}


def test_U20_team_may_accept_own_deployment_ops_any_and_other_callers_are_forbidden():
    acc_world()
    accept("d1", token=T1, day=3)
    accept("d3", token=T2, day=3)
    accept("d3", token=OPS, day=4)
    for tok in (FEED, SCAN):
        err(call("POST", "/acceptances", tok, {"deployment_id": "d1", "advisory_id": "A1", "until": 9, "day": 5}),
            403, "forbidden")
    err(call("POST", "/acceptances", None, {"deployment_id": "d1", "advisory_id": "A1", "until": 9, "day": 5}),
        401, "unauthenticated")


def test_U21_unknown_or_foreign_deployment_is_404_and_comes_before_not_exposed():
    acc_world()
    err(call("POST", "/acceptances", T1, {"deployment_id": "d3", "advisory_id": "A1", "until": 9, "day": 5}),
        404, "not_found")
    err(call("POST", "/acceptances", T1, {"deployment_id": "zz", "advisory_id": "A1", "until": 9, "day": 5}),
        404, "not_found")
    err(call("POST", "/acceptances", OPS, {"deployment_id": "zz", "advisory_id": "ZZ", "until": 9, "day": 5}),
        404, "not_found")
    err(call("POST", "/acceptances", T2, {"deployment_id": "d1", "advisory_id": "ZZ", "until": 9, "day": 5}),
        404, "not_found")                                                       # foreign deployment hides the rest
    assert summ()["day"] == 2


def test_U21_not_exposed_unknown_advisory_closed_exposure_and_no_exposure():
    acc_world()
    err(call("POST", "/acceptances", OPS, {"deployment_id": "d1", "advisory_id": "ZZ", "until": 9, "day": 5}),
        409, "not_exposed")
    err(call("POST", "/acceptances", OPS, {"deployment_id": "d2", "advisory_id": "A1", "until": 9, "day": 5}),
        409, "not_exposed")                                                     # d2 runs nothing
    scan("d1", ver="1.1.0", day=6)
    err(call("POST", "/acceptances", OPS, {"deployment_id": "d1", "advisory_id": "A1", "until": 9, "day": 6}),
        409, "not_exposed")
    assert summ()["day"] == 6                                                    # failed requests raise nothing


def test_U36_withdrawn_advisory_gives_not_exposed():
    acc_world()
    withdraw(day=5)
    err(call("POST", "/acceptances", OPS, {"deployment_id": "d1", "advisory_id": "A1", "until": 9, "day": 6}),
        409, "not_exposed")


def test_U21_stale_time_comes_before_not_exposed():
    acc_world()
    tick(10)
    err(call("POST", "/acceptances", OPS, {"deployment_id": "d2", "advisory_id": "A1", "until": 20, "day": 5}),
        409, "stale_time")


def test_U20_acceptance_idempotency():
    acc_world()
    r1 = accept(key="acc-k1")
    assert call("POST", "/acceptances", OPS, {"deployment_id": "d1", "advisory_id": "A1", "until": 40, "day": 12},
                key="acc-k1") == r1
    err(call("POST", "/acceptances", OPS, {"deployment_id": "d1", "advisory_id": "A1", "until": 41, "day": 12},
             key="acc-k1"), 409, "idempotency_key_reuse")
    withdraw(day=13)
    assert call("POST", "/acceptances", OPS, {"deployment_id": "d1", "advisory_id": "A1", "until": 40, "day": 12},
                key="acc-k1") == r1                                              # replay precedes the state check


def test_U22_accepted_until_overdue_and_weight_by_day_read():
    acc_world()
    accept(until=40, day=12)
    e = by_dep(exps())
    assert e["d1"]["accepted_until"] == 40 and e["d1"]["overdue"] is False
    assert e["d3"]["accepted_until"] is None and e["d3"]["overdue"] is True
    assert summ() == {"day": 12, "open_exposures": 2, "overdue": 1, "exploited_open": 0, "risk": 5 * 95 * 5}
    a11 = by_dep(at(11))
    assert a11["d1"]["accepted_until"] is None and a11["d1"]["overdue"] is True
    assert summ("?as_of=11") == {"day": 11, "open_exposures": 2, "overdue": 2, "exploited_open": 0,
                                 "risk": (3 + 5) * 95 * 5}
    assert by_dep(at(9))["d1"]["overdue"] is False and by_dep(at(9))["d1"]["accepted_until"] is None


def test_U22_acceptance_covers_from_to_until_inclusive_and_expires():
    acc_world()
    accept(until=14, day=12)
    tick(20)
    for d, want in [(11, None), (12, 14), (13, 14), (14, 14), (15, None), (20, None)]:
        assert by_dep(at(d))["d1"]["accepted_until"] == want, d
        assert by_dep(at(d))["d1"]["overdue"] is (want is None), d
    assert by_dep(exps())["d1"]["accepted_until"] is None and by_dep(exps())["d1"]["overdue"] is True
    assert summ("?as_of=14")["overdue"] == 1 and summ("?as_of=15")["overdue"] == 2


def test_U35_accepted_exposure_stays_open_and_exploited_counts_but_risk_and_overdue_exclude_it():
    acc_world()
    flag(day=3)
    accept(until=40, day=12)
    e = by_dep(exps())
    assert e["d1"]["exploited"] is True and e["d1"]["overdue"] is False
    assert summ() == {"day": 12, "open_exposures": 2, "overdue": 1, "exploited_open": 2,
                      "risk": 5 * 95 * 10 * 5}
    accept("d3", token=T2, day=12, until=12)
    assert summ() == {"day": 12, "open_exposures": 2, "overdue": 0, "exploited_open": 2, "risk": 0}
    assert len(exps()) == 2                                                      # an acceptance never closes it


def test_U36_several_acceptances_highest_until_among_those_covering_the_day():
    acc_world()
    accept(until=20, day=5)
    accept(until=50, day=8)
    accept(until=10, day=9)
    tick(15)
    assert by_dep(at(6))["d1"]["accepted_until"] == 20
    assert by_dep(at(8))["d1"]["accepted_until"] == 50
    assert by_dep(at(9))["d1"]["accepted_until"] == 50
    assert by_dep(exps())["d1"]["accepted_until"] == 50
    assert by_dep(at(4))["d1"]["accepted_until"] is None


def test_U23_acceptance_belongs_to_the_pair_and_covers_a_later_exposure_instance():
    acc_world()
    accept(until=40, day=5)
    scan("d1", ver="1.1.0", day=8)                                               # closes
    scan("d1", ver="1.0.0", day=10)                                              # new exposure, new opened_day
    e = by_dep(exps())["d1"]
    assert e["opened_day"] == 10 and e["accepted_until"] == 40 and e["overdue"] is False
    assert by_dep(at(9)).get("d1") is None


def test_U22_exposure_reads_always_carry_accepted_until_and_team_views_too():
    acc_world()
    assert all("accepted_until" in e and e["accepted_until"] is None for e in exps())
    accept("d1", token=T1, day=4, until=9)
    r = call("GET", "/exposures", T1)
    assert [(e["deployment_id"], e["accepted_until"]) for e in r[1]["exposures"]] == [("d1", 9)]
    r = call("GET", "/exposures", T2)
    assert [(e["deployment_id"], e["accepted_until"]) for e in r[1]["exposures"]] == [("d3", None)]


def test_U22_acceptance_in_the_future_reaches_back_in_no_way():
    acc_world()
    accept(until=40, day=12)
    assert by_dep(at(11))["d1"]["overdue"] is True and by_dep(at(2))["d1"]["accepted_until"] is None


# ---------------------------------------------------------------- U24 rule 4 and the starting policy
def plan(day, slots):
    return call("POST", "/plans", OPS, {"day": day, "slots": slots})


def planned(b):
    """(deployment, package) of each upgrade; every version must close A1 (1.1.0 or newer, never 1.0.0)."""
    for u in b["plan"]["upgrades"]:
        assert u["version"] in ("1.1.0", "1.2.0", "1.3.0"), u
    return sorted((u["deployment_id"], u["package"]) for u in b["plan"]["upgrades"])


def test_U24_an_accepted_exposure_gets_no_upgrade_on_the_plans_day():
    acc_world()
    accept("d1", day=5, until=9)
    s, b = plan(6, 5)
    assert s == 201 and planned(b) == [("d3", "libz")]


def test_U24_not_accepted_on_the_plan_day_is_planned_normally():
    acc_world()
    accept("d1", day=5, until=9)
    s, b = plan(10, 5)                                                           # acceptance ended on day 9
    assert s == 201 and planned(b) == [("d1", "libz"), ("d3", "libz")]


def test_U24_acceptance_boundaries_on_the_plans_day_are_inclusive():
    acc_world()
    accept("d1", day=5, until=9)
    s, b = plan(9, 5)
    assert planned(b) == [("d3", "libz")]


def test_U24_fewer_slots_than_needed_are_not_spent_on_accepted_exposures():
    acc_world()
    accept("d1", day=5, until=20)
    s, b = plan(6, 1)
    assert planned(b) == [("d3", "libz")]                               # the single slot goes to d3
    accept("d3", token=T2, day=6, until=20)
    s, b = plan(7, 3)                                                            # one plan per day
    assert s == 201 and planned(b) == []                                         # nothing left to close


def test_U24_acceptance_does_not_stop_an_upgrade_that_a_later_scan_applies():
    acc_world()
    accept("d1", day=5, until=20)
    scan("d1", ver="1.1.0", day=7)
    assert by_dep(exps()).get("d1") is None and by_dep(exps())["d3"]["accepted_until"] is None


# ================================================================ U25 failed upgrades
def test_U25_an_upgrade_not_carried_out_changes_nothing_and_can_be_planned_again():
    acc_world()
    s, b = plan(5, 5)
    assert planned(b) == [("d1", "libz"), ("d3", "libz")]
    scan("d1", ver="1.0.0", day=5)                                               # team failed: still 1.0.0
    scan("d3", ver="1.1.0", day=5)                                               # this one succeeded
    assert [e["deployment_id"] for e in exps()] == ["d1"] and by_dep(exps())["d1"]["opened_day"] == 2
    s, b = plan(6, 5)
    assert s == 201 and planned(b) == [("d1", "libz")]


# ================================================================ rich history, export v4, restart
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


def rich():
    """Late scans, amendments, a withdrawal, a late flag, acceptances, same-day sequences, a plan and rejected
    requests. Returns the log of (method, path, token, body, key, response)."""
    log = []

    def post(path, tok, body, key):
        r = call("POST", path, tok, body, key=key)
        log.append((path, tok, body, key, r))
        return r
    reset(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": list(range(7))},
                       {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": list(range(7))},
                       {"deployment_id": "d3", "team_id": "t2", "criticality": 5, "windows": list(range(7))}])
    for v in ["1.0.0", "1.1.0", "1.2.0", "1.3.0"]:
        assert post("/releases", FEED, {"package": "libz", "version": v, "day": 0}, f"rel{v}")[0] == 201
    assert post("/advisories", FEED, {"advisory_id": "A1", "package": "libz", "ranges": [rng("1.0.0", "1.2.0")],
                                      "severity": 75, "likelihood": 1, "day": 1}, "adv1")[0] == 201
    assert post("/advisories", FEED, {"advisory_id": "A2", "package": "libz", "ranges": [rng("1.2.0", "1.3.0")],
                                      "severity": 45, "likelihood": 1, "day": 2}, "adv2")[0] == 201
    assert post("/deployments/d1/scans", SCAN, {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]},
                "s1")[0] == 200
    assert post("/deployments/d3/scans", SCAN, {"day": 10, "packages": [{"package": "libz", "version": "1.2.0"}]},
                "s2")[0] == 200
    assert post("/deployments/d2/scans", SCAN, {"day": 12, "packages": [{"package": "libz", "version": "1.1.0"}]},
                "s3")[0] == 200
    assert post("/deployments/d1/scans", SCAN, {"day": 8, "packages": [{"package": "libz", "version": "1.1.0"}]},
                "s4")[0] == 200                                                    # late, between
    assert post("/advisories/A1/amendments", FEED, {"day": 14, "severity": 95}, "am1")[0] == 200
    assert post("/advisories/A2/amendments", FEED, {"day": 15, "ranges": [rng(None, "1.3.0")]}, "am2")[0] == 200
    assert post("/advisories/A1/exploited", FEED, {"day": 16, "since": 9}, "fl1")[0] == 200
    assert post("/deployments/d1/scans", SCAN, {"day": 15, "packages": [{"package": "libz", "version": "1.0.0"}]},
                "s5")[0] == 200
    assert post("/acceptances", OPS, {"deployment_id": "d2", "advisory_id": "A2", "until": 30, "day": 17}, "ac1")[0] == 201
    assert post("/acceptances", T2, {"deployment_id": "d3", "advisory_id": "A1", "until": 40, "day": 17}, "ac2")[0] == 409
    assert post("/deployments/d3/scans", SCAN, {"day": 18, "packages": [{"package": "libz", "version": "1.3.0"}]},
                "s6")[0] == 200
    assert post("/deployments/d3/scans", SCAN, {"day": 18, "packages": [{"package": "libz", "version": "1.0.0"}]},
                "s7")[0] == 200
    assert post("/plans", OPS, {"day": 19, "slots": 2}, "plan19")[0] == 201
    assert post("/deployments/d2/scans", SCAN, {"day": 4, "packages": []}, "stale")[0] == 409
    assert post("/advisories/A2/withdrawal", FEED, {"day": 20}, "wd2")[0] == 200
    assert post("/advisories/A2/amendments", FEED, {"day": 21, "severity": 1}, "am3")[0] == 409
    assert post("/deployments/d1/scans", SCAN, {"day": 7, "packages": [{"package": "libz", "version": "1.1.0"}]},
                "s8")[0] == 200
    assert post("/deployments/d2/scans", SCAN, {"day": 21, "packages": [{"package": "libz", "version": "1.1.0"}]},
                "s9")[0] == 200
    return log


def matrix():
    hi = summ()["day"]
    days = sorted({0, 3, 7, 8, 10, 12, 15, 16, 17, 18, 19, 20, hi})
    out = {}
    for a in days:
        if a > hi:
            continue
        out[("x", a)] = call("GET", f"/exposures?as_of={a}", OPS)
        out[("s", a)] = call("GET", f"/summary?as_of={a}", OPS)
        for d in ("d1", "d2", "d3"):
            out[("d", d, a)] = call("GET", f"/deployments/{d}?as_of={a}", OPS)
        for kn in sorted({a, 12, 15, 18, 20, hi}):
            if a <= kn <= hi:
                out[("xk", a, kn)] = call("GET", f"/exposures?as_of={a}&known={kn}", OPS)
                out[("sk", a, kn)] = call("GET", f"/summary?as_of={a}&known={kn}", OPS)
    out["now"] = (call("GET", "/exposures", OPS), call("GET", "/summary", OPS), call("GET", "/advisories/A1", OPS),
                  call("GET", "/advisories/A2", OPS), call("GET", "/exposures", T2))
    return out


def test_rich_history_sanity():
    rich()
    assert summ()["day"] == 21
    a1, a2 = adv_get("A1"), adv_get("A2")
    assert (a1["amended_day"], a1["exploited_day"], a1["severity"]) == (14, 9, 95)
    assert (a2["withdrawn_day"], a2["amended_day"]) == (20, 15)
    assert exps() == [e for e in exps() if e["advisory_id"] == "A1"]               # A2 withdrawn: nothing from it


def test_U28_export_import_round_trip_restores_every_read_and_replay():
    log = rich()
    before = matrix()
    s, doc = call("GET", "/_test/export")
    assert s == 200
    reset()
    assert call("POST", "/_test/import", body=doc)[0] == 204
    assert matrix() == before
    for path, tok, body, key, first in log:
        assert call("POST", path, tok, body, key=key) == first, path
    assert matrix() == before                                                  # replays changed nothing
    assert call("GET", "/_test/export") == (200, doc)


def test_U28_round_trip_keeps_acceptance_order_for_known_reads_and_same_day_ties():
    rich()
    s, doc = call("GET", "/_test/export")
    want = (k(10, 15), k(17, 17), ks(12, 12), ks(17, 21))
    reset()
    call("POST", "/_test/import", body=doc)
    assert (k(10, 15), k(17, 17), ks(12, 12), ks(17, 21)) == want
    scan("d3", ver="1.2.0", day=21)                                            # same-day ordering continues
    assert call("POST", "/_test/import", body=doc)[0] == 204                   # re-import is a full replacement
    assert (k(10, 15), k(17, 17), ks(12, 12), ks(17, 21)) == want


@pytest.mark.skipif(not RESTART, reason="RESTART_CMD not set")
def test_U28_state_replays_and_known_reads_survive_a_hard_restart():
    log = rich()
    before = matrix()
    restart()
    assert matrix() == before
    for path, tok, body, key, first in log:
        assert call("POST", path, tok, body, key=key) == first, path
    assert adv_get("A2")["withdrawn_day"] == 20
    err(call("POST", "/advisories/A2/exploited", FEED, {"day": 22}), 409, "withdrawn")
    err(call("POST", "/deployments/d2/scans", SCAN, {"day": 6, "packages": []}), 409, "stale_time")
    scan("d2", ver="1.1.0", day=7)                                              # late scan still accepted (21-14)
    assert dep_now("d2")["last_scan_day"] == 21


@pytest.mark.skipif(not RESTART, reason="RESTART_CMD not set")
def test_U28_late_scan_order_and_acceptances_survive_restart():
    world()
    adv(ranges=[rng("1.0.0", "1.1.0")], sev=95, day=1)
    scan("d1", ver="1.1.0", day=22)
    tick(25)
    scan("d1", ver="1.0.0", day=20)
    scan("d1", ver="1.0.0", day=22)
    accept(day=26, until=50)
    before = (exps(), summ(), at(22), k(22, 22), k(22, 25), dep_now("d1"))
    restart()
    assert (exps(), summ(), at(22), k(22, 22), k(22, 25), dep_now("d1")) == before
    assert exps()[0]["accepted_until"] == 50


# ================================================================ U26, U27, U19 stage-3 export import
STAGE3 = Path(__file__).resolve().parents[2] / "stage-3"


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


@pytest.fixture()
def stage3():
    if not (STAGE3 / "app" / "main.py").exists():
        pytest.skip("stage-3 service source not found")
    port = free_port()
    env = dict(os.environ, PORT=str(port), DATA_DIR=tempfile.mkdtemp())
    proc = subprocess.Popen([sys.executable, str(STAGE3 / "app" / "main.py")], cwd=str(STAGE3), env=env,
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
            pytest.fail("stage-3 service did not start")
        yield svc
    finally:
        proc.terminate()
        try:
            proc.wait(5)
        except Exception:
            proc.kill()


def stage3_history(s3):
    from http_helpers import DEFAULT_DEPS
    assert s3.call("POST", "/_test/reset", body=reset_body(deployments=[
        dict(d, windows=list(range(7))) for d in DEFAULT_DEPS]))[0] == 204
    log = []

    def post(path, tok, body, key):
        r = s3.call("POST", path, tok, body, key)
        log.append((path, tok, body, key, r))
        return r
    for v in ["1.0.0", "1.1.0", "1.2.0"]:
        assert post("/releases", FEED, {"package": "libz", "version": v, "day": 0}, f"r{v}")[0] == 201
    assert post("/releases", FEED, {"package": "app", "version": "1.0.0", "day": 0,
                                    "requires": [{"package": "libz", "range": rng(None, None)}]}, "rapp")[0] == 201
    assert post("/advisories", FEED, {"advisory_id": "A1", "package": "libz", "ranges": [rng(None, "1.1.0")],
                                      "severity": 95, "likelihood": 1, "day": 1}, "adv1")[0] == 201
    assert post("/deployments/d1/scans", SCAN, {"day": 2, "packages": [
        {"package": "libz", "version": "1.0.0"}, {"package": "app", "version": "1.0.0"}]}, "s1")[0] == 200
    assert post("/advisories/A1/exploited", FEED, {"day": 3}, "e1")[0] == 200
    assert post("/plans", OPS, {"day": 6, "slots": 2}, "p6")[0] == 201
    assert post("/releases", FEED, {"package": "tick", "version": "1.0.0", "day": 9}, "t9")[0] == 201
    assert post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 9}, "dup")[0] == 409
    return log


def test_U26_stage3_import_replays_exactly_and_adds_no_new_fields_to_stored_responses(stage3):
    log = stage3_history(stage3)
    summary3 = stage3.call("GET", "/summary", OPS)[1]
    exp3 = stage3.call("GET", "/exposures", OPS)[1]["exposures"]
    s, doc = stage3.call("GET", "/_test/export")
    assert s == 200
    reset()
    assert call("POST", "/_test/import", body=doc)[0] == 204
    for path, tok, body, key, first in log:
        assert call("POST", path, tok, body, key=key) == first, path
    assert summ() == summary3
    now = exps()
    assert [e["via"] for e in now] == [e["via"] for e in exp3] == [["app"]]
    assert [(e["deployment_id"], e["opened_day"], e["fix_by"], e["exploited"]) for e in now] == \
           [(e["deployment_id"], e["opened_day"], e["fix_by"], e["exploited"]) for e in exp3]
    assert all(e["accepted_until"] is None for e in now)
    a = adv_get()
    assert a["amended_day"] is None and a["withdrawn_day"] is None and a["exploited_day"] == 3


def test_U26_stage3_import_quarter_continues_with_the_new_features(stage3):
    stage3_history(stage3)
    s, doc = stage3.call("GET", "/_test/export")
    reset()
    assert call("POST", "/_test/import", body=doc)[0] == 204
    assert summ()["day"] == 9
    amend(day=10, severity=40)
    assert exps()[0]["fix_by"] == 2 + 90
    assert accept("d1", day=11, until=20)[0] == 201
    assert exps()[0]["accepted_until"] == 20
    a = adv_get()
    assert a["amended_day"] == 10 and a["severity"] == 40
    assert summ("?as_of=9")["risk"] == 3 * 95 * 10                             # history before the amendment kept


def test_U27_scan_below_the_documents_highest_day_is_stale_after_a_stage3_import(stage3):
    stage3_history(stage3)
    s, doc = stage3.call("GET", "/_test/export")
    reset()
    assert call("POST", "/_test/import", body=doc)[0] == 204
    for d in (8, 5, 0):
        err(call("POST", "/deployments/d1/scans", SCAN, {"day": d, "packages": []}), 409, "stale_time")
    scan("d1", ver="1.0.0", day=9)                                              # the highest day itself is fine
    scan("d1", ver="1.0.0", day=10)
    assert call("POST", "/deployments/d1/scans", SCAN, {"day": 9, "packages": []})[0] == 200   # within 14 of 10, >= 9
    err(call("POST", "/deployments/d1/scans", SCAN, {"day": 8, "packages": []}), 409, "stale_time")


def test_U19_known_must_be_at_least_the_documents_highest_day(stage3):
    stage3_history(stage3)
    s, doc = stage3.call("GET", "/_test/export")
    reset()
    assert call("POST", "/_test/import", body=doc)[0] == 204
    for as_of, kn in [(3, 3), (5, 8), (0, 8)]:
        err(call("GET", f"/exposures?as_of={as_of}&known={kn}", OPS), 422, "validation_failed")
        err(call("GET", f"/summary?as_of={as_of}&known={kn}", OPS), 422, "validation_failed")
    assert call("GET", "/exposures?as_of=3&known=9", OPS)[0] == 200
    assert call("GET", "/summary?as_of=9&known=9", OPS)[0] == 200


def test_U26_garbage_documents_change_nothing():
    world()
    adv()
    scan(day=2)
    before = (exps(), summ())
    s, doc = call("GET", "/_test/export")
    for bad in [{}, {"format": 99}, [], "x"]:
        r = call("POST", "/_test/import", body=bad)
        assert r[0] == 422, r
    assert (exps(), summ()) == before


# ================================================================ U30 volume (spec §2: 300 deployments x 30 packages,
# 600 advisories, 3000 releases, 180 days); every request below must answer within 1 s.
def timed(method, path, token, body=None, key="auto"):
    t = time.time()
    r = call(method, path, token, body, key=key)
    dt = time.time() - t
    assert dt < 1.0, (method, path, dt)
    return r


def test_U30_volume_every_new_operation_stays_under_a_second():
    npk, nver, ndep, nadv, days = 100, 30, 300, 600, 180
    deps = [{"deployment_id": f"v{i}", "team_id": "t1" if i % 2 else "t2", "criticality": 1 + i % 5,
             "windows": list(range(7))} for i in range(ndep)]
    reset(deployments=deps)
    for p in range(npk):
        for v in range(nver):
            r = call("POST", "/releases", FEED, {"package": f"pk{p:03d}", "version": f"1.0.{v}", "day": 0})
            assert r[0] == 201, r

    def scan_body(i, day, shift=0):
        return {"day": day, "packages": [{"package": f"pk{(i + j) % npk:03d}",
                                           "version": f"1.0.{(i * 7 + j * 3 + shift) % nver}"} for j in range(30)]}
    for i in range(ndep):
        assert call("POST", f"/deployments/v{i}/scans", SCAN, scan_body(i, 0))[0] == 200
    for k_ in range(nadv):
        day = 1 + k_ * 60 // nadv
        r = call("POST", "/advisories", FEED, {"advisory_id": f"V{k_}", "package": f"pk{k_ % npk:03d}",
                                               "ranges": [rng("1.0.0", f"1.0.{5 + k_ % 20}")],
                                               "severity": 20 + k_ % 80, "likelihood": 1, "day": day})
        assert r[0] == 201, r
    for d in (70, 110, 160):
        for i in range(0, ndep, 3):
            assert call("POST", f"/deployments/v{i}/scans", SCAN, scan_body(i, d, shift=d))[0] == 200
    tick(days)
    es = call("GET", "/exposures?limit=200", OPS)[1]["exposures"]
    assert es, "volume world has no exposures"
    pick = next(e for e in es if e["accepted_until"] is None)
    assert timed("POST", f"/deployments/v1/scans", SCAN, scan_body(1, days - 14, shift=2))[0] == 200     # late scan
    assert timed("POST", "/advisories/V1/amendments", FEED, {"day": days, "severity": 99})[0] == 200
    assert timed("POST", "/advisories/V2/amendments", FEED, {"day": days, "ranges": [rng(None, "1.0.29")]})[0] == 200
    assert timed("POST", "/advisories/V3/withdrawal", FEED, {"day": days})[0] == 200
    assert timed("POST", "/advisories/V4/exploited", FEED, {"day": days, "since": 10})[0] == 200
    assert timed("POST", "/acceptances", OPS, {"deployment_id": pick["deployment_id"],
                                               "advisory_id": pick["advisory_id"], "until": days + 20, "day": days})[0] == 201
    for qs in ["?limit=200", "?as_of=100&limit=200", "?as_of=100&known=150&limit=200", f"?as_of={days}&known={days}",
               "?as_of=0&known=120&limit=200", "?as_of=170&known=175&limit=200"]:
        assert timed("GET", "/exposures" + qs, OPS)[0] == 200, qs
    for qs in ["", "?as_of=100", "?as_of=100&known=150", "?as_of=0&known=120", "?as_of=179&known=180"]:
        assert timed("GET", "/summary" + qs, OPS)[0] == 200, qs
    assert timed("GET", "/deployments/v1?as_of=120", OPS)[0] == 200
    assert timed("POST", "/plans", OPS, {"day": days, "slots": 50})[0] == 201


# ================================================================ gap tests (last spec re-read)
def test_gap_amendment_that_removes_then_re_adds_coverage_makes_a_new_exposure():
    world()
    adv(ranges=[rng(None, "1.1.0")], sev=75, day=1)
    scan(day=2)
    amend(day=4, ranges=[rng("1.1.0", "1.3.0")])                   # removes coverage of 1.0.0
    amend(day=8, ranges=[rng(None, "1.1.0")])                      # adds it back
    assert view(exps()) == [("d1", 8, 38, "1.0.0")]
    assert view(at(3)) == [("d1", 2, 32, "1.0.0")] and at(4) == [] and at(7) == []
    assert view(at(8)) == [("d1", 8, 38, "1.0.0")]


def test_gap_amendment_back_to_original_ranges_through_a_different_range_set_is_one_exposure():
    world()
    adv(ranges=[rng(None, "1.1.0")], sev=75, day=1)
    scan(day=2)
    amend(day=4, ranges=[rng(None, "1.0.1"), rng("1.2.0", "1.3.0")])      # still covers 1.0.0, different shape
    assert view(exps()) == [("d1", 2, 32, "1.0.0")]


def test_gap_withdrawn_advisory_with_acceptances_shows_nothing_but_keeps_the_past():
    acc_world()
    accept(until=40, day=5)
    accept("d3", token=T2, day=5, until=40)
    withdraw(day=8)
    assert exps() == [] and summ()["open_exposures"] == 0 and summ()["risk"] == 0
    assert by_dep(at(6))["d1"]["accepted_until"] == 40 and by_dep(at(6))["d1"]["overdue"] is False
    assert summ("?as_of=6") == {"day": 6, "open_exposures": 2, "overdue": 0, "exploited_open": 0, "risk": 0}
    err(call("POST", "/acceptances", OPS, {"deployment_id": "d1", "advisory_id": "A1", "until": 50, "day": 9}),
        409, "not_exposed")
    assert call("POST", "/acceptances", OPS, {"deployment_id": "d1", "advisory_id": "A1", "until": 40, "day": 5},
                key="never-used")[0] == 409                              # day 5 < highest 8


def test_gap_acceptance_then_amendment_that_closes_and_reopens_keeps_covering_the_pair():
    acc_world()
    accept(until=60, day=5)
    amend(day=6, ranges=[rng("1.1.0", "1.3.0")])
    amend(day=9, ranges=[rng(None, "1.1.0")])
    e = by_dep(exps())["d1"]
    assert e["opened_day"] == 9 and e["accepted_until"] == 60 and e["overdue"] is False
    assert by_dep(at(7)).get("d1") is None


def test_gap_late_scan_with_the_same_day_as_an_existing_scan_of_that_deployment():
    late_world(30)
    scan(ver="1.1.0", day=18)
    scan(ver="1.0.0", day=25)
    scan(ver="1.0.0", day=18)                                      # equal day to the first scan, accepted later
    assert dep_now("d1")["last_scan_day"] == 25
    assert view(exps()) == [("d1", 18, 48, "1.0.0")]               # the later-accepted day-18 scan wins until day 25
    assert view(at(20)) == [("d1", 18, 48, "1.0.0")]
    assert at(17) == []


def test_gap_late_scan_exactly_at_the_limit_with_other_deployments_scans_in_between():
    late_world(30)
    scan("d1", ver="1.0.0", day=16)
    scan("d3", ver="1.0.0", day=30)
    scan("d2", ver="1.0.0", day=16)
    err(call("POST", "/deployments/d2/scans", SCAN, {"day": 15, "packages": []}), 409, "stale_time")
    assert sorted(view(exps())) == [("d1", 16, 46, "1.0.0"), ("d2", 16, 46, "1.0.0"), ("d3", 30, 60, "1.0.0")]


def test_gap_known_on_summary_matches_known_on_exposures_for_every_cut():
    known_world()
    for as_of in (20, 22, 25, 27):
        for kn in range(max(as_of, 20), 29):
            es = k(as_of, kn)
            sm = ks(as_of, kn)
            assert sm["open_exposures"] == len(es) and sm["day"] == as_of
            assert sm["exploited_open"] == sum(1 for e in es if e["exploited"])
            assert sm["overdue"] == sum(1 for e in es if e["overdue"])


def test_gap_completed_responses_are_never_rewritten_by_later_amendments():
    world()
    b = {"advisory_id": "A1", "package": "libz", "ranges": [rng(None, "1.1.0")], "severity": 75, "likelihood": 1,
         "day": 1}
    r1 = call("POST", "/advisories", FEED, b, key="pub-k")
    assert r1[0] == 201
    amend(day=3, severity=95)
    withdraw(day=4)
    assert call("POST", "/advisories", FEED, b, key="pub-k") == r1
    assert r1[1]["advisory"]["severity"] == 75 and r1[1]["advisory"]["withdrawn_day"] is None
    f1 = call("POST", "/deployments/d1/scans", SCAN, {"day": 5, "packages": []}, key="scan-k")
    amend2 = call("GET", "/advisories/A1", OPS)[1]["advisory"]
    assert call("POST", "/deployments/d1/scans", SCAN, {"day": 5, "packages": []}, key="scan-k") == f1
    assert amend2["withdrawn_day"] == 4


def test_gap_since_with_as_of_and_known_together():
    world()
    adv(sev=50, day=1)
    scan(day=4)
    tick(10)
    flag(day=12, since=6)
    assert at(5)[0]["exploited"] is False and at(6)[0]["exploited"] is True
    assert k(8, 10)[0]["exploited"] is False                       # flag (day 12) was made after day 10's cut
    assert k(8, 12)[0]["exploited"] is True
    assert ks(8, 10)["exploited_open"] == 0 and ks(8, 12)["exploited_open"] == 1


def test_gap_accepted_exposure_remains_in_the_dashboardless_listing_filters():
    acc_world()
    accept(until=40, day=12)
    assert [e["deployment_id"] for e in exps("?deployment_id=d1")] == ["d1"]
    assert exps("?deployment_id=d1")[0]["accepted_until"] == 40


# ---------------------------------------------------------------- stage-1 and stage-2 exports still import
def start_service(path, what):
    if not (path / "app" / "main.py").exists():
        pytest.skip(f"{what} service source not found")
    port = free_port()
    env = dict(os.environ, PORT=str(port), DATA_DIR=tempfile.mkdtemp())
    proc = subprocess.Popen([sys.executable, str(path / "app" / "main.py")], cwd=str(path), env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    svc = Svc(port, proc)
    for _ in range(100):
        try:
            if svc.call("GET", "/health")[0] == 200:
                return svc
        except Exception:
            time.sleep(0.1)
    proc.kill()
    pytest.fail(f"{what} service did not start")


def stop_service(svc):
    svc.proc.terminate()
    try:
        svc.proc.wait(5)
    except Exception:
        svc.proc.kill()


STAGE2 = Path(__file__).resolve().parents[2] / "stage-2"
STAGE1 = Path(__file__).resolve().parents[2] / "stage-1"


def old_history(svc, eco=None):
    from http_helpers import DEFAULT_DEPS
    assert svc.call("POST", "/_test/reset", body=reset_body(deployments=[
        dict(d, windows=list(range(7))) for d in DEFAULT_DEPS]))[0] == 204
    log = []

    def post(path, tok, body, key):
        r = svc.call("POST", path, tok, body, key)
        log.append((path, tok, body, key, r))
        return r

    def e(b):
        return dict(b, ecosystem=eco) if eco else b
    for v in (["1.0", "2.0"] if eco else ["1.0.0", "1.1.0"]):
        assert post("/releases", FEED, e({"package": "libz", "version": v, "day": 0}), f"r{v}")[0] == 201
    assert post("/advisories", FEED, e({"advisory_id": "A1", "package": "libz",
                                         "ranges": [rng(None, "2.0" if eco else "1.1.0")], "severity": 95,
                                         "likelihood": 1, "day": 1}), "adv1")[0] == 201
    assert post("/deployments/d1/scans", SCAN, {"day": 2, "packages": [e({"package": "libz",
                                                                          "version": "1.0" if eco else "1.0.0"})]},
                "s1")[0] == 200
    assert post("/advisories/A1/exploited", FEED, {"day": 3}, "e1")[0] == 200
    assert post("/releases", FEED, e({"package": "tick", "version": "1.0" if eco else "1.0.0", "day": 9}),
                "t9")[0] == 201
    assert post("/releases", FEED, e({"package": "libz", "version": "1.0" if eco else "1.0.0", "day": 9}),
                "dup")[0] == 409
    return log


@pytest.mark.parametrize("src,eco", [(STAGE1, None), (STAGE2, "heron")])
def test_gap_older_exports_import_replay_exactly_and_continue(src, eco):
    svc = start_service(src, src.name)
    try:
        log = old_history(svc, eco)
        summary_old = svc.call("GET", "/summary", OPS)[1]
        exp_old = svc.call("GET", "/exposures", OPS)[1]["exposures"]
        s, doc = svc.call("GET", "/_test/export")
        assert s == 200
    finally:
        stop_service(svc)
    reset()
    assert call("POST", "/_test/import", body=doc)[0] == 204
    for path, tok, body, key, first in log:
        assert call("POST", path, tok, body, key=key) == first, path
    assert summ() == summary_old
    now = exps()
    assert [(e["deployment_id"], e["opened_day"], e["fix_by"], e["exploited"]) for e in now] == \
           [(e["deployment_id"], e["opened_day"], e["fix_by"], e["exploited"]) for e in exp_old]
    assert all(e["via"] == ["libz"] and e["accepted_until"] is None for e in now)
    a = adv_get()
    assert a["amended_day"] is None and a["withdrawn_day"] is None and a["exploited_day"] == 3
    rr = call("POST", "/releases", FEED, {"package": "more", "version": "1.0" if eco else "1.0.0", "day": 10}
              | ({"ecosystem": eco} if eco else {}))
    assert rr[0] == 201 and rr[1]["release"]["requires"] == []
    # the new features work on the imported quarter
    amend(day=11, severity=40)
    assert exps()[0]["fix_by"] == 2 + 90


def test_gap_stage2_import_keeps_the_as_of_and_known_floors():
    svc = start_service(STAGE2, "stage-2")
    try:
        old_history(svc, "heron")
        s, doc = svc.call("GET", "/_test/export")
    finally:
        stop_service(svc)
    reset()
    assert call("POST", "/_test/import", body=doc)[0] == 204
    err(call("GET", "/exposures?as_of=5", OPS), 422, "validation_failed")
    assert call("GET", "/exposures?as_of=9", OPS)[0] == 200
    err(call("GET", "/exposures?as_of=9&known=8", OPS), 422, "validation_failed")
