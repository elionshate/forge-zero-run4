"""Z1 black-box tests (stage-4 spec): amendments, withdrawals, exploited `since`, late scans, exposures by
moment, `known` reads, accepted risk, stage-3 import, export v4, restart.

Run: BASE_URL=http://127.0.0.1:8000 pytest stage-4/tests/test_rev_api.py
Validation/error-order matrices live in test_rev_validation.py; this file checks behaviour and effects.
Optional RESTART_CMD (hard restart of the service) enables the restart tests.
Fix-by days (§9): severity >= 90: 7, 70..89: 30, 40..69: 90, below 40: 180.
Weight (§11): criticality x severity (x10 exploited, x5 overdue); likelihood 1 in these tests.
"""
import itertools
import os
import subprocess
import time

import pytest

from http_helpers import FEED, OPS, SCAN, T1, T2, call, err, reset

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
    adv("B1", day=5)
    withdraw("B1", day=7)
    err(call("POST", "/advisories/B1/exploited", FEED, {"day": 8, "since": 1}), 409, "withdrawn")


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
    call("POST", "/releases", FEED, {"package": "newpkg", "version": "1.0.0", "day": 28})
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
    amend(day=6, ranges=[rng("1.1.0", "1.2.0")])                   # now covers 1.1.0
    assert view(exps()) == [("d1", 6, 36, "1.1.0")]
    assert at(5) == [] and len(at(6)) == 1
