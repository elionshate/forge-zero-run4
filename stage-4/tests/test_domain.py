"""W2 unit tests: versions.py + domain.py (see notes/stage-1/interfaces.md)."""
import pytest
from app.store import State, Deployment
from app import versions as V
from app import domain as D

V1 = V.parse_version


def K(text):
    return V.parse("plain", text)


def mk(deps=None):
    deps = deps or [("d1", "t1", 3, [0, 3]), ("d2", "t1", 2, [1]), ("d3", "t2", 5, [0])]
    return State(deployments={i: Deployment(i, t, c, w) for i, t, c, w in deps})


def release(s, pkg, *vs, day=0):
    for v in vs:
        D.apply_release(s, "plain", pkg, K(v), v, day)


def adv(s, aid, pkg="libz", ranges=((None, "1.2.0"),), sev=75, lik=100, day=0):
    rs = V.parse_ranges("plain", [{"introduced": a, "fixed": b} for a, b in ranges])
    return D.apply_advisory(s, aid, "plain", pkg, rs, sev, lik, day)


def scan(s, dep, pkgs, day):
    return D.apply_scan(s, dep, [("plain", p, K(v), v) for p, v in pkgs], day)


def err(fn, *a, **k):
    with pytest.raises(D.DomainError) as e:
        fn(*a, **k)
    return e.value


# ---------------- versions (R8, R9, R10) ----------------
def test_R8_parse_ok():
    assert V1("1.2.3") == (1, 2, 3)
    assert V1("0.0.0") == (0, 0, 0)
    assert V1("999999999.0.1") == (999999999, 0, 1)


@pytest.mark.parametrize("bad", ["1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", " 1.2.3", "1.2.3 ",
                                 "+1.2.3", "-1.2.3", "1.2.x", "", "a", "1..3", "1.2.3-rc1",
                                 "1000000000.0.0", "1.2.3\n", "١.٢.٣", None, 1, 1.2, True, ["1.2.3"]])
def test_R8_parse_bad(bad):
    with pytest.raises(ValueError):
        V1(bad)


def test_R8_numeric_compare():
    assert V1("1.10.0") > V1("1.9.0")
    assert V1("2.0.0") > V1("1.99.99")
    assert V1("1.0.10") > V1("1.0.9")


def test_R8_format_roundtrip():
    assert V.format_version(V1("12.0.7")) == "12.0.7"


def test_R9_in_range_semantics():
    r = V.parse_range("plain", {"introduced": "1.0.0", "fixed": "1.2.0"})
    assert V.in_range(V1("1.0.0"), r)
    assert V.in_range(V1("1.1.9"), r)
    assert not V.in_range(V1("1.2.0"), r)
    assert not V.in_range(V1("0.9.9"), r)
    assert V.in_range(V1("1.10.0"), V.parse_range("plain", {"introduced": "1.9.0", "fixed": None}))
    assert V.in_range(V1("0.0.0"), V.parse_range("plain", {"introduced": None, "fixed": "0.0.1"}))
    assert V.in_range(V1("999.0.0"), V.parse_range("plain", {"introduced": None, "fixed": None}))


def test_R9_in_ranges_any():
    rs = V.parse_ranges("plain", [{"introduced": "1.0.0", "fixed": "1.1.0"}, {"introduced": "2.0.0", "fixed": None}])
    assert V.in_ranges(V1("1.0.5"), rs)
    assert not V.in_ranges(V1("1.5.0"), rs)
    assert V.in_ranges(V1("3.0.0"), rs)


@pytest.mark.parametrize("bad", [
    {"introduced": "1.2.0", "fixed": "1.2.0"},   # equal
    {"introduced": "1.3.0", "fixed": "1.2.0"},   # reversed
    {"introduced": "1.0.0"},                     # missing key
    {"fixed": "1.0.0"},
    {"introduced": "1.0.0", "fixed": None, "x": 1},
    {"introduced": 1, "fixed": None},
    {"introduced": "1.0", "fixed": None},
    "1.0.0", None, [], 5,
])
def test_R9_bad_range(bad):
    with pytest.raises(ValueError):
        V.parse_range("plain", bad)


def test_R9_ranges_count_limits():
    ok = {"introduced": None, "fixed": "1.0.0"}
    assert len(V.parse_ranges("plain", [ok] * 10)) == 10
    for bad in ([], [ok] * 11, "x", None, {}):
        with pytest.raises(ValueError):
            V.parse_ranges("plain", bad)


# ---------------- fix_by (R22) ----------------
@pytest.mark.parametrize("sev,add", [(100, 7), (90, 7), (89, 30), (70, 30), (69, 90), (40, 90),
                                     (39, 180), (0, 180)])
def test_R22_fix_by_buckets(sev, add):
    assert D.fix_by(10, sev) == 10 + add


# ---------------- releases (R16) ----------------
def test_R16_release_and_duplicate():
    s = mk()
    assert D.apply_release(s, "plain", "libz", K("1.2.0"), "1.2.0", 0) == {"ecosystem": "plain", "package": "libz", "version": "1.2.0", "day": 0, "requires": []}
    assert D.apply_release(s, "plain", "libz", K("1.10.0"), "1.10.0", 2)["version"] == "1.10.0"
    e = err(D.apply_release, s, "plain", "libz", K("1.2.0"), "1.2.0", 5)
    assert (e.status, e.code) == (409, "already_released")
    assert K("1.2.0") in s.releases[("plain", "libz")]
    assert len(s.releases[("plain", "libz")]) == 2


# ---------------- advisories (R17, R18) ----------------
def test_R17_advisory_view_and_duplicate():
    s = mk()
    a = adv(s, "A1", ranges=(("1.0.0", "1.2.0"),), sev=75, lik=120, day=3)
    assert a == {"advisory_id": "A1", "ecosystem": "plain", "package": "libz",
                 "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                 "severity": 75, "likelihood": 120, "published_day": 3, "exploited_day": None, "amended_day": None,
                 "withdrawn_day": None}
    e = err(adv, s, "A1")
    assert (e.status, e.code) == (409, "already_exists")


def test_R17_range_nulls_in_view():
    s = mk()
    a = adv(s, "A1", ranges=((None, "1.0.0"), ("2.0.0", None)))
    assert a["ranges"] == [{"introduced": None, "fixed": "1.0.0"}, {"introduced": "2.0.0", "fixed": None}]


def test_R18_exploited():
    s = mk()
    adv(s, "A1")
    a = D.apply_exploited(s, "A1", 9)
    assert a["exploited_day"] == 9 and a["advisory_id"] == "A1"
    e = err(D.apply_exploited, s, "A1", 10)
    assert (e.status, e.code) == (409, "already_exploited")
    assert s.advisories["A1"].exploited_day == 9
    e = err(D.apply_exploited, s, "nope", 10)
    assert (e.status, e.code) == (404, "not_found")


def test_R18_advisory_view_fn():
    s = mk()
    adv(s, "A1", day=4)
    v = D.advisory_view(s.advisories["A1"])
    assert v["published_day"] == 4 and v["exploited_day"] is None


# ---------------- scans & exposures (R1, R2, R19, R23) ----------------
def test_R20_deployment_view_before_scan():
    s = mk()
    assert D.deployment_view(s, "d1") == {"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                                          "windows": [0, 3], "packages": [], "last_scan_day": None}


def test_R19_scan_replaces_and_sorts_packages():
    s = mk()
    release(s, "libz", "1.0.0", "1.2.0")
    release(s, "abc", "0.1.0")
    out = scan(s, "d1", [("libz", "1.0.0"), ("abc", "0.1.0")], 4)
    assert out["packages"] == [{"ecosystem": "plain", "package": "abc", "version": "0.1.0"}, {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
    assert out["last_scan_day"] == 4
    out = scan(s, "d1", [("libz", "1.2.0")], 5)
    assert out["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.2.0"}] and out["last_scan_day"] == 5
    out = scan(s, "d1", [], 6)
    assert out["packages"] == [] and out["last_scan_day"] == 6


def test_R19_unknown_release_atomic_and_unknown_deployment():
    s = mk()
    release(s, "libz", "1.0.0")
    scan(s, "d1", [("libz", "1.0.0")], 1)
    e = err(scan, s, "d1", [("libz", "1.0.0"), ("libz2", "1.0.0")], 2)
    assert (e.status, e.code) == (409, "unknown_release")
    e = err(scan, s, "d1", [("libz", "9.9.9")], 2)
    assert e.code == "unknown_release"
    assert D.deployment_view(s, "d1")["last_scan_day"] == 1
    assert D.deployment_view(s, "d1")["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
    e = err(scan, s, "zz", [], 2)
    assert (e.status, e.code) == (404, "not_found")


def test_R2_scan_opens_exposure():
    s = mk()
    release(s, "libz", "1.0.0", "1.2.0")
    adv(s, "A1", ranges=(("1.0.0", "1.2.0"),), sev=75, day=1)
    scan(s, "d1", [("libz", "1.0.0")], 4)
    ex, more = D.list_exposures(s)
    assert more is False
    assert ex == [{"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "libz", "version": "1.0.0",
                   "opened_day": 4, "fix_by": 34, "exploited": False, "overdue": False, "via": ["libz"], "accepted_until": None}]


def test_R2_not_exposed_outside_range_or_other_package():
    s = mk()
    release(s, "libz", "1.2.0", "0.5.0")
    release(s, "other", "1.0.0")
    adv(s, "A1", ranges=(("1.0.0", "1.2.0"),))
    scan(s, "d1", [("libz", "1.2.0"), ("other", "1.0.0")], 1)
    scan(s, "d2", [("libz", "0.5.0")], 1)
    assert D.list_exposures(s) == ([], False)


def test_R17_advisory_publication_opens_exposures_that_day():
    s = mk()
    release(s, "libz", "1.0.0", "1.5.0")
    scan(s, "d1", [("libz", "1.0.0")], 2)
    scan(s, "d2", [("libz", "1.5.0")], 2)
    adv(s, "A1", ranges=(("1.0.0", "1.2.0"),), sev=95, day=6)
    ex, _ = D.list_exposures(s)
    assert [(e["deployment_id"], e["opened_day"], e["fix_by"]) for e in ex] == [("d1", 6, 13)]


def test_R2_advisory_published_before_package_released():
    s = mk()
    adv(s, "A1", pkg="newpkg", ranges=((None, None),))
    release(s, "newpkg", "1.0.0")
    assert D.list_exposures(s) == ([], False)
    scan(s, "d1", [("newpkg", "1.0.0")], 3)
    assert len(D.list_exposures(s)[0]) == 1


def test_R23_close_when_scan_fixes_and_reopen_is_new():
    s = mk()
    release(s, "libz", "1.0.0", "1.2.0")
    adv(s, "A1", ranges=(("1.0.0", "1.2.0"),), sev=75, day=0)
    scan(s, "d1", [("libz", "1.0.0")], 2)
    scan(s, "d1", [("libz", "1.2.0")], 5)
    assert D.list_exposures(s) == ([], False)
    scan(s, "d1", [("libz", "1.0.0")], 9)
    ex, _ = D.list_exposures(s)
    assert ex[0]["opened_day"] == 9 and ex[0]["fix_by"] == 39


def test_R23_close_when_package_dropped():
    s = mk()
    release(s, "libz", "1.0.0")
    adv(s, "A1", ranges=((None, None),))
    scan(s, "d1", [("libz", "1.0.0")], 2)
    scan(s, "d1", [], 3)
    assert D.list_exposures(s) == ([], False)


def test_D2_version_change_inside_range_keeps_opened_day():
    s = mk()
    release(s, "libz", "1.0.0", "1.1.0")
    adv(s, "A1", ranges=(("1.0.0", "1.2.0"),), sev=75)
    scan(s, "d1", [("libz", "1.0.0")], 2)
    scan(s, "d1", [("libz", "1.1.0")], 8)
    ex, _ = D.list_exposures(s)
    assert len(ex) == 1
    assert ex[0]["opened_day"] == 2 and ex[0]["fix_by"] == 32 and ex[0]["version"] == "1.1.0"


def test_R23_multiple_ranges_move_between_ranges_stays_exposed():
    s = mk()
    release(s, "libz", "1.0.0", "3.0.0")
    adv(s, "A1", ranges=((None, "2.0.0"), ("3.0.0", None)))
    scan(s, "d1", [("libz", "1.0.0")], 1)
    scan(s, "d1", [("libz", "3.0.0")], 5)
    ex, _ = D.list_exposures(s)
    assert len(ex) == 1 and ex[0]["opened_day"] == 1


def test_R2_several_advisories_per_deployment():
    s = mk()
    release(s, "libz", "1.0.0")
    adv(s, "B", ranges=((None, None),), sev=10)
    adv(s, "A", ranges=((None, None),), sev=95)
    scan(s, "d1", [("libz", "1.0.0")], 1)
    ex, _ = D.list_exposures(s)
    assert [(e["advisory_id"], e["fix_by"]) for e in ex] == [("A", 8), ("B", 181)]


def test_R5_fix_by_never_changes():
    s = mk()
    release(s, "libz", "1.0.0")
    adv(s, "A1", ranges=((None, None),), sev=75)
    scan(s, "d1", [("libz", "1.0.0")], 2)
    D.apply_change(s, "d1", 10, criticality=5)
    D.apply_exploited(s, "A1", 11)
    D.apply_scan(s, "d1", [("plain", "libz", K("1.0.0"), "1.0.0")], 12)
    assert D.list_exposures(s)[0][0]["fix_by"] == 32


# ---------------- exploited / overdue (R22) ----------------
def test_R22_exploited_flag_and_overdue_strict():
    s = mk()
    release(s, "libz", "1.0.0")
    adv(s, "A1", ranges=((None, None),), sev=95)   # fix_by = opened + 7
    scan(s, "d1", [("libz", "1.0.0")], 0)
    e = D.list_exposures(s, as_of=7)[0][0]
    assert e["fix_by"] == 7 and e["overdue"] is False and e["exploited"] is False
    assert D.list_exposures(s, as_of=8)[0][0]["overdue"] is True
    D.apply_exploited(s, "A1", 8)
    s.cache.clear(), s.dcache.clear()
    assert D.list_exposures(s)[0][0]["exploited"] is True


# ---------------- changes (R21) ----------------
def test_R21_change_applies_values():
    s = mk()
    out = D.apply_change(s, "d1", 20, criticality=5, windows=[1, 4])
    assert out["criticality"] == 5 and out["windows"] == [1, 4]
    out = D.apply_change(s, "d1", 21, criticality=2)
    assert out["criticality"] == 2 and out["windows"] == [1, 4]
    out = D.apply_change(s, "d1", 22, windows=[6])
    assert out["criticality"] == 2 and out["windows"] == [6]
    assert D.deployment_view(s, "d1")["windows"] == [6]
    assert err(D.apply_change, s, "zz", 1, criticality=1).code == "not_found"


def test_R21_change_does_not_touch_packages_or_scan():
    s = mk()
    release(s, "libz", "1.0.0")
    scan(s, "d1", [("libz", "1.0.0")], 3)
    out = D.apply_change(s, "d1", 4, criticality=1)
    assert out["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}] and out["last_scan_day"] == 3


# ---------------- weight & summary (R28) ----------------
def setup_risk():
    s = mk()
    release(s, "libz", "1.0.0")
    adv(s, "A1", ranges=((None, None),), sev=80)    # fix_by = open+30
    scan(s, "d1", [("libz", "1.0.0")], 10)          # fix_by 40, crit 3
    return s


def test_R28_weight_variants():
    s = setup_risk()
    def W(d):
        return D.weight_of(D.compute(s, d)[0], d)
    assert W(10) == 3 * 80
    assert W(40) == 3 * 80          # not past fix_by
    assert W(41) == 3 * 80 * 5
    D.apply_exploited(s, "A1", 20)
    s.cache.clear(), s.dcache.clear()        # the service invalidates after each mutation
    assert W(19) == 3 * 80
    assert W(20) == 3 * 80 * 10
    assert W(41) == 3 * 80 * 10 * 5


def test_R28_weight_uses_current_criticality():
    s = setup_risk()
    D.apply_change(s, "d1", 15, criticality=5)
    assert D.weight_of(D.compute(s, 15)[0], 15) == 5 * 80


def test_R28_summary_empty():
    assert D.summary(mk()) == {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}


def test_R28_summary_values():
    s = setup_risk()
    release(s, "libz", "2.0.0")
    adv(s, "A2", ranges=((None, None),), sev=100, day=10)   # opens on d1, fix_by 17
    D.apply_exploited(s, "A2", 12)
    s.day = 20   # as of highest accepted day
    # A1: 3*80 = 240 ; A2: 3*100*10*5 = 15000
    assert D.summary(s) == {"day": 20, "open_exposures": 2, "overdue": 1, "exploited_open": 1, "risk": 15240}


def test_R28_summary_exact_big_numbers():
    s = setup_risk()
    D.apply_exploited(s, "A1", 0)
    s.day = 1000
    assert D.summary(s)["risk"] == 3 * 80 * 10 * 5


# ---------------- listing (R24) ----------------
def fleet(n_dep=3, n_adv=3):
    s = State(deployments={f"d{i}": Deployment(f"d{i}", "t1" if i % 2 else "t2", 1, [0]) for i in range(n_dep)})
    release(s, "libz", "1.0.0")
    for j in range(n_adv):
        adv(s, f"A{j}", ranges=((None, None),))
    for i in range(n_dep):
        scan(s, f"d{i}", [("libz", "1.0.0")], 1)
    return s


def keys(ex):
    return [(e["deployment_id"], e["advisory_id"]) for e in ex]


def test_R24_order_is_string_order():
    s = State(deployments={i: Deployment(i, "t1", 1, [0]) for i in ["d10", "d2", "D1", "d1"]})
    release(s, "libz", "1.0.0")
    for a in ["A10", "A2", "a1"]:
        adv(s, a, ranges=((None, None),))
    for i in s.deployments:
        scan(s, i, [("libz", "1.0.0")], 1)
    ks = keys(D.list_exposures(s, limit=500)[0])
    assert ks == sorted(ks)
    assert ks[0] == ("D1", "A10") and len(ks) == 12


def test_R24_team_filter_and_deployment_filter():
    s = fleet()
    assert {k[0] for k in keys(D.list_exposures(s, team_id="t1")[0])} == {"d1"}
    assert {k[0] for k in keys(D.list_exposures(s, team_id="t2")[0])} == {"d0", "d2"}
    assert {k[0] for k in keys(D.list_exposures(s, deployment_id="d2")[0])} == {"d2"}
    assert D.list_exposures(s, team_id="t1", deployment_id="d1")[0] != []


def test_R24_pagination_limit_has_more_after():
    s = fleet(3, 3)     # 9 exposures
    page, more = D.list_exposures(s, limit=4)
    assert len(page) == 4 and more is True
    seen = keys(page)
    after = seen[-1]
    page, more = D.list_exposures(s, limit=4, after=after)
    assert more is True and keys(page)[0] > after
    seen += keys(page)
    page, more = D.list_exposures(s, limit=4, after=keys(page)[-1])
    assert more is False and len(page) == 1
    assert seen + keys(page) == sorted(seen + keys(page)) and len(set(seen + keys(page))) == 9


def test_R24_exact_page_has_more_false():
    s = fleet(3, 3)
    page, more = D.list_exposures(s, limit=9)
    assert len(page) == 9 and more is False
    page, more = D.list_exposures(s, limit=500)
    assert more is False


def test_R24_after_need_not_exist_and_is_exclusive():
    s = fleet(3, 3)
    page, _ = D.list_exposures(s, limit=500, after=("d0", "A1"))
    assert keys(page)[0] == ("d0", "A2")
    page, _ = D.list_exposures(s, limit=500, after=("d0", "A1x"))
    assert keys(page)[0] == ("d0", "A2")
    page, more = D.list_exposures(s, limit=500, after=("d9", "A0"))
    assert page == [] and more is False


def test_R24_default_limit_100():
    s = State(deployments={f"d{i:03d}": Deployment(f"d{i:03d}", "t1", 1, [0]) for i in range(150)})
    release(s, "libz", "1.0.0")
    adv(s, "A", ranges=((None, None),))
    for i in s.deployments:
        scan(s, i, [("libz", "1.0.0")], 1)
    page, more = D.list_exposures(s)
    assert len(page) == 100 and more is True


# ---------------- scan replace semantics (R1) ----------------
def test_R1_only_scans_change_what_runs():
    s = mk()
    release(s, "libz", "1.0.0", "1.2.0")
    scan(s, "d1", [("libz", "1.0.0")], 1)
    D.apply_release(s, "plain", "libz", K("3.0.0"), "3.0.0", 2)
    adv(s, "A1", ranges=((None, None),), day=2)
    D.apply_exploited(s, "A1", 3)
    D.apply_change(s, "d1", 4, criticality=1, windows=[2])
    assert D.deployment_view(s, "d1")["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
