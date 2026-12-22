"""Z1 oracle: a brute-force reference model of stage-4 exposure semantics, played against the service.

Written only from notes/stage-4/spec.md (+ stage 1-3 specs). The model keeps an acceptance-order log of every
request the service must accept and recomputes every read by replaying that log from scratch:

  * events ordered by `day`, then acceptance order (publication, amendment, withdrawal, scan, change);
  * a deployment runs the last scan of the replay up to the day read, an advisory has the last amendment;
  * an exposure's `opened_day` = day of the event that started its current uninterrupted holding run;
  * fix_by = opened_day + days(severity of the advisory on the day read);
  * exploited iff exploited_day (= `since` or the flag's day) <= day read; acceptances cover from <= d <= until;
  * `known` = acceptance-order prefix of the log cut at the first accepted request with day > known.

Random request sequences (seeded; late scans within 14 days, same-day orders, invalid requests with the
expected refusals) are sent over HTTP; every status is compared with the model's, and /exposures,
/summary and /deployments/{id} are compared at the end of many steps for random as_of / known.

Run:  BASE_URL=http://127.0.0.1:8000 pytest stage-4/tests/test_rev_oracle.py
      REV_SEEDS=200 (default 40) and REV_STEPS=70 (default 70) scale the run; a single seed: -k seed7.
Ecosystems used: plain and heron.  Model self-tests (no HTTP) are the `test_model_*` cases.
"""
import itertools
import os
import random

import pytest

from http_helpers import DEFAULT_DEPS, FEED, OPS, SCAN, call, reset

SEEDS = int(os.environ.get("REV_SEEDS", "40"))
STEPS = int(os.environ.get("REV_STEPS", "70"))

FIX_DAYS = [(90, 7), (70, 30), (40, 90), (0, 180)]


def fix_days(sev):
    for lo, d in FIX_DAYS:
        if sev >= lo:
            return d


# ---------------------------------------------------------------- versions
def vkey(eco, text):
    """Order key. plain: a.b.c; heron (epoch 0 only): release without trailing zeros, suffix rank, n."""
    if eco == "plain":
        return tuple(int(x) for x in text.split("."))
    rank, n = 0, 0
    for suf, r in (("rc", -1), (".post", 1), (".dev", -4), ("a", -3), ("b", -2)):
        if suf in text and not text.endswith(suf):
            i = text.index(suf)
            head, tail = text[:i], text[i + len(suf):]
            if tail.isdigit():
                text, rank, n = head, r, int(tail)
                break
    rel = [int(x) for x in text.split(".")]
    while rel and rel[-1] == 0:
        rel.pop()
    return (tuple(rel), rank, n)


def inside(eco, ver, rng):
    lo, hi = rng.get("introduced"), rng.get("fixed")
    k = vkey(eco, ver)
    return (lo is None or k >= vkey(eco, lo)) and (hi is None or k < vkey(eco, hi))


# ---------------------------------------------------------------- the model
class Model:
    def __init__(self, deps):
        self.deps = {d["deployment_id"]: d for d in deps}
        self.log = []          # accepted requests in acceptance order
        self.H = 0             # highest accepted day

    # ----- expected status of a request (state errors only; the generator sends well-formed bodies)
    def expect(self, r):
        """Return (status, code) the service must answer; (200/201, None) when accepted."""
        k, day = r["kind"], r["day"]
        adv = self.adv_now(r.get("advisory_id")) if k in ("amend", "withdraw", "exploit") else None
        if k in ("amend", "withdraw", "exploit") and adv is None:
            return 404, "not_found"
        floor = self.H - 14 if k == "scan" else self.H
        if day < floor:
            return 409, "stale_time"
        if k == "release":
            if any(e["kind"] == "release" and (e["eco"], e["pkg"]) == (r["eco"], r["pkg"])
                   and vkey(r["eco"], e["ver"]) == vkey(r["eco"], r["ver"]) for e in self.log):
                return 409, "already_released"
            return 201, None
        if k == "advisory":
            if self.adv_now(r["advisory_id"]) is not None:
                return 409, "already_exists"
            return 201, None
        if k in ("amend", "withdraw", "exploit"):
            if adv["withdrawn_day"] is not None:
                return 409, "withdrawn"
            if k == "exploit":
                if adv["exploited_day"] is not None:
                    return 409, "already_exploited"
                if r.get("since") is not None and r["since"] < adv["published_day"]:
                    return 409, "before_publication"
            return 200, None
        if k == "scan":
            for p in r["packages"]:
                if not any(e["kind"] == "release" and (e["eco"], e["pkg"]) == (p["ecosystem"], p["package"])
                           and vkey(p["ecosystem"], e["ver"]) == vkey(p["ecosystem"], p["version"])
                           for e in self.log):
                    return 409, "unknown_release"
            return 200, None
        if k == "change":
            return 200, None
        if k == "accept":
            if (r["deployment_id"], r["advisory_id"]) not in self.read(self.log, self.H)["opened"]:
                return 409, "not_exposed"
            return 201, None
        if k == "plan":
            if any(e["kind"] == "plan" and e["day"] == day for e in self.log):
                return 409, "already_planned"
            return 201, None
        raise AssertionError(k)

    def commit(self, r):
        self.log.append(r)
        self.H = max(self.H, r["day"])

    def adv_now(self, aid):
        if aid is None:
            return None
        pub = next((e for e in self.log if e["kind"] == "advisory" and e["advisory_id"] == aid), None)
        if pub is None:
            return None
        out = {"published_day": pub["day"], "withdrawn_day": None, "exploited_day": None, "amended_day": None}
        for e in self.log:
            if e.get("advisory_id") != aid:
                continue
            if e["kind"] == "withdraw":
                out["withdrawn_day"] = e["day"]
            elif e["kind"] == "exploit":
                out["exploited_day"] = e["since"] if e.get("since") is not None else e["day"]
            elif e["kind"] == "amend":
                out["amended_day"] = e["day"]
        return out

    # ----- reads
    @staticmethod
    def prefix(log, known):
        for i, e in enumerate(log):
            if e["day"] > known:
                return log[:i]
        return log

    def read(self, log, d):
        """Replay `log` (already cut by known); state at the end of day d. Brute force."""
        evs = sorted(((e["day"], i, e) for i, e in enumerate(log)
                      if e["day"] <= d and e["kind"] in ("advisory", "amend", "withdraw", "scan", "change")),
                     key=lambda t: (t[0], t[1]))
        advs, runs, crit, win = {}, {}, {}, {}
        last_scan = {}
        for did, dep in self.deps.items():
            runs[did] = {}
            crit[did], win[did] = dep["criticality"], dep["windows"]
            last_scan[did] = None
        opened = {}

        def holds(did, aid):
            a = advs.get(aid)
            if a is None or a["withdrawn"]:
                return False
            ver = runs[did].get((a["eco"], a["pkg"]))
            return ver is not None and any(inside(a["eco"], ver[0], g) for g in a["ranges"])

        for day, _, e in evs:
            k = e["kind"]
            if k == "advisory":
                advs[e["advisory_id"]] = {"eco": e["eco"], "pkg": e["pkg"], "ranges": e["ranges"],
                                          "sev": e["severity"], "withdrawn": False}
            elif k == "amend":
                a = advs[e["advisory_id"]]
                a["ranges"] = e.get("ranges") or a["ranges"]
                a["sev"] = a["sev"] if e.get("severity") is None else e["severity"]
            elif k == "withdraw":
                advs[e["advisory_id"]]["withdrawn"] = True
            elif k == "scan":
                runs[e["deployment_id"]] = {(p["ecosystem"], p["package"]): (p["version"],)
                                            for p in e["packages"]}
                last_scan[e["deployment_id"]] = (e["day"], e["packages"])
            elif k == "change":
                if e.get("criticality") is not None:
                    crit[e["deployment_id"]] = e["criticality"]
                if e.get("windows") is not None:
                    win[e["deployment_id"]] = e["windows"]
            for did in self.deps:
                for aid in advs:
                    if holds(did, aid):
                        opened.setdefault((did, aid), day)
                    else:
                        opened.pop((did, aid), None)
        exploited_day = {}
        for e in log:
            if e["kind"] == "exploit":
                exploited_day[e["advisory_id"]] = e["since"] if e.get("since") is not None else e["day"]
        accepts = [e for e in log if e["kind"] == "accept"]
        out, summary = [], {"day": d, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
        for (did, aid) in sorted(opened):
            a = advs[aid]
            fix_by = opened[(did, aid)] + fix_days(a["sev"])
            exp = exploited_day.get(aid) is not None and exploited_day[aid] <= d
            cover = [x["until"] for x in accepts if (x["deployment_id"], x["advisory_id"]) == (did, aid)
                     and x["day"] <= d <= x["until"]]
            acc = max(cover) if cover else None
            overdue = d > fix_by and acc is None
            ver = runs[did][(a["eco"], a["pkg"])][0]
            out.append({"deployment_id": did, "advisory_id": aid, "ecosystem": a["eco"], "package": a["pkg"],
                        "version": ver, "via": [a["pkg"]], "opened_day": opened[(did, aid)],
                        "fix_by": fix_by, "exploited": exp, "overdue": overdue, "accepted_until": acc})
            summary["open_exposures"] += 1
            summary["overdue"] += overdue
            summary["exploited_open"] += exp
            if acc is None:
                summary["risk"] += (crit[did] * a["sev"] * (10 if exp else 1) * (5 if d > fix_by else 1))
        deployments = {}
        for did, dep in self.deps.items():
            ls = last_scan[did]
            pk = sorted(ls[1], key=lambda p: (p["ecosystem"], p["package"])) if ls else []
            deployments[did] = {"deployment_id": did, "team_id": dep["team_id"], "criticality": crit[did],
                                "windows": sorted(win[did]),
                                "packages": [{"ecosystem": p["ecosystem"], "package": p["package"],
                                              "version": p["version"]} for p in pk],
                                "last_scan_day": ls[0] if ls else None}
        return {"exposures": out, "summary": summary, "deployments": deployments,
                "opened": opened}

    def current_day(self, log):
        return max([e["day"] for e in log], default=0)


# ---------------------------------------------------------------- hand cases for the model itself
def _deps():
    return [dict(d) for d in DEFAULT_DEPS]


def _rel(day, eco, pkg, ver):
    return {"kind": "release", "day": day, "eco": eco, "pkg": pkg, "ver": ver}


def _adv(day, aid, eco, pkg, ranges, sev):
    return {"kind": "advisory", "day": day, "advisory_id": aid, "eco": eco, "pkg": pkg, "ranges": ranges,
            "severity": sev}


def _scan(day, dep, pkgs):
    return {"kind": "scan", "day": day, "deployment_id": dep,
            "packages": [{"ecosystem": e, "package": p, "version": v} for e, p, v in pkgs]}


def _play(reqs):
    m = Model(_deps())
    for r in reqs:
        st, code = m.expect(r)
        assert st < 300, (r, st, code)
        m.commit(r)
    return m


R = {"introduced": "1.0.0", "fixed": "2.0.0"}


def test_model_amendment_widens_from_its_day_and_past_reads_keep_old_coverage():
    m = _play([_rel(0, "plain", "p", "1.5.0"), _rel(0, "plain", "p", "2.5.0"),
               _adv(1, "A", "plain", "p", [R], 95), _scan(2, "d1", [("plain", "p", "2.5.0")]),
               {"kind": "amend", "day": 10, "advisory_id": "A", "ranges": [{"introduced": "2.0.0", "fixed": None}]}])
    assert m.read(m.log, 9)["exposures"] == []
    e = m.read(m.log, 10)["exposures"]
    assert [(x["opened_day"], x["fix_by"]) for x in e] == [(10, 17)]


def test_model_late_scan_reaches_back_and_never_lowers_day():
    m = _play([_rel(0, "plain", "p", "1.5.0"), _adv(1, "A", "plain", "p", [R], 95),
               _scan(20, "d1", []), _scan(8, "d1", [("plain", "p", "1.5.0")])])
    assert m.H == 20
    # the scan of day 20 reported nothing: the exposure opened on day 8 and closed on day 20
    assert m.read(m.log, 15)["exposures"][0]["opened_day"] == 8
    assert m.read(m.log, 20)["exposures"] == []
    assert m.read(m.log, 20)["deployments"]["d1"]["last_scan_day"] == 20
    assert m.expect(_scan(5, "d1", []))[1] == "stale_time"


def test_model_known_cuts_at_first_accepted_request_with_greater_day():
    m = _play([_rel(0, "plain", "p", "1.5.0"), _adv(1, "A", "plain", "p", [R], 95),
               _scan(10, "d1", [("plain", "p", "1.5.0")]), _scan(12, "d1", []),
               _scan(9, "d2", [("plain", "p", "1.5.0")])])
    full = {x["deployment_id"] for x in m.read(m.log, 10)["exposures"]}
    assert full == {"d1", "d2"}
    cut = m.prefix(m.log, 10)           # the day-12 scan cuts; the late scan after it is excluded too
    assert len(cut) == 3
    assert {x["deployment_id"] for x in m.read(cut, 10)["exposures"]} == {"d1"}


def test_model_since_acceptance_and_same_day_flicker():
    m = _play([_rel(0, "plain", "p", "1.5.0"), _adv(1, "A", "plain", "p", [R], 95),
               _scan(3, "d1", [("plain", "p", "1.5.0")]),
               {"kind": "exploit", "day": 6, "advisory_id": "A", "since": 2},
               {"kind": "accept", "day": 6, "deployment_id": "d1", "advisory_id": "A", "until": 9},
               _scan(7, "d1", []), _scan(7, "d1", [("plain", "p", "1.5.0")])])
    e = m.read(m.log, 8)["exposures"][0]
    assert e["opened_day"] == 7 and e["exploited"] and e["accepted_until"] == 9   # per pair (U23): covers the new exposure
    e = m.read(m.log, 6)["exposures"][0]
    assert e["opened_day"] == 3 and e["exploited"] and e["accepted_until"] == 9 and not e["overdue"]
    assert m.read(m.log, 6)["summary"]["risk"] == 0
    assert m.read(m.log, 4)["exposures"][0]["exploited"] is True          # since=2 reaches back (U7)


# ---------------------------------------------------------------- request generator
POOLS = {
    "plain": {"p1": [["1.0.0"], ["1.1.0"], ["1.2.0"], ["2.0.0"], ["2.1.0"]],
              "p2": [["0.9.0"], ["1.0.0"], ["1.5.0"], ["3.0.0"]]},
    "heron": {"h1": [["1.0", "1", "1.0.0"], ["1.1"], ["1.2rc1"], ["1.2"], ["2.0"], ["2.1.post1"]],
              "h2": [["0.5"], ["1.0"], ["1.0.1"], ["2"], ["2.0.1"]]},
}


class Gen:
    def __init__(self, seed, model):
        self.r = random.Random(seed)
        self.m = model
        self.n_adv = 0

    def day(self, late_ok=False):
        r, H = self.r, self.m.H
        if late_ok and r.random() < 0.35:
            return max(0, H - r.randint(0, 16))
        x = r.random()
        if x < 0.04 and H > 0:
            return H - 1
        return H + r.choice([0, 0, 0, 1, 2, 5, 9])

    def pkg(self):
        eco = self.r.choice(["plain", "heron"])
        return eco, self.r.choice(sorted(POOLS[eco]))

    def spelled(self, eco, pkg, i=None):
        pool = POOLS[eco][pkg]
        i = self.r.randrange(len(pool)) if i is None else i
        return self.r.choice(pool[i])

    def ranges(self, eco, pkg):
        n = len(POOLS[eco][pkg])
        out = []
        for _ in range(self.r.randint(1, 3)):
            i = self.r.randrange(-1, n)
            j = self.r.randrange(i + 1, n + 1) if i + 1 <= n else n
            if i == j:
                j = n
            lo = None if i < 0 else self.spelled(eco, pkg, i)
            hi = None if j >= n else self.spelled(eco, pkg, j)
            if lo is None and hi is None and self.r.random() < 0.7:
                hi = self.spelled(eco, pkg, n - 1)
                if n - 1 == 0:
                    lo = None
            out.append({"introduced": lo, "fixed": hi})
        return out

    def released(self):
        return [(e["eco"], e["pkg"], e["ver"]) for e in self.m.log if e["kind"] == "release"]

    def advisories(self):
        return [e["advisory_id"] for e in self.m.log if e["kind"] == "advisory"]

    def next(self):
        r, m = self.r, self.m
        advs, rels = self.advisories(), self.released()
        kinds = ["release"] * 10 + ["advisory"] * 8 + ["scan"] * 26 + ["amend"] * 9 + ["withdraw"] * 2 \
            + ["exploit"] * 5 + ["accept"] * 8 + ["change"] * 4 + ["plan"] * 2
        if len(rels) < 4:
            kinds = ["release"] * 4 + ["advisory"] * 3 + ["scan"]
        k = r.choice(kinds)
        if k in ("amend", "withdraw", "exploit") and not advs:
            k = "advisory"
        if k == "release":
            eco, pkg = self.pkg()
            return {"kind": "release", "day": self.day(), "eco": eco, "pkg": pkg, "ver": self.spelled(eco, pkg)}
        if k == "advisory":
            eco, pkg = self.pkg()
            self.n_adv += 1
            aid = "A%d" % self.n_adv if r.random() > 0.03 or not advs else r.choice(advs)
            return {"kind": "advisory", "day": self.day(), "advisory_id": aid, "eco": eco, "pkg": pkg,
                    "ranges": self.ranges(eco, pkg), "severity": r.choice([5, 39, 40, 69, 70, 89, 90, 100, 55]),
                    "likelihood": r.randint(0, 1000)}
        if k == "amend":
            aid = r.choice(advs) if r.random() > 0.02 else "NOPE"
            a = next((e for e in m.log if e["kind"] == "advisory" and e["advisory_id"] == aid), None)
            q = {"kind": "amend", "day": self.day(), "advisory_id": aid}
            if a is None or r.random() < 0.5:
                eco, pkg = (a["eco"], a["pkg"]) if a else self.pkg()
                q["ranges"] = self.ranges(eco, pkg)
            if "ranges" not in q or r.random() < 0.5:
                q["severity"] = r.choice([5, 39, 40, 69, 70, 89, 90, 100, 55])
            return q
        if k == "withdraw":
            return {"kind": "withdraw", "day": self.day(), "advisory_id": r.choice(advs)}
        if k == "exploit":
            aid = r.choice(advs)
            day = self.day()
            q = {"kind": "exploit", "day": day, "advisory_id": aid}
            if r.random() < 0.6:
                q["since"] = r.randint(0, day)
            return q
        if k == "scan":
            did = r.choice(sorted(m.deps))
            pk, seen = [], set()
            for _ in range(r.randint(0, 4)):
                if rels and r.random() < 0.95:
                    eco, pkg, ver = r.choice(rels)
                else:
                    eco, pkg = self.pkg()
                    ver = self.spelled(eco, pkg)
                if (eco, pkg) in seen:
                    continue
                seen.add((eco, pkg))
                pk.append({"ecosystem": eco, "package": pkg, "version": ver})
            return {"kind": "scan", "day": self.day(late_ok=True), "deployment_id": did, "packages": pk}
        if k == "accept":
            opened = sorted(m.read(m.log, m.H)["opened"])
            if opened and r.random() < 0.85:
                did, aid = r.choice(opened)
            else:
                did, aid = r.choice(sorted(m.deps)), r.choice(advs) if advs else "NOPE"
            day = self.day()
            return {"kind": "accept", "day": day, "deployment_id": did, "advisory_id": aid,
                    "until": day + r.choice([0, 1, 3, 10, 40])}
        if k == "change":
            q = {"kind": "change", "day": self.day(), "deployment_id": r.choice(sorted(m.deps))}
            if r.random() < 0.6:
                q["criticality"] = r.randint(1, 5)
            if r.random() < 0.5 or "criticality" not in q:
                q["windows"] = sorted(r.sample(range(7), r.randint(1, 3)))
            return q
        return {"kind": "plan", "day": self.day(), "slots": 0}


def to_http(q):
    k = q["kind"]
    if k == "release":
        b = {"package": q["pkg"], "version": q["ver"], "day": q["day"]}
        if q["eco"] != "plain" or q["day"] % 2:
            b["ecosystem"] = q["eco"]
        return "/releases", FEED, b
    if k == "advisory":
        b = {"advisory_id": q["advisory_id"], "package": q["pkg"], "ranges": q["ranges"],
             "severity": q["severity"], "likelihood": q["likelihood"], "day": q["day"]}
        if q["eco"] != "plain":
            b["ecosystem"] = q["eco"]
        return "/advisories", FEED, b
    if k == "amend":
        b = {"day": q["day"]}
        for f in ("ranges", "severity"):
            if f in q:
                b[f] = q[f]
        return "/advisories/%s/amendments" % q["advisory_id"], FEED, b
    if k == "withdraw":
        return "/advisories/%s/withdrawal" % q["advisory_id"], FEED, {"day": q["day"]}
    if k == "exploit":
        b = {"day": q["day"]}
        if "since" in q:
            b["since"] = q["since"]
        return "/advisories/%s/exploited" % q["advisory_id"], FEED, b
    if k == "scan":
        return "/deployments/%s/scans" % q["deployment_id"], SCAN, {
            "day": q["day"], "packages": [dict(p) if p["ecosystem"] != "plain" else
                                          {"package": p["package"], "version": p["version"]}
                                          for p in q["packages"]]}
    if k == "change":
        b = {"day": q["day"]}
        for f in ("criticality", "windows"):
            if f in q:
                b[f] = q[f]
        return "/deployments/%s/changes" % q["deployment_id"], OPS, b
    if k == "accept":
        return "/acceptances", OPS, {"deployment_id": q["deployment_id"], "advisory_id": q["advisory_id"],
                                     "until": q["until"], "day": q["day"]}
    return "/plans", OPS, {"day": q["day"], "slots": q["slots"]}


# ---------------------------------------------------------------- comparing reads
EXP_FIELDS = ["deployment_id", "advisory_id", "ecosystem", "package", "version", "via", "opened_day",
              "fix_by", "exploited", "overdue", "accepted_until"]


def check_reads(m, rnd, ctx, log):
    H = m.H
    cases = [("", m.log, H)]
    for _ in range(3):
        a = rnd.randint(0, H)
        cases.append(("?as_of=%d" % a, m.log, a))
    for _ in range(4):
        a = rnd.randint(0, H)
        kn = rnd.randint(a, H)
        cases.append(("?as_of=%d&known=%d" % (a, kn), m.prefix(m.log, kn), a))
    for q, lg, d in cases:
        exp = m.read(lg, d)
        s, body = call("GET", "/exposures" + q, OPS)
        assert s == 200, (ctx, q, s, body)
        got = [{f: x.get(f, "<missing>") for f in EXP_FIELDS} for x in body["exposures"]]
        want = [{f: x[f] for f in EXP_FIELDS} for x in exp["exposures"]]
        assert got == want, "%s GET /exposures%s\nlog tail: %s\n got: %s\nwant: %s" % (
            ctx, q, log[-6:], got, want)
        assert body.get("has_more") is False
        s, body = call("GET", "/summary" + q, OPS)
        assert s == 200 and body == exp["summary"], "%s GET /summary%s got %s want %s\nlog tail: %s" % (
            ctx, q, body, exp["summary"], log[-6:])
    if H >= 2:
        a = rnd.randint(0, H)
        for did in sorted(m.deps):
            s, body = call("GET", "/deployments/%s?as_of=%d" % (did, a), OPS)
            want = m.read(m.log, a)["deployments"][did]
            assert s == 200, (ctx, did, a, s, body)
            got = body["deployment"]
            got = dict(got, windows=sorted(got["windows"]))
            assert got == want, "%s GET /deployments/%s?as_of=%d got %s want %s" % (ctx, did, a, got, want)
    # eco filter, plain run once per check
    eco = rnd.choice(["plain", "heron"])
    s, body = call("GET", "/exposures?ecosystem=" + eco, OPS)
    want = [x for x in m.read(m.log, H)["exposures"] if x["ecosystem"] == eco]
    assert s == 200 and [(x["deployment_id"], x["advisory_id"]) for x in body["exposures"]] == \
        [(x["deployment_id"], x["advisory_id"]) for x in want], (ctx, eco, body)
    # bad known
    for q in ("?known=%d" % H, "?as_of=%d&known=%d" % (H, H + 1),
              "?as_of=%d&known=-1" % H, "?as_of=%d&known=01" % H, "?as_of=%d&known=%d&known=%d" % (H, H, H)):
        s, body = call("GET", "/exposures" + q, OPS)
        assert s == 422 and body["error"]["code"] == "validation_failed", (ctx, q, s, body)
    if H >= 1:
        s, body = call("GET", "/summary?as_of=%d&known=%d" % (H, H - 1), OPS)
        assert s == 422, (ctx, s, body)


def check_advisories(m, ctx):
    for aid in sorted(e["advisory_id"] for e in m.log if e["kind"] == "advisory"):
        want = m.adv_now(aid)
        s, body = call("GET", "/advisories/" + aid, OPS)
        assert s == 200, (ctx, aid, s, body)
        a = body["advisory"]
        assert (a["published_day"], a["exploited_day"], a["amended_day"], a["withdrawn_day"]) == (
            want["published_day"], want["exploited_day"], want["amended_day"], want["withdrawn_day"]), (
            ctx, aid, a, want)


# ---------------------------------------------------------------- the differential test
def _server_or_skip():
    try:
        s, _ = call("GET", "/health")
    except Exception:
        s = None
    if s != 200:
        pytest.skip("no service at BASE_URL")
    reset()


@pytest.mark.parametrize("seed", range(SEEDS), ids=lambda s: "seed%d" % s)
def test_differential_random_sequence(seed):
    _server_or_skip()
    m = Model(_deps())
    g = Gen(seed, m)
    rnd = random.Random(seed * 7919 + 1)
    sent = []
    key = itertools.count()
    for step in range(STEPS):
        q = g.next()
        want_status, want_code = m.expect(q)
        path, tok, body = to_http(q)
        s, resp = call("POST", path, tok, body, key="o%d-%d-%d" % (seed, step, next(key)))
        sent.append((path, body, s))
        ctx = "seed=%d step=%d %s %s" % (seed, step, path, body)
        assert s == want_status, "%s -> got %s %s, model says %s %s" % (ctx, s, resp, want_status, want_code)
        if want_code:
            assert resp["error"]["code"] == want_code, "%s -> %s, model says %s" % (ctx, resp, want_code)
        else:
            m.commit(q)
            if q["kind"] == "accept":
                a = resp["acceptance"]
                assert (a["deployment_id"], a["advisory_id"], a["from"], a["until"]) == (
                    q["deployment_id"], q["advisory_id"], q["day"], q["until"]), (ctx, resp)
        if step % 5 == 4 or step == STEPS - 1:
            check_reads(m, rnd, "seed=%d step=%d" % (seed, step), sent)
            check_advisories(m, "seed=%d step=%d" % (seed, step))
