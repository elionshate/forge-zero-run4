"""Black-box load / durability tests (spec section 2 limits). BASE_URL env, default http://127.0.0.1:8000.

Max-volume dataset: 300 deployments x 30 packages, 100 packages x 30 releases (3000), 600 advisories.
Limits checked: every request < 1 s (incl. under 50 concurrent requests and POST /plans),
/_test/reset, /_test/export and /_test/import < 10 s.
The durability test needs RESTART_CMD (a shell command that kills -9 and restarts the service and returns
once started; the test then waits up to 60 s for /health) and is skipped otherwise.
"""
import json
import os
import random
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from api_helpers import TOK, call, server_up

pytestmark = pytest.mark.skipif(
    not server_up() and not os.environ.get("REQUIRE_SERVER"), reason="service not reachable at BASE_URL")

N_DEP, N_PKG, N_VER, N_ADV, PER_DEP = 300, 100, 30, 600, 30
LIMIT = 1.0
BIG = 10.0

LAT = []  # (label, seconds) of every setup request


def timed(method, path, body=None, token=None, **kw):
    t = time.time()
    r = call(method, path, body, token, timeout=15, **kw)
    return r, time.time() - t


def pkg(i):
    return "pkg-%03d" % i


def ver(k):
    return "1.%d.0" % k


def deployments_body():
    return [{"deployment_id": "dep-%03d" % i, "team_id": "t%d" % (i % 20), "criticality": 1 + i % 5,
             "windows": sorted({i % 7, (i * 3 + 1) % 7})} for i in range(N_DEP)]


def reset_body():
    return {"teams": [{"team_id": "t%d" % i, "token": "team-tok-%d" % i} for i in range(20)],
            "deployments": deployments_body(), "feed_token": TOK["feed"], "scanner_token": TOK["scanner"],
            "ops_token": TOK["ops"]}


def post(path, body, token):
    r, dt = timed("POST", path, body, token)
    LAT.append((path, dt))
    assert r[0] in (200, 201), (path, r)
    return r


@pytest.fixture(scope="module")
def loaded():
    rnd = random.Random(7)
    (s, _), dt = timed("POST", "/_test/reset", reset_body())
    assert s == 204 and dt < BIG
    with ThreadPoolExecutor(8) as ex:
        list(ex.map(lambda a: post("/releases", {"package": pkg(a[0]), "version": ver(a[1]), "day": 0}, TOK["feed"]),
                    [(p, v) for p in range(N_PKG) for v in range(N_VER)]))
        advs = []
        for a in range(N_ADV):
            fixed = rnd.randint(5, 25)
            advs.append({"advisory_id": "adv-%03d" % a, "package": pkg(rnd.randrange(N_PKG)),
                         "ranges": [{"introduced": None, "fixed": ver(fixed)}], "severity": rnd.randint(0, 100),
                         "likelihood": rnd.randint(0, 1000), "day": 0})
        list(ex.map(lambda b: post("/advisories", b, TOK["feed"]), advs))

        def do_scan(i):
            pk = random.Random(i).sample(range(N_PKG), PER_DEP)
            pkgs = [{"package": pkg(p), "version": ver(random.Random(i * 1000 + p).randrange(N_VER))} for p in pk]
            return post("/deployments/dep-%03d/scans" % i, {"day": 0, "packages": pkgs}, TOK["scanner"])
        list(ex.map(do_scan, range(N_DEP)))
    return True


def test_setup_requests_each_under_1s(loaded):
    worst = max(LAT, key=lambda x: x[1])
    assert worst[1] < LIMIT, worst


def test_read_endpoints_under_1s(loaded):
    for path in ("/summary", "/exposures?limit=500", "/exposures", "/deployments/dep-000", "/advisories/adv-000"):
        (s, b), dt = timed("GET", path, token=TOK["ops"])
        assert s == 200 and dt < LIMIT, (path, s, dt)
    (s, b), _ = timed("GET", "/summary", token=TOK["ops"])
    assert b["open_exposures"] > 0


def test_50_concurrent_requests_each_under_1s(loaded):
    day = call("GET", "/summary", token=TOK["ops"])[1]["day"]

    def work(i):
        k = i % 6
        if k == 0:
            r, dt = timed("GET", "/exposures?limit=500", token=TOK["ops"])
        elif k == 1:
            r, dt = timed("GET", "/summary", token=TOK["ops"])
        elif k == 2:
            r, dt = timed("GET", "/deployments/dep-%03d" % (i % N_DEP), token=TOK["ops"])
        elif k == 3:
            r, dt = timed("GET", "/exposures?deployment_id=dep-%03d" % (i % N_DEP), token=TOK["ops"])
        elif k == 4:
            pk = [{"package": pkg((i + j) % N_PKG), "version": ver((i + j) % N_VER)} for j in range(PER_DEP)]
            r, dt = timed("POST", "/deployments/dep-%03d/scans" % (i % N_DEP), {"day": day, "packages": pk},
                          TOK["scanner"])
        else:
            r, dt = timed("GET", "/advisories/adv-%03d" % (i % N_ADV), token=TOK["ops"])
        return r[0], dt

    barrier_start = time.time()
    with ThreadPoolExecutor(50) as ex:
        res = list(ex.map(work, range(300)))
    assert all(s in (200, 201) for s, _ in res), [s for s, _ in res if s not in (200, 201)][:5]
    assert max(dt for _, dt in res) < LIMIT, max(dt for _, dt in res)
    assert time.time() - barrier_start < 60


def test_plan_under_1s_and_valid(loaded):
    day = call("GET", "/summary", token=TOK["ops"])[1]["day"] + 7
    (s, b), dt = timed("POST", "/plans", {"day": day, "slots": 1000}, TOK["ops"])
    assert s == 201 and dt < LIMIT, (s, dt)
    ups = b["plan"]["upgrades"]
    assert 0 < len(ups) <= 1000
    assert len({(u["deployment_id"], u["package"]) for u in ups}) == len(ups)
    for u in ups:
        i = int(u["deployment_id"].split("-")[1])
        assert day % 7 in deployments_body()[i]["windows"]
    (s2, b2), dt2 = timed("POST", "/plans", {"day": day + 7, "slots": 5}, TOK["ops"])
    assert s2 == 201 and dt2 < LIMIT and len(b2["plan"]["upgrades"]) <= 5


def snapshot():
    return (call("GET", "/summary", token=TOK["ops"])[1],
            call("GET", "/exposures?limit=500", token=TOK["ops"])[1],
            call("GET", "/deployments/dep-001", token=TOK["ops"])[1],
            call("GET", "/advisories/adv-001", token=TOK["ops"])[1])


def test_export_import_roundtrip_under_10s(loaded):
    before = snapshot()
    (s, doc), dt = timed("GET", "/_test/export")
    assert s == 200 and isinstance(doc, dict) and dt < BIG, (s, dt)
    (s, _), dt = timed("POST", "/_test/reset", {"teams": [{"team_id": "z", "token": "zt"}], "deployments": [],
                                                 "feed_token": "f", "scanner_token": "s", "ops_token": "o"})
    assert s == 204 and dt < BIG
    assert call("GET", "/summary", token="o")[1]["open_exposures"] == 0
    (s, _), dt = timed("POST", "/_test/import", doc)
    assert s == 204 and dt < BIG, (s, dt)
    assert snapshot() == before
    # second export equals the first: import restores everything the export held
    (s, doc2), _ = timed("GET", "/_test/export")
    assert json.dumps(doc2, sort_keys=True) == json.dumps(doc, sort_keys=True)


def test_idempotent_repeat_after_import(loaded):
    (s, doc), _ = timed("GET", "/_test/export")
    first = call("POST", "/releases", {"package": "extra-pkg", "version": "1.0.0", "day": 100}, TOK["feed"],
                 key="load-key-1")
    assert first[0] == 201
    (s, doc), _ = timed("GET", "/_test/export")
    assert call("POST", "/_test/import", doc)[0] == 204
    assert call("POST", "/releases", {"package": "extra-pkg", "version": "1.0.0", "day": 100}, TOK["feed"],
                key="load-key-1") == first


@pytest.mark.skipif(not os.environ.get("RESTART_CMD"), reason="RESTART_CMD not set")
def test_state_and_idempotent_responses_survive_kill_restart(loaded):
    day = call("GET", "/summary", token=TOK["ops"])[1]["day"] + 7
    plan_body = {"day": day, "slots": 50}
    first_plan = call("POST", "/plans", plan_body, TOK["ops"], key="dur-plan")
    assert first_plan[0] == 201
    rel = call("POST", "/releases", {"package": "dur-pkg", "version": "3.1.4", "day": day}, TOK["feed"], key="dur-rel")
    assert rel[0] == 201
    before = snapshot()
    subprocess.run(os.environ["RESTART_CMD"], shell=True, check=True, timeout=120)
    deadline = time.time() + 60
    while time.time() < deadline and not server_up():
        time.sleep(0.5)
    assert server_up(), "service not healthy within 60 s after restart"
    assert snapshot() == before
    assert call("POST", "/plans", plan_body, TOK["ops"], key="dur-plan") == first_plan
    assert call("POST", "/releases", {"package": "dur-pkg", "version": "3.1.4", "day": day}, TOK["feed"],
                key="dur-rel") == rel
    assert call("POST", "/releases", {"package": "dur-pkg", "version": "3.1.4", "day": day}, TOK["feed"])[1][
        "error"]["code"] == "already_released"
    assert call("POST", "/plans", {"day": day, "slots": 1}, TOK["ops"])[1]["error"]["code"] == "already_planned"
