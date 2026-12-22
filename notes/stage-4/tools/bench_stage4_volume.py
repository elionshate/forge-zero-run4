"""Inspector: stage-4 max-volume timing. Plays a largest-size world_4 quarter over HTTP, then times the costly
stage-4 requests one by one. Usage: python bench4.py <stage dir> <seed> [profile]"""
import sys, os, time, subprocess, pathlib, shutil, json, uuid, statistics
K = pathlib.Path("C:/dev/band-work/kickoff")
sys.path.insert(0, str(K)); sys.path.insert(0, str(K/"challenges/exposure/test"))
import world_1, world_4, httpx
SVC = pathlib.Path(sys.argv[1]); seed = int(sys.argv[2]); profile = sys.argv[3] if len(sys.argv) > 3 else "standard"
port = 18450; data = pathlib.Path(os.environ["TEMP"])/"insp_bench4"; shutil.rmtree(data, ignore_errors=True)
p = subprocess.Popen([sys.executable, "app/main.py"], cwd=SVC, env=dict(os.environ, PORT=str(port), DATA_DIR=str(data)), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
for _ in range(60):
    try:
        if httpx.get(f"http://127.0.0.1:{port}/health", timeout=1).status_code == 200: break
    except Exception: time.sleep(0.2)
res = {}
def rec(name, dt): res.setdefault(name, []).append(dt)
try:
    L = world_4.largest(); sizes = {k: L[k] for k in ("deployments", "teams", "packages", "advisories", "days")}
    q = world_4.make_quarter(seed, profile=profile, **sizes)
    svc = world_4.Http(f"http://127.0.0.1:{port}", limit=30)
    w = world_4.World(q, svc, 4); t = time.time(); w.play(); print("played", f"{time.time()-t:.0f}s calls", svc.calls, "slowest during play", f"{svc.slowest:.3f}s", flush=True)
    c = httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=30)
    H = lambda tok: {"Authorization": "Bearer " + tok}
    hi = w.day if hasattr(w, "day") else 0
    summ = c.get("/summary", headers=H(w.ops)).json(); hi = summ["day"]; print("highest day", hi, "open", summ["open_exposures"])
    def timed(name, method, path, tok, body=None, params=None):
        h = H(tok)
        if method == "POST": h["Idempotency-Key"] = uuid.uuid4().hex
        t = time.monotonic(); r = c.request(method, path, params=params, json=body, headers=h); dt = time.monotonic()-t
        rec(name, dt); return r
    # reads: plain, as_of, known
    for _ in range(3):
        timed("GET /summary", "GET", "/summary", w.ops)
        timed("GET /exposures?limit=200", "GET", "/exposures", w.ops, params={"limit": 200})
    for as_of in (0, hi // 3, hi - 1):
        timed("GET /summary?as_of", "GET", "/summary", w.ops, params={"as_of": as_of})
        timed("GET /exposures?as_of", "GET", "/exposures", w.ops, params={"as_of": as_of, "limit": 200})
        for known in (as_of, (as_of + hi) // 2, hi):
            timed("GET /summary?as_of&known", "GET", "/summary", w.ops, params={"as_of": as_of, "known": known})
            r = timed("GET /exposures?as_of&known", "GET", "/exposures", w.ops, params={"as_of": as_of, "known": known, "limit": 200})
            if r.status_code != 200: print("known read", r.status_code, r.text[:100])
    # all pages of exposures at current day
    after = None; n = 0
    while True:
        r = timed("GET /exposures page", "GET", "/exposures", w.ops, params={"limit": 200, **({"after": after} if after else {})}).json()
        n += 1
        if not r.get("has_more") or n > 60: break
        after = r["exposures"][-1]["deployment_id"] + "/" + r["exposures"][-1]["advisory_id"]
    # late scans: take the first 25 deployments, rescan at day hi-14 with their current packages
    deps = c.get("/exposures", headers=H(w.ops), params={"limit": 200}).json()["exposures"]
    seen = []
    for e in deps:
        if e["deployment_id"] not in seen: seen.append(e["deployment_id"])
    for d in seen[:25]:
        dep = c.get(f"/deployments/{d}", headers=H(w.ops)).json()["deployment"]
        pk = [{k: v for k, v in x.items() if k in ("ecosystem", "package", "version")} for x in dep["packages"]]
        r = timed("POST late scan (-14)", "POST", f"/deployments/{d}/scans", w.scanner, {"day": hi - 14, "packages": pk})
        if r.status_code != 200: print("late scan", r.status_code, r.text[:120]); break
    # amendments / since / acceptance / withdrawal (only once the endpoints exist)
    advs = list({e["advisory_id"] for e in deps})[:10]
    for a in advs[:5]:
        r = timed("POST amendment severity", "POST", f"/advisories/{a}/amendments", w.feed, {"day": hi, "severity": 90})
        if r.status_code not in (200, 409): print("amendment", r.status_code, r.text[:100])
    for e in deps[:20]:
        r = timed("POST acceptance", "POST", "/acceptances", w.ops, {"deployment_id": e["deployment_id"], "advisory_id": e["advisory_id"], "until": hi + 20, "day": hi})
        if r.status_code not in (201, 409): print("acceptance", r.status_code, r.text[:100])
    for a in advs[5:8]:
        r = timed("POST withdrawal", "POST", f"/advisories/{a}/withdrawal", w.feed, {"day": hi})
    for a in advs[8:10]:
        r = timed("POST exploited since", "POST", f"/advisories/{a}/exploited", w.feed, {"day": hi, "since": max(0, hi - 40)})
    r=timed("POST /plans", "POST", "/plans", w.ops, {"day": hi, "slots": 6}); print("plans", r.status_code, r.text[:150])
    r=timed("POST /plans", "POST", "/plans", w.ops, {"day": hi+1, "slots": 6}); print("plans+1", r.status_code, r.text[:100])
    timed("GET /summary after", "GET", "/summary", w.ops)
    print(f"{'request':34} {'n':>3} {'max s':>8} {'mean s':>8}")
    worst = 0
    for k, v in sorted(res.items(), key=lambda kv: -max(kv[1])):
        print(f"{k:34} {len(v):>3} {max(v):8.3f} {statistics.mean(v):8.3f}"); worst = max(worst, max(v))
    print("WORST", f"{worst:.3f}")
finally:
    p.kill(); p.wait()
