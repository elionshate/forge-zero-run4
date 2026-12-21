import sys, os, time, subprocess, pathlib, shutil, json
K = pathlib.Path("C:/dev/band-work/kickoff")
sys.path.insert(0, str(K)); sys.path.insert(0, str(K/"challenges/exposure/test"))
import world_1, held
SVC = pathlib.Path(sys.argv[1]); seeds=[int(x) for x in sys.argv[2].split(",")]; largest = sys.argv[3]=="large"
port0 = 18200
def start(strategy, port, data):
    shutil.rmtree(data, ignore_errors=True)
    env = dict(os.environ, PORT=str(port), DATA_DIR=str(data), EXPOSURE_PLANNER=strategy)
    p = subprocess.Popen([sys.executable, "app/main.py"], cwd=SVC, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    import httpx
    for _ in range(50):
        try:
            if httpx.get(f"http://127.0.0.1:{port}/health", timeout=1).status_code==200: return p
        except Exception: time.sleep(0.2)
    raise SystemExit("no start")
def play(strategy, quarter, port):
    p = start(strategy, port, pathlib.Path(os.environ["TEMP"])/f"insp_e2e_{port}")
    try:
        svc = world_1.Http(f"http://127.0.0.1:{port}")
        w = world_1.World(quarter, svc, 1); w.play(); world_1.audit(w)
        r = (w.result.loss, svc.slowest, svc.calls); svc.close(); return r
    finally:
        p.kill(); p.wait()
sizes = {}
if largest:
    L = world_1.largest(); sizes = {k: L[k] for k in ("deployments","teams","packages","advisories","days")}
tot=[]
for s in seeds:
    q = world_1.make_quarter(s, **sizes)
    try:
        b = play("baseline", q, port0); l = play("lookahead", q, port0+1)
        sc = held.quarter_score(l[0], b[0]); tot.append(sc)
        print(f"seed {s} {'large' if largest else 'default'}: baseline loss {b[0]} (slowest {b[1]:.3f}s) lookahead loss {l[0]} (slowest {l[1]:.3f}s, calls {l[2]}) score {sc}", flush=True)
    except Exception as e:
        print(f"seed {s} BROKE: {type(e).__name__}: {str(e)[:300]}", flush=True)
print("mean score", sum(tot)/max(1,len(tot)))
