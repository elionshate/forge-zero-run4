import sys, os, time, subprocess, pathlib, shutil, json
K = pathlib.Path("C:/dev/band-work/kickoff"); sys.path.insert(0,str(K)); sys.path.insert(0,str(K/"challenges/exposure/test"))
import world_4, httpx
SVC=sys.argv[1]; port=18440; data=pathlib.Path(os.environ["TEMP"])/"insp_rs4"; shutil.rmtree(data, ignore_errors=True)
def start():
    p=subprocess.Popen([sys.executable,"app/main.py"],cwd=SVC,env=dict(os.environ,PORT=str(port),DATA_DIR=str(data)),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    for _ in range(80):
        try:
            if httpx.get(f"http://127.0.0.1:{port}/health",timeout=1).status_code==200: return p
        except Exception: time.sleep(0.2)
    raise SystemExit("no start")
p=start()
try:
    q=world_4.make_quarter(9901, profile="interrupted"); svc=world_4.Http(f"http://127.0.0.1:{port}"); w=world_4.World(q,svc,4); w.play()
    H={"Authorization":"Bearer "+w.ops}
    def snap():
        out={}
        c=httpx.Client(base_url=f"http://127.0.0.1:{port}",timeout=60,headers=H)
        hi=c.get("/summary").json()["day"]; out["sum"]=c.get("/summary").json()
        for a in (0,30,60,hi-1):
            for k in (None,a,(a+hi)//2,hi):
                pr={"as_of":a}; 
                if k is not None: pr["known"]=k
                out[f"s{a}_{k}"]=c.get("/summary",params=pr).json()
                r=c.get("/exposures",params={**pr,"limit":200}).json(); out[f"e{a}_{k}"]=r
        for d in ("d001","d010","d100"):
            out[d]=c.get(f"/deployments/{d}").json(); out[d+"as"]=c.get(f"/deployments/{d}",params={"as_of":30}).json()
        return out
    before=snap()
    subprocess.run(["taskkill","/F","/PID",str(p.pid)],capture_output=True); p.wait(); time.sleep(0.5)
    p=start(); after=snap()
    diffs=[k for k in before if before[k]!=after[k]]
    print("keys", len(before), "diffs after kill -9 restart:", diffs[:5], len(diffs))
finally:
    p.kill()
