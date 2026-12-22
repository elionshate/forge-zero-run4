import sys, json, os, subprocess, time, shutil, pathlib
K = pathlib.Path("C:/dev/band-work/kickoff"); sys.path.insert(0,str(K)); sys.path.insert(0,str(K/"challenges/exposure/test"))
import world_2, httpx
S2="C:/dev/band-work/run4/result/stage-2"; S3="C:/dev/band-work/run4/wt/inspector-scratch/stage-3"
def start(cwd, port):
    d=pathlib.Path(os.environ["TEMP"])/f"insp_p3_{port}"; shutil.rmtree(d, ignore_errors=True)
    p=subprocess.Popen([sys.executable,"app/main.py"],cwd=cwd,env=dict(os.environ,PORT=str(port),DATA_DIR=str(d)),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            if httpx.get(f"http://127.0.0.1:{port}/health",timeout=1).status_code==200: return p
        except Exception: time.sleep(0.2)
    raise SystemExit("no start")
p2=start(S2,18310); p3=start(S3,18311)
try:
    q=world_2.make_quarter(9601)
    svc=world_2.Http("http://127.0.0.1:18310"); w=world_2.World(q,svc,2); w.play(); world_2.audit(w)
    ops=w.ops
    exp=httpx.get("http://127.0.0.1:18310/_test/export",timeout=60).json() if False else None
    r=httpx.get("http://127.0.0.1:18310/_test/export",timeout=60); print("export", r.status_code, len(r.content))
    doc=r.json()
    r2=httpx.post("http://127.0.0.1:18311/_test/import",json=doc,timeout=60); print("import", r2.status_code, r2.text[:100])
    H={"Authorization":"Bearer "+ops}
    def get(port,path): 
        r=httpx.get(f"http://127.0.0.1:{port}{path}",headers=H,timeout=30); return r.status_code,r.json()
    for path in ["/summary","/exposures?limit=200","/exposures?limit=50&ecosystem=wren"]:
        a=get(18310,path); b=get(18311,path)
        strip=lambda x: json.loads(json.dumps(x)) 
        if path.startswith("/exposures"):
            for e in b[1]["exposures"]: assert e["via"]==[] or isinstance(e["via"],list); e.pop("via")
        print(path, "same" if a==b else "DIFF")
    hd=max(d.get("day",0) for d in [get(18311,"/summary")[1]])
    print("summary day", hd)
    for v in [hd-1 if hd>0 else 0, hd, hd+1, "x", "", "01", "-1", "+1", "1.0"]:
        s=get(18311,f"/summary?as_of={v}")[0]; print("as_of",repr(v),s)
    print("as_of limit order", get(18311,"/exposures?limit=0&as_of=zz")[0], get(18311,"/exposures?limit=5&as_of=zz")[0], get(18311,f"/exposures?limit=5&after=%2F&as_of={hd}")[0])
    # plan on imported state still works
    r=httpx.post("http://127.0.0.1:18311/plans",headers={**H,"Idempotency-Key":"k1"},json={"day":hd+1,"slots":3},timeout=30); print("plan", r.status_code, str(r.json())[:120])
finally:
    p2.kill(); p3.kill()
