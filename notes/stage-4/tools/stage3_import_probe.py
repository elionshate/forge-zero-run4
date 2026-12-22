import sys, json, os, subprocess, time, shutil, pathlib, uuid
import httpx
K = pathlib.Path("C:/dev/band-work/kickoff"); sys.path.insert(0,str(K)); sys.path.insert(0,str(K/"challenges/exposure/test"))
import world_3
S3="C:/dev/band-work/run4/result/stage-3"; S4=sys.argv[1]
def start(cwd, port):
    d=pathlib.Path(os.environ["TEMP"])/f"insp_i4_{port}"; shutil.rmtree(d, ignore_errors=True)
    p=subprocess.Popen([sys.executable,"app/main.py"],cwd=cwd,env=dict(os.environ,PORT=str(port),DATA_DIR=str(d)),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    for _ in range(60):
        try:
            if httpx.get(f"http://127.0.0.1:{port}/health",timeout=1).status_code==200: return p
        except Exception: time.sleep(0.2)
    raise SystemExit("no start")
p3=start(S3,18430); p4=start(S4,18431)
try:
    q=world_3.make_quarter(9801)
    svc=world_3.Http("http://127.0.0.1:18430"); w=world_3.World(q,svc,3); w.play(); world_3.audit(w)
    doc=httpx.get("http://127.0.0.1:18430/_test/export",timeout=120).json()
    r=httpx.post("http://127.0.0.1:18431/_test/import",json=doc,timeout=120); print("import", r.status_code, r.text[:200])
    H={"Authorization":"Bearer "+w.ops}
    g=lambda port,path,**p: httpx.get(f"http://127.0.0.1:{port}{path}",headers=H,params=p,timeout=60)
    hi=g(18430,"/summary").json()["day"]; print("highest", hi)
    a=g(18430,"/summary").json(); b=g(18431,"/summary").json(); print("summary same", a==b, a if a!=b else "")
    ea=g(18430,"/exposures",limit=200).json()["exposures"]; eb=g(18431,"/exposures",limit=200).json()["exposures"]
    for e in eb: e.pop("accepted_until",None)
    print("exposures same (ignoring accepted_until)", ea==eb)
    print("accepted_until present", all("accepted_until" in e for e in g(18431,"/exposures",limit=200).json()["exposures"]))
    for as_of in (0, hi//2, hi):
        for p in ("/summary",):
            x=g(18430,p,as_of=as_of).json(); y=g(18431,p,as_of=as_of).json(); print("as_of",as_of,"same",x==y)
    for known in (hi-1, hi, hi+1):
        print("known",known,"as_of",hi, g(18431,"/summary",as_of=hi,known=known).status_code)
    # scan below highest day
    dep=g(18431,"/deployments/d001").json()["deployment"]
    pk=[{k:v for k,v in x.items() if k in ("ecosystem","package","version")} for x in dep["packages"]]
    sc=lambda day: httpx.post("http://127.0.0.1:18431/deployments/d001/scans",headers={"Authorization":"Bearer "+w.scanner,"Idempotency-Key":uuid.uuid4().hex},json={"day":day,"packages":pk},timeout=30)
    for day in (hi-1, hi):
        r=sc(day); print("scan day",day,"->",r.status_code, r.text[:80])
    # advisories amended/withdrawn null
    adv=httpx.get("http://127.0.0.1:18431/advisories/"+ea[0]["advisory_id"],headers=H).json(); print(adv)
finally:
    p3.kill(); p4.kill()
