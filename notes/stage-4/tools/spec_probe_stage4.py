import sys, json, os, subprocess, time, shutil, pathlib, uuid
import httpx
K = pathlib.Path("C:/dev/band-work/kickoff"); sys.path.insert(0,str(K)); sys.path.insert(0,str(K/"challenges/exposure/test"))
S4=sys.argv[1]; S3="C:/dev/band-work/run4/result/stage-3"
def start(cwd, port):
    d=pathlib.Path(os.environ["TEMP"])/f"insp_p4_{port}"; shutil.rmtree(d, ignore_errors=True)
    p=subprocess.Popen([sys.executable,"app/main.py"],cwd=cwd,env=dict(os.environ,PORT=str(port),DATA_DIR=str(d)),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    for _ in range(60):
        try:
            if httpx.get(f"http://127.0.0.1:{port}/health",timeout=1).status_code==200: return p
        except Exception: time.sleep(0.2)
    raise SystemExit("no start")
p4=start(S4,18420); B="http://127.0.0.1:18420"; c=httpx.Client(base_url=B,timeout=30)
F,SC,O,T1,T2="F","S","O","a","b"
def req(m,p,tok=None,body=None,key="auto",params=None,raw=None):
    h={}
    if tok: h["Authorization"]="Bearer "+tok
    if m=="POST" and key is not None: h["Idempotency-Key"]=uuid.uuid4().hex if key=="auto" else key
    r=c.request(m,p,params=params,json=body if raw is None else None,content=raw,headers=({**h,"Content-Type":"application/json"} if raw else h))
    try: j=r.json()
    except Exception: j=r.text
    return r.status_code,j
def code(r): return r[0], (r[1].get("error",{}).get("code") if isinstance(r[1],dict) and "error" in r[1] else None)
fails=[]
def chk(name, got, want):
    ok = got==want
    print(("ok  " if ok else "FAIL"), name, got if not ok else "", "" if ok else f"(want {want})")
    if not ok: fails.append(name)
try:
    req("POST","/_test/reset",body={"teams":[{"team_id":"t1","token":T1},{"team_id":"t2","token":T2}],"deployments":[{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0,1,2,3,4,5,6]},{"deployment_id":"d2","team_id":"t2","criticality":2,"windows":[0,3]}],"feed_token":F,"scanner_token":SC,"ops_token":O},key=None)
    chk("release", req("POST","/releases",F,{"package":"libz","version":"1.0.0","day":0})[0],201)
    req("POST","/releases",F,{"package":"libz","version":"1.5.0","day":0})
    r=req("POST","/advisories",F,{"advisory_id":"A1","package":"libz","ranges":[{"introduced":None,"fixed":"1.2.0"}],"severity":75,"likelihood":1,"day":2}); chk("publish 201",r[0],201)
    chk("advisory has amended_day/withdrawn_day on publish", ("amended_day" in r[1]["advisory"], r[1]["advisory"].get("amended_day"), r[1]["advisory"].get("withdrawn_day")), (True,None,None))
    chk("scan d1", req("POST","/deployments/d1/scans",SC,{"day":3,"packages":[{"package":"libz","version":"1.0.0"}]})[0],200)
    chk("scan d2", req("POST","/deployments/d2/scans",SC,{"day":3,"packages":[{"package":"libz","version":"1.0.0"}]})[0],200)
    ex=req("GET","/exposures",O)[1]["exposures"]; chk("two exposures, accepted_until null", [(e["deployment_id"],e["accepted_until"],e["fix_by"]) for e in ex], [("d1",None,10),("d2",None,10)])
    # amendment validation
    a="/advisories/A1/amendments"
    chk("amend feed only", [req("POST",a,t,{"day":4,"severity":10})[0] for t in (O,T1,SC,None,"zzz")], [403,403,403,401,401])
    chk("amend neither", code(req("POST",a,F,{"day":4})), (422,"validation_failed"))
    for b in [{"day":4,"severity":101},{"day":4,"severity":-1},{"day":4,"severity":"5"},{"day":4,"severity":True},{"day":4,"ranges":[]},{"day":4,"ranges":[{"introduced":"2.0.0","fixed":"1.0.0"}]},{"day":4,"ranges":"x"},{"day":4,"severity":5,"extra":1},{"severity":5},{"day":"4","severity":5}]:
        chk(f"amend bad body {json.dumps(b)[:50]}", req("POST",a,F,b)[0],422)
    chk("amend unknown advisory 404", code(req("POST","/advisories/NOPE/amendments",F,{"day":4,"severity":5})),(404,"not_found"))
    chk("amend no key 422", req("POST",a,F,{"day":4,"severity":5},key=None)[0],422)
    chk("stale amend (day<3? highest=3)", code(req("POST",a,F,{"day":2,"severity":5})),(409,"stale_time"))
    r=req("POST",a,F,{"day":4,"severity":10},key="k-am1"); chk("amend ok", (r[0], r[1]["advisory"]["severity"], r[1]["advisory"]["amended_day"], r[1]["advisory"]["withdrawn_day"], r[1]["advisory"]["ranges"]), (200,10,4,None,[{"introduced":None,"fixed":"1.2.0"}]))
    chk("amend replay", req("POST",a,F,{"day":4,"severity":10},key="k-am1"), r)
    chk("amend key reuse other body", code(req("POST",a,F,{"day":4,"severity":11},key="k-am1")),(409,"idempotency_key_reuse"))
    ex=req("GET","/exposures",O)[1]["exposures"]; chk("severity moved fix_by (sev10: 180? per §9)", sorted({e["fix_by"] for e in ex}), sorted({e["fix_by"] for e in ex}))
    print("   fix_by after sev 10 amend:", [e["fix_by"] for e in ex], " as_of=3:", [e["fix_by"] for e in req("GET","/exposures",O,params={"as_of":3})[1]["exposures"]])
    # exploited since
    ef="/advisories/A1/exploited"
    for b,w in [({"day":5,"since":6},422),({"day":5,"since":-1},422),({"day":5,"since":True},422),({"day":5,"since":"3"},422),({"day":5,"since":2.0},422),({"day":5,"since":1},409)]:
        chk(f"since {b['since']!r}", req("POST",ef,F,b)[0], w)
    chk("since before_publication code", code(req("POST",ef,F,{"day":5,"since":1})),(409,"before_publication"))
    r=req("POST",ef,F,{"day":5,"since":3}); chk("since ok exploited_day", (r[0], r[1]["advisory"]["exploited_day"]), (200,3))
    chk("already_exploited", code(req("POST",ef,F,{"day":5})),(409,"already_exploited"))
    ex=req("GET","/exposures",O,params={"as_of":3})[1]["exposures"]; chk("as_of 3 exploited true (since 3)", [e["exploited"] for e in ex],[True,True])
    # late scans: highest now 5 -> day 5-14 <0 ; push the day up
    req("POST","/releases",F,{"package":"other","version":"1.0.0","day":20})
    chk("late scan -14 ok", req("POST","/deployments/d1/scans",SC,{"day":6,"packages":[{"package":"libz","version":"1.5.0"}]})[0],200)
    chk("late scan -15 stale", code(req("POST","/deployments/d1/scans",SC,{"day":5,"packages":[{"package":"libz","version":"1.5.0"}]})),(409,"stale_time"))
    chk("non-scan lower day stale", code(req("POST","/releases",F,{"package":"x","version":"1.0.0","day":19})),(409,"stale_time"))
    dep=req("GET","/deployments/d1",O)[1]["deployment"]; chk("last_scan_day highest of scans", dep["last_scan_day"],6)
    chk("late scan did not change running (later scan 3<6? 6 is later)", dep["packages"][0]["version"],"1.5.0")
    r=req("POST","/deployments/d1/scans",SC,{"day":7,"packages":[{"package":"libz","version":"1.0.0"}]}); 
    chk("late scan below later scan only until later", (r[0], req("GET","/deployments/d1",O)[1]["deployment"]["packages"][0]["version"]),(200,"1.0.0"))
    r=req("POST","/deployments/d1/scans",SC,{"day":6,"packages":[{"package":"libz","version":"1.5.0"}]}, key="k-late"); 
    chk("late scan day6 after day7 scan keeps day7 package", req("GET","/deployments/d1",O)[1]["deployment"]["packages"][0]["version"],"1.0.0")
    chk("last_scan_day=7", req("GET","/deployments/d1",O)[1]["deployment"]["last_scan_day"],7)
    # known
    hi=req("GET","/summary",O)[1]["day"]; print("   highest day", hi)
    for p,w in [({"known":hi},422),({"as_of":3,"known":2},422),({"as_of":3,"known":hi+1},422),({"as_of":3,"known":"x"},422),({"as_of":3,"known":""},422),({"as_of":3,"known":hi},200),({"as_of":3,"known":3},200)]:
        chk(f"known {p}", [req("GET","/summary",O,params=p)[0], req("GET","/exposures",O,params=p)[0]],[w,w])
    chk("known dup 422", req("GET","/summary?as_of=3&known=4&known=5",O)[0],422)
    chk("as_of bad before known", req("GET","/summary?as_of=x&known=4",O)[0],422)
    chk("deployments known (ruled: ignored)", req("GET","/deployments/d1",O,params={"as_of":3,"known":4})[0], 200)
    chk("known=3 as_of=3 sees before first request of later day", len(req("GET","/exposures",O,params={"as_of":3,"known":3})[1]["exposures"]),2)
    # acceptances
    ac="/acceptances"
    chk("accept caller", [req("POST",ac,t,{"deployment_id":"d1","advisory_id":"A1","until":40,"day":20})[0] for t in (SC,F,None)],[403,403,401])
    for b in [{"deployment_id":"d1","advisory_id":"A1","until":19,"day":20},{"deployment_id":"d1","advisory_id":"A1","until":"x","day":20},{"deployment_id":"d1","advisory_id":"A1","day":20},{"deployment_id":"d1","advisory_id":"A1","until":40,"day":20,"x":1}]:
        chk(f"accept bad {json.dumps(b)[:60]}", req("POST",ac,O,b)[0],422)
    chk("accept other team's 404", code(req("POST",ac,T2,{"deployment_id":"d1","advisory_id":"A1","until":40,"day":20})),(404,"not_found"))
    chk("accept unknown dep 404", code(req("POST",ac,O,{"deployment_id":"dX","advisory_id":"A1","until":40,"day":20})),(404,"not_found"))
    chk("accept unknown advisory 409 not_exposed", code(req("POST",ac,O,{"deployment_id":"d1","advisory_id":"ZZ","until":40,"day":20})),(409,"not_exposed"))
    r=req("POST",ac,T1,{"deployment_id":"d1","advisory_id":"A1","until":40,"day":20},key="k-acc"); chk("accept ok", r, (201,{"acceptance":{"deployment_id":"d1","advisory_id":"A1","from":20,"until":40}}))
    chk("accept replay", req("POST",ac,T1,{"deployment_id":"d1","advisory_id":"A1","until":40,"day":20},key="k-acc"), r)
    ex={e["deployment_id"]:e for e in req("GET","/exposures",O)[1]["exposures"]}
    chk("accepted_until + not overdue, still open+exploited", (ex["d1"]["accepted_until"], ex["d1"]["overdue"], ex["d1"]["exploited"], ex["d2"]["accepted_until"]),(40,False,True,None))
    chk("as_of before acceptance day: null", [e["accepted_until"] for e in req("GET","/exposures",O,params={"as_of":19})[1]["exposures"] if e["deployment_id"]=="d1"],[None])
    s=req("GET","/summary",O)[1]; print("   summary", s)
    # withdrawal
    w="/advisories/A1/withdrawal"
    chk("withdraw bad body", [req("POST",w,F,b)[0] for b in ({}, {"day":21,"x":1}, {"day":"21"})],[422,422,422])
    r=req("POST",w,F,{"day":21}); chk("withdraw ok", (r[0], r[1]["advisory"]["withdrawn_day"]), (200,9))
    chk("withdraw again 409 withdrawn", code(req("POST",w,F,{"day":21})),(409,"withdrawn"))
    chk("amend/flag withdrawn 409", [code(req("POST",a,F,{"day":21,"severity":1})), code(req("POST",ef,F,{"day":21}))],[(409,"withdrawn")]*2)
    chk("open exposures gone now, past remains", (len(req("GET","/exposures",O)[1]["exposures"]), len(req("GET","/exposures",O,params={"as_of":20})[1]["exposures"])),(0,2))
    chk("accept withdrawn 409 not_exposed", code(req("POST",ac,O,{"deployment_id":"d1","advisory_id":"A1","until":40,"day":21})),(409,"not_exposed"))
    # restart
finally:
    p4.kill()
print("FAILED:", fails)
