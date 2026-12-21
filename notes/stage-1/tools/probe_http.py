import json, sys, time, uuid, urllib.request, urllib.error, random
from concurrent.futures import ThreadPoolExecutor
BASE = sys.argv[1]
def call(m, p, tok=None, body=None, key="auto", raw=None, hdr=None):
    h = dict(hdr or {})
    if tok: h["Authorization"] = "Bearer " + tok
    data = None
    if raw is not None: data = raw if isinstance(raw, bytes) else raw.encode()
    elif body is not None: data = json.dumps(body).encode()
    if data is not None: h["Content-Type"] = "application/json"
    if m == "POST" and key and not p.startswith("/_test"):
        h["Idempotency-Key"] = uuid.uuid4().hex if key == "auto" else key
    r = urllib.request.Request(BASE + p, data=data, method=m, headers=h)
    t = time.time()
    try:
        with urllib.request.urlopen(r, timeout=15) as x:
            txt = x.read().decode(); return x.status, (json.loads(txt) if txt else None), time.time()-t
    except urllib.error.HTTPError as e:
        txt = e.read().decode()
        try: return e.code, json.loads(txt), time.time()-t
        except Exception: return e.code, txt, time.time()-t
F,S,O,T1="f","s","o","t1tok"
def reset(deps=None, teams=None):
    return call("POST","/_test/reset",body={"teams":teams or [{"team_id":"t1","token":T1},{"team_id":"t2","token":"t2tok"}],
      "deployments":deps or [{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0,3]},{"deployment_id":"d2","team_id":"t2","criticality":2,"windows":[1]}],
      "feed_token":F,"scanner_token":S,"ops_token":O})
def show(label, r): print(f"{label}: {r[0]} {json.dumps(r[1])[:160]}")
show("reset", reset())
# reset junk
show("reset team_id list", call("POST","/_test/reset",body={"teams":[{"team_id":"t1","token":"a"}],"deployments":[{"deployment_id":"d1","team_id":["x"],"criticality":3,"windows":[0]}],"feed_token":"f","scanner_token":"s","ops_token":"o"}))
show("reset dup token across roles", call("POST","/_test/reset",body={"teams":[{"team_id":"t1","token":"a"}],"deployments":[],"feed_token":"a","scanner_token":"s","ops_token":"o"}))
show("reset empty deployments", call("POST","/_test/reset",body={"teams":[],"deployments":[],"feed_token":"f","scanner_token":"s","ops_token":"o"}))
show("reset again", reset())
# order of checks
show("401 no hdr", call("POST","/releases",None,{"package":"libz","version":"1.0.0","day":0}))
show("401 basic", call("POST","/releases",None,{"package":"libz","version":"1.0.0","day":0},hdr={"Authorization":"Basic x"}))
show("403 team post release invalid body", call("POST","/releases",T1,{"bad":1}))
show("404 beats 422 (scan unknown dep bad body)", call("POST","/deployments/zz/scans",S,{"bad":1}))
show("422 missing key", call("POST","/releases",F,{"package":"libz","version":"1.0.0","day":0},key=None))
show("422 key 201 chars", call("POST","/releases",F,{"package":"libz","version":"1.0.0","day":0},key="k"*201))
show("ok key 200 chars", call("POST","/releases",F,{"package":"libz","version":"1.0.0","day":0},key="k"*200))
show("422 empty body", call("POST","/releases",F,raw=""))
show("422 NaN", call("POST","/releases",F,raw='{"package":"libz","version":"1.0.1","day":NaN}'))
show("422 float day", call("POST","/releases",F,raw='{"package":"libz","version":"1.0.1","day":1.0}'))
show("422 bool day", call("POST","/releases",F,raw='{"package":"libz","version":"1.0.1","day":true}'))
show("422 dup json keys?", call("POST","/releases",F,raw='{"package":"libz","version":"1.0.1","day":0,"day":1}'))
show("422 huge day", call("POST","/releases",F,body={"package":"libz","version":"1.0.1","day":10**30}))
# stale + repeats
k="same-key"
r1=call("POST","/releases",F,{"package":"libz","version":"1.1.0","day":5},key=k); show("rel d5",r1)
r2=call("POST","/releases",F,{"package":"libz","version":"1.2.0","day":3}); show("stale",r2)
r3=call("POST","/releases",F,{"package":"libz","version":"1.1.0","day":5},key=k); show("repeat after",r3)
d1 = call("POST","/releases",F,{"package":"libz","version":"1.0.5","day":2},key=k); show("reuse diff body",d1)
d2 = call("POST","/advisories",F,{"advisory_id":"A1","package":"libz","ranges":[{"introduced":None,"fixed":"1.2.0"}],"severity":75,"likelihood":1,"day":5},key=k); show("reuse diff path",d2)
# repeat of stale
ks="stalekey"
show("stale w key",call("POST","/releases",F,{"package":"libz","version":"1.9.0","day":1},key=ks))
show("stale repeat",call("POST","/releases",F,{"package":"libz","version":"1.9.0","day":1},key=ks))
# same key two callers
show("scanner same key", call("POST","/deployments/d1/scans",S,{"day":5,"packages":[]},key=k))
# tokens
show("tok team", call("POST","/tokens",O,{"team_id":"t1","token":"newt1","day":6}))
show("old team tok", call("GET","/deployments/d1",T1))
show("new team tok", call("GET","/deployments/d1","newt1"))
show("tok taken old", call("POST","/tokens",O,{"team_id":"t2","token":T1,"day":6}))
show("tok taken own", call("POST","/tokens",O,{"team_id":"t2","token":"newt1","day":6}))
show("tok unknown team", call("POST","/tokens",O,{"team_id":"zz","token":"x1","day":6}))
show("tok both", call("POST","/tokens",O,{"team_id":"t1","role":"feed","token":"x2","day":6}))
show("tok role=ops", call("POST","/tokens",O,{"role":"ops","token":"x2","day":6}))
show("tok feed", call("POST","/tokens",O,{"role":"feed","token":"newfeed","day":6}))
show("old feed", call("POST","/releases",F,{"package":"libz","version":"1.3.0","day":6}))
show("feed same key as before after token change", call("POST","/releases",  "newfeed",{"package":"libz","version":"1.1.0","day":5},key=k))
# exposures
show("exp bad limit", call("GET","/exposures?limit=0",O)); show("exp lim 501", call("GET","/exposures?limit=501",O))
show("exp after bad", call("GET","/exposures?after=d1",O)); show("exp after 3", call("GET","/exposures?after=a/b/c",O))
show("exp dep other team", call("GET","/exposures?deployment_id=d2","newt1")); show("exp unknown param", call("GET","/exposures?x=1",O))
show("exp team", call("GET","/exposures","newt1")); show("exp scanner", call("GET","/exposures",S))
show("dep other team", call("GET","/deployments/d2","newt1")); show("dep scanner", call("GET","/deployments/d1",S))
show("adv team", call("GET","/advisories/A1","newt1")); show("summary", call("GET","/summary",O))
show("unknown route", call("GET","/nothing",O)); show("long id", call("GET","/deployments/"+"a"*65,O))
# concurrency
print("--- load: 50 concurrent mixed")
reset()
for i in range(30):
    call("POST","/releases",F,{"package":"p%d"%i,"version":"1.0.0","day":0})
def op(i):
    return call("POST","/releases",F,{"package":"q%d"%(i%20),"version":"1.%d.0"%i,"day":1})
with ThreadPoolExecutor(50) as ex: rs=list(ex.map(op,range(50)))
ts=sorted(r[2] for r in rs); print("50 concurrent releases: max %.3f median %.3f"%(ts[-1],ts[25]), {r[0] for r in rs})
