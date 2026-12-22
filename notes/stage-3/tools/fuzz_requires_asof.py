import json,random,urllib.request,urllib.error,uuid,sys
B="http://127.0.0.1:18203"
def c(m,p,tok=None,body=None,raw=None):
    h={}
    if tok: h["Authorization"]="Bearer "+tok
    d=None
    if raw is not None: d=raw.encode(); h["Content-Type"]="application/json"
    elif body is not None: d=json.dumps(body).encode(); h["Content-Type"]="application/json"
    if m=="POST" and not p.startswith("/_test"): h["Idempotency-Key"]=uuid.uuid4().hex
    try:
        with urllib.request.urlopen(urllib.request.Request(B+p,data=d,method=m,headers=h),timeout=10) as r:
            t=r.read().decode(); return r.status,t
    except urllib.error.HTTPError as e: return e.code,e.read().decode()
c("POST","/_test/reset",body={"teams":[{"team_id":"t1","token":"a"}],"deployments":[{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0,3]}],"feed_token":"F","scanner_token":"S","ops_token":"O"})
rnd=random.Random(11); bad=[]
atoms=[None,True,0,1,"x","",[],{},"libz","app","1.0.0","2.0.0","wren","1.2.3-rc.1",{"introduced":None,"fixed":None},{"introduced":"1.0.0","fixed":"2.0.0"},{"introduced":"2.0.0","fixed":"1.0.0"},{"package":"libz","range":{"introduced":"1.0.0","fixed":"2.0.0"}},{"package":"app","range":{"introduced":None,"fixed":None}},{"package":"libz","range":{"introduced":"1.0.0","fixed":"2.0.0"},"ecosystem":"plain"},10**30]
def rq():
    k=rnd.random()
    if k<.3: return {"package":rnd.choice(atoms),"range":rnd.choice(atoms)}
    if k<.6: return rnd.choice(atoms)
    return {"package":rnd.choice(["libz","app","b"]),"range":{"introduced":rnd.choice([None,"1.0.0","2.0.0"]),"fixed":rnd.choice([None,"2.0.0","3.0.0","x"])}}
for i in range(400):
    lst=[rq() for _ in range(rnd.choice([0,1,2,3,11,12]))] if rnd.random()<.85 else rnd.choice(atoms)
    s,t=c("POST","/releases","F",{"package":"app","version":rnd.choice(["1.0.0","2.0.0","3.0.0","x"]),"day":0,"requires":lst})
    if s>=500: bad.append(("rel",lst,s,t[:80]))
for v in ["0","1","","x","-1","99999999999999999999","1e3","%20","%EF%BC%91","0x1","1%00","1&as_of=2"]:
    for p in ["/exposures","/summary","/deployments/d1"]:
        s,t=c("GET",f"{p}?as_of={v}","O" if p!="/deployments/d1" else "O")
        if s>=500: bad.append((p,v,s))
for raw in ['{"package":"app","version":"1.0.0","day":0,"requires":[{"package":"b","range":{"introduced":"1.0.0"}}]}','{"requires":null}']:
    s,t=c("POST","/releases","F",raw=raw)
    if s>=500: bad.append(("raw",raw,s))
print("5xx:",bad[:5],len(bad))
