import sys,json,copy,random
exec(open('C:/Users/User/AppData/Local/Temp/insp/probe.py').read().split("show(\"reset\", reset())")[0])
reset()
call("POST","/releases",F,{"package":"libz","version":"1.0.0","day":0})
call("POST","/advisories",F,{"advisory_id":"A1","package":"libz","ranges":[{"introduced":None,"fixed":"1.2.0"}],"severity":75,"likelihood":1,"day":0})
call("POST","/deployments/d1/scans",S,{"day":1,"packages":[{"package":"libz","version":"1.0.0"}]})
call("POST","/plans",O,{"day":3,"slots":2})
doc=call("GET","/_test/export")[1]
vals=[None,True,0,-1,1.5,"x","",[],{},[1],{"a":1},["a","b"],[[1,2]],[["x"]],10**20]
bad500=[]
def walk(o,path=()):
    yield path,o
    if isinstance(o,dict):
        for k,v in o.items(): yield from walk(v,path+(k,))
    elif isinstance(o,list):
        for i,v in enumerate(o[:2]): yield from walk(v,path+(i,))
def setp(o,path,v):
    for k in path[:-1]: o=o[k]
    o[path[-1]]=v
cnt=0
for path,_ in list(walk(doc)):
    if not path: continue
    for v in vals:
        d=copy.deepcopy(doc); setp(d,path,v)
        r=call("POST","/_test/import",None,d); cnt+=1
        if r[0] not in (204,422): bad500.append((path,v,r[0],str(r[1])[:100]))
print("import fuzz",cnt,"bad:",len(bad500)); [print(b) for b in bad500[:10]]
# after fuzz state still equals original?
cur=call("GET","/_test/export")[1]; print("state sane (export ok)", cur["format"])
# reset fuzz
base={"teams":[{"team_id":"t1","token":"a"}],"deployments":[{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0]}],"feed_token":"f","scanner_token":"s","ops_token":"o"}
bad=[]
for path,_ in list(walk(base)):
    if not path: continue
    for v in vals:
        d=copy.deepcopy(base); setp(d,path,v)
        r=call("POST","/_test/reset",None,d)
        if r[0] not in (204,422): bad.append((path,v,r[0]))
print("reset fuzz bad:",bad[:10])
# request body fuzz
reset()
call("POST","/releases",F,{"package":"libz","version":"1.0.0","day":0})
reqs=[("POST","/releases",F,{"package":"libz","version":"1.1.0","day":1}),
("POST","/advisories",F,{"advisory_id":"A9","package":"libz","ranges":[{"introduced":None,"fixed":"1.2.0"}],"severity":75,"likelihood":1,"day":1}),
("POST","/deployments/d1/scans",S,{"day":1,"packages":[{"package":"libz","version":"1.0.0"}]}),
("POST","/deployments/d1/changes",O,{"day":1,"criticality":2,"windows":[1,2]}),
("POST","/tokens",O,{"team_id":"t1","token":"zz","day":1}),
("POST","/plans",O,{"day":9,"slots":2}),("POST","/advisories/A1/exploited",F,{"day":1})]
bad=[]
for m,p,t,b in reqs:
    for path,_ in list(walk(b)):
        for v in vals:
            if not path: 
                d=v
            else:
                d=copy.deepcopy(b); setp(d,path,v)
            r=call(m,p,t,d)
            if r[0]>=500: bad.append((p,path,v,r[0],str(r[1])[:80]))
print("body fuzz 5xx:",bad[:10])
for q in ["?limit=abc","?limit=-1","?after=","?after=/","?after=a//b","?deployment_id=","?limit=1&limit=2","?limit=%00","?after=%FF%FE/x","?deployment_id=%E2%82%AC"]:
    r=call("GET","/exposures"+q,O); print(q,r[0],end=" | ")
