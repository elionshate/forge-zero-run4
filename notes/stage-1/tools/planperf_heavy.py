import sys,time,random
sys.path.insert(0,'.')
from app import planner
r=random.Random(11)
P=30
deps={f"d{i:03}":{"criticality":1+i%5,"windows":list(range(7)),"packages":{f"p{p}":(1,r.randrange(100),0) for p in range(P)}} for i in range(300)}
rel={f"p{p}":[(1,j,0) for j in range(100)] for p in range(P)}
advs={}
for a in range(600):
    rs=[]
    for k in range(r.randrange(1,4)):
        lo=r.randrange(0,90); rs.append(((1,lo,0),(1,lo+r.randrange(1,30),0)))
    advs[f"A{a:03}"]={"package":f"p{a%P}","ranges":rs,"severity":r.randrange(101),"likelihood":r.randrange(1001),"exploited_day":None,"published_day":0}
exps=[]
for d,dv in deps.items():
    for a,v in advs.items():
        if planner.inside(dv["packages"][v["package"]],v["ranges"]): exps.append({"deployment_id":d,"advisory_id":a,"fix_by":30})
print(len(exps),"exposures")
for st in ("baseline","lookahead"):
    t=time.time(); pl=planner.build_plan(5,1000,deps,rel,advs,exps,strategy=st); print(st,len(pl),"%.3f s"%(time.time()-t))
