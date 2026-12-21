import sys, random, itertools
sys.path.insert(0,"C:/dev/band-work/kickoff"); sys.path.insert(0,"C:/dev/band-work/kickoff/challenges/exposure/test")
import world_2
sys.path.insert(0,sys.argv[1])
from app import versions as V
r=random.Random(int(sys.argv[2]))
def num(): return r.choice(["0","1","2","9","10","19","007","123456789","1234567890",str(r.randrange(30))])
def gen(eco):
    if eco=="plain": return ".".join(num() for _ in range(r.choice([2,3,3,3,4])))
    if eco=="wren":
        s=".".join(num() for _ in range(3))
        if r.random()<.7: s+="-"+".".join(r.choice(["0","1","2","10","01","a","b","rc","A","z","a-b","1a","0a","-","x1","99999999999"]) for _ in range(r.choice([1,1,2,3])))
        if r.random()<.2: s+="+"+r.choice(["x","01","a.b","","-"])
        return s
    if eco=="heron":
        s=("" if r.random()<.7 else num()+"!")+".".join(num() for _ in range(r.choice([1,2,3,3,5,6])))
        k=r.random()
        if k<.5: s+=r.choice(["a","b","rc",".post",".dev","","post","c"])+(num() if r.random()<.9 else "")
        return s
    if eco=="crane":
        s=("" if r.random()<.6 else num()+":")+r.choice(["1","0","2","10","01","a",""])+"".join(r.choice(["0","1","2",".","+","~","a","b","Z","rc","-",":"]) for _ in range(r.randrange(0,7)))
        if r.random()<.4: s+="-"+"".join(r.choice(["0","1",".","+","~","a","b","7"]) for _ in range(r.randrange(0,4)))
        return s
bad=0; acc={}
for eco in V.ECOSYSTEMS:
    texts=set(gen(eco) for _ in range(6000)); good=[]
    for t in texts:
        try: o=world_2.order(eco,t); ok=True
        except ValueError: ok=False
        try: k=V.parse(eco,t); mine=True
        except ValueError: mine=False
        if ok!=mine:
            bad+=1
            if bad<15: print("ACCEPT DIFF",eco,repr(t),"oracle",ok,"mine",mine)
        elif ok: good.append((t,o,k))
    acc[eco]=len(good)
    sample=good if len(good)<500 else r.sample(good,500)
    for (a,oa,ka),(b,ob,kb) in itertools.combinations(sample,2):
        so=(oa>ob)-(oa<ob); sm=(ka>kb)-(ka<kb)
        if so!=sm:
            bad+=1
            if bad<15: print("ORDER DIFF",eco,repr(a),repr(b),"oracle",so,"mine",sm)
print("accepted per eco",acc,"differences",bad)
