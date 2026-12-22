import sys, random, itertools, time
sys.path.insert(0, ".")
from app import requires as R, versions
V = lambda n: versions.parse("plain", f"{n}.0.0")
P = lambda n: ("plain", n)
def world(rnd):
    names = [f"p{i}" for i in range(rnd.randint(2, 5))]
    vers = {n: sorted(rnd.sample(range(1, 6), rnd.randint(2, 4))) for n in names}
    reqs = {}
    for n in names:
        for v in vers[n]:
            lst = []
            for m in rnd.sample([x for x in names if x != n], rnd.randint(0, min(2, len(names)-1))):
                a = rnd.choice([None] + list(range(1, 6))); b = rnd.choice([None] + list(range(1, 7)))
                if a is not None and b is not None and a >= b: a = None
                lst.append(R.Requirement(P(m), None if a is None else V(a), None if b is None else V(b), None, None))
            if lst: reqs[(P(n), V(v))] = tuple(lst)
    run = {}
    for n in names:
        if rnd.random() < 0.85: run[P(n)] = (V(rnd.choice(vers[n])), "")
    rel = {P(n): [V(v) for v in vers[n]] for n in names}
    return reqs, run, rel
def oracle(reqs, run, rel, pkg, accept, max_size=6):
    pk = list(run)
    newer = {p: [k for k in rel.get(p, ()) if run[p][0] < k] for p in pk}
    res = []
    cand = [p for p in pk if newer[p]]
    for size in range(1, max_size+1):
        for subset in itertools.combinations(cand, size):
            if pkg not in subset: continue
            for keys in itertools.product(*[newer[p] for p in subset]):
                ups = dict(zip(subset, keys))
                if not accept(ups[pkg]): continue
                if R.check_upgrade_set(reqs, run, ups): res.append(ups)
    mini = [s for s in res if not any(t != s and all(s.get(p) == k for p, k in t.items()) for t in res)]
    return mini
bad = 0; n = 0
for seed in range(int(sys.argv[1])):
    rnd = random.Random(seed)
    reqs, run, rel = world(rnd)
    for pkg in run:
        thr = rnd.randint(1, 5)
        accept = lambda k, thr=thr: k >= V(thr)
        got = R.closing_sets(reqs, run, rel, pkg, accept)
        exp = oracle(reqs, run, rel, pkg, accept)
        n += 1
        norm = lambda L: sorted(sorted(s.items()) for s in L)
        if norm(got) != norm(exp):
            bad += 1
            if bad <= 3: print("DIFF seed", seed, pkg, "got", len(got), "exp", len(exp), norm(got)[:2], norm(exp)[:2])
        # oldest_allowed vs oracle
        oa = R.oldest_allowed(reqs, run, rel, pkg, accept)
        cands = [k for k in rel[pkg] if run[pkg][0] < k and accept(k) and R.check_upgrade_set(reqs, run, {pkg: k})]
        if oa != (min(cands) if cands else None): bad += 1; print("OA DIFF", seed)
    # via oracle
    names = list(run)
    reqd = {q.pkg for p in run for q in reqs.get((p, run[p][0]), ()) if q.pkg in run}
    top = sorted(p for p in run if p not in reqd)
    assert set(R.top_level(reqs, run)) == set(top)
    vm = R.via_map(reqs, run)
    for p in run:
        exp = []
        for t in top:
            seen = {t}; st = [t]
            while st:
                x = st.pop()
                for q in reqs.get((x, run[x][0]), ()):
                    if q.pkg in run and q.pkg not in seen: seen.add(q.pkg); st.append(q.pkg)
            if p in seen: exp.append(t[1])
        if vm[p] != exp: bad += 1; print("VIA DIFF", seed, p, vm[p], exp)
print("cases", n, "bad", bad)
