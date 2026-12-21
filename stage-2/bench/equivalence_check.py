"""Fuzz app/planner.py against bench/planner_v1.py (the first, slow but direct version).

    python stage-1/bench/equivalence_check.py

Both strategies must give the same plans. The only difference allowed is the order of two
candidates whose lookahead gains are mathematically equal: v1 summed floats, so float noise
broke such ties, while the current version compares exact integers and breaks them by id.
"""
import pathlib
import random
import sys

HERE = pathlib.Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1]))
sys.path.insert(0, str(HERE.parent))
from app import planner  # noqa: E402  pylint: disable=wrong-import-position
import planner_v1  # noqa: E402  pylint: disable=wrong-import-position


def scenario(r):
    vs = sorted({(1, r.randrange(8), r.randrange(3)) for _ in range(r.randrange(1, 10))})
    pk = ["a", "b", "c"]
    rel = {p: sorted(r.sample(vs, r.randrange(1, len(vs) + 1))) for p in pk}
    deps = {f"d{i}": {"criticality": r.randint(1, 5),
                      "windows": r.sample(range(7), r.randint(1, 7)),
                      "packages": {p: r.choice(rel[p]) for p in pk if r.random() < .7}}
            for i in range(5)}
    advs = {}
    for k in range(r.randrange(1, 8)):
        rs = []
        for _ in range(r.randint(1, 3)):
            lo = None if r.random() < .3 else r.choice(vs)
            hi = None if r.random() < .3 else r.choice(vs)
            if lo and hi and lo > hi:
                lo, hi = hi, lo
            if lo and hi and lo == hi:
                hi = None
            rs.append((lo, hi))
        advs[f"A{k}"] = {"package": r.choice(pk), "ranges": rs, "severity": r.randint(0, 100),
                         "likelihood": r.randint(0, 1000), "exploited_day": r.choice([None, 0, 9]),
                         "published_day": r.choice([None, 0, 3])}
    exps = [{"deployment_id": d, "advisory_id": a, "fix_by": r.randint(0, 20)}
            for d, dv in deps.items() for a, av in advs.items()
            if av["package"] in dv["packages"]
            and planner.inside(dv["packages"][av["package"]], av["ranges"])]
    return deps, rel, advs, exps


def main():
    r = random.Random(5)
    same = order_only = differ = 0
    for _ in range(3000):
        deps, rel, advs, exps = scenario(r)
        day, slots = r.randrange(14), r.randrange(0, 6)
        for st in planner.STRATEGIES:
            x = planner.build_plan(day, slots, deps, rel, advs, exps, strategy=st)
            y = planner_v1.build_plan(day, slots, deps, rel, advs, exps, strategy=st)
            if x == y:
                same += 1
            elif sorted(x) == sorted(y) and st == "lookahead":
                order_only += 1
            else:
                differ += 1
                print("DIFFER", st, day, slots, x, y)
    print(f"same {same}, tie order only {order_only}, differ {differ}")
    sys.exit(1 if differ else 0)


if __name__ == "__main__":
    main()
