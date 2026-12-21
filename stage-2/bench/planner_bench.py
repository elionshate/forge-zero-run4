"""Measure planner strategies on world_1 quarters without HTTP.

An in-process stand-in for the service keeps just the state the simulator checks (exposures)
and answers `POST /plans` with `planner.build_plan`. The simulator's own `compare` checks every
day that the stand-in's exposures are what it was told, and its `plan` checks rules 3 and 4.

    python stage-1/bench/planner_bench.py --kickoff C:/dev/band-work/kickoff --seeds 101-110
"""
from __future__ import annotations

import argparse
import pathlib
import sys
import time

HERE = pathlib.Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1] / "app"))
import planner  # noqa: E402  pylint: disable=wrong-import-position


def V(text):
    return tuple(int(x) for x in text.split("."))


def S(v):
    return ".".join(map(str, v))


FIX = ((90, 7), (70, 30), (40, 90), (0, 180))


class Fake:
    """Just enough of the service for World.play and World.compare."""

    def __init__(self, strategy):
        self.strategy = strategy
        self.calls, self.slowest, self.plan_slowest = 0, 0.0, 0.0

    def close(self):
        pass

    def reset(self, body):
        self.deployments = {d["deployment_id"]: {"criticality": d["criticality"],
                                                 "windows": list(d["windows"]),
                                                 "packages": {}}
                            for d in body["deployments"]}
        self.releases, self.advisories = {}, {}
        self.open = {d: {} for d in self.deployments}   # d -> {aid: exposure}
        self.day = 0

    def _recompute(self, deployment_id, day):
        d = self.deployments[deployment_id]
        held = self.open[deployment_id]
        now = {}
        for aid, a in self.advisories.items():
            run = d["packages"].get(a["package"])
            if run is not None and planner.inside(run, a["ranges"]):
                now[aid] = run
        for aid in [x for x in held if x not in now]:
            del held[aid]
        for aid, run in now.items():
            if aid in held:
                held[aid]["version"] = run
            else:
                sev = self.advisories[aid]["severity"]
                held[aid] = {"version": run, "opened_day": day,
                             "fix_by": day + next(n for f, n in FIX if sev >= f)}

    def post(self, path, token, body, key):  # pylint: disable=unused-argument
        self.calls += 1
        day = body["day"]
        self.day = max(self.day, day)
        parts = path.strip("/").split("/")
        if parts[0] == "releases":
            lst = self.releases.setdefault(body["package"], [])
            lst.append(V(body["version"]))
            lst.sort()
            return 201, {"release": body}
        if parts[0] == "advisories" and len(parts) == 1:
            self.advisories[body["advisory_id"]] = {
                "package": body["package"],
                "ranges": [(V(r["introduced"]) if r["introduced"] else None,
                            V(r["fixed"]) if r["fixed"] else None) for r in body["ranges"]],
                "severity": body["severity"], "likelihood": body["likelihood"],
                "exploited_day": None, "published_day": day}
            for dep in self.deployments:
                if body["package"] in self.deployments[dep]["packages"]:
                    self._recompute(dep, day)
            return 201, {"advisory": body}
        if parts[0] == "advisories":
            self.advisories[parts[1]]["exploited_day"] = day
            return 200, {"advisory": {}}
        if parts[0] == "deployments" and parts[2] == "scans":
            self.deployments[parts[1]]["packages"] = {p["package"]: V(p["version"])
                                                      for p in body["packages"]}
            self._recompute(parts[1], day)
            return 200, {"deployment": {}}
        if parts[0] == "deployments" and parts[2] == "changes":
            d = self.deployments[parts[1]]
            for k in ("criticality", "windows"):
                if k in body:
                    d[k] = body[k]
            return 200, {"deployment": {}}
        if parts[0] == "tokens":
            return 200, {"token": {}}
        if parts[0] == "plans":
            exposures = [{"deployment_id": dep, "advisory_id": aid, "fix_by": e["fix_by"]}
                         for dep, held in self.open.items() for aid, e in held.items()]
            started = time.perf_counter()
            plan = planner.build_plan(day, body["slots"], self.deployments, self.releases,
                                      self.advisories, exposures, strategy=self.strategy)
            self.plan_slowest = max(self.plan_slowest, time.perf_counter() - started)
            return 201, {"plan": {"day": day, "slots": body["slots"], "upgrades": [
                {"deployment_id": d, "package": p, "version": S(v)} for d, p, v in plan]}}
        raise AssertionError(path)

    def get(self, path, token, **params):  # pylint: disable=unused-argument
        assert path == "/exposures"
        rows = []
        for dep in sorted(self.open):
            for aid in sorted(self.open[dep]):
                e = self.open[dep][aid]
                a = self.advisories[aid]
                rows.append({"deployment_id": dep, "advisory_id": aid, "package": a["package"],
                             "version": S(e["version"]), "opened_day": e["opened_day"],
                             "fix_by": e["fix_by"], "exploited": a["exploited_day"] is not None,
                             "overdue": self.day > e["fix_by"]})
        return {"exposures": rows, "has_more": False}


def play(world_mod, quarter, strategy):
    fake = Fake(strategy)
    w = world_mod.World(quarter, fake, 1)
    w.play()
    return w.result.loss, fake.plan_slowest


def seeds(text):
    if "-" in text:
        a, b = text.split("-")
        return list(range(int(a), int(b) + 1))
    return [int(x) for x in text.split(",")]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--kickoff", default="C:/dev/band-work/kickoff")
    ap.add_argument("--seeds", default="101-110")
    ap.add_argument("--strategies", default="baseline,lookahead")
    ap.add_argument("--largest", action="store_true", help="spec §2's largest sizes")
    args = ap.parse_args()
    sys.path.insert(0, str(pathlib.Path(args.kickoff) / "challenges/exposure/test"))
    import world_1  # pylint: disable=import-outside-toplevel
    import held  # pylint: disable=import-outside-toplevel
    strategies = args.strategies.split(",")
    sizes = world_1.largest() if args.largest else {}
    if sizes:
        sizes = {"deployments": sizes["deployments"], "teams": sizes["teams"],
                 "packages": sizes["packages"], "advisories": sizes["advisories"],
                 "days": sizes["days"]}
    print("seed," + ",".join(f"{s}_loss,{s}_slowest_s" for s in strategies) + ",score")
    totals = {s: 0 for s in strategies}
    scores = []
    for seed in seeds(args.seeds):
        quarter = world_1.make_quarter(seed, **sizes)
        row, losses = [str(seed)], {}
        for s in strategies:
            loss, slowest = play(world_1, quarter, s)
            losses[s] = loss
            totals[s] += loss
            row += [str(loss), f"{slowest:.3f}"]
        sc = held.quarter_score(losses[strategies[-1]], losses[strategies[0]])
        scores.append(sc)
        print(",".join(row) + f",{sc}", flush=True)
    print("mean," + ",".join(f"{totals[s] / len(scores):.0f}," for s in strategies)
          + f",{sum(scores) / len(scores):.1f}")


if __name__ == "__main__":
    main()
