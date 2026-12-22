"""Measure stage-3 planner strategies on world_3 quarters (every profile) without HTTP.

An in-process stand-in for the service keeps just what the simulator checks (exposures) and
answers `POST /plans` with `planner.build_plan`. The simulator's `compare` checks the
stand-in's exposures every day, and its `plan` checks rules 3 and 4 as stage 2 counts slots,
freezes and yanks.

    python stage-3/bench/planner_bench3.py --kickoff C:/dev/band-work/kickoff --seeds 101-110 --profiles standard,shared,staggered
"""
from __future__ import annotations

import argparse
import pathlib
import sys
import time

HERE = pathlib.Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1]))
from app import planner  # noqa: E402  pylint: disable=wrong-import-position

FIX = ((90, 7), (70, 30), (40, 90), (0, 180))
W = None   # world_2, imported in main()


class Fake:  # pylint: disable=too-many-instance-attributes
    """Just enough of a stage-2 service for World.play and World.compare."""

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
        self.releases = {}      # pkg -> {key: text}
        self.yanked = {}        # pkg -> set(key)
        self.freezes = {}       # deployment -> [(from, until)]
        self.advisories = {}
        self.requires = {}      # pkg -> {key: [(dep pkg, (lo, hi))]}
        self.open = {d: {} for d in self.deployments}
        self.day = 0

    @staticmethod
    def pkg(body):
        return (body.get("ecosystem", "plain"), body["package"])

    def _recompute(self, deployment_id, day):
        d = self.deployments[deployment_id]
        held = self.open[deployment_id]
        now = {}
        for aid, a in self.advisories.items():
            run = d["packages"].get(a["package"])
            if run is not None and planner.inside(run[0], a["ranges"]):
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

    def post(self, path, token, body, key):  # pylint: disable=unused-argument,too-many-return-statements,too-many-branches
        self.calls += 1
        day = body["day"]
        self.day = max(self.day, day)
        parts = path.strip("/").split("/")
        if parts[0] == "releases":
            p = self.pkg(body)
            k = W.order(p[0], body["version"])
            self.releases.setdefault(p, {}).setdefault(k, body["version"])
            self.requires.setdefault(p, {}).setdefault(k, [
                ((p[0], r["package"]),
                 (W.order(p[0], r["range"]["introduced"]) if r["range"]["introduced"] else None,
                  W.order(p[0], r["range"]["fixed"]) if r["range"]["fixed"] else None))
                for r in body.get("requires", [])])
            return 201, {"release": body}
        if parts[0] == "yanks":
            p = self.pkg(body)
            self.yanked.setdefault(p, set()).add(W.order(p[0], body["version"]))
            return 200, {"yank": body}
        if parts[0] == "freezes":
            self.freezes.setdefault(body["deployment_id"], []).append((body["from"],
                                                                       body["until"]))
            return 201, {"freeze": body}
        if parts[0] == "advisories" and len(parts) == 1:
            p = self.pkg(body)
            eco = p[0]
            self.advisories[body["advisory_id"]] = {
                "package": p,
                "ranges": [(W.order(eco, r["introduced"]) if r["introduced"] else None,
                            W.order(eco, r["fixed"]) if r["fixed"] else None)
                           for r in body["ranges"]],
                "severity": body["severity"], "likelihood": body["likelihood"],
                "exploited_day": None, "published_day": day}
            for dep in self.deployments:
                if p in self.deployments[dep]["packages"]:
                    self._recompute(dep, day)
            return 201, {"advisory": body}
        if parts[0] == "advisories":
            self.advisories[parts[1]]["exploited_day"] = day
            return 200, {"advisory": {}}
        if parts[0] == "deployments" and parts[2] == "scans":
            self.deployments[parts[1]]["packages"] = {
                self.pkg(p): (W.order(p.get("ecosystem", "plain"), p["version"]), p["version"])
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
            return 201, {"plan": {"day": day, "slots": body["slots"],
                                  "upgrades": self.plan(day, body["slots"])}}
        raise AssertionError(path)

    def plan(self, day, slots):
        exposures = [{"deployment_id": dep, "advisory_id": aid, "fix_by": e["fix_by"]}
                     for dep, held in self.open.items() for aid, e in held.items()]
        releases = {p: sorted(k for k in vs if k not in self.yanked.get(p, ()))
                    for p, vs in self.releases.items()}
        frozen = {d for d, spans in self.freezes.items()
                  if any(a <= day <= b for a, b in spans)}
        started = time.perf_counter()
        plan = planner.build_plan(day, slots, self.deployments, releases, self.advisories,
                                  exposures, frozen, self.requires, strategy=self.strategy)
        self.plan_slowest = max(self.plan_slowest, time.perf_counter() - started)
        return [{"deployment_id": d, "ecosystem": p[0], "package": p[1],
                 "version": self.releases[p][k]} for d, p, k in plan]

    def via(self, dep):
        """Top-level packages reaching each package the deployment runs (stage 3)."""
        running = {p: v[0] for p, v in self.deployments[dep]["packages"].items()}
        edges = {p: [d for d, _ in self.requires.get(p, {}).get(k, []) if d in running]
                 for p, k in running.items()}
        required = {d for found in edges.values() for d in found}
        via = {p: set() for p in running}
        for top in sorted(set(running) - required):
            seen, stack = set(), [top]
            while stack:
                p = stack.pop()
                if p not in seen:
                    seen.add(p)
                    via[p].add(top[1])
                    stack.extend(edges[p])
        return {p: sorted(n) for p, n in via.items()}

    def get(self, path, token, **params):  # pylint: disable=unused-argument
        assert path == "/exposures"
        rows = []
        for dep in sorted(self.open):
            tops = self.via(dep) if self.open[dep] else {}
            for aid in sorted(self.open[dep]):
                e = self.open[dep][aid]
                a = self.advisories[aid]
                rows.append({"deployment_id": dep, "advisory_id": aid,
                             "ecosystem": a["package"][0], "package": a["package"][1],
                             "version": e["version"][1], "opened_day": e["opened_day"],
                             "fix_by": e["fix_by"], "exploited": a["exploited_day"] is not None,
                             "overdue": self.day > e["fix_by"], "via": tops[a["package"]]})
        return {"exposures": rows, "has_more": False}


def play(world_mod, quarter, strategy):
    fake = Fake(strategy)
    w = world_mod.World(quarter, fake, 3)
    w.play()
    return w.result.loss, fake.plan_slowest


def seeds(text):
    if "-" in text:
        a, b = text.split("-")
        return list(range(int(a), int(b) + 1))
    return [int(x) for x in text.split(",")]


def main():
    global W  # pylint: disable=global-statement
    ap = argparse.ArgumentParser()
    ap.add_argument("--kickoff", default="C:/dev/band-work/kickoff")
    ap.add_argument("--seeds", default="101-110")
    ap.add_argument("--strategies", default="baseline,lookahead")
    ap.add_argument("--largest", action="store_true", help="spec §2's largest sizes")
    ap.add_argument("--profiles", default="standard,shared,staggered")
    args = ap.parse_args()
    sys.path.insert(0, str(pathlib.Path(args.kickoff) / "challenges/exposure/test"))
    import world_3  # pylint: disable=import-outside-toplevel
    import held  # pylint: disable=import-outside-toplevel
    W = world_3
    strategies = args.strategies.split(",")
    print("profile,seed," + ",".join(f"{s}_loss,{s}_slowest_s" for s in strategies) + ",score")
    for profile in args.profiles.split(","):
        sizes = world_3.largest(profile) if args.largest else {}
        totals = {s: 0 for s in strategies}
        scores = []
        for seed in seeds(args.seeds):
            quarter = world_3.make_quarter(seed, **sizes, profile=profile)
            row, losses = [profile, str(seed)], {}
            for s in strategies:
                try:
                    loss, slowest = play(world_3, quarter, s)
                except world_3.WorldError as error:
                    print(f"{profile},{seed},{s},BROKEN,{error}"[:400], flush=True)
                    loss, slowest = None, 0.0
                losses[s] = loss
                totals[s] += loss or 0
                row += [str(loss), f"{slowest:.3f}"]
            if None in losses.values():
                continue
            sc = held.quarter_score(losses[strategies[-1]], losses[strategies[0]])
            scores.append(sc)
            print(",".join(row) + f",{sc}", flush=True)
        if scores:
            print(f"{profile},mean," + ",".join(f"{totals[s] / len(scores):.0f}," for s in strategies)
                  + f",{sum(scores) / len(scores):.1f}", flush=True)


if __name__ == "__main__":
    main()
