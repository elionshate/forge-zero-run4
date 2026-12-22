"""Measure stage-4 planner strategies on world_4 quarters (every profile) without HTTP.

The stand-in service answers `GET /exposures` with what the simulator itself expects (its
`shown()`), so the run measures the planner only. `POST /plans` gets the planner's inputs the
way the stage-4 service gives them (interface D22):
- each deployment as last reported;
- current advisories, withdrawn ones with no ranges;
- open exposures with `fix_by` for the plan's day and `accepted_until`;
- released, not yanked versions, their requirements, and freezes.
The simulator checks rules 3 and 4 (accepted exposures not owed), fails some upgrades, reports
some scans late, and scores the true loss.

    python stage-4/bench/planner_bench4.py --seeds 101-110 --profiles standard,shared,staggered,interrupted
"""
from __future__ import annotations

import argparse
import pathlib
import sys
import time

HERE = pathlib.Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1]))
from app import planner  # noqa: E402  pylint: disable=wrong-import-position

W = None   # world_4, imported in main()


class Fake:  # pylint: disable=too-many-instance-attributes
    """Just enough of a stage-4 service for World.play."""

    def __init__(self, strategy):
        self.strategy = strategy
        self.world = None
        self.plan_slowest = 0.0

    def close(self):
        pass

    def reset(self, body):  # pylint: disable=unused-argument
        self.releases = {}      # pkg -> {key: text}
        self.yanked = {}        # pkg -> set(key)
        self.freezes = {}       # deployment -> [(from, until)]
        self.requires = {}      # (pkg, key) -> [(dep pkg, lo, hi)]

    @staticmethod
    def pkg(body):
        return (body.get("ecosystem", "plain"), body["package"])

    def post(self, path, token, body, key):  # pylint: disable=unused-argument
        day = body["day"]
        parts = path.strip("/").split("/")
        if parts[0] == "releases":
            p = self.pkg(body)
            k = W.order(p[0], body["version"])
            self.releases.setdefault(p, {}).setdefault(k, body["version"])
            self.requires.setdefault((p, k), tuple(
                ((p[0], r["package"]),
                 (W.order(p[0], r["range"]["introduced"]) if r["range"]["introduced"] else None,
                  W.order(p[0], r["range"]["fixed"]) if r["range"]["fixed"] else None))
                for r in body.get("requires", [])))
            return 201, {"release": body}
        if parts[0] == "yanks":
            p = self.pkg(body)
            self.yanked.setdefault(p, set()).add(W.order(p[0], body["version"]))
            return 200, {"yank": body}
        if parts[0] == "freezes":
            self.freezes.setdefault(body["deployment_id"], []).append((body["from"],
                                                                       body["until"]))
            return 201, {"freeze": body}
        if parts[0] == "plans":
            return 201, {"plan": {"day": day, "slots": body["slots"],
                                  "upgrades": self.plan(day, body["slots"])}}
        if parts[0] == "advisories" and len(parts) == 1:
            return 201, {"advisory": body}
        if parts[0] == "acceptances":
            return 201, {"acceptance": body}
        return 200, {}

    def plan(self, day, slots):
        w = self.world
        deployments = {}
        for d, row in w.deployments.items():
            running = w.reported.get(d) or {}
            deployments[d] = {"criticality": row["criticality"], "windows": list(row["windows"]),
                              "packages": {tuple(k.split("/")): W.order(k.split("/")[0], v)
                                           for k, v in running.items()}}
        advisories = {}
        for aid, a in w.advisories.items():
            eco = a.get("ecosystem", "plain")
            ranges = [] if aid in w.gone else [
                (W.order(eco, r["introduced"]) if r["introduced"] else None,
                 W.order(eco, r["fixed"]) if r["fixed"] else None) for r in a["ranges"]]
            advisories[aid] = {"ecosystem": eco, "package": a["package"], "ranges": ranges,
                               "severity": a["severity"], "likelihood": a["likelihood"],
                               "exploited_day": a["exploited_day"], "published_day": a["day"]}
        exposures = [{"deployment_id": r["deployment_id"], "advisory_id": r["advisory_id"],
                      "fix_by": r["fix_by"], "accepted_until": r["accepted_until"]}
                     for r in w.shown()]
        releases = {p: sorted(k for k in vs if k not in self.yanked.get(p, ()))
                    for p, vs in self.releases.items()}
        frozen = {d for d, spans in self.freezes.items()
                  if any(a <= day <= b for a, b in spans)}
        requires = {pk: tuple(planner_requirement(dep, lo, hi) for dep, (lo, hi) in rows)
                    for pk, rows in self.requires.items() if rows}
        started = time.perf_counter()
        plan = planner.build_plan(day, slots, deployments, releases, advisories,
                                  exposures, frozen, requires, strategy=self.strategy)
        self.plan_slowest = max(self.plan_slowest, time.perf_counter() - started)
        return [{"deployment_id": d, "ecosystem": p[0], "package": p[1],
                 "version": self.releases[p][k]} for d, p, k in plan]

    def get(self, path, token, **params):  # pylint: disable=unused-argument
        assert path == "/exposures"
        return {"exposures": self.world.shown(), "has_more": False}


def planner_requirement(dep, lo, hi):
    return {"package": dep, "range": {"introduced": lo, "fixed": hi}}


def play(quarter, strategy):
    fake = Fake(strategy)

    class Bound(W.World):  # pylint: disable=too-few-public-methods
        def __init__(self, *args):
            fake.world = self
            super().__init__(*args)
    w = Bound(quarter, fake, 4)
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
    ap.add_argument("--profiles", default="standard,shared,staggered,interrupted")
    args = ap.parse_args()
    sys.path.insert(0, str(pathlib.Path(args.kickoff) / "challenges/exposure/test"))
    import world_4  # pylint: disable=import-outside-toplevel
    import held  # pylint: disable=import-outside-toplevel
    W = world_4
    strategies = args.strategies.split(",")
    print("profile,seed," + ",".join(f"{s}_loss,{s}_slowest_s" for s in strategies) + ",score",
          flush=True)
    for profile in args.profiles.split(","):
        sizes = world_4.largest("shared" if profile == "interrupted" else profile) \
            if args.largest else {}
        totals = {s: 0 for s in strategies}
        scores = []
        for seed in seeds(args.seeds):
            quarter = world_4.make_quarter(seed, **sizes, profile=profile)
            row, losses = [profile, str(seed)], {}
            for s in strategies:
                try:
                    loss, slowest = play(quarter, s)
                except world_4.WorldError as error:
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
