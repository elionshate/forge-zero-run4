"""Patch planning (spec §1 rules 3-4, §10, §11, §14) as a pure function over plain data.

Versions are tuples of three ints. Nothing here touches storage or the clock.

Two strategies, chosen with `strategy` (default `DEFAULT_STRATEGY`):

- ``"baseline"`` is §14's starting policy, exactly.
- ``"lookahead"`` treats each (deployment, package) in window as one candidate, scores it by
  the expected weight over the next week (`HORIZON_DAYS`, with overdue and exploitation
  foreseen) of the exposures its target version closes, minus that of the exposures the
  target would newly open, and takes the best `slots` candidates. The target is the newer
  released version with the best score, the newest on a tie. See ARCHITECTURE.md.

Both keep rules 3 and 4: at most `slots` upgrades, at most one per deployment and package,
only deployments in window, only packages they run, only released newer versions, and fewer
than `slots` only when no further allowed upgrade closes an open exposure.
"""
from __future__ import annotations

import bisect
import math
import os

Version = tuple  # (major, minor, patch)

EXPLOITED = 10            # §11
OVERDUE = 5               # §11
EXPLOIT_MEAN_DAYS = 10    # mean delay between publication and exploitation, if any
HORIZON_DAYS = 7         # one window cycle: how far ahead a candidate's weight is foreseen
STRATEGIES = ("baseline", "lookahead")
DEFAULT_STRATEGY = os.environ.get("EXPOSURE_PLANNER", "lookahead")


# --- rules -----------------------------------------------------------------------------

def inside(v: Version, ranges) -> bool:
    """Whether `v` lies inside one of `ranges` [(introduced|None, fixed|None)] (§3)."""
    for introduced, fixed in ranges:
        if (introduced is None or v >= introduced) and (fixed is None or v < fixed):
            return True
    return False


def in_window(day: int, windows) -> bool:
    """§3: whether `day` is one of the deployment's window days."""
    return day % 7 in windows


def weight(criticality: int, severity: int, exploited_day, day: int, fix_by: int) -> int:
    """An open exposure's weight on `day` (§11)."""
    w = criticality * severity
    if exploited_day is not None and exploited_day <= day:
        w *= EXPLOITED
    if day > fix_by:
        w *= OVERDUE
    return w


def _newer(releases_of, running: Version) -> list:
    """Released versions newer than `running`, oldest first (`releases_of` is sorted)."""
    return releases_of[bisect.bisect_right(releases_of, running):]


# --- entry point -----------------------------------------------------------------------

def build_plan(day: int, slots: int, deployments: dict, releases: dict, advisories: dict,  # pylint: disable=too-many-arguments
               exposures: list, strategy: str | None = None) -> list:
    """The day's upgrades as [(deployment_id, package, version)], in plan order.

    deployments: {id: {"criticality", "windows", "packages": {package: version}}}
    releases:    {package: list of versions} (or {package: {version: day}})
    advisories:  {id: {"package", "ranges": [(introduced|None, fixed|None)], "severity",
                       "likelihood", "exploited_day" (None if not flagged),
                       optional "published_day"}}
    exposures:   [{"deployment_id", "advisory_id", "fix_by"}] (the open ones), or a dict
                 whose values are those.
    Each record may also be an object with those attributes (store.py's dataclasses), so the
    service can pass its State's dicts as they are. Nothing passed in is modified.
    """
    strategy = strategy or DEFAULT_STRATEGY
    deployments, releases, advisories, exposures = _plain(deployments, releases, advisories,
                                                          exposures)
    if strategy == "baseline":
        return _baseline(day, slots, deployments, releases, advisories, exposures)
    if strategy == "lookahead":
        return _lookahead(day, slots, deployments, releases, advisories, exposures)
    raise ValueError(f"unknown strategy {strategy!r}")


def _get(record, name, default=None):
    if isinstance(record, dict):
        return record.get(name, default)
    return getattr(record, name, default)


def _plain(deployments, releases, advisories, exposures):
    """The inputs as the plain dicts the strategies read."""
    deps = {i: {"criticality": _get(d, "criticality"), "windows": _get(d, "windows"),
                "packages": _get(d, "packages") or {}} for i, d in deployments.items()}
    rels = {p: sorted(vs) for p, vs in releases.items()}
    advs = {i: {"package": _get(a, "package"),
                "ranges": [tuple(r) for r in _get(a, "ranges")],
                "severity": _get(a, "severity"), "likelihood": _get(a, "likelihood", 0),
                "exploited_day": _get(a, "exploited_day"),
                "published_day": _get(a, "published_day")} for i, a in advisories.items()}
    rows = exposures.values() if isinstance(exposures, dict) else exposures
    exps = [{"deployment_id": _get(e, "deployment_id"), "advisory_id": _get(e, "advisory_id"),
             "fix_by": _get(e, "fix_by")} for e in rows]
    return deps, rels, advs, exps


# --- §14 -------------------------------------------------------------------------------

def _closers(running: Version, newer: list, ranges) -> list:
    return [v for v in newer if not inside(v, ranges)] if newer else []


def _baseline(day, slots, deployments, releases, advisories, exposures) -> list:  # pylint: disable=too-many-arguments,too-many-locals
    """§14 exactly: rank closable in-window exposures by weight, then deployment, then
    advisory; give each (deployment, package) not yet planned the oldest newer closer."""
    if slots <= 0:
        return []
    ranked = []
    for e in exposures:
        deployment_id, advisory_id = e["deployment_id"], e["advisory_id"]
        d = deployments[deployment_id]
        if not in_window(day, d["windows"]):
            continue
        a = advisories[advisory_id]
        package = a["package"]
        running = d["packages"].get(package)
        if running is None:
            continue
        closers = _closers(running, _newer(releases.get(package, ()), running), a["ranges"])
        if not closers:
            continue
        w = weight(d["criticality"], a["severity"], a["exploited_day"], day, e["fix_by"])
        ranked.append((-w, deployment_id, advisory_id, package, closers[0]))
    ranked.sort()
    plan, done = [], set()
    for _, deployment_id, _, package, target in ranked:
        if (deployment_id, package) in done:
            continue
        done.add((deployment_id, package))
        plan.append((deployment_id, package, target))
        if len(plan) >= slots:
            break
    return plan


# --- lookahead ---------------------------------------------------------------------

def _exploit_chance(a: dict, day: int) -> float:
    """The chance an advisory not yet flagged is exploited later, given it was not by `day`:
    likelihood per mille, exploitation an exponential delay after publication."""
    p = a.get("likelihood", 0) / 1000
    published = a.get("published_day")
    if published is None or p <= 0:
        return p
    survive = math.exp(-max(0, day - published) / EXPLOIT_MEAN_DAYS)
    return p * survive / (1 - p + p * survive)


def _expected_weight(criticality, a, day, horizon_days, fix_by) -> float:
    """Expected weight summed over days `day` .. `day + horizon_days - 1`."""
    base = criticality * a["severity"]
    exploited = a["exploited_day"] is not None and a["exploited_day"] <= day
    total = 0.0
    if exploited:
        factor_now = EXPLOITED
        q = 0.0
    else:
        factor_now = 1
        q = _exploit_chance(a, day)
    for t in range(day, day + horizon_days):
        f = factor_now
        if not exploited and t > day and q:
            # chance it has been exploited by day t (exponential delay, mean 10 days)
            hit = q * (1 - math.exp(-(t - day) / EXPLOIT_MEAN_DAYS))
            f = 1 + (EXPLOITED - 1) * hit
        total += base * f * (OVERDUE if t > fix_by else 1)
    return total


def _lookahead(day, slots, deployments, releases, advisories, exposures) -> list:  # pylint: disable=too-many-arguments,too-many-locals
    """Greedy by saved loss per slot. Each (deployment, package) in window with a closable
    open exposure is one candidate; its target is the newer released version that maximises
    (expected weight over HORIZON_DAYS of exposures it closes) minus (expected weight of
    known advisories it would newly expose), newest on a tie."""
    if slots <= 0:
        return []
    by_package: dict = {}
    for advisory_id, a in advisories.items():
        by_package.setdefault(a["package"], []).append(advisory_id)
    groups: dict = {}
    for e in exposures:
        d = deployments[e["deployment_id"]]
        if not in_window(day, d["windows"]):
            continue
        package = advisories[e["advisory_id"]]["package"]
        if package not in d["packages"]:
            continue
        groups.setdefault((e["deployment_id"], package), []).append(e)

    candidates = []
    for (deployment_id, package), group in groups.items():
        d = deployments[deployment_id]
        running = d["packages"][package]
        newer = _newer(releases.get(package, ()), running)
        if not newer:
            continue
        crit = d["criticality"]
        held = {e["advisory_id"] for e in group}
        costs = {e["advisory_id"]: _expected_weight(crit, advisories[e["advisory_id"]], day,
                                                    HORIZON_DAYS, e["fix_by"]) for e in group}
        best = None
        for v in newer:
            closed = [aid for aid in sorted(held) if not inside(v, advisories[aid]["ranges"])]
            if not closed:
                continue
            gain = sum(costs[aid] for aid in closed)
            for aid in by_package.get(package, ()):
                if aid in held:
                    continue
                a = advisories[aid]
                if inside(v, a["ranges"]):
                    # a new exposure, opened today with a fresh fix-by
                    gain -= _expected_weight(crit, a, day, HORIZON_DAYS,
                                             day + _days_to_fix(a["severity"]))
            key = (gain, v)
            if best is None or key > best[0]:
                best = (key, v)
        if best is None:
            continue
        candidates.append((-best[0][0], deployment_id, package, best[1]))
    candidates.sort()
    return [(deployment_id, package, v) for _, deployment_id, package, v in candidates[:slots]]


def _days_to_fix(severity: int) -> int:
    """§9: days from opening to fix-by."""
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180
