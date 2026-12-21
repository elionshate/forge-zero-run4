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
    if strategy not in STRATEGIES:
        raise ValueError(f"unknown strategy {strategy!r}")
    if slots <= 0:
        return []
    deps, index, groups = _prepare(day, deployments, releases, advisories, exposures)
    if strategy == "baseline":
        return _baseline(day, slots, deps, index, groups)
    return _lookahead(day, slots, deps, index, groups)


def _get(record, name, default=None):
    if isinstance(record, dict):
        return record.get(name, default)
    return getattr(record, name, default)


# --- shared preparation ----------------------------------------------------------------

class _Package:  # pylint: disable=too-few-public-methods
    """A package's sorted releases and, per advisory of it, the release indexes inside the
    advisory's ranges as sorted disjoint half-open intervals [lo, hi)."""
    __slots__ = ("releases", "intervals")

    def __init__(self, releases):
        self.releases = releases
        self.intervals: dict = {}     # advisory id -> [(lo, hi)]

    def add(self, advisory_id, ranges):
        rel = self.releases
        spans = []
        for introduced, fixed in ranges:
            lo = 0 if introduced is None else bisect.bisect_left(rel, tuple(introduced))
            hi = len(rel) if fixed is None else bisect.bisect_left(rel, tuple(fixed))
            if lo < hi:
                spans.append((lo, hi))
        spans.sort()
        merged = []
        for lo, hi in spans:
            if merged and lo <= merged[-1][1]:
                if hi > merged[-1][1]:
                    merged[-1] = (merged[-1][0], hi)
            else:
                merged.append((lo, hi))
        self.intervals[advisory_id] = merged


def _first_outside(spans, start: int) -> int:
    """The lowest release index >= `start` outside `spans` (may equal the release count)."""
    i = start
    for lo, hi in spans:
        if hi <= i:
            continue
        if lo > i:
            break
        i = hi
    return i


def _prepare(day, deployments, releases, advisories, exposures):  # pylint: disable=too-many-locals
    """In-window deployments {id: (criticality, packages)}, per-package indexes with the
    advisories as plain dicts, and the in-window open exposures grouped by what one upgrade
    can touch: {(deployment_id, package): (start, [(advisory_id, fix_by)])}, where `start`
    is the index of the first release newer than the running version."""
    deps = {}
    for i, d in deployments.items():
        if in_window(day, _get(d, "windows")):
            deps[i] = (_get(d, "criticality"), _get(d, "packages") or {})
    index = {}
    advs = {}
    for advisory_id, a in advisories.items():
        package = _get(a, "package")
        pkg = index.get(package)
        if pkg is None:
            pkg = index[package] = _Package(sorted(releases.get(package, ())))
        pkg.add(advisory_id, _get(a, "ranges"))
        advs[advisory_id] = {"package": package, "severity": _get(a, "severity"),
                             "likelihood": _get(a, "likelihood", 0),
                             "exploited_day": _get(a, "exploited_day"),
                             "published_day": _get(a, "published_day")}
    package_of = {advisory_id: a["package"] for advisory_id, a in advs.items()}
    rows = exposures.values() if isinstance(exposures, dict) else exposures
    groups: dict = {}
    starts: dict = {}
    for e in rows:
        if isinstance(e, dict):
            deployment_id, advisory_id, fix_by = e["deployment_id"], e["advisory_id"], e["fix_by"]
        else:
            deployment_id, advisory_id, fix_by = e.deployment_id, e.advisory_id, e.fix_by
        package = package_of[advisory_id]
        key = (deployment_id, package)
        group = groups.get(key, _NEW)
        if group is _NEW:
            d = deps.get(deployment_id)
            running = None if d is None else d[1].get(package)
            if running is None:
                group = groups[key] = None
            else:
                at = (package, running)
                start = starts.get(at)
                if start is None:
                    start = starts[at] = bisect.bisect_right(index[package].releases,
                                                             tuple(running))
                group = groups[key] = (start, [])
        if group is not None:
            group[1].append((advisory_id, fix_by))
    groups = {key: group for key, group in groups.items() if group is not None}
    return deps, (index, advs), groups


_NEW = object()


# --- §14 -------------------------------------------------------------------------------

def _baseline(day, slots, deps, index, groups) -> list:  # pylint: disable=too-many-locals
    """§14 exactly: rank closable in-window exposures by weight, then deployment, then
    advisory; give each (deployment, package) not yet planned the oldest newer closer.

    Walking that ranked list, a (deployment, package) is planned at its first (best-ranked)
    exposure, so keeping each pair's best exposure and sorting the pairs is the same plan."""
    packages, advs = index
    ranked = []
    firsts: dict = {}
    for (deployment_id, package), (start, held) in groups.items():
        pkg = packages[package]
        count = len(pkg.releases)
        criticality = deps[deployment_id][0]
        best = None
        for advisory_id, fix_by in held:
            key = (advisory_id, start)
            target = firsts.get(key)
            if target is None:
                target = firsts[key] = _first_outside(pkg.intervals[advisory_id], start)
            if target >= count:
                continue
            a = advs[advisory_id]
            rank = (-weight(criticality, a["severity"], a["exploited_day"], day, fix_by),
                    deployment_id, advisory_id)
            if best is None or rank < best[0]:
                best = (rank, target)
        if best is not None:
            ranked.append((best[0], package, pkg.releases[best[1]]))
    ranked.sort()
    return [(rank[1], package, target) for rank, package, target in ranked[:slots]]


# --- lookahead ---------------------------------------------------------------------

SCALE = 1000   # expected weights are compared as integers in thousandths


def _exploit_chance(a: dict, day: int) -> float:
    """The chance an advisory not yet flagged is exploited later, given it was not by `day`:
    likelihood per mille, exploitation an exponential delay after publication."""
    p = (a.get("likelihood") or 0) / 1000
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


def _lookahead(day, slots, deps, index, groups) -> list:  # pylint: disable=too-many-locals
    """Greedy by saved loss per slot. Each (deployment, package) in window with a closable
    open exposure is one candidate; its target is the newer released version that maximises
    (expected weight over HORIZON_DAYS of exposures it closes) minus (expected weight of
    known advisories it would newly expose), newest on a tie.

    Criticality multiplies every term, so a candidate's best version does not depend on it:
    the choice is made at criticality 1, cached by (package, start, held exposures), and the
    candidate's value is criticality times that choice's gain."""
    packages, advs = index
    # only whether each horizon day is past fix-by matters, so clamp fix-by to the horizon
    low, high = day - 1, day + HORIZON_DAYS - 1
    unit: dict = {}

    def held_cost(advisory_id, fix_by):
        key = (advisory_id, fix_by)
        cost = unit.get(key)
        if cost is None:
            cost = unit[key] = round(SCALE * _expected_weight(
                1, advs[advisory_id], day, HORIZON_DAYS, fix_by))
        return cost

    def new_cost(advisory_id):
        return held_cost(advisory_id, min(high, day + _days_to_fix(advs[advisory_id]["severity"])))

    choices: dict = {}
    candidates = []
    for (deployment_id, package), (start, held) in groups.items():
        pkg = packages[package]
        if start >= len(pkg.releases):
            continue
        held = sorted((advisory_id, low if fix_by < low else high if fix_by > high else fix_by)
                      for advisory_id, fix_by in held)
        key = (package, start, tuple(held))
        choice = choices.get(key)
        if choice is None:
            choice = choices[key] = _choose(pkg, start, held, held_cost, new_cost)
        if choice is None:
            continue
        gain, target = choice
        candidates.append((-deps[deployment_id][0] * gain, deployment_id, package,
                           pkg.releases[target]))
    candidates.sort()
    return [(deployment_id, package, v) for _, deployment_id, package, v in candidates[:slots]]


def _choose(pkg, start, held, held_cost, new_cost):  # pylint: disable=too-many-locals
    """(gain, release index) of the best target at criticality 1, or None if no newer
    release closes any held exposure. Gain at index i is (cost of all held exposures) minus
    the cost of every advisory whose ranges contain i: a held one stays open, any other
    opens. Between interval boundaries the advisories containing i do not change, so only the
    newest index of each such segment is a candidate (newest wins a tie)."""
    count = len(pkg.releases)
    held_ids = {}
    total = 0
    for advisory_id, fix_by in held:
        cost = held_cost(advisory_id, fix_by)
        held_ids[advisory_id] = cost
        total += cost
    delta: dict = {}      # index -> (cost change, held-count change)
    for advisory_id, spans in pkg.intervals.items():
        if advisory_id in held_ids:
            cost, n = held_ids[advisory_id], 1
        else:
            cost, n = None, 0
        for lo, hi in spans:
            if hi <= start:
                continue
            if cost is None:
                cost = new_cost(advisory_id)
            lo = max(lo, start)
            c, k = delta.get(lo, (0, 0))
            delta[lo] = (c + cost, k + n)
            if hi < count:
                c, k = delta.get(hi, (0, 0))
                delta[hi] = (c - cost, k - n)
    bounds = sorted(delta)
    if not bounds or bounds[0] != start:
        bounds.insert(0, start)
    bounds.append(count)
    best = None
    active = inside_held = 0
    need = len(held_ids)
    for b, nxt in zip(bounds, bounds[1:]):
        c, k = delta.get(b, (0, 0))
        active += c
        inside_held += k
        if inside_held >= need:
            continue          # closes nothing
        candidate = (total - active, nxt - 1)
        if best is None or candidate > best:
            best = candidate
    return best


def _days_to_fix(severity: int) -> int:
    """§9: days from opening to fix-by."""
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180
