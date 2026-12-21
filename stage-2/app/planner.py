"""Patch planning for stage 2 (stage-1 §1 rules 3-4, §10, §11, §14; stage-2 "Plans",
"Yanked releases", "Freezes", "A starting policy") as a pure function over the service state.

A package is a key `(ecosystem, name)` (a bare name is a `plain` package). Versions are opaque
sort keys of the package's ecosystem: they are only compared with each other, and equal keys
are the same version. Nothing here touches storage or the clock.

Slots: an upgrade of a `plain` package takes a slot of its own; the upgrades of one `wren`,
`heron` or `crane` package to the same version take one slot together, on any number of
deployments.

Two strategies, chosen with `strategy` (default `DEFAULT_STRATEGY`, env `EXPOSURE_PLANNER`):

- ``"baseline"`` is the stage-2 starting policy, exactly.
- ``"lookahead"`` values an upgrade by the expected weight over the next week
  (`HORIZON_DAYS`) of the exposures it closes, minus that of the exposures it would open, and
  fills the slots greedily by value per slot. A slot of a shared ecosystem is a (package,
  version) group whose value is the summed gain of every deployment it helps, so one slot
  can close many deployments' exposures. See ARCHITECTURE.md.

Both keep rules 3 and 4 as stage 2 counts them, skip deployments frozen on the plan's day and
never move to a yanked release (the caller leaves those out of `releases`).
"""
from __future__ import annotations

import bisect
import gc
import heapq
import math
import os

EXPLOITED = 10            # §11
OVERDUE = 5               # §11
EXPLOIT_MEAN_DAYS = 10    # mean delay between publication and exploitation, if any
HORIZON_DAYS = 7          # one window cycle: how far ahead a candidate's weight is foreseen
SCALE = 1000              # expected weights are compared as integers in thousandths
PLAIN = "plain"
STRATEGIES = ("baseline", "lookahead")
DEFAULT_STRATEGY = os.environ.get("EXPOSURE_PLANNER", "lookahead")


# --- rules -----------------------------------------------------------------------------

def inside(v, ranges) -> bool:
    """Whether version key `v` lies inside one of `ranges`; each range starts with
    (introduced|None, fixed|None) keys (further items, such as the texts, are ignored)."""
    for r in ranges:
        introduced, fixed = r[0], r[1]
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


def ecosystem_of(package) -> str:
    """The ecosystem of a package key; a bare name is `plain`."""
    return package[0] if isinstance(package, tuple) else PLAIN


def shares_slots(package) -> bool:
    """Stage 2 "Plans": upgrades of a non-plain package to one version share a slot."""
    return ecosystem_of(package) != PLAIN


def slots_taken(upgrades) -> int:
    """The slots a plan's [(deployment_id, package, version)] take."""
    shared = {(p, v) for _, p, v in upgrades if shares_slots(p)}
    return len(shared) + sum(1 for _, p, _ in upgrades if not shares_slots(p))


# --- entry point -----------------------------------------------------------------------

def build_plan(day: int, slots: int, deployments: dict, releases: dict, advisories: dict,  # pylint: disable=too-many-arguments,too-many-positional-arguments
               exposures, frozen=(), strategy: str | None = None) -> list:
    """The day's upgrades as [(deployment_id, package, version key)], in plan order.

    deployments: {id: record with criticality, windows, packages {package: key or (key, text)}}
    releases:    {package: versions that may be upgraded to (yanked ones left out); a list,
                  or a dict keyed by version}
    advisories:  {id: record with package (or ecosystem + package), ranges [(lo, hi, ...)],
                  severity, likelihood, exploited_day, optional published_day}
    exposures:   the open exposures, [record with deployment_id, advisory_id, fix_by] or a
                 dict whose values are those
    frozen:      ids of deployments frozen on `day`
    Records may be dicts or objects (store.py's dataclasses). Nothing passed in is modified.
    """
    strategy = strategy or DEFAULT_STRATEGY
    if strategy not in STRATEGIES:
        raise ValueError(f"unknown strategy {strategy!r}")
    if slots <= 0:
        return []
    collecting = gc.isenabled()
    gc.disable()          # the work allocates many small objects and frees none of them
    try:
        deps, index, groups = _prepare(day, deployments, releases, advisories, exposures,
                                       frozen)
        if strategy == "baseline":
            return _baseline(day, slots, deps, index, groups)
        return _lookahead(day, slots, deps, index, groups)
    finally:
        if collecting:
            gc.enable()


def _get(record, name, default=None):
    if isinstance(record, dict):
        return record.get(name, default)
    return getattr(record, name, default)


def _running(value):
    """A running version given as a key or as (key, text)."""
    if isinstance(value, tuple) and len(value) == 2 and isinstance(value[1], str):
        return value[0]
    return value


def _package_of(a):
    package = _get(a, "package")
    ecosystem = _get(a, "ecosystem")
    if ecosystem is None or isinstance(package, tuple):
        return package
    return (ecosystem, package)


# --- shared preparation ----------------------------------------------------------------

class _Package:  # pylint: disable=too-few-public-methods
    """A package's upgrade targets (sorted keys) and, per advisory of it, the target indexes
    inside the advisory's ranges as sorted disjoint half-open intervals [lo, hi)."""
    __slots__ = ("releases", "intervals", "shared")

    def __init__(self, package, releases):
        self.releases = releases
        self.intervals: dict = {}     # advisory id -> [(lo, hi)]
        self.shared = shares_slots(package)

    def add(self, advisory_id, ranges):
        rel = self.releases
        spans = []
        for r in ranges:
            introduced, fixed = r[0], r[1]
            lo = 0 if introduced is None else bisect.bisect_left(rel, introduced)
            hi = len(rel) if fixed is None else bisect.bisect_left(rel, fixed)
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

    def covers(self, advisory_id, i: int) -> bool:
        """Whether target index `i` lies inside the advisory's ranges."""
        for lo, hi in self.intervals[advisory_id]:
            if lo > i:
                return False
            if i < hi:
                return True
        return False


def _first_outside(spans, start: int) -> int:
    """The lowest index >= `start` outside `spans` (may equal the target count)."""
    i = start
    for lo, hi in spans:
        if hi <= i:
            continue
        if lo > i:
            break
        i = hi
    return i


def _sorted_targets(versions):
    return sorted(versions.keys() if isinstance(versions, dict) else versions)


def _prepare(day, deployments, releases, advisories, exposures, frozen):  # pylint: disable=too-many-locals,too-many-arguments,too-many-positional-arguments
    """In-window, unfrozen deployments {id: (criticality, {package: running key})}, the
    per-package indexes with the advisories as plain dicts, and the open exposures of those
    deployments grouped by what one upgrade touches:
    {(deployment_id, package): (start, [(advisory_id, fix_by)])}, where `start` is the index
    of the first target newer than the running version."""
    frozen = set(frozen or ())
    deps = {}
    for i, d in deployments.items():
        if i not in frozen and in_window(day, _get(d, "windows")):
            deps[i] = (_get(d, "criticality"),
                       {p: _running(v) for p, v in (_get(d, "packages") or {}).items()})
    index = {}
    advs = {}
    for advisory_id, a in advisories.items():
        package = _package_of(a)
        pkg = index.get(package)
        if pkg is None:
            pkg = index[package] = _Package(package, _sorted_targets(releases.get(package, ())))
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
                    start = starts[at] = bisect.bisect_right(index[package].releases, running)
                group = groups[key] = (start, [])
        if group is not None:
            group[1].append((advisory_id, fix_by))
    groups = {key: group for key, group in groups.items()
              if group is not None and group[0] < len(index[key[1]].releases)}
    return deps, (index, advs), groups


_NEW = object()


# --- the starting policy -----------------------------------------------------------------

def _baseline(day, slots, deps, index, groups) -> list:  # pylint: disable=too-many-locals
    """The stage-2 starting policy: walk the closable in-window exposures by weight, then
    deployment, then advisory; for each (deployment, package) not yet planned, add the oldest
    target that closes the exposure and keeps the plan within `slots` slots; pass over an
    exposure no such target closes, and walk on to the end.

    While a slot is free every closable exposure gets its oldest closer, so each pair is
    planned at its best-ranked exposure: pairs are walked in that order until the slots are
    full. After that only an upgrade joining a version already planned for its shared package
    costs nothing; each remaining pair independently takes its best-ranked exposure that such
    a version closes. Those come after, in their exposures' order."""
    packages, advs = index
    firsts: dict = {}
    pairs = []
    for (deployment_id, package), (start, held) in groups.items():
        pkg = packages[package]
        count = len(pkg.releases)
        criticality = deps[deployment_id][0]
        ranked = []
        for advisory_id, fix_by in held:
            key = (advisory_id, start)
            target = firsts.get(key)
            if target is None:
                target = firsts[key] = _first_outside(pkg.intervals[advisory_id], start)
            if target >= count:
                continue
            a = advs[advisory_id]
            ranked.append(((-weight(criticality, a["severity"], a["exploited_day"], day, fix_by),
                            deployment_id, advisory_id), target))
        if ranked:
            ranked.sort()
            pairs.append((ranked[0][0], package, start, ranked))
    pairs.sort(key=lambda p: p[0])
    plan, used, planned = [], 0, {}      # planned: package -> {target index}
    rest = len(pairs)
    for n, (rank, package, start, ranked) in enumerate(pairs):
        if used >= slots:
            rest = n
            break
        target = ranked[0][1]
        pkg = packages[package]
        if pkg.shared:
            mine = planned.setdefault(package, set())
            if target not in mine:
                mine.add(target)
                used += 1
        else:
            used += 1
        plan.append((rank[1], package, pkg.releases[target]))
    else:
        rest = len(pairs)
    late = []
    for rank, package, start, ranked in pairs[rest:]:
        mine = planned.get(package)
        if not mine:
            continue
        pkg = packages[package]
        options = sorted(i for i in mine if i >= start)
        for exposure_rank, _ in ranked:
            advisory_id = exposure_rank[2]
            chosen = next((i for i in options if not pkg.covers(advisory_id, i)), None)
            if chosen is not None:
                late.append((exposure_rank, package, pkg.releases[chosen]))
                break
    late.sort(key=lambda u: u[0])
    return plan + [(rank[1], package, v) for rank, package, v in late]


# --- lookahead ---------------------------------------------------------------------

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


def _days_to_fix(severity: int) -> int:
    """§9: days from opening to fix-by."""
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def _clipped(pkg, start):
    """The advisories' intervals of `pkg` that reach index `start` or above, clipped to it, as
    [(lo, hi, advisory_id)], and the sorted distinct boundaries from `start` to the end."""
    count = len(pkg.releases)
    spans = [(max(lo, start), hi, advisory_id)
             for advisory_id, intervals in pkg.intervals.items()
             for lo, hi in intervals if hi > start]
    bounds = sorted({start, count, *(lo for lo, _, _ in spans), *(hi for _, hi, _ in spans)})
    return spans, bounds


def _segments(pkg, clipped, held, held_cost, new_cost):  # pylint: disable=too-many-locals
    """The gain, at criticality 1, of moving to each target index >= start, as segments
    [(lo, hi, gain or None)]; None where the target closes no held exposure. Gain at index i
    = (cost of all held exposures) minus the cost of every advisory whose ranges contain i:
    a held one stays open, any other opens. `clipped` is `_clipped(pkg, start)`."""
    spans, bounds = clipped
    count = len(pkg.releases)
    held_ids = {}
    total = 0
    for advisory_id, fix_by in held:
        cost = held_cost(advisory_id, fix_by)
        held_ids[advisory_id] = cost
        total += cost
    dc = [0] * (count + 1)
    dk = [0] * (count + 1)
    for lo, hi, advisory_id in spans:
        cost = held_ids.get(advisory_id)
        if cost is None:
            cost = new_cost(advisory_id)
        else:
            dk[lo] += 1
            dk[hi] -= 1
        dc[lo] += cost
        dc[hi] -= cost
    segments = []
    active = inside_held = 0
    need = len(held_ids)
    for b, nxt in zip(bounds, bounds[1:]):
        active += dc[b]
        inside_held += dk[b]
        segments.append((b, nxt, None if inside_held >= need else total - active))
    return segments


def _best(segments):
    """(gain, index) of the best closing target, the newest on a tie, or None."""
    best = None
    for _, hi, gain in segments:
        if gain is not None and (best is None or (gain, hi - 1) > best):
            best = (gain, hi - 1)
    return best


def _gain_at(segments, i):
    for lo, hi, gain in segments:
        if lo <= i < hi:
            return gain
    return None


def _lookahead(day, slots, deps, index, groups) -> list:  # pylint: disable=too-many-locals,too-many-statements,too-many-branches
    """Greedy by saved loss per slot.

    A plain (deployment, package) is one candidate taking one slot: its best target's gain
    times the deployment's criticality. A shared package is one candidate per target version:
    every deployment it would improve joins, and its value is the summed improvement. The
    deployments of a shared package that run the same version with the same exposures form a
    class with one gain curve (criticality multiplies every term), so a package's value per
    target is kept as an array updated when a class changes version. Picks are popped from a
    heap by value; a shared package is re-scored after each of its picks. Once no pick has a
    positive value, rule 4 is filled: while a slot is free, every pair a target still closes
    gets one, joining a version already planned for its package when that closes it."""
    packages, advs = index
    low, high = day - 1, day + HORIZON_DAYS - 1
    tables: dict = {}             # advisory id -> cost by clamped fix-by - low

    def held_cost(advisory_id, fix_by):
        table = tables.get(advisory_id)
        if table is None:
            table = tables[advisory_id] = [None] * (high - low + 1)
        cost = table[fix_by - low]
        if cost is None:
            cost = table[fix_by - low] = round(SCALE * _expected_weight(
                1, advs[advisory_id], day, HORIZON_DAYS, fix_by))
        return cost

    def new_cost(advisory_id):
        cost = new_costs.get(advisory_id)
        if cost is None:
            cost = new_costs[advisory_id] = held_cost(
                advisory_id, min(high, day + _days_to_fix(advs[advisory_id]["severity"])))
        return cost

    curves: dict = {}
    clips: dict = {}
    new_costs: dict = {}
    plain = []                    # (-value, deployment_id, package, index, segments)
    classes: dict = {}            # shared package -> {class key: [criticality sum, deps, segs]}
    for (deployment_id, package), (start, held) in groups.items():
        held = tuple(sorted((advisory_id, low if f < low else high if f > high else f)
                            for advisory_id, f in held))
        key = (package, start, held)
        segs = curves.get(key)
        if segs is None:
            clip = clips.get((package, start))
            if clip is None:
                clip = clips[(package, start)] = _clipped(packages[package], start)
            segs = curves[key] = _segments(packages[package], clip, held, held_cost, new_cost)
        criticality = deps[deployment_id][0]
        if packages[package].shared:
            cls = classes.setdefault(package, {}).get(key)
            if cls is None:
                cls = classes[package][key] = [0, [], segs]
            cls[0] += criticality
            cls[1].append(deployment_id)
        else:
            best = _best(segs)
            if best is not None:
                plain.append((-criticality * best[0], deployment_id, package, best[1], segs))

    # state of shared packages
    current: dict = {}            # (package, class key) -> (index, gain) assigned
    members: dict = {}            # (package, index) -> number of deployments planned there
    order: list = []              # picks in order: ("p", deployment_id, package, index) or
                                  # ("s", package, index)
    values: dict = {}             # package -> value array over targets
    stamp: dict = {}

    def score(package):
        count = len(packages[package].releases)
        diff = [0] * (count + 1)
        for key, (csum, _, segs) in classes[package].items():
            was = current.get((package, key))
            now = 0 if was is None else was[1]
            for lo, hi, gain in segs:
                if gain is not None and gain > now:
                    up = (gain - now) * csum
                    diff[lo] += up
                    diff[hi] -= up
        v = [0] * count
        run = 0
        for i in range(count):
            run += diff[i]
            v[i] = run
        values[package] = v
        return v

    heap = [(value, 0, deployment_id, str(package), index, package)
            for value, deployment_id, package, index, _ in plain]
    for package in classes:
        v = score(package)
        best = max(range(len(v)), key=lambda i: (v[i], i), default=None)
        if best is not None and v[best] > 0:
            stamp[package] = 0
            heap.append((-v[best], 1, "", str(package), best, package))
    heapq.heapify(heap)
    used = 0
    taken_plain = set()
    while heap and used < slots:
        value, kind, deployment_id, _, i, package = heapq.heappop(heap)
        if value >= 0:
            break
        if kind == 0:
            used += 1
            taken_plain.add((deployment_id, package))
            order.append(("p", deployment_id, package, i))
            continue
        v = values[package]
        if -value != v[i] or (package, i) in members:
            continue                                    # stale entry
        used += 1
        order.append(("s", package, i))
        members[(package, i)] = 0
        for key, (csum, deps_of, segs) in classes[package].items():
            gain = _gain_at(segs, i)
            was = current.get((package, key))
            now = 0 if was is None else was[1]
            if gain is None or gain <= now:
                continue
            if was is not None:
                members[(package, was[0])] -= len(deps_of)
                if members[(package, was[0])] == 0:
                    used -= 1                           # that version lost every deployment
            current[(package, key)] = (i, gain)
            members[(package, i)] += len(deps_of)
        v = score(package)
        best = max(range(len(v)), key=lambda j: (v[j], j), default=None)
        if best is not None and v[best] > 0:
            heapq.heappush(heap, (-v[best], 1, "", str(package), best, package))

    # assemble, then fill rule 4
    planned_at: dict = {}         # (deployment_id, package) -> index
    for (package, key), (i, _) in current.items():
        for deployment_id in classes[package][key][1]:
            planned_at[(deployment_id, package)] = i
    for pick in order:
        if pick[0] == "p":
            planned_at[(pick[1], pick[2])] = pick[3]
    live = {(p, i) for (p, i), n in members.items() if n > 0}
    used = len(live) + len(taken_plain)
    extra = []
    # Rule 4 and ledger S21: a pair still unplanned joins, for free, a version already
    # planned for its shared package when that closes one of its exposures, whether or not a
    # slot is left; while a slot is free, any other pair a target closes takes one.
    rest = []
    for (deployment_id, package), (start, held) in groups.items():
        if (deployment_id, package) in planned_at:
            continue
        held = tuple(sorted((a, low if f < low else high if f > high else f)
                            for a, f in held))
        segs = curves[(package, start, held)]
        best = _best(segs)
        if best is not None:
            rest.append((-deps[deployment_id][0] * best[0], deployment_id, str(package),
                         package, segs, best[1]))
    rest.sort(key=lambda r: r[:3])
    versions_of: dict = {}
    for package, i in live:
        versions_of.setdefault(package, set()).add(i)

    def join(deployment_id, package, segs):
        joins = [(g, i) for i in versions_of.get(package, ())
                 if (g := _gain_at(segs, i)) is not None]
        if not joins:
            return False
        planned_at[(deployment_id, package)] = max(joins)[1]
        extra.append((deployment_id, package))
        return True

    waiting = []
    for item in rest:
        _, deployment_id, _, package, segs, best = item
        shared = packages[package].shared
        if shared and join(deployment_id, package, segs):
            continue
        if used >= slots:
            waiting.append(item)
            continue
        used += 1
        planned_at[(deployment_id, package)] = best
        extra.append((deployment_id, package))
        if shared:
            versions_of.setdefault(package, set()).add(best)
    for _, deployment_id, _, package, segs, _ in waiting:   # versions planned since
        if packages[package].shared:
            join(deployment_id, package, segs)

    # shared packages: each picked version's deployments, in pick order
    by_version: dict = {}
    for (deployment_id, package), i in planned_at.items():
        by_version.setdefault((package, i), []).append(deployment_id)
    extra_set = set(extra)
    plan = []
    for pick in order:
        if pick[0] == "p":
            plan.append((pick[1], pick[2], packages[pick[2]].releases[pick[3]]))
            continue
        _, package, i = pick
        for deployment_id in sorted(by_version.get((package, i), ())):
            if (deployment_id, package) not in extra_set and \
                    (deployment_id, package) not in taken_plain:
                plan.append((deployment_id, package, packages[package].releases[i]))
    for deployment_id, package in extra:
        plan.append((deployment_id, package,
                     packages[package].releases[planned_at[(deployment_id, package)]]))
    return plan
