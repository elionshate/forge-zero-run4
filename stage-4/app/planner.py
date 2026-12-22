"""Patch planning for stage 3 (stage-1 §1 rules 3-4, §10, §11, §14; stage-2 "Plans",
"Yanked releases", "Freezes"; stage-3 "Requirements", "Plans", "A starting policy") as a pure
function over the service state.

Stage 3: a release may require versions of other packages. Rule 3 also asks that, once a
deployment's upgrades in the plan are carried out together, every requirement of or on an
upgraded package holds; rule 4 counts sets of upgrades of one deployment.

A package is a key `(ecosystem, name)` (a bare name is a `plain` package). Versions are opaque
sort keys of the package's ecosystem: they are only compared with each other, and equal keys
are the same version. Nothing here touches storage or the clock.

Slots: an upgrade of a `plain` package takes a slot of its own; the upgrades of one `wren`,
`heron` or `crane` package to the same version take one slot together, on any number of
deployments.

Two strategies, chosen with `strategy` (default `DEFAULT_STRATEGY`, env `EXPOSURE_PLANNER`):

- ``"baseline"`` is the stage-3 starting policy, exactly.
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
import time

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
               exposures, frozen=(), requires=None, strategy: str | None = None) -> list:
    """The day's upgrades as [(deployment_id, package, version key)], in plan order.

    deployments: {id: record with criticality, windows, packages {package: key or (key, text)}}
    releases:    {package: versions that may be upgraded to (yanked ones left out); a list,
                  or a dict keyed by version}
    advisories:  {id: record with package (or ecosystem + package), ranges [(lo, hi, ...)],
                  severity, likelihood, exploited_day, optional published_day}
    exposures:   the open exposures, [record with deployment_id, advisory_id, fix_by] or a
                 dict whose values are those
    frozen:      ids of deployments frozen on `day`
    requires:    what each release requires: State.requires {(package, key):
                 (requires.Requirement, ...)}, or {package: {version key: [(required
                 package name or key, (lo, hi, ...))]}}, or a function (package, key) -> that
                 list; None or {} means no requirements (stage 2)
    Records may be dicts or objects (store.py's dataclasses). Nothing passed in is modified.
    """
    strategy = strategy or DEFAULT_STRATEGY
    if strategy not in STRATEGIES:
        raise ValueError(f"unknown strategy {strategy!r}")
    if slots <= 0:
        return []
    started = time.perf_counter()
    collecting = gc.isenabled()
    gc.disable()          # the work allocates many small objects and frees none of them
    try:
        deps, index, groups = _prepare(day, deployments, releases, advisories, exposures,
                                       frozen)
        if strategy == "baseline":
            return _baseline(day, slots, deps, index, groups, releases, requires)
        return _lookahead(day, slots, deps, index, groups, releases, requires,
                          started + BUDGET_S)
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
    {(deployment_id, package): (start, [(advisory_id, fix_by, accepted_until)])}, where
    `start` is the index of the first target newer than the running version and
    `accepted_until` is None unless the exposure is accepted on `day` (stage 4)."""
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
            until = e.get("accepted_until")
        else:
            deployment_id, advisory_id, fix_by = e.deployment_id, e.advisory_id, e.fix_by
            until = getattr(e, "accepted_until", None)
        if advisory_id not in package_of:
            continue                      # a withdrawn advisory left out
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
            group[1].append((advisory_id, fix_by, until))
    groups = {key: group for key, group in groups.items()
              if group is not None and group[0] < len(index[key[1]].releases)}
    return deps, (index, advs), groups


_NEW = object()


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


def _expected_weight(criticality, a, day, horizon_days, fix_by, until=None) -> float:  # pylint: disable=too-many-arguments,too-many-positional-arguments
    """Expected weight summed over days `day` .. `day + horizon_days - 1`; an exposure
    accepted until day `until` weighs 0 up to that day (stage 4)."""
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
        if until is not None and t <= until:
            continue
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
    [(lo, hi, gain or None)]; None where the target closes no held exposure that is not
    accepted (stage 4: rule 4 does not count accepted ones). Gain at index i
    = (cost of all held exposures) minus the cost of every advisory whose ranges contain i:
    a held one stays open, any other opens. `clipped` is `_clipped(pkg, start)`."""
    spans, bounds = clipped
    count = len(pkg.releases)
    held_ids = {}
    owed = set()                  # held exposures not accepted: only these count as closed
    total = 0
    for advisory_id, fix_by, until in held:
        cost = held_cost(advisory_id, fix_by, until)
        held_ids[advisory_id] = cost
        total += cost
        if until is None:
            owed.add(advisory_id)
    dc = [0] * (count + 1)
    dk = [0] * (count + 1)
    for lo, hi, advisory_id in spans:
        cost = held_ids.get(advisory_id)
        if cost is None:
            cost = new_cost(advisory_id)
        elif advisory_id in owed:
            dk[lo] += 1
            dk[hi] -= 1
        dc[lo] += cost
        dc[hi] -= cost
    segments = []
    active = inside_held = 0
    need = len(owed)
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


# --- requirements (stage 3) ------------------------------------------------------------

def _holds(v, lo, hi) -> bool:
    """Whether a requirement's range [lo, hi) holds for version `v` (None: not running)."""
    return v is not None and (lo is None or v >= lo) and (hi is None or v < hi)


class _Needs:  # pylint: disable=too-few-public-methods
    """What a release requires: `needs(package, key)` -> ((required package, lo, hi), ...).
    `requires` is State.requires {(package, key): (requires.Requirement, ...)}, or
    {package: {version key: [requirement]}}, or a function (package, key) -> [requirement];
    a requirement is a Requirement, (package, range) or {"package", "range"}, its package a
    name of the same ecosystem or a package key, its range (lo, hi, ...) or {"introduced",
    "fixed"} of keys."""

    def __init__(self, requires):
        self.raw = requires
        self.cache: dict = {}

    def __call__(self, package, key):
        k = (package, key)
        got = self.cache.get(k)
        if got is None:
            got = self.cache[k] = self._load(package, key)
        return got

    def _load(self, package, key):
        raw = self.raw
        if raw is None:
            return ()
        if callable(raw):
            rows = raw(package, key)
        else:
            rows = raw.get((package, key))
            if rows is None:
                of = raw.get(package)
                rows = of.get(key) if isinstance(of, dict) else None
        if not rows:
            return ()
        out = []
        for r in rows:
            if hasattr(r, "hi") and hasattr(r, "pkg"):      # requires.Requirement (State.requires)
                dep, lo, hi = r.pkg, r.lo, r.hi
                if not isinstance(dep, tuple) and isinstance(package, tuple):
                    dep = (package[0], dep)
                out.append((dep, lo, hi))
                continue
            if isinstance(r, dict):
                dep, wanted = r["package"], r["range"]
            else:
                dep, wanted = r[0], r[1]
            if not isinstance(dep, tuple) and isinstance(package, tuple):
                dep = (package[0], dep)
            if isinstance(wanted, dict):
                lo, hi = wanted.get("introduced"), wanted.get("fixed")
            else:
                lo, hi = wanted[0], wanted[1]
            out.append((dep, lo, hi))
        return tuple(out)


class _Ctx:  # pylint: disable=too-few-public-methods
    """A deployment in a plan: what it runs and the requirements between those packages."""
    __slots__ = ("id", "crit", "running", "needs", "_users")

    def __init__(self, deployment_id, crit, running, needs):
        self.id, self.crit, self.running, self.needs = deployment_id, crit, running, needs
        self._users = None

    def users(self):
        """{package: [(package that requires it, lo, hi)]} among what the deployment runs."""
        if self._users is None:
            users: dict = {}
            for q, v in self.running.items():
                for dep, lo, hi in self.needs(q, v):
                    users.setdefault(dep, []).append((q, lo, hi))
            self._users = users
        return self._users

    def broken(self, moves):
        """Stage-3 rule 3 for `moves` {package: key} carried out together: the first
        requirement of or on a moved package that does not hold, as (holder, required, lo,
        hi), or None."""
        running, needs = self.running, self.needs
        cache = needs.cache
        for q, v in moves.items():
            rows = cache.get((q, v))
            if rows is None:
                rows = needs(q, v)
            for dep, lo, hi in rows:
                w = moves.get(dep)
                if w is None:
                    w = running.get(dep)
                    if w is None:
                        return q, dep, lo, hi
                if (lo is not None and w < lo) or (hi is not None and not w < hi):
                    return q, dep, lo, hi
        users = self._users if self._users is not None else self.users()
        for p, v in moves.items():
            for q, lo, hi in users.get(p, ()):
                if (lo is not None and v < lo) or (hi is not None and not v < hi):
                    if q not in moves:
                        return q, p, lo, hi
        return None


    def joins(self, base, package, key) -> bool:
        """Whether moving `package` to `key` can join the deployment's `base` moves (which
        rule 3 allows together) under rule 3: the same as broken({**base, package: key}) is
        None, checking only the requirements the new move touches."""
        cache = self.needs.cache
        rows = cache.get((package, key))
        if rows is None:
            rows = self.needs(package, key)
        running = self.running
        for dep, lo, hi in rows:                       # of the moved package
            w = base.get(dep) if base else None
            if w is None:
                w = running.get(dep)
                if w is None:
                    return False
            if (lo is not None and w < lo) or (hi is not None and not w < hi):
                return False
        users = self._users if self._users is not None else self.users()
        for q, lo, hi in users.get(package, ()):        # on it, by packages not moved
            if (lo is not None and key < lo) or (hi is not None and not key < hi):
                if not base or q not in base:
                    return False
        if base:
            for q, v in base.items():                  # on it, by moved packages
                rows = cache.get((q, v))
                if rows is None:
                    rows = self.needs(q, v)
                for dep, lo, hi in rows:
                    if dep == package and ((lo is not None and key < lo) or
                                           (hi is not None and not key < hi)):
                        return False
        return True


def _search(ctx, base, first, newer, fits, cap, limit=None, newest_first=False, pool=None):  # pylint: disable=too-many-arguments,too-many-positional-arguments
    """A set of upgrades of `ctx` {package: key} that contains `first` (package, key), can
    join the deployment's planned `base` moves under rule 3, and `fits` the plan's slots, or
    None. A requirement left broken is mended by moving the required package into its range
    or the requiring one to a newer release, each package at most once and never one already
    planned; `limit` bounds the set's size, `cap` the nodes visited, and `pool`, a one-item
    list, a node budget shared by several searches."""
    seen: set = set()
    budget = [cap]
    if pool is None:
        pool = [cap]

    def search(chosen):
        frozen = frozenset(chosen.items())
        if frozen in seen or budget[0] <= 0 or pool[0] <= 0:
            return None
        seen.add(frozen)
        budget[0] -= 1
        pool[0] -= 1
        if not fits(chosen):
            return None
        problem = ctx.broken({**base, **chosen})
        if problem is None:
            return chosen
        if limit is not None and len(chosen) >= limit:
            return None
        holder, dep, lo, hi = problem
        options = []
        if dep not in chosen and dep not in base:
            options += [(dep, v) for v in newer(ctx, dep) if _holds(v, lo, hi)]
        if holder not in chosen and holder not in base:
            options += [(holder, v) for v in newer(ctx, holder)]
        if newest_first:
            options.sort(key=lambda o: o[1], reverse=True)
        for package, v in options:
            found = search({**chosen, package: v})
            if found:
                return found
        return None

    return search({first[0]: first[1]})


class _Plan:
    """A plan being built: each deployment's moves, the shared versions planned, slots used,
    and the upgrades in order."""

    def __init__(self, slots):
        self.slots = slots
        self.moves: dict = {}          # deployment -> {package: key}
        self.shared: set = set()       # (package, key) of shared ecosystems planned
        self.used = 0
        self.order: list = []

    def cost(self, chosen) -> int:
        """Slots `chosen` {package: key} of one deployment would add."""
        shared, n = self.shared, 0
        for p, k in chosen.items():
            if p.__class__ is not tuple or p[0] == PLAIN or (p, k) not in shared:
                n += 1
        return n

    def fits(self, chosen) -> bool:
        return self.used + len(chosen) <= self.slots or \
            self.used + self.cost(chosen) <= self.slots

    def add(self, deployment_id, chosen) -> None:
        self.used += self.cost(chosen)
        mine = self.moves.setdefault(deployment_id, {})
        for p in sorted(chosen, key=str):
            k = chosen[p]
            if shares_slots(p):
                self.shared.add((p, k))
            mine[p] = k
            self.order.append((deployment_id, p, k))


def _contexts(deps, requires):
    needs = _Needs(requires)
    return {d: _Ctx(d, crit, running, needs) for d, (crit, running) in deps.items()}


def _target_lists(releases, packages):
    lists: dict = {}

    def targets(package):
        got = lists.get(package)
        if got is None:
            pkg = packages.get(package)
            got = lists[package] = pkg.releases if pkg is not None else \
                _sorted_targets(releases.get(package, ()))
        return got

    def newer(ctx, package):
        running = ctx.running.get(package)
        if running is None:
            return []
        t = targets(package)
        return t[bisect.bisect_right(t, running):]

    return targets, newer


# --- the starting policy (stage 3) ---------------------------------------------------------

SEARCH_CAP = 400          # nodes per set search


def _baseline(day, slots, deps, index, groups, releases, requires) -> list:  # pylint: disable=too-many-locals,too-many-arguments,too-many-positional-arguments,too-many-statements
    """The stage-3 starting policy. Walk the closable in-window exposures by weight, then
    deployment, then advisory; for each (deployment, package) not yet planned, add the oldest
    version that closes the exposure, that rule 3 allows to join the plan and that keeps it
    within `slots`. When a walk adds an upgrade, walk again. When a walk adds nothing, take
    the first exposure some set of upgrades of its deployment, allowed together, would close;
    add such a set with the fewest upgrades and walk again. Stop when there is none."""
    packages, advs = index
    ctxs = _contexts(deps, requires)
    _, newer = _target_lists(releases, packages)
    ranked = []
    for (deployment_id, package), (start, held) in groups.items():
        pkg = packages[package]
        criticality = deps[deployment_id][0]
        for advisory_id, fix_by, until in held:
            if until is not None:         # accepted on the plan's day: left off the list
                continue
            if _first_outside(pkg.intervals[advisory_id], start) >= len(pkg.releases):
                continue
            a = advs[advisory_id]
            ranked.append((-weight(criticality, a["severity"], a["exploited_day"], day, fix_by),
                           deployment_id, advisory_id, package, start))
    ranked.sort(key=lambda r: r[:3])
    plan = _Plan(slots)

    def closers(package, advisory_id, start):
        pkg = packages[package]
        i = start
        count = len(pkg.releases)
        while i < count:
            i = _first_outside(pkg.intervals[advisory_id], i)
            if i >= count:
                return
            yield pkg.releases[i]
            i += 1

    planned_of: dict = {}         # shared package -> sorted planned keys

    def candidates(package, advisory_id, start):
        """Closing keys worth trying: once the slots are full, only planned shared ones."""
        if plan.used < slots:
            return closers(package, advisory_id, start)
        pkg = packages[package]
        return [k for k in planned_of.get(package, ())
                if bisect.bisect_left(pkg.releases, k) >= start
                and not pkg.covers(advisory_id, bisect.bisect_left(pkg.releases, k))]

    runs_of: dict = {}            # shared package -> deployments running it
    for deployment_id, (_, running) in deps.items():
        for p in running:
            if shares_slots(p):
                runs_of.setdefault(p, []).append(deployment_id)
    version: dict = {}            # deployment -> changes that can turn a failed try around

    moved: dict = {}              # deployment -> changes to its own moves

    def add(deployment_id, chosen):
        version[deployment_id] = version.get(deployment_id, 0) + 1
        moved[deployment_id] = moved.get(deployment_id, 0) + 1
        for p, k in chosen.items():
            if shares_slots(p) and (p, k) not in plan.shared:
                # a new planned version can only help a set of a deployment that runs an
                # older version of the package
                for d in runs_of.get(p, ()):
                    if deps[d][1][p] < k:
                        version[d] = version.get(d, 0) + 1
        plan.add(deployment_id, chosen)
        for p, k in chosen.items():
            if shares_slots(p):
                keys = planned_of.setdefault(p, [])
                if k not in keys:
                    bisect.insort(keys, k)

    # A failed try is retried only after something it depends on changed: the deployment's
    # moves, a new planned version of a shared package it runs, or the slots filling up
    # (slots used only grow, so a try that did not fit never fits later otherwise).
    # Entries: [deployment, advisory, package, start, shared, single failed at, set failed at]
    entries = [[r[1], r[2], r[3], r[4], shares_slots(r[3]), None, None] for r in ranked]
    was_full = [False]

    def single(deployment_id, package, advisory_id, start):
        ctx = ctxs[deployment_id]
        base = plan.moves.get(deployment_id, {})
        for key in candidates(package, advisory_id, start):
            if ctx.joins(base, package, key):
                return key
        return None

    def newer_now(ctx, package):
        got = newer(ctx, package)
        if plan.used >= slots:            # full: only moves to planned shared versions fit
            return [v for v in got if (package, v) in plan.shared]
        return got

    def filled():
        if not was_full[0] and plan.used >= slots:
            was_full[0] = True
            for e in entries:
                e[5] = e[6] = None
        return was_full[0]

    moves = plan.moves
    while True:
        full = filled()
        # entries that can never add again drop out: package planned on the deployment, or a
        # plain package once the slots are full
        entries = [e for e in entries if e[2] not in moves.get(e[0], ()) and (e[4] or not full)]
        added = False
        # a single move depends on the deployment's moves, and once the slots are full on
        # the planned versions of its package
        for e in entries:
            deployment_id, package = e[0], e[2]
            mark = moved.get(deployment_id, 0)
            if was_full[0]:
                mark = (mark, len(planned_of.get(package, ())))
            if e[5] == mark:
                continue
            mine = moves.get(deployment_id)
            if mine and package in mine:
                continue
            if plan.used >= slots:
                if package not in planned_of:
                    continue
                if filled():
                    mark = (moved.get(deployment_id, 0), len(planned_of.get(package, ())))
            key = single(deployment_id, package, e[1], e[3])
            if key is not None:
                add(deployment_id, {package: key})
                added = True
            else:
                e[5] = mark
        if added:
            continue
        found = None
        for e in entries:
            deployment_id = e[0]
            mark = version.get(deployment_id, 0)
            if e[6] == mark:
                continue
            package = e[2]
            if package in moves.get(deployment_id, ()):
                continue
            if plan.used >= slots and package not in planned_of:
                continue
            found = _fewest(ctxs[deployment_id], plan, package, e[1],
                            list(candidates(package, e[1], e[3])), newer_now)
            if found:
                add(deployment_id, found)
                break
            e[6] = mark
        if not found:
            return plan.order


def _fewest(ctx, plan, package, advisory_id, keys, newer, most=6):  # pylint: disable=too-many-arguments,too-many-positional-arguments,unused-argument
    """A set with the fewest upgrades that moves `package` to one of `keys` (oldest first),
    joins `ctx`'s planned moves under rule 3 and fits the plan, or None."""
    base = plan.moves.get(ctx.id, {})
    # most tries fail: rule that out with one search at the largest size first
    if not any(_search(ctx, base, (package, key), newer, plan.fits, SEARCH_CAP, most)
               for key in keys):
        return None
    for limit in range(2, most + 1):
        for key in keys:
            found = _search(ctx, base, (package, key), newer, plan.fits, SEARCH_CAP, limit)
            if found:
                return found
    return None


# --- lookahead (stage 3) ---------------------------------------------------------------

SET_TRIES = 3             # closing versions tried per (deployment, package) for a set
SET_NODES = 12000         # search nodes for set candidates in all (most valuable pairs first)
BUDGET_S = 0.06            # after this many seconds the lookahead stops optional work


def _lookahead(day, slots, deps, index, groups, releases, requires, deadline=math.inf) -> list:  # pylint: disable=too-many-locals,too-many-statements,too-many-branches,too-many-arguments,too-many-positional-arguments
    """Greedy by saved loss per slot, under stage-3 rule 3.

    Candidates, valued by the 7-day expected weight closed minus opened (as in stage 2):
    - a shared package's version: every deployment it improves and rule 3 lets move alone
      joins, for one slot (none if the version is already planned);
    - a plain (deployment, package): its best version rule 3 allows alone, for one slot;
    - a set of upgrades of one deployment, where no single move is allowed: the closing
      version with the moves that mend the requirements it breaks. Deployments that need
      the same set share it, so its shared versions take one slot each for all of them.
    Picks pop from a heap by value per slot, rechecked when popped. Then every unplanned
    pair joins a planned shared version that closes one of its exposures if rule 3 allows
    (ledger S21), and while slots are left an exact search adds any allowed set that closes an
    exposure (rule 4)."""
    packages, advs = index
    ctxs = _contexts(deps, requires)
    targets, newer = _target_lists(releases, packages)
    low, high = day - 1, day + HORIZON_DAYS - 1
    tables: dict = {}
    new_costs: dict = {}

    def held_cost(advisory_id, fix_by, until=None):
        if until is not None:             # accepted: weight 0 up to `until` (stage 4)
            if until >= high:
                return 0
            k = (advisory_id, fix_by, until)
            cost = accepted_costs.get(k)
            if cost is None:
                cost = accepted_costs[k] = round(SCALE * _expected_weight(
                    1, advs[advisory_id], day, HORIZON_DAYS, fix_by, until))
            return cost
        table = tables.get(advisory_id)
        if table is None:
            table = tables[advisory_id] = [None] * (high - low + 1)
        cost = table[fix_by - low]
        if cost is None:
            cost = table[fix_by - low] = round(SCALE * _expected_weight(
                1, advs[advisory_id], day, HORIZON_DAYS, fix_by))
        return cost

    accepted_costs: dict = {}

    def new_cost(advisory_id):
        cost = new_costs.get(advisory_id)
        if cost is None:
            cost = new_costs[advisory_id] = held_cost(
                advisory_id, min(high, day + _days_to_fix(advs[advisory_id]["severity"])))
        return cost

    held_of: dict = {}            # (deployment, package) -> {advisory: cost}
    curves: dict = {}
    clips: dict = {}
    info: dict = {}               # (deployment, package) -> (start, segments)
    for (deployment_id, package), (start, held) in groups.items():
        held = tuple(sorted((a, low if f < low else high if f > high else f,
                             None if u is None else max(low, min(u, high)))
                            for a, f, u in held))
        held_of[(deployment_id, package)] = {a: held_cost(a, f, u) for a, f, u in held}
        key = (package, start, held)
        segs = curves.get(key)
        if segs is None:
            clip = clips.get((package, start))
            if clip is None:
                clip = clips[(package, start)] = _clipped(packages[package], start)
            segs = curves[key] = _segments(packages[package], clip, held, held_cost, new_cost)
        info[(deployment_id, package)] = (start, segs, key)

    def net(deployment_id, package, key):
        """Unit gain of moving `package` to `key` on the deployment: held cost closed minus
        cost opened."""
        pkg = packages.get(package)
        if pkg is None:
            return 0
        i = bisect.bisect_left(pkg.releases, key)
        held = held_of.get((deployment_id, package), {})
        total = sum(held.values())
        active = 0
        for advisory_id in pkg.intervals:
            if pkg.covers(advisory_id, i):
                active += held[advisory_id] if advisory_id in held else new_cost(advisory_id)
        return total - active

    plan = _Plan(slots)

    def free(deployment_id, package):
        return package not in plan.moves.get(deployment_id, ())

    def allowed(deployment_id, chosen):
        base = plan.moves.get(deployment_id, {})
        return all(p not in base for p in chosen) and \
            ctxs[deployment_id].broken({**base, **chosen}) is None

    checked: dict = {}            # (deployment, package, key) -> planned moves when found allowed

    def allowed_one(deployment_id, package, key):
        base = plan.moves.get(deployment_id)
        size = len(base) if base else 0
        k = (deployment_id, package, key)
        if checked.get(k) == size:
            return True
        if base and package in base:
            return False
        if ctxs[deployment_id].joins(base, package, key):
            checked[k] = size
            return True
        return False

    # candidates
    heap: list = []
    classes: dict = {}            # shared package -> {deployment: (crit, segs)}
    sets: dict = {}               # set key -> [(deployment, unit gain)]
    tick = [0]

    def push(value, cost, kind, ident):
        tick[0] += 1
        ratio = float("inf") if cost == 0 else value / cost
        heapq.heappush(heap, (-ratio, tick[0], kind, ident))

    def ranked_closers(segs):
        cand = [(gain, hi - 1) for lo, hi, gain in segs if gain is not None]
        cand.sort(reverse=True)
        return cand

    need_sets = []
    for (deployment_id, package), (start, segs, _) in info.items():
        cand = ranked_closers(segs)
        if not cand:
            continue
        crit = deps[deployment_id][0]
        pkg = packages[package]
        top_gain, top_i = cand[0]
        if not ctxs[deployment_id].joins(None, package, pkg.releases[top_i]):
            need_sets.append((-crit * top_gain, deployment_id, package, cand))
        if pkg.shared:
            classes.setdefault(package, {})[deployment_id] = (crit, segs)
        else:
            for gain, i in cand:
                if ctxs[deployment_id].joins(None, package, pkg.releases[i]):
                    if gain > 0:
                        push(crit * gain, 1, "p", (deployment_id, package, i, crit * gain))
                    break

    need_sets.sort(key=lambda n: n[:3])
    pool = [SET_NODES]
    for _, deployment_id, package, cand in need_sets:
        if pool[0] <= 0 or time.perf_counter() > deadline:
            break
        pkg = packages[package]
        ctx = ctxs[deployment_id]
        tries = [i for _, top in cand for i in range(top, -1, -1)
                 if _gain_at(info[(deployment_id, package)][1], i) is not None][:SET_TRIES]
        for i in tries:
            found = _search(ctx, {}, (package, pkg.releases[i]), newer, lambda c: True,
                            SEARCH_CAP // 4, newest_first=True, pool=pool)
            if found and len(found) > 1:
                gain = sum(net(deployment_id, p, k) for p, k in found.items())
                if gain > 0:
                    if any(not shares_slots(p) for p in found):
                        ident = (deployment_id, frozenset(found.items()))
                    else:
                        ident = frozenset(found.items())
                    sets.setdefault(ident, []).append((deployment_id, gain))
                break

    unsafe: dict = {}             # package -> {deployment: {index}}
    sums: dict = {}               # package -> difference array of free, allowed members' gains

    spans: dict = {}              # (deployment, shared package) -> indices its users allow

    def span(package, deployment_id):
        """The index range [a, b) of `package`'s releases inside every range the deployment's
        other packages require of it, as they run now. Versions outside it are not
        considered for the class: they would need a set, which the set candidates and the
        final fill cover."""
        got = spans.get((package, deployment_id))
        if got is None:
            releases_ = packages[package].releases
            a, b = 0, len(releases_)
            for _, lo, hi in ctxs[deployment_id].users().get(package, ()):
                if lo is not None:
                    a = max(a, bisect.bisect_left(releases_, lo))
                if hi is not None:
                    b = min(b, bisect.bisect_left(releases_, hi))
            got = spans[(package, deployment_id)] = (a, max(a, b))
        return got

    def contribution(package, deployment_id, sign):
        crit, segs = classes[package][deployment_id]
        diff = sums[package]
        a, b = span(package, deployment_id)
        for lo, hi, gain in segs:
            if gain is not None and gain > 0:
                lo, hi = max(lo, a), min(hi, b)
                if lo < hi:
                    diff[lo] += sign * crit * gain
                    diff[hi] -= sign * crit * gain
        for i in unsafe.get(package, {}).get(deployment_id, ()):
            gain = _gain_at(segs, i)
            if gain is not None and gain > 0:
                diff[i] -= sign * crit * gain
                diff[i + 1] += sign * crit * gain

    def mark_unsafe(package, deployment_id, i):
        crit, segs = classes[package][deployment_id]
        unsafe.setdefault(package, {}).setdefault(deployment_id, set()).add(i)
        gain = _gain_at(segs, i)
        if gain is not None and gain > 0:
            sums[package][i] -= crit * gain
            sums[package][i + 1] += crit * gain

    def add(deployment_id, chosen):
        for p in of_dep.get(deployment_id, ()):
            pkg_ver[p] += 1
        for p in chosen:
            if p in live and deployment_id in live[p]:
                contribution(p, deployment_id, -1)
                del live[p][deployment_id]
        plan.add(deployment_id, chosen)

    pkg_ver: dict = {}            # shared package -> changes to its members' plans
    of_dep: dict = {}             # deployment -> shared packages it is a class member of
    for package, members in classes.items():
        pkg_ver[package] = 0
        for deployment_id in members:
            of_dep.setdefault(deployment_id, []).append(package)
    values: dict = {}             # (package, index) -> (pkg_ver, total, members)

    def shared_value(package, i):
        """Exact value of moving every free, allowed class member of `package` to index i."""
        got = values.get((package, i))
        if got is not None and got[0] == pkg_ver[package]:
            return got[1], got[2]
        total, members = _shared_value(package, i)
        values[(package, i)] = (pkg_ver[package], total, members)
        return total, members

    def _shared_value(package, i):
        key = packages[package].releases[i]
        total, members = 0, []
        bad = unsafe.get(package)
        moves = plan.moves
        for deployment_id, (crit, segs) in live[package].items():
            a, b = spans[(package, deployment_id)]
            if not a <= i < b:
                continue
            if bad is not None:
                seen = bad.get(deployment_id)
                if seen is not None and i in seen:
                    continue
            gain = None
            for lo, hi, g in segs:
                if lo <= i < hi:
                    gain = g
                    break
            if gain is None or gain <= 0:
                continue
            base = moves.get(deployment_id)
            size = len(base) if base else 0
            k = (deployment_id, package, key)
            if checked.get(k) != size:
                if not ctxs[deployment_id].joins(base, package, key):
                    mark_unsafe(package, deployment_id, i)
                    continue
                checked[k] = size
            total += crit * gain
            members.append(deployment_id)
        return total, members

    def best_shared(package):
        diff = sums[package]
        best, run = None, 0
        for i in range(len(diff) - 1):
            run += diff[i]
            if run > 0 and (best is None or (run, i) >= best):
                best = (run, i)
        return best

    live = {package: dict(members) for package, members in classes.items()}  # still free
    for package in classes:
        sums[package] = [0] * (len(packages[package].releases) + 1)
        for deployment_id in classes[package]:
            contribution(package, deployment_id, 1)
        best = best_shared(package)
        if best:
            push(best[0], 0 if (package, packages[package].releases[best[1]]) in plan.shared
                 else 1, "s", (package, best[1], best[0]))

    def set_state(ident):
        chosen = dict(ident[1] if isinstance(ident, tuple) else ident)
        total, members = 0, []
        for deployment_id, gain in sets[ident]:
            if allowed(deployment_id, chosen):
                total += deps[deployment_id][0] * gain
                members.append(deployment_id)
        cost = plan.cost(chosen)
        if any(not shares_slots(p) for p in chosen):
            cost = sum(1 for p in chosen if not shares_slots(p)) * len(members) + \
                sum(1 for p, k in chosen.items() if shares_slots(p) and (p, k) not in plan.shared)
        return total, cost, members, chosen

    for ident in sets:
        total, cost, members, _ = set_state(ident)
        if members and total > 0:
            push(total, cost, "x", (ident, total))

    while heap and plan.used < slots:
        neg, _, kind, ident = heapq.heappop(heap)
        if kind == "p":
            deployment_id, package, i, value = ident
            key = packages[package].releases[i]
            if not free(deployment_id, package) or not allowed_one(deployment_id, package, key):
                continue
            if plan.used + 1 > slots:
                continue
            add(deployment_id, {package: key})
        elif kind == "s":
            package, i, value = ident
            total, members = shared_value(package, i)
            key = packages[package].releases[i]
            cost = 0 if (package, key) in plan.shared else 1
            ratio = float("inf") if cost == 0 else total / cost
            if total <= 0:
                best = best_shared(package)
                if best:
                    k2 = packages[package].releases[best[1]]
                    push(best[0], 0 if (package, k2) in plan.shared else 1, "s",
                         (package, best[1], best[0]))
                continue
            if (heap and ratio < -heap[0][0] or total != value) and \
                    time.perf_counter() <= deadline:
                push(total, cost, "s", (package, i, total))
                best = best_shared(package)
                if best and best[1] != i:
                    k2 = packages[package].releases[best[1]]
                    push(best[0], 0 if (package, k2) in plan.shared else 1, "s",
                         (package, best[1], best[0]))
                continue
            if plan.used + cost > slots:
                continue
            for deployment_id in sorted(members):
                add(deployment_id, {package: key})
            best = best_shared(package)
            if best:
                k2 = packages[package].releases[best[1]]
                push(best[0], 0 if (package, k2) in plan.shared else 1, "s",
                     (package, best[1], best[0]))
        else:
            set_ident, value = ident
            total, cost, members, chosen = set_state(set_ident)
            if not members or total <= 0:
                continue
            ratio = float("inf") if cost == 0 else total / cost
            if (total != value or (heap and ratio < -heap[0][0])) and \
                    time.perf_counter() <= deadline:
                push(total, cost, "x", (set_ident, total))
                continue
            if plan.used + cost > slots:
                continue
            for deployment_id in sorted(members):
                if allowed(deployment_id, chosen) and plan.fits(chosen):
                    add(deployment_id, chosen)

    _fill(plan, slots, groups, info, packages, ctxs, newer, classes, sets, allowed)
    return plan.order


def _fill(plan, slots, groups, info, packages, ctxs, newer, classes, sets, allowed):  # pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-locals,too-many-branches
    """Ledger S21 and rule 4: free joins to planned shared versions, then, while slots are
    left, an exact search for any allowed set that closes an exposure; repeat while either
    adds something."""
    dirty = None                  # deployments to look at again (None: all)
    while True:
        changed = False
        touched: set = set()
        planned_at: dict = {}
        for p, k in plan.shared:
            if p in classes:
                planned_at.setdefault(p, []).append(bisect.bisect_left(packages[p].releases, k))
        for package, members in classes.items():
            planned = planned_at.get(package)
            if not planned:
                continue
            for deployment_id in sorted(members):
                if dirty is not None and deployment_id not in dirty:
                    continue
                base = plan.moves.get(deployment_id)
                if base and package in base:
                    continue
                segs = members[deployment_id][1]
                tries = []
                for i in planned:
                    gain = _gain_at(segs, i)
                    if gain is not None:
                        tries.append((-gain, -i))
                tries.sort()
                for _, j in tries:
                    key = packages[package].releases[-j]
                    if ctxs[deployment_id].joins(base, package, key):
                        plan.add(deployment_id, {package: key})
                        touched.add(deployment_id)
                        changed = True
                        break
        for ident, members in sets.items():
            chosen = dict(ident[1] if isinstance(ident, tuple) else ident)
            if all(shares_slots(p) and (p, k) in plan.shared for p, k in chosen.items()):
                for deployment_id, _ in members:
                    if dirty is not None and deployment_id not in dirty:
                        continue
                    if allowed(deployment_id, chosen):
                        plan.add(deployment_id, chosen)
                        touched.add(deployment_id)
                        changed = True
        searched = False
        # rule 4 while slots are left; once they are full, the sets that cost nothing: moves
        # to versions of shared packages already planned (S21 for sets)
        full = plan.used >= slots

        def free_newer(ctx, package):
            return [v for v in newer(ctx, package) if (package, v) in plan.shared]
        for (deployment_id, package), (start, segs, _) in sorted(
                info.items(), key=lambda kv: str(kv[0])):
            if package in plan.moves.get(deployment_id, ()):
                continue
            if full:
                if package not in planned_at or (dirty is not None and
                                                 deployment_id not in dirty):
                    continue
            elif plan.used >= slots:
                continue
            pkg = packages[package]
            ctx = ctxs[deployment_id]
            base = plan.moves.get(deployment_id, {})
            found = None
            for lo, hi, gain in segs:
                if gain is None:
                    continue
                if full:
                    indices = sorted(i for i in planned_at[package] if lo <= i < hi)
                else:
                    indices = range(lo, hi)
                for i in indices:
                    found = _search(ctx, base, (package, pkg.releases[i]),
                                    free_newer if full else newer, plan.fits, SEARCH_CAP)
                    if found:
                        break
                if found:
                    break
            if found:
                plan.add(deployment_id, found)
                changed = True
                if full:
                    touched.add(deployment_id)
                else:
                    searched = True
        if not changed:
            return
        dirty = None if searched else touched
