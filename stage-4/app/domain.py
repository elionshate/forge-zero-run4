"""Domain logic over store.State (spec sections 6-11 plus stage-2 ecosystems, yanks, freezes). Mutates the State.

Day ordering / stale_time and validation are the core's job; state.day is set by the core.
"""
from .store import Advisory, Exposure
from . import requires as RQ
from .versions import in_ranges, range_view
from bisect import bisect_right


class DomainError(Exception):
    def __init__(self, status, code, message=""):
        super().__init__(message or code)
        self.status = status
        self.code = code
        self.message = message or code


def fix_by(opened_day, severity):
    if severity >= 90:
        return opened_day + 7
    if severity >= 70:
        return opened_day + 30
    if severity >= 40:
        return opened_day + 90
    return opened_day + 180


def _holds(adv, running):
    return running is not None and in_ranges(running[0], adv.ranges)


def apply_release(state, eco, package, key, text, day, requires=()):
    rel = state.releases.setdefault((eco, package), {})
    if key in rel:
        raise DomainError(409, "already_released", "already released")
    rel[key] = (text, day)
    if requires:
        state.requires[((eco, package), key)] = tuple(requires)
    return {"ecosystem": eco, "package": package, "version": text, "day": day,
            "requires": [RQ.requirement_view(r) for r in requires]}


def apply_advisory(state, advisory_id, eco, package, ranges, severity, likelihood, day):
    if advisory_id in state.advisories:
        raise DomainError(409, "already_exists", "advisory exists")
    adv = Advisory(advisory_id, eco, package, list(ranges), severity, likelihood, day, None)
    state.advisories[advisory_id] = adv
    pkg = (eco, package)
    for dep in state.deployments.values():
        run = dep.packages.get(pkg)
        if _holds(adv, run):
            state.exposures[(dep.deployment_id, advisory_id)] = Exposure(
                dep.deployment_id, advisory_id, eco, package, run[0], run[1], day, fix_by(day, severity),
                [(day, run[0], run[1])])
    return advisory_view(adv)


def apply_exploited(state, advisory_id, day):
    adv = state.advisories.get(advisory_id)
    if adv is None:
        raise DomainError(404, "not_found", "unknown advisory")
    if adv.exploited_day is not None:
        raise DomainError(409, "already_exploited", "already exploited")
    adv.exploited_day = day
    return advisory_view(adv)


def apply_scan(state, deployment_id, packages, day):
    """packages: list of (eco, name, key, text)."""
    dep = state.deployments.get(deployment_id)
    if dep is None:
        raise DomainError(404, "not_found", "unknown deployment")
    new = {}
    for eco, name, key, text in packages:
        if key not in state.releases.get((eco, name), {}):
            raise DomainError(409, "unknown_release", "unknown release")
        new[(eco, name)] = (key, text)
    dep.packages = new
    dep.last_scan_day = day
    snapshot(dep, day)
    for adv_id, adv in state.advisories.items():
        k = (deployment_id, adv_id)
        run = new.get((adv.ecosystem, adv.package))
        ex = state.exposures.get(k)
        if _holds(adv, run):
            if ex is None:
                state.exposures[k] = Exposure(deployment_id, adv_id, adv.ecosystem, adv.package, run[0], run[1],
                                              day, fix_by(day, adv.severity), [(day, run[0], run[1])])
            else:
                ex.key, ex.text = run
                if ex.versions[-1][1:] != run:
                    if ex.versions[-1][0] == day:
                        ex.versions[-1] = (day, run[0], run[1])
                    else:
                        ex.versions.append((day, run[0], run[1]))
        elif ex is not None:
            del state.exposures[k]
            ex.closed_day = day
            state.closed_exposures.append(ex)
    return deployment_view(state, deployment_id)


def apply_change(state, deployment_id, day, criticality=None, windows=None):
    dep = state.deployments.get(deployment_id)
    if dep is None:
        raise DomainError(404, "not_found", "unknown deployment")
    if criticality is not None:
        dep.criticality = criticality
    if windows is not None:
        dep.windows = list(windows)
    snapshot(dep, day)
    return deployment_view(state, deployment_id)


def apply_yank(state, eco, package, key, day):
    pkg = (eco, package)
    rel = state.releases.get(pkg, {})
    if key not in rel:
        raise DomainError(409, "unknown_release", "release not found")
    if (pkg, key) in state.yanks:
        raise DomainError(409, "already_yanked", "already yanked")
    text = rel[key][0]
    state.yanks[(pkg, key)] = {"text": text, "day": day}
    return {"ecosystem": eco, "package": package, "version": text, "day": day}


def apply_freeze(state, deployment_id, frm, until, day):
    if deployment_id not in state.deployments:
        raise DomainError(404, "not_found", "unknown deployment")
    state.freezes.setdefault(deployment_id, []).append((frm, until))
    return {"deployment_id": deployment_id, "from": frm, "until": until, "day": day}


def frozen_on(state, day):
    return {d for d, fl in state.freezes.items() if any(a <= day <= b for a, b in fl)}


def snapshot(dep, day):
    """Record the deployment as it stands after the request of `day` (one snapshot per day)."""
    snap = (day, dep.criticality, tuple(dep.windows), dep.packages, dep.last_scan_day)
    if dep.hist_days and dep.hist_days[-1] == day:
        dep.history[-1] = snap
    else:
        dep.history.append(snap)
        dep.hist_days.append(day)


def snapshot_at(dep, d):
    i = bisect_right(dep.hist_days, d)
    return dep.history[i - 1] if i else None


def deployment_view(state, dep_id, as_of=None):
    dep = state.deployments[dep_id]
    if as_of is None:
        crit, wins, pkgs, last = dep.criticality, dep.windows, dep.packages, dep.last_scan_day
    else:
        snap = snapshot_at(dep, as_of)
        _d, crit, wins, pkgs, last = snap if snap else (0, dep.criticality, dep.windows, {}, None)
    return {
        "deployment_id": dep.deployment_id,
        "team_id": dep.team_id,
        "criticality": crit,
        "windows": list(wins),
        "packages": [{"ecosystem": e, "package": n, "version": pkgs[(e, n)][1]} for (e, n) in sorted(pkgs)],
        "last_scan_day": last,
    }


def advisory_view(adv):
    return {
        "advisory_id": adv.advisory_id,
        "ecosystem": adv.ecosystem,
        "package": adv.package,
        "ranges": [range_view(r) for r in adv.ranges],
        "severity": adv.severity,
        "likelihood": adv.likelihood,
        "published_day": adv.published_day,
        "exploited_day": adv.exploited_day,
    }


def _via(state, cache, dep_id, packages):
    m = cache.get(dep_id)
    if m is None:
        m = cache[dep_id] = RQ.via_map(state.requires, packages)
    return m


def exposure_view(state, exp, cache=None):
    adv = state.advisories[exp.advisory_id]
    cache = {} if cache is None else cache
    dep = state.deployments[exp.deployment_id]
    return {
        "deployment_id": exp.deployment_id,
        "advisory_id": exp.advisory_id,
        "ecosystem": exp.ecosystem,
        "package": exp.package,
        "version": exp.text,
        "opened_day": exp.opened_day,
        "fix_by": exp.fix_by,
        "exploited": adv.exploited_day is not None,
        "overdue": state.day > exp.fix_by,
        "via": list(_via(state, cache, exp.deployment_id, dep.packages).get((exp.ecosystem, exp.package), [])),
    }


def exposures_at(state, d):
    """Exposures open at the end of day d: [(key, exposure, version text, packages snapshot, criticality)] sorted."""
    out = []
    for lst in (state.exposures.values(), state.closed_exposures):
        for e in lst:
            if e.opened_day <= d and (e.closed_day is None or e.closed_day > d):
                out.append(e)
    out.sort(key=lambda e: (e.deployment_id, e.advisory_id))
    return out


def exposure_view_at(state, exp, d, cache):
    adv = state.advisories[exp.advisory_id]
    dep = state.deployments[exp.deployment_id]
    ver = next(v for v in reversed(exp.versions) if v[0] <= d) if any(v[0] <= d for v in exp.versions) \
        else exp.versions[0]
    snap = snapshot_at(dep, d)
    pkgs = snap[3] if snap else {}
    return {
        "deployment_id": exp.deployment_id,
        "advisory_id": exp.advisory_id,
        "ecosystem": exp.ecosystem,
        "package": exp.package,
        "version": ver[2],
        "opened_day": exp.opened_day,
        "fix_by": exp.fix_by,
        "exploited": adv.exploited_day is not None and adv.exploited_day <= d,
        "overdue": d > exp.fix_by,
        "via": list(_via(state, cache, exp.deployment_id, pkgs).get((exp.ecosystem, exp.package), [])),
    }


def weight(state, exp, d, criticality=None):
    adv = state.advisories[exp.advisory_id]
    c = state.deployments[exp.deployment_id].criticality if criticality is None else criticality
    w = c * adv.severity
    if adv.exploited_day is not None and adv.exploited_day <= d:
        w *= 10
    if d > exp.fix_by:
        w *= 5
    return w


def list_exposures(state, team_id=None, deployment_id=None, limit=100, after=None, ecosystem=None, as_of=None):
    if as_of is None:
        items = [(k, state.exposures[k]) for k in sorted(state.exposures)]
    else:
        items = [((e.deployment_id, e.advisory_id), e) for e in exposures_at(state, as_of)]
    out = []
    has_more = False
    cache = {}
    for key, exp in items:
        if after is not None and key <= tuple(after):
            continue
        if deployment_id is not None and key[0] != deployment_id:
            continue
        if ecosystem is not None and exp.ecosystem != ecosystem:
            continue
        if team_id is not None and state.deployments[key[0]].team_id != team_id:
            continue
        if len(out) >= limit:
            has_more = True
            break
        out.append(exposure_view(state, exp, cache) if as_of is None else exposure_view_at(state, exp, as_of, cache))
    return out, has_more


def summary(state, as_of=None):
    if as_of is None:
        exps = list(state.exposures.values())
        d = state.day
        crit = lambda e: None
    else:
        exps = exposures_at(state, as_of)
        d = as_of

        def crit(e):
            snap = snapshot_at(state.deployments[e.deployment_id], d)
            return snap[1] if snap else None
    return {
        "day": d,
        "open_exposures": len(exps),
        "overdue": sum(1 for e in exps if d > e.fix_by),
        "exploited_open": sum(1 for e in exps
                              if state.advisories[e.advisory_id].exploited_day is not None
                              and (as_of is None or state.advisories[e.advisory_id].exploited_day <= d)),
        "risk": sum(weight(state, e, d, crit(e)) for e in exps),
    }
