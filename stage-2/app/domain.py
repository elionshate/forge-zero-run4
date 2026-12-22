"""Domain logic over store.State (spec sections 6-11 plus stage-2 ecosystems, yanks, freezes). Mutates the State.

Day ordering / stale_time and validation are the core's job; state.day is set by the core.
"""
from .store import Advisory, Exposure
from .versions import in_ranges, range_view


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


def apply_release(state, eco, package, key, text, day):
    rel = state.releases.setdefault((eco, package), {})
    if key in rel:
        raise DomainError(409, "already_released", "already released")
    rel[key] = (text, day)
    return {"ecosystem": eco, "package": package, "version": text, "day": day}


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
                dep.deployment_id, advisory_id, eco, package, run[0], run[1], day, fix_by(day, severity))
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
    for adv_id, adv in state.advisories.items():
        k = (deployment_id, adv_id)
        run = new.get((adv.ecosystem, adv.package))
        ex = state.exposures.get(k)
        if _holds(adv, run):
            if ex is None:
                state.exposures[k] = Exposure(deployment_id, adv_id, adv.ecosystem, adv.package, run[0], run[1],
                                              day, fix_by(day, adv.severity))
            else:
                ex.key, ex.text = run
        elif ex is not None:
            del state.exposures[k]
    return deployment_view(state, deployment_id)


def apply_change(state, deployment_id, day, criticality=None, windows=None):
    dep = state.deployments.get(deployment_id)
    if dep is None:
        raise DomainError(404, "not_found", "unknown deployment")
    if criticality is not None:
        dep.criticality = criticality
    if windows is not None:
        dep.windows = list(windows)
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


def deployment_view(state, dep_id):
    dep = state.deployments[dep_id]
    return {
        "deployment_id": dep.deployment_id,
        "team_id": dep.team_id,
        "criticality": dep.criticality,
        "windows": list(dep.windows),
        "packages": [{"ecosystem": e, "package": n, "version": dep.packages[(e, n)][1]}
                     for (e, n) in sorted(dep.packages)],
        "last_scan_day": dep.last_scan_day,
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


def exposure_view(state, exp):
    adv = state.advisories[exp.advisory_id]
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
    }


def weight(state, exp, d):
    adv = state.advisories[exp.advisory_id]
    w = state.deployments[exp.deployment_id].criticality * adv.severity
    if adv.exploited_day is not None and adv.exploited_day <= d:
        w *= 10
    if d > exp.fix_by:
        w *= 5
    return w


def list_exposures(state, team_id=None, deployment_id=None, limit=100, after=None, ecosystem=None):
    keys = sorted(state.exposures)
    out = []
    has_more = False
    for key in keys:
        if after is not None and key <= tuple(after):
            continue
        if deployment_id is not None and key[0] != deployment_id:
            continue
        exp = state.exposures[key]
        if ecosystem is not None and exp.ecosystem != ecosystem:
            continue
        if team_id is not None and state.deployments[key[0]].team_id != team_id:
            continue
        if len(out) >= limit:
            has_more = True
            break
        out.append(exposure_view(state, exp))
    return out, has_more


def summary(state):
    exps = state.exposures.values()
    return {
        "day": state.day,
        "open_exposures": len(state.exposures),
        "overdue": sum(1 for e in exps if state.day > e.fix_by),
        "exploited_open": sum(1 for e in exps if state.advisories[e.advisory_id].exploited_day is not None),
        "risk": sum(weight(state, e, state.day) for e in exps),
    }
