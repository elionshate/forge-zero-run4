"""Pure domain logic over store.State (spec sections 6-11). Mutates the given State.

Day ordering / stale_time and validation are the core's job; state.day is set by the core.
"""
from .store import Advisory, Exposure
from .versions import format_version, in_ranges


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


def _holds(adv, version):
    return version is not None and in_ranges(version, adv.ranges)


def apply_release(state, package, version, day):
    version = tuple(version)
    rel = state.releases.setdefault(package, {})
    if version in rel:
        raise DomainError(409, "already_released", "already released")
    rel[version] = day
    return {"package": package, "version": format_version(version), "day": day}


def apply_advisory(state, advisory_id, package, ranges, severity, likelihood, day):
    if advisory_id in state.advisories:
        raise DomainError(409, "already_exists", "advisory exists")
    adv = Advisory(advisory_id, package, [tuple(r) for r in ranges], severity, likelihood, day, None)
    state.advisories[advisory_id] = adv
    for dep in state.deployments.values():
        v = dep.packages.get(package)
        if _holds(adv, v):
            state.exposures[(dep.deployment_id, advisory_id)] = Exposure(
                dep.deployment_id, advisory_id, package, v, day, fix_by(day, severity))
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
    dep = state.deployments.get(deployment_id)
    if dep is None:
        raise DomainError(404, "not_found", "unknown deployment")
    new = {}
    for pkg, ver in packages:
        ver = tuple(ver)
        if ver not in state.releases.get(pkg, {}):
            raise DomainError(409, "unknown_release", "unknown release")
        new[pkg] = ver
    dep.packages = new
    dep.last_scan_day = day
    for adv_id, adv in state.advisories.items():
        key = (deployment_id, adv_id)
        v = new.get(adv.package)
        ex = state.exposures.get(key)
        if _holds(adv, v):
            if ex is None:
                state.exposures[key] = Exposure(deployment_id, adv_id, adv.package, v, day,
                                                fix_by(day, adv.severity))
            else:
                ex.version = v
        elif ex is not None:
            del state.exposures[key]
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


def deployment_view(state, dep_id):
    dep = state.deployments[dep_id]
    return {
        "deployment_id": dep.deployment_id,
        "team_id": dep.team_id,
        "criticality": dep.criticality,
        "windows": list(dep.windows),
        "packages": [{"package": p, "version": format_version(dep.packages[p])}
                     for p in sorted(dep.packages)],
        "last_scan_day": dep.last_scan_day,
    }


def advisory_view(adv):
    return {
        "advisory_id": adv.advisory_id,
        "package": adv.package,
        "ranges": [{"introduced": None if r[0] is None else format_version(r[0]),
                    "fixed": None if r[1] is None else format_version(r[1])} for r in adv.ranges],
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
        "package": exp.package,
        "version": format_version(exp.version),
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


def list_exposures(state, team_id=None, deployment_id=None, limit=100, after=None):
    keys = sorted(state.exposures)
    out = []
    has_more = False
    for key in keys:
        if after is not None and key <= tuple(after):
            continue
        if deployment_id is not None and key[0] != deployment_id:
            continue
        if team_id is not None and state.deployments[key[0]].team_id != team_id:
            continue
        if len(out) >= limit:
            has_more = True
            break
        out.append(exposure_view(state, state.exposures[key]))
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
