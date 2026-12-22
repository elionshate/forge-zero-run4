"""Domain logic over store.State (stage-4: moments, late scans, revisions, acceptances, `known` reads).

Day ordering / stale_time and validation are the core's job; state.day and state.seq are set by the core.
Exposures are never stored: `compute(state, as_of, cutoff)` derives the exposures open at the end of day `as_of`
from the log, using only requests whose seq is below `cutoff` (None = all). Results are cached until a mutation.
"""
from bisect import bisect_right, bisect_left
from types import SimpleNamespace

from .store import Advisory
from . import requires as RQ
from .versions import in_ranges, range_view

INF = float("inf")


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


# ---------------------------------------------------------------------------------------------- mutations
def _seq(state, seq, day=None):
    if day is not None and day > state.day:
        state.day = day
    if seq is None:
        state.seq += 1
        return state.seq
    return seq


def apply_release(state, eco, package, key, text, day, requires=()):
    rel = state.releases.setdefault((eco, package), {})
    if key in rel:
        raise DomainError(409, "already_released", "already released")
    rel[key] = (text, day)
    if requires:
        state.requires[((eco, package), key)] = tuple(requires)
    return {"ecosystem": eco, "package": package, "version": text, "day": day,
            "requires": [RQ.requirement_view(r) for r in requires]}


def add_advisory(state, advisory_id, eco, package, ranges, severity, likelihood, day, seq):
    adv = Advisory(advisory_id, eco, package, list(ranges), severity, likelihood, day, None)
    adv.pub_seq = seq
    adv.cov.append((day, seq, list(ranges)))
    adv.sev.append((day, seq, severity))
    state.advisories[advisory_id] = adv
    state.adv_by_pkg.setdefault((eco, package), []).append(advisory_id)
    return adv


def apply_advisory(state, advisory_id, eco, package, ranges, severity, likelihood, day, seq=None):
    seq = _seq(state, seq, day)
    if advisory_id in state.advisories:
        raise DomainError(409, "already_exists", "advisory exists")
    return advisory_view(add_advisory(state, advisory_id, eco, package, ranges, severity, likelihood, day, seq))


def _live(state, advisory_id):
    adv = state.advisories.get(advisory_id)
    if adv is None:
        raise DomainError(404, "not_found", "unknown advisory")
    if adv.withdrawn_day is not None:
        raise DomainError(409, "withdrawn", "advisory is withdrawn")
    return adv


def apply_amendment(state, advisory_id, ranges, severity, day, seq=None):
    seq = _seq(state, seq, day)
    adv = _live(state, advisory_id)
    if ranges is not None:
        adv.ranges = list(ranges)
        adv.cov.append((day, seq, list(ranges)))
    if severity is not None:
        adv.severity = severity
        adv.sev.append((day, seq, severity))
    adv.amended_day = day
    return advisory_view(adv)


def apply_withdrawal(state, advisory_id, day, seq=None):
    seq = _seq(state, seq, day)
    adv = _live(state, advisory_id)
    adv.withdrawn_day = day
    adv.cov.append((day, seq, None))
    return advisory_view(adv)


def apply_exploited(state, advisory_id, day, since=None, seq=None):
    seq = _seq(state, seq, day)
    adv = _live(state, advisory_id)
    if adv.exploited_day is not None:
        raise DomainError(409, "already_exploited", "already exploited")
    if since is not None and since < adv.published_day:
        raise DomainError(409, "before_publication", "since is before publication")
    adv.exploited_day = day if since is None else since
    adv.exploited_seq = seq
    return advisory_view(adv)


def add_scan(dep, day, seq, packages):
    """Insert a scan at its moment; keeps dep.packages / last_scan_day / pkgchg consistent."""
    key = (day, seq)
    if not dep.scan_keys or key > dep.scan_keys[-1]:
        prev = dep.scans[-1][2] if dep.scans else {}
        dep.scans.append((day, seq, packages))
        dep.scan_keys.append(key)
        for p in set(prev) | set(packages):
            new, old = packages.get(p), prev.get(p)
            if new != old:
                dep.pkgchg.setdefault(p, []).append((day, seq, new[0] if new else None, new[1] if new else None))
    else:
        i = bisect_right(dep.scan_keys, key)
        dep.scans.insert(i, (day, seq, packages))
        dep.scan_keys.insert(i, key)
        dep.ordered = False
        dep.pkgchg = build_pkgchg(dep.scans)
    last = dep.scans[-1]
    dep.packages = last[2]
    dep.last_scan_day = last[0]
    dep.ver += 1


def build_pkgchg(scans):
    out, prev = {}, {}
    for day, seq, packages in scans:
        for p in set(prev) | set(packages):
            new, old = packages.get(p), prev.get(p)
            if new != old:
                out.setdefault(p, []).append((day, seq, new[0] if new else None, new[1] if new else None))
        prev = packages
    return out


def apply_scan(state, deployment_id, packages, day, seq=None):
    seq = _seq(state, seq, day)
    """packages: list of (eco, name, key, text)."""
    dep = state.deployments.get(deployment_id)
    if dep is None:
        raise DomainError(404, "not_found", "unknown deployment")
    new = {}
    for eco, name, key, text in packages:
        if key not in state.releases.get((eco, name), {}):
            raise DomainError(409, "unknown_release", "unknown release")
        new[(eco, name)] = (key, text)
    add_scan(dep, day, seq, new)
    return deployment_view(state, deployment_id)


def apply_change(state, deployment_id, day, criticality=None, windows=None, seq=None):
    seq = _seq(state, seq, day)
    dep = state.deployments.get(deployment_id)
    if dep is None:
        raise DomainError(404, "not_found", "unknown deployment")
    if criticality is not None:
        dep.criticality = criticality
    if windows is not None:
        dep.windows = list(windows)
    dep.changes.append((day, seq, dep.criticality, tuple(dep.windows)))
    dep.ver += 1
    return deployment_view(state, deployment_id)


def apply_acceptance(state, deployment_id, advisory_id, frm, until, seq=None):
    seq = _seq(state, seq, frm)
    state.acceptances.append((deployment_id, advisory_id, frm, until, seq))
    state.acc_by.setdefault((deployment_id, advisory_id), []).append((frm, until, seq))
    return {"deployment_id": deployment_id, "advisory_id": advisory_id, "from": frm, "until": until}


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


# ---------------------------------------------------------------------------------------------- views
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
        "amended_day": adv.amended_day,
        "withdrawn_day": adv.withdrawn_day,
    }


def cutoff_for_known(state, known):
    """seq of the first accepted request whose day is greater than `known` (None: there is none)."""
    i = bisect_right(state.mark_days, known)
    return state.mark_seqs[i] if i < len(state.mark_seqs) else None


def _cut(points, as_of, cutoff, seq_ok=False):
    """Number of leading points (day, seq, ...) with day <= as_of and seq < cutoff (both are monotone)."""
    n = bisect_right(points, as_of, key=lambda p: p[0])
    if cutoff is not None and not seq_ok:
        n = min(n, bisect_left(points, cutoff, key=lambda p: p[1]))
    return n


def _crit_at(dep, d, cutoff):
    crit, wins = dep.crit0, dep.windows0
    n = _cut(dep.changes, d, cutoff)
    if n:
        crit, wins = dep.changes[n - 1][2], dep.changes[n - 1][3]
    return crit, wins


def _pkgchg(dep, cutoff):
    """(pkgchg dict, seq_ok): the changes of what the deployment runs using only requests with seq < cutoff."""
    if cutoff is None or dep.ordered:
        return dep.pkgchg, False
    kept = [s for s in dep.scans if s[1] < cutoff]
    return build_pkgchg(kept), True


def _running(pkgchg, as_of, cutoff, seq_ok):
    run = {}
    for pkg, pts in pkgchg.items():
        n = _cut(pts, as_of, cutoff, seq_ok)
        if n and pts[n - 1][2] is not None:
            run[pkg] = (pts[n - 1][2], pts[n - 1][3])
    return run


def _acc_until(state, dep_id, adv_id, d, cutoff):
    best = None
    for frm, until, seq in state.acc_by.get((dep_id, adv_id), ()):
        if frm <= d <= until and (cutoff is None or seq < cutoff):
            if best is None or until > best:
                best = until
    return best


def accepted_until(state, dep_id, adv_id, d):
    return _acc_until(state, dep_id, adv_id, d, None)


def severity_at(adv, d, cutoff):
    n = _cut(adv.sev, d, cutoff)
    return adv.sev[n - 1][2] if n else None


def _dep_records(state, dep_id, as_of, cutoff):
    """Exposure records of one deployment open at the end of day `as_of` (cached per deployment)."""
    per = state.dcache.setdefault(dep_id, {})
    ck = (as_of, cutoff)
    hit = per.get(ck)
    if hit is not None:
        return hit
    out = []
    dep = state.deployments[dep_id]
    if dep.scans:
        pkgchg, seq_ok = _pkgchg(dep, cutoff)
        run = None
        crit = None
        for pkg, pts in pkgchg.items():
            advs = state.adv_by_pkg.get(pkg)
            if not advs:
                continue
            n = _cut(pts, as_of, cutoff, seq_ok)
            if not n or pts[n - 1][2] is None:
                continue
            key, text = pts[n - 1][2], pts[n - 1][3]
            for adv_id in advs:
                adv = state.advisories[adv_id]
                m = _cut(adv.cov, as_of, cutoff)
                if not m:
                    continue
                ranges = adv.cov[m - 1][2]
                if ranges is None or not in_ranges(key, ranges):
                    continue
                # walk the moments to find where the current hold started
                i = j = 0
                k = r = None
                start = None
                while i < n or j < m:
                    if j >= m or (i < n and (pts[i][0], pts[i][1]) < (adv.cov[j][0], adv.cov[j][1])):
                        k = pts[i][2]
                        mom = (pts[i][0], pts[i][1])
                        i += 1
                    else:
                        r = adv.cov[j][2]
                        mom = (adv.cov[j][0], adv.cov[j][1])
                        j += 1
                    if k is not None and r is not None and in_ranges(k, r):
                        if start is None:
                            start = mom
                    else:
                        start = None
                opened = start[0]
                if start[1] < 0:
                    opened = state.base_open.get((dep_id, adv_id), opened)
                sev = severity_at(adv, as_of, cutoff)
                if run is None:
                    run = _running(pkgchg, as_of, cutoff, seq_ok)
                    crit = _crit_at(dep, as_of, cutoff)[0]
                fb = fix_by(opened, sev)
                acc = _acc_until(state, dep_id, adv_id, as_of, cutoff)
                exploited = (adv.exploited_day is not None and adv.exploited_day <= as_of
                             and (cutoff is None or adv.exploited_seq < cutoff))
                out.append({
                    "deployment_id": dep_id, "advisory_id": adv_id, "ecosystem": adv.ecosystem,
                    "package": adv.package, "version": text, "opened_day": opened, "fix_by": fb,
                    "exploited": exploited, "overdue": acc is None and as_of > fb, "accepted_until": acc,
                    "_sev": sev, "_crit": crit, "_pkg": (adv.ecosystem, adv.package),
                })
        out.sort(key=lambda e: e["advisory_id"])
        if out:
            v = RQ.via_map(state.requires, run)
            for e in out:
                e["via"] = list(v.get(e["_pkg"], []))
    per[ck] = out
    return out


def compute(state, as_of, cutoff=None):
    """Exposure records open at the end of day `as_of`, sorted by (deployment_id, advisory_id)."""
    ck = (as_of, cutoff)
    hit = state.cache.get(ck)
    if hit is not None:
        return hit
    out = []
    for dep_id in sorted(state.deployments):
        out.extend(_dep_records(state, dep_id, as_of, cutoff))
    state.cache[ck] = out
    return out


def invalidate(state, op, a):
    """Drop what a mutation can change: one deployment's records, or all of them."""
    state.cache.clear()
    if op in ("scan", "change", "acceptance"):
        state.dcache.pop(a["deployment_id"], None)
    elif op in ("token", "plan"):
        pass
    else:
        state.dcache.clear()


def public(e):
    return {k: e[k] for k in ("deployment_id", "advisory_id", "ecosystem", "package", "version", "opened_day",
                              "fix_by", "exploited", "overdue", "via", "accepted_until")}


def weight_of(e, d):
    if e["accepted_until"] is not None:
        return 0
    w = e["_crit"] * e["_sev"]
    if e["exploited"]:
        w *= 10
    if d > e["fix_by"]:
        w *= 5
    return w


def list_exposures(state, team_id=None, deployment_id=None, limit=100, after=None, ecosystem=None, as_of=None,
                   known=None):
    d = state.day if as_of is None else as_of
    cutoff = None if known is None else cutoff_for_known(state, known)
    out = []
    has_more = False
    for e in compute(state, d, cutoff):
        key = (e["deployment_id"], e["advisory_id"])
        if after is not None and key <= tuple(after):
            continue
        if deployment_id is not None and key[0] != deployment_id:
            continue
        if ecosystem is not None and e["ecosystem"] != ecosystem:
            continue
        if team_id is not None and state.deployments[key[0]].team_id != team_id:
            continue
        if len(out) >= limit:
            has_more = True
            break
        out.append(public(e))
    return out, has_more


def summary(state, as_of=None, known=None):
    d = state.day if as_of is None else as_of
    cutoff = None if known is None else cutoff_for_known(state, known)
    exps = compute(state, d, cutoff)
    return {
        "day": d,
        "open_exposures": len(exps),
        "overdue": sum(1 for e in exps if e["overdue"]),
        "exploited_open": sum(1 for e in exps if e["exploited"]),
        "risk": sum(weight_of(e, d) for e in exps),
    }


def open_exposure(state, dep_id, adv_id):
    """The exposure of the deployment to the advisory that holds now, or None."""
    for e in compute(state, state.day, None):
        if e["deployment_id"] == dep_id and e["advisory_id"] == adv_id:
            return e
    return None


def deployment_view(state, dep_id, as_of=None):
    dep = state.deployments[dep_id]
    if as_of is None:
        crit, wins, pkgs, last = dep.criticality, dep.windows, dep.packages, dep.last_scan_day
    else:
        crit, wins = _crit_at(dep, as_of, None)
        i = bisect_right(dep.scan_keys, as_of, key=lambda k: k[0])
        if i:
            pkgs, last = dep.scans[i - 1][2], dep.scans[i - 1][0]
        else:
            pkgs, last = {}, None
    return {
        "deployment_id": dep.deployment_id,
        "team_id": dep.team_id,
        "criticality": crit,
        "windows": list(wins),
        "packages": [{"ecosystem": e, "package": n, "version": pkgs[(e, n)][1]} for (e, n) in sorted(pkgs)],
        "last_scan_day": last,
    }


def planner_view(state):
    """(advisories, exposures) for build_plan: withdrawn advisories cover nothing; exposures carry the fix_by from
    the severity now and the highest `until` of the acceptances covering the plan day (given by the caller)."""
    advs = {}
    for aid, a in state.advisories.items():
        if a.withdrawn_day is None:
            advs[aid] = a
        else:
            advs[aid] = SimpleNamespace(ecosystem=a.ecosystem, package=a.package, ranges=[], severity=a.severity,
                                        likelihood=a.likelihood, exploited_day=a.exploited_day)
    return advs
