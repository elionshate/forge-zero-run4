"""Requirements between packages (stage-3 spec: Requirements, Top-level packages, Plans; ledger T1, T3, T4, T6).

Pure, stdlib only, no State import.  Interfaces: notes/stage-3/interfaces.md section 1.

    reqs      {(pkg, key): tuple[Requirement, ...]}   requirements listed by the release of that version
    packages  {pkg: (key, text)}                      what a deployment runs
    pkg       (ecosystem, name);  key = versions.parse(eco, text)
"""
import re
from collections import namedtuple

from . import versions

# pkg = (eco, name) of the REQUIRED package; lo/hi = version keys or None; lo_text/hi_text = bounds as written.
Requirement = namedtuple("Requirement", "pkg lo hi lo_text hi_text")

MAX_REQUIREMENTS = 10
_NAME = re.compile(r"\A[a-z0-9][a-z0-9-]{0,63}\Z")


def validate_requires(eco, lst, package=None):
    """Normalise a release's "requires" (a list of {"package", "range"}); ValueError when invalid."""
    if not isinstance(lst, list) or len(lst) > MAX_REQUIREMENTS:
        raise ValueError("requires must be a list of at most 10 requirements")
    out, seen = [], set()
    for item in lst:
        if not isinstance(item, dict) or set(item) != {"package", "range"}:
            raise ValueError("a requirement has exactly the keys package and range")
        name = item["package"]
        if not isinstance(name, str) or not _NAME.match(name):
            raise ValueError("invalid package name")
        if package is not None and name == package:
            raise ValueError("a release cannot require its own package")
        if name in seen:
            raise ValueError("a package may be required once per release")
        seen.add(name)
        lo, hi, lo_text, hi_text = versions.parse_range(eco, item["range"])
        out.append(Requirement((eco, name), lo, hi, lo_text, hi_text))
    return out


def requirement_view(r):
    return {"package": r.pkg[1], "range": {"introduced": r.lo_text, "fixed": r.hi_text}}


def inside(r, key):
    return (r.lo is None or not key < r.lo) and (r.hi is None or key < r.hi)


def needs(reqs, packages):
    """{pkg: requirements listed by the release of the version the deployment runs} (only non-empty ones)."""
    out = {}
    for p, (k, _) in packages.items():
        rs = reqs.get((p, k))
        if rs:
            out[p] = tuple(rs)
    return out


def holds(r, packages):
    """The required package is run at a version inside the range."""
    run = packages.get(r.pkg)
    return run is not None and inside(r, run[0])


def _edges(reqs, packages):
    edges = {p: [] for p in packages}
    for p, (k, _) in packages.items():
        for r in reqs.get((p, k), ()):
            if r.pkg in packages and r.pkg != p:
                edges[p].append(r.pkg)
    return edges


def top_level(reqs, packages):
    """Run packages that no other run package requires (a listed requirement counts even when it does not hold)."""
    required = {q for qs in _edges(reqs, packages).values() for q in qs}
    return {p for p in packages if p not in required}


def via_map(reqs, packages):
    """{pkg: [names of the top-level packages reaching it (itself included when top-level), sorted, no repeats]}."""
    edges = _edges(reqs, packages)
    required = {q for qs in edges.values() for q in qs}
    via = {p: set() for p in packages}
    for t in sorted(p for p in packages if p not in required):
        seen, stack = {t}, [t]
        while stack:
            x = stack.pop()
            for y in edges[x]:
                if y not in seen:
                    seen.add(y)
                    stack.append(y)
        for p in seen:
            via[p].add(t)
    return {p: [t[1] for t in sorted(ts)] for p, ts in via.items()}


def _violation(reqs, packages, ups):
    """First violated requirement of the post state: ("own", P, r) for an upgraded P's requirement r, or
    ("onto", Q, r) for an unchanged Q whose requirement r names an upgraded package; None when rule 3 holds."""
    post = {p: ups.get(p, v[0]) for p, v in packages.items()}

    def ok(r):
        return r.pkg in post and inside(r, post[r.pkg])
    for p in ups:
        for r in reqs.get((p, post[p]), ()):
            if not ok(r):
                return ("own", p, r)
    for q, k in post.items():
        if q in ups:
            continue
        for r in reqs.get((q, k), ()):
            if r.pkg in ups and not ok(r):
                return ("onto", q, r)
    return None


def check_upgrade_set(reqs, packages, upgrades):
    """Rule 3, requirements part: carry out `upgrades` {pkg: new_key} together; every requirement of an upgraded
    package must hold and so must every requirement on an upgraded package.  Requirements among unchanged packages
    are not checked."""
    for p in upgrades:
        if p not in packages:
            return False
    return _violation(reqs, packages, upgrades) is None


def oldest_allowed(reqs, packages, releases, pkg, accept):
    """Oldest released key of `pkg` newer than the running one with accept(key) whose single upgrade passes rule 3."""
    run = packages.get(pkg)
    if run is None:
        return None
    for k in releases.get(pkg, ()):
        if run[0] < k and accept(k) and _violation(reqs, packages, {pkg: k}) is None:
            return k
    return None


def closing_sets(reqs, packages, releases, pkg, accept, max_size=6, budget=20000):
    """Minimal sets {pkg: key} of upgrades of one deployment that rule 3 allows together and that move `pkg` to a
    released newer key k with accept(k); every other member moves to a released newer key.  Ordered by number of
    upgrades, then oldest first per package in package order.  The search repairs the violations an upgrade causes
    (the only reasons another upgrade is ever needed), so it visits at most `budget` nodes; when the budget runs
    out the sets found so far are returned (valid, perhaps not all)."""
    run = packages.get(pkg)
    if run is None:
        return []
    found = {}
    seen = set()
    nodes = [0]

    def newer(p):
        cur = packages[p][0]
        return [k for k in releases.get(p, ()) if cur < k]

    def visit(ups):
        sig = frozenset(ups.items())
        if sig in seen:
            return
        seen.add(sig)
        nodes[0] += 1
        if nodes[0] > budget or len(ups) > max_size:
            return
        v = _violation(reqs, packages, ups)
        if v is None:
            found[sig] = dict(ups)
            return
        kind, p, r = v
        if kind == "own":
            target = r.pkg
            if target not in packages or target in ups:
                return
            options = [k for k in newer(target) if inside(r, k)]
            who = target
        else:
            who, options = p, newer(p)
        for k in options:
            if nodes[0] > budget:
                return
            ups[who] = k
            visit(ups)
            del ups[who]

    for k in newer(pkg):
        if accept(k):
            visit({pkg: k})
            if nodes[0] > budget:
                break
    sets = list(found.values())
    minimal = [s for s in sets
               if not any(t is not s and len(t) < len(s) and all(s.get(p) == k for p, k in t.items()) for t in sets)]
    minimal.sort(key=lambda s: (len(s), tuple(sorted(s.items()))))
    return minimal
