"""Request body validation (spec sections 3, 4). Each function returns a parsed dict or raises ValueError."""
import re

from . import versions as VS
from . import requires as RQ

NAME = re.compile(r"\A[a-z0-9][a-z0-9-]{0,63}\Z")
ID = re.compile(r"\A[A-Za-z0-9_.:-]{1,64}\Z")


def is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def day(x):
    if not is_int(x) or x < 0:
        raise ValueError("day must be an integer >= 0")
    return x


def name(x):
    if not isinstance(x, str) or not NAME.match(x):
        raise ValueError("invalid package name")
    return x


def ident(x):
    if not isinstance(x, str) or not ID.match(x):
        raise ValueError("invalid id")
    return x


def token_str(x):
    if not isinstance(x, str) or not x:
        raise ValueError("invalid token")
    return x


def obj(b, required, optional=()):
    if not isinstance(b, dict):
        raise ValueError("body must be an object")
    keys = set(b)
    if not set(required) <= keys or not keys <= set(required) | set(optional):
        raise ValueError("fields do not match")
    return b


def criticality(x):
    if not is_int(x) or not 1 <= x <= 5:
        raise ValueError("criticality 1..5")
    return x


def windows(x):
    if not isinstance(x, list) or not x or not all(is_int(w) and 0 <= w <= 6 for w in x) \
            or len(set(x)) != len(x):
        raise ValueError("windows")
    return list(x)


def eco(b):
    """Ecosystem of a record: absent means plain; anything else must be one of the four names."""
    e = b.get("ecosystem", "plain")
    if not isinstance(e, str) or e not in VS.ECOSYSTEMS:
        raise ValueError("invalid ecosystem")
    return e


def release(b):
    obj(b, ["package", "version", "day"], ["ecosystem", "requires"])
    e = eco(b)
    text = b["version"]
    pkg = name(b["package"])
    raw = b.get("requires", [])
    return {"ecosystem": e, "package": pkg, "key": VS.parse(e, text), "text": text,
            "day": day(b["day"]), "requires": RQ.validate_requires(e, raw, pkg), "raw_requires": raw}


def advisory(b):
    obj(b, ["advisory_id", "package", "ranges", "severity", "likelihood", "day"], ["ecosystem"])
    e = eco(b)
    if not is_int(b["severity"]) or not 0 <= b["severity"] <= 100:
        raise ValueError("severity")
    if not is_int(b["likelihood"]) or not 0 <= b["likelihood"] <= 1000:
        raise ValueError("likelihood")
    return {"advisory_id": ident(b["advisory_id"]), "ecosystem": e, "package": name(b["package"]),
            "ranges": VS.parse_ranges(e, b["ranges"]), "raw_ranges": b["ranges"], "severity": b["severity"],
            "likelihood": b["likelihood"], "day": day(b["day"])}


def exploited(b):
    obj(b, ["day"], ["since"])
    d = day(b["day"])
    since = b.get("since")
    if "since" in b and (not is_int(since) or not 0 <= since <= d):
        raise ValueError("since must be an integer from 0 to day")
    return {"day": d, "since": since}


def amendment(b):
    """Structure only; the service parses the ranges in the advisory's ecosystem."""
    obj(b, ["day"], ["ranges", "severity"])
    if "ranges" not in b and "severity" not in b:
        raise ValueError("an amendment needs ranges or severity")
    ranges = b.get("ranges")
    if "ranges" in b:
        if not isinstance(ranges, list) or not 1 <= len(ranges) <= 10:
            raise ValueError("ranges must be a list of 1 to 10")
        for r in ranges:
            if not isinstance(r, dict) or set(r) != {"introduced", "fixed"}:
                raise ValueError("a range has exactly introduced and fixed")
    sev = b.get("severity")
    if "severity" in b and (not is_int(sev) or not 0 <= sev <= 100):
        raise ValueError("severity")
    return {"day": day(b["day"]), "ranges": ranges, "severity": sev}


def withdrawal(b):
    obj(b, ["day"])
    return {"day": day(b["day"])}


def acceptance(b):
    obj(b, ["deployment_id", "advisory_id", "until", "day"])
    d = day(b["day"])
    if not is_int(b["until"]) or b["until"] < d:
        raise ValueError("until must be an integer >= day")
    return {"deployment_id": ident(b["deployment_id"]), "advisory_id": ident(b["advisory_id"]),
            "until": b["until"], "day": d}


def scan(b):
    obj(b, ["day", "packages"])
    if not isinstance(b["packages"], list):
        raise ValueError("packages")
    out, seen = [], set()
    for p in b["packages"]:
        obj(p, ["package", "version"], ["ecosystem"])
        e = eco(p)
        n = name(p["package"])
        if (e, n) in seen:
            raise ValueError("duplicate package")
        seen.add((e, n))
        out.append((e, n, VS.parse(e, p["version"]), p["version"]))
    return {"day": day(b["day"]), "packages": out}


def yank(b):
    obj(b, ["package", "version", "day"], ["ecosystem"])
    e = eco(b)
    return {"ecosystem": e, "package": name(b["package"]), "key": VS.parse(e, b["version"]), "day": day(b["day"])}


def freeze(b):
    obj(b, ["deployment_id", "from", "until", "day"])
    d = day(b["day"])
    frm, until = day(b["from"]), day(b["until"])
    if frm < d or until < frm:
        raise ValueError("from/until")
    return {"deployment_id": ident(b["deployment_id"]), "from": frm, "until": until, "day": d}


def change(b):
    obj(b, ["day"], ["criticality", "windows"])
    if "criticality" not in b and "windows" not in b:
        raise ValueError("nothing to change")
    r = {"day": day(b["day"]), "criticality": None, "windows": None}
    if "criticality" in b:
        r["criticality"] = criticality(b["criticality"])
    if "windows" in b:
        r["windows"] = windows(b["windows"])
    return r


def token(b):
    if not isinstance(b, dict):
        raise ValueError("body")
    if "role" in b:
        obj(b, ["role", "token", "day"])
        if b["role"] not in ("feed", "scanner"):
            raise ValueError("role")
        who = b["role"]
    else:
        obj(b, ["team_id", "token", "day"])
        who = "team:" + ident(b["team_id"])
    return {"who": who, "token": token_str(b["token"]), "day": day(b["day"])}


def plan(b):
    obj(b, ["day", "slots"])
    if not is_int(b["slots"]) or not 0 <= b["slots"] <= 1000:
        raise ValueError("slots")
    return {"day": day(b["day"]), "slots": b["slots"]}


def reset(b):
    obj(b, ["teams", "deployments", "feed_token", "scanner_token", "ops_token"])
    if not isinstance(b["teams"], list) or not isinstance(b["deployments"], list):
        raise ValueError("lists")
    tokens = [token_str(b["feed_token"]), token_str(b["scanner_token"]), token_str(b["ops_token"])]
    teams = {}
    for t in b["teams"]:
        obj(t, ["team_id", "token"])
        tid = ident(t["team_id"])
        if tid in teams:
            raise ValueError("duplicate team")
        teams[tid] = token_str(t["token"])
        tokens.append(t["token"])
    if len(set(tokens)) != len(tokens):
        raise ValueError("tokens not unique")
    deps = {}
    for d in b["deployments"]:
        obj(d, ["deployment_id", "team_id", "criticality", "windows"])
        did = ident(d["deployment_id"])
        if did in deps or ident(d["team_id"]) not in teams:
            raise ValueError("deployment")
        deps[did] = (d["team_id"], criticality(d["criticality"]), windows(d["windows"]))
    return {"teams": teams, "deployments": deps, "feed": b["feed_token"],
            "scanner": b["scanner_token"], "ops": b["ops_token"]}
