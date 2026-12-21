"""Black-box HTTP helpers for tests/test_api.py (stdlib only; BASE_URL env, default http://127.0.0.1:8000)."""
import itertools
import json
import os
import urllib.error
import urllib.request

BASE_URL = os.environ.get("BASE_URL", "http://127.0.0.1:8000").rstrip("/")

TOK = {"feed": "feed-tok", "scanner": "scan-tok", "ops": "ops-tok", "t1": "t1-tok", "t2": "t2-tok"}
_keys = itertools.count(1)
_UNSET = object()


def call(method, path, body=None, token=None, key=_UNSET, raw=None, timeout=10):
    """Return (status, parsed_json_or_None). key unset -> fresh Idempotency-Key on POST; key=None -> none."""
    headers = {}
    data = None
    if raw is not None:
        data = raw if isinstance(raw, bytes) else raw.encode()
        headers["Content-Type"] = "application/json"
    elif body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    if method == "POST" and not path.startswith("/_test/"):
        if key is _UNSET:
            key = "k-%d-%d" % (os.getpid(), next(_keys))
        if key is not None:
            headers["Idempotency-Key"] = key
    req = urllib.request.Request(BASE_URL + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            status, text = r.status, r.read()
    except urllib.error.HTTPError as e:
        status, text = e.code, e.read()
    try:
        return status, (json.loads(text) if text else None)
    except ValueError:
        return status, None


def reset(deployments=None):
    deployments = deployments if deployments is not None else [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
        {"deployment_id": "d2", "team_id": "t1", "criticality": 1, "windows": [1]},
        {"deployment_id": "d3", "team_id": "t2", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
    ]
    body = {"teams": [{"team_id": "t1", "token": TOK["t1"]}, {"team_id": "t2", "token": TOK["t2"]}],
            "deployments": deployments,
            "feed_token": TOK["feed"], "scanner_token": TOK["scanner"], "ops_token": TOK["ops"]}
    s, _ = call("POST", "/_test/reset", body)
    assert s == 204
    return body


def release(pkg, ver, day=0, **kw):
    return call("POST", "/releases", {"package": pkg, "version": ver, "day": day}, TOK["feed"], **kw)


def advisory(aid, pkg, ranges, severity=50, likelihood=100, day=0, **kw):
    return call("POST", "/advisories", {"advisory_id": aid, "package": pkg, "ranges": ranges,
                                         "severity": severity, "likelihood": likelihood, "day": day},
                TOK["feed"], **kw)


def rng(introduced=None, fixed=None):
    return {"introduced": introduced, "fixed": fixed}


def exploited(aid, day):
    return call("POST", "/advisories/%s/exploited" % aid, {"day": day}, TOK["feed"])


def scan(dep, packages, day=0, **kw):
    return call("POST", "/deployments/%s/scans" % dep,
                {"day": day, "packages": [{"package": p, "version": v} for p, v in packages]}, TOK["scanner"], **kw)


def change(dep, day, **fields):
    return call("POST", "/deployments/%s/changes" % dep, dict(fields, day=day), TOK["ops"])


def exposures(token="ops", query=""):
    return call("GET", "/exposures" + query, token=TOK[token])


def plan(day, slots, **kw):
    return call("POST", "/plans", {"day": day, "slots": slots}, TOK["ops"], **kw)


def summary():
    return call("GET", "/summary", token=TOK["ops"])


def server_up():
    try:
        s, _ = call("GET", "/health", timeout=2)
        return s == 200
    except Exception:
        return False
