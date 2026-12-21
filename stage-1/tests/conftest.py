"""Shared black-box helpers for the Exposure stage-1 tests.

Base URL from env BASE_URL (default http://127.0.0.1:8000). Stdlib only.
Every call has a 3 s timeout (12 s for /_test/reset and /_test/import) so a stub fails fast.
Optional env RESTART_CMD: a shell command that restarts the container hard (used by restart tests;
they are skipped when it is unset).
"""
import json
import os
import urllib.error
import urllib.request
import uuid

import pytest

BASE = os.environ.get("BASE_URL", "http://127.0.0.1:8000").rstrip("/")

T1, T2 = "tok-t1", "tok-t2"
FEED, SCAN, OPS = "tok-feed", "tok-scan", "tok-ops"

DEFAULT_TEAMS = [{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}]
DEFAULT_DEPS = [
    {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
    {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [1]},
    {"deployment_id": "d3", "team_id": "t2", "criticality": 5, "windows": [0, 3, 5]},
]


def call(method, path, token=None, body=None, key="auto", headers=None, raw=None):
    """Return (status, parsed_json_or_text_or_None). POST gets a fresh Idempotency-Key unless key=None."""
    h = dict(headers or {})
    if token is not None:
        h["Authorization"] = "Bearer " + token
    data = None
    if raw is not None:
        data = raw if isinstance(raw, bytes) else raw.encode()
        h["Content-Type"] = "application/json"
    elif body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    if method == "POST" and key is not None and not path.startswith("/_test"):
        if key == "auto":
            key = uuid.uuid4().hex
        h["Idempotency-Key"] = key
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=h)
    timeout = 12 if path.startswith("/_test") else 3
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            txt = r.read().decode()
            return r.status, (json.loads(txt) if txt else None)
    except urllib.error.HTTPError as e:
        txt = e.read().decode()
        try:
            return e.code, json.loads(txt) if txt else None
        except ValueError:
            return e.code, txt


def err(resp, status, code):
    s, b = resp
    assert s == status, (s, b)
    assert isinstance(b, dict) and b["error"]["code"] == code, b
    assert isinstance(b["error"]["message"], str)
    assert set(b) == {"error"} and set(b["error"]) == {"code", "message"}


def reset_body(teams=None, deployments=None, **over):
    b = {"teams": teams if teams is not None else DEFAULT_TEAMS,
         "deployments": deployments if deployments is not None else DEFAULT_DEPS,
         "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}
    b.update(over)
    return b


def reset(teams=None, deployments=None):
    s, b = call("POST", "/_test/reset", body=reset_body(teams, deployments))
    assert s == 204, (s, b)


@pytest.fixture(autouse=True)
def fresh():
    reset()
    yield


def release(pkg, ver, day=0):
    r = call("POST", "/releases", FEED, {"package": pkg, "version": ver, "day": day})
    assert r[0] == 201, r
    return r


def rng(i, f):
    return {"introduced": i, "fixed": f}


def advisory(aid, pkg, ranges, sev=75, lik=100, day=0):
    r = call("POST", "/advisories", FEED, {"advisory_id": aid, "package": pkg, "ranges": ranges,
                                           "severity": sev, "likelihood": lik, "day": day})
    assert r[0] == 201, r
    return r[1]["advisory"]


def scan(dep, pkgs, day):
    r = call("POST", f"/deployments/{dep}/scans", SCAN,
             {"day": day, "packages": [{"package": p, "version": v} for p, v in pkgs]})
    assert r[0] == 200, r
    return r[1]["deployment"]


def exposures(token=OPS, qs=""):
    r = call("GET", "/exposures" + qs, token)
    assert r[0] == 200, r
    return r[1]


def libz_world():
    for v in ["1.0.0", "1.1.0", "1.2.0", "1.3.0"]:
        release("libz", v)
