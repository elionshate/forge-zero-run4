"""Service core: auth, check order, idempotency, durable journal, export/import. No HTTP here.

One global lock serialises everything. Every state change is appended to the journal and fsynced
before the response is handed back to the HTTP layer.
"""
import json
import os
import threading

from . import domain as D
from . import validate as V
from .store import State, Deployment, Exposure, Advisory
from .versions import format_version, parse_version, parse_ranges

FORMAT = "exposure-state"
FORMAT_VERSION = 1


class Refusal(Exception):
    def __init__(self, status, code, message=""):
        self.status, self.code, self.message = status, code, message or code


def err_body(code, message):
    return {"error": {"code": code, "message": message}}


def canon(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"))


def _lazy_planner():
    try:
        from .planner import build_plan
        return build_plan
    except ImportError:
        return None


def baseline_plan(day, slots, deployments, releases, advisories, exposures):
    """Fallback: the spec's section 14 policy. releases: {pkg: sorted [vtuple]}; exposures: list of dicts."""
    from .versions import in_ranges
    cands = []
    for e in exposures:
        dep = deployments[e["deployment_id"]]
        if day % 7 not in dep.windows:
            continue
        adv = advisories[e["advisory_id"]]
        run = dep.packages.get(adv.package)
        if run is None:
            continue
        fix = next((v for v in releases.get(adv.package, []) if v > run and not in_ranges(v, adv.ranges)), None)
        if fix is None:
            continue
        w = dep.criticality * adv.severity
        if adv.exploited_day is not None and adv.exploited_day <= day:
            w *= 10
        if day > e["fix_by"]:
            w *= 5
        cands.append((-w, e["deployment_id"], e["advisory_id"], adv.package, fix))
    cands.sort()
    out, seen = [], set()
    for _, d, _, p, v in cands:
        if len(out) >= slots:
            break
        if (d, p) in seen:
            continue
        seen.add((d, p))
        out.append((d, p, v))
    return out


class Service:
    def __init__(self, data_dir):
        self.lock = threading.RLock()
        self.dir = data_dir
        os.makedirs(self.dir, exist_ok=True)
        self.path = os.path.join(self.dir, "journal.log")
        self.jf = None
        self._blank()
        self._recover()

    # ------------------------------------------------------------ state
    def _blank(self):
        self.state = State()
        self.tok2caller = {}       # token -> caller key ("feed","scanner","ops","team:<id>")
        self.caller2tok = {}
        self.ever = set()
        self.idem = {}             # (caller, key) -> (fp, status, resp)
        self.plan_order = []       # days in creation order

    # ------------------------------------------------------------ journal
    def _fsync_dir(self):
        try:
            fd = os.open(self.dir, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError:
            pass

    def _write_snapshot_file(self):
        """Replace the journal by one holding only a snapshot of the current state."""
        tmp = self.path + ".tmp"
        with open(tmp, "wb") as f:
            f.write((canon({"t": "snap", "doc": self.export_doc()}) + "\n").encode())
            f.flush()
            os.fsync(f.fileno())
        if self.jf:
            self.jf.close()
        os.replace(tmp, self.path)
        self._fsync_dir()
        self.jf = open(self.path, "ab")

    def _append(self, rec):
        self.jf.write((canon(rec) + "\n").encode())
        self.jf.flush()
        os.fsync(self.jf.fileno())

    def _recover(self):
        if os.path.exists(self.path):
            good = 0
            with open(self.path, "rb") as f:
                data = f.read()
            pos = 0
            while pos < len(data):
                nl = data.find(b"\n", pos)
                if nl < 0:
                    break
                try:
                    rec = json.loads(data[pos:nl])
                except ValueError:
                    break
                if rec.get("t") == "snap":
                    self._blank()
                    self._load_doc(rec["doc"])
                elif rec.get("t") == "ev":
                    self._replay(rec)
                pos = nl + 1
                good = pos
            if good != len(data):
                with open(self.path, "r+b") as f:
                    f.truncate(good)
            self.jf = open(self.path, "ab")
        else:
            self._write_snapshot_file()

    def _replay(self, rec):
        op, a = rec["op"], rec["args"]
        if rec["status"] in (200, 201):
            self._mutate(op, a)
        self.idem[(rec["caller"], rec["key"])] = (rec["fp"], rec["status"], rec["resp"])

    # ------------------------------------------------------------ mutations (shared by live + replay)
    def _mutate(self, op, a):
        s = self.state
        day = a["day"]
        if op == "release":
            r = D.apply_release(s, a["package"], tuple(a["version"]), day)
            out = {"release": r}
        elif op == "advisory":
            rs = [tuple(None if x is None else tuple(x) for x in r) for r in a["ranges"]]
            out = {"advisory": D.apply_advisory(s, a["advisory_id"], a["package"], rs, a["severity"],
                                                a["likelihood"], day)}
        elif op == "exploited":
            out = {"advisory": D.apply_exploited(s, a["advisory_id"], day)}
        elif op == "scan":
            out = {"deployment": D.apply_scan(s, a["deployment_id"], [(p, tuple(v)) for p, v in a["packages"]], day)}
        elif op == "change":
            out = {"deployment": D.apply_change(s, a["deployment_id"], day, a["criticality"], a["windows"])}
        elif op == "token":
            who, tok = a["who"], a["token"]
            old = self.caller2tok.get(who)
            if old is not None:
                self.tok2caller.pop(old, None)
            self.caller2tok[who] = tok
            self.tok2caller[tok] = who
            self.ever.add(tok)
            out = {"token": {"team_id": who[5:], "day": day}} if who.startswith("team:") else \
                {"token": {"role": who, "day": day}}
        elif op == "plan":
            plan = {"day": day, "slots": a["slots"],
                    "upgrades": [{"deployment_id": d, "package": p, "version": v} for d, p, v in a["upgrades"]]}
            s.plans[day] = plan
            out = {"plan": plan}
        else:
            raise ValueError(op)
        if day > s.day:
            s.day = day
        return out

    # ------------------------------------------------------------ auth
    def caller_of(self, auth):
        if not isinstance(auth, str) or not auth.startswith("Bearer "):
            return None
        return self.tok2caller.get(auth[7:])

    # ------------------------------------------------------------ mutating endpoints
    MUT = {
        "release": ("feed", V.release),
        "advisory": ("feed", V.advisory),
        "exploited": ("feed", V.exploited),
        "scan": ("scanner", V.scan),
        "change": ("ops", V.change),
        "token": ("ops", V.token),
        "plan": ("ops", V.plan),
    }

    def mutate(self, op, caller, path, ids, raw_body, key):
        """raw_body: parsed JSON or a ValueError sentinel handled by caller. Returns (status, body)."""
        want, validator = self.MUT[op]
        with self.lock:
            if caller != want:
                raise Refusal(403, "forbidden", "not allowed")
            if op in ("scan", "change") and ids not in self.state.deployments:
                raise Refusal(404, "not_found", "unknown deployment")
            if op == "exploited" and ids not in self.state.advisories:
                raise Refusal(404, "not_found", "unknown advisory")
            try:
                a = validator(raw_body)
            except ValueError as e:
                raise Refusal(422, "validation_failed", str(e))
            if not isinstance(key, str) or not 1 <= len(key) <= 200:
                raise Refusal(422, "validation_failed", "Idempotency-Key header required (1-200 chars)")
            fp = canon([path, raw_body])
            prev = self.idem.get((caller, key))
            if prev is not None:
                if prev[0] != fp:
                    return 409, err_body("idempotency_key_reuse", "key used with a different request")
                return prev[1], prev[2]
            if op in ("scan", "change"):
                a["deployment_id"] = ids
            elif op == "exploited":
                a["advisory_id"] = ids
            status, resp, args = self._decide(op, a)
            if status in (200, 201):
                resp = self._mutate(op, args)
            self._append({"t": "ev", "op": op, "args": args, "caller": caller, "key": key, "fp": fp,
                          "status": status, "resp": resp})
            self.idem[(caller, key)] = (fp, status, resp)
            return status, resp

    def _decide(self, op, a):
        """Apply stale_time and state checks. Returns (status, resp-or-None, replay args)."""
        if a["day"] < self.state.day:
            return 409, err_body("stale_time", "day is lower than the highest accepted day"), None
        status, resp = self._precheck(op, a)
        if status:
            return status, resp, None
        return (201 if op in ("release", "advisory", "plan") else 200), None, self._plan_args(op, a)

    def _plan_args(self, op, a):
        """JSON-able replay args for op (versions as lists)."""
        if op == "release":
            return {"package": a["package"], "version": list(a["version"]), "day": a["day"]}
        if op == "advisory":
            return {"advisory_id": a["advisory_id"], "package": a["package"],
                    "ranges": [[None if x is None else list(x) for x in r] for r in a["ranges"]],
                    "severity": a["severity"], "likelihood": a["likelihood"], "day": a["day"]}
        if op == "exploited":
            return {"advisory_id": a["advisory_id"], "day": a["day"]}
        if op == "scan":
            return {"deployment_id": a["deployment_id"], "day": a["day"],
                    "packages": [[p, list(v)] for p, v in a["packages"]]}
        if op == "change":
            return {"deployment_id": a["deployment_id"], "day": a["day"],
                    "criticality": a["criticality"], "windows": a["windows"]}
        if op == "token":
            return {"who": a["who"], "token": a["token"], "day": a["day"]}
        if op == "plan":
            return {"day": a["day"], "slots": a["slots"], "upgrades": self._build_plan(a)}
        raise ValueError(op)

    def _precheck(self, op, a):
        s = self.state
        if op == "release":
            if tuple(a["version"]) in s.releases.get(a["package"], {}):
                return 409, err_body("already_released", "already released")
        elif op == "advisory":
            if a["advisory_id"] in s.advisories:
                return 409, err_body("already_exists", "advisory exists")
        elif op == "exploited":
            if s.advisories[a["advisory_id"]].exploited_day is not None:
                return 409, err_body("already_exploited", "already exploited")
        elif op == "scan":
            for p, v in a["packages"]:
                if tuple(v) not in s.releases.get(p, {}):
                    return 409, err_body("unknown_release", "package version not released")
        elif op == "token":
            who = a["who"]
            if who not in self.caller2tok:
                return 404, err_body("not_found", "unknown team")
            if a["token"] in self.ever:
                return 409, err_body("token_taken", "token taken")
        elif op == "plan":
            if a["day"] in s.plans:
                return 409, err_body("already_planned", "a plan exists for that day")
        return None, None

    def _build_plan(self, a):
        s = self.state
        if a["day"] in s.plans:
            return []
        bp = _lazy_planner() or baseline_plan
        releases = {p: sorted(vs) for p, vs in s.releases.items()}
        exposures = [{"deployment_id": e.deployment_id, "advisory_id": e.advisory_id, "fix_by": e.fix_by}
                     for e in s.exposures.values()]
        ups = bp(a["day"], a["slots"], s.deployments, releases, s.advisories, exposures)
        return [[d, p, format_version(v)] for d, p, v in ups]

    # ------------------------------------------------------------ reads
    def read(self, caller, method_path, ids, query):
        s = self.state
        with self.lock:
            if method_path == "deployment":
                dep = s.deployments.get(ids)
                if caller.startswith("team:"):
                    if dep is None or dep.team_id != caller[5:]:
                        raise Refusal(404, "not_found", "unknown deployment")
                elif caller != "ops":
                    raise Refusal(403, "forbidden", "not allowed")
                if dep is None:
                    raise Refusal(404, "not_found", "unknown deployment")
                return 200, {"deployment": D.deployment_view(s, ids)}
            if method_path == "advisory":
                if caller != "ops":
                    raise Refusal(403, "forbidden", "not allowed")
                adv = s.advisories.get(ids)
                if adv is None:
                    raise Refusal(404, "not_found", "unknown advisory")
                return 200, {"advisory": D.advisory_view(adv)}
            if method_path == "summary":
                if caller != "ops":
                    raise Refusal(403, "forbidden", "not allowed")
                return 200, D.summary(s)
            if method_path == "exposures":
                team = None
                if caller.startswith("team:"):
                    team = caller[5:]
                elif caller != "ops":
                    raise Refusal(403, "forbidden", "not allowed")
                dep_id = query.get("deployment_id")
                if dep_id is not None:
                    dep = s.deployments.get(dep_id)
                    if dep is None or (team is not None and dep.team_id != team):
                        raise Refusal(404, "not_found", "unknown deployment")
                if set(query) - {"deployment_id", "limit", "after"}:
                    raise Refusal(422, "validation_failed", "unknown query parameter")
                limit = 100
                if "limit" in query:
                    l = query["limit"]
                    if not l.isascii() or not l.isdigit() or not 1 <= int(l) <= 500:
                        raise Refusal(422, "validation_failed", "limit must be 1..500")
                    limit = int(l)
                after = None
                if "after" in query:
                    parts = query["after"].split("/")
                    if len(parts) != 2:
                        raise Refusal(422, "validation_failed", "after must be <deployment_id>/<advisory_id>")
                    try:
                        after = (V.ident(parts[0]), V.ident(parts[1]))
                    except ValueError:
                        raise Refusal(422, "validation_failed", "after must be <deployment_id>/<advisory_id>")
                items, more = D.list_exposures(s, team, dep_id, limit, after)
                return 200, {"exposures": items, "has_more": more}
        raise Refusal(404, "not_found", "no such route")

    # ------------------------------------------------------------ reset / export / import
    def reset(self, body):
        r = V.reset(body)   # ValueError -> 422 by caller
        with self.lock:
            self._blank()
            for tid, tok in r["teams"].items():
                self._set_token("team:" + tid, tok)
            self._set_token("feed", r["feed"])
            self._set_token("scanner", r["scanner"])
            self._set_token("ops", r["ops"])
            self.state.deployments = {i: Deployment(i, t, c, list(w)) for i, (t, c, w) in r["deployments"].items()}
            self._write_snapshot_file()

    def _set_token(self, who, tok):
        self.caller2tok[who] = tok
        self.tok2caller[tok] = who
        self.ever.add(tok)

    def export_doc(self):
        s = self.state
        return {
            "format": FORMAT, "version": FORMAT_VERSION, "day": s.day,
            "tokens": {"current": [[w, t] for w, t in self.caller2tok.items()], "ever": sorted(self.ever)},
            "deployments": [{"deployment_id": d.deployment_id, "team_id": d.team_id,
                             "criticality": d.criticality, "windows": list(d.windows),
                             "packages": [[p, format_version(v)] for p, v in sorted(d.packages.items())],
                             "last_scan_day": d.last_scan_day} for d in s.deployments.values()],
            "releases": [{"package": p, "version": format_version(v), "day": dy}
                         for p, vs in s.releases.items() for v, dy in vs.items()],
            "advisories": [D.advisory_view(a) for a in s.advisories.values()],
            "exposures": [{"deployment_id": e.deployment_id, "advisory_id": e.advisory_id,
                           "package": e.package, "version": format_version(e.version),
                           "opened_day": e.opened_day, "fix_by": e.fix_by}
                          for _, e in sorted(s.exposures.items())],
            "plans": [s.plans[d] for d in s.plans],
            "idempotency": [[c, k, fp, st, rs] for (c, k), (fp, st, rs) in self.idem.items()],
        }

    def export(self):
        with self.lock:
            return self.export_doc()

    def _load_doc(self, doc):
        """Strictly rebuild state from an export document. Raises ValueError on anything unexpected."""
        try:
            self._load_doc_inner(doc)
        except (KeyError, TypeError, AttributeError, IndexError) as e:
            raise ValueError("bad document: %r" % (e,))

    def _load_doc_inner(self, doc):
        keys = {"format", "version", "day", "tokens", "deployments", "releases", "advisories",
                "exposures", "plans", "idempotency"}
        if not isinstance(doc, dict) or set(doc) != keys or doc["format"] != FORMAT \
                or doc["version"] != FORMAT_VERSION:
            raise ValueError("not an export document")
        s = State()
        s.day = V.day(doc["day"])
        t = doc["tokens"]
        if set(t) != {"current", "ever"}:
            raise ValueError("tokens")
        c2t, t2c = {}, {}
        for who, tok in t["current"]:
            V.token_str(tok)
            if not isinstance(who, str) or tok in t2c or who in c2t:
                raise ValueError("tokens")
            c2t[who], t2c[tok] = tok, who
        ever = set()
        for tok in t["ever"]:
            ever.add(V.token_str(tok))
        if not set(t2c) <= ever or not {"feed", "scanner", "ops"} <= set(c2t):
            raise ValueError("tokens")
        for d in doc["deployments"]:
            V.obj(d, ["deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"])
            did = V.ident(d["deployment_id"])
            if did in s.deployments or "team:" + V.ident(d["team_id"]) not in c2t:
                raise ValueError("deployment")
            dep = Deployment(did, d["team_id"], V.criticality(d["criticality"]), V.windows(d["windows"]))
            dep.last_scan_day = None if d["last_scan_day"] is None else V.day(d["last_scan_day"])
            for p, v in d["packages"]:
                dep.packages[V.name(p)] = parse_version(v)
            s.deployments[did] = dep
        for r in doc["releases"]:
            V.obj(r, ["package", "version", "day"])
            ver = parse_version(r["version"])
            rel = s.releases.setdefault(V.name(r["package"]), {})
            if ver in rel:
                raise ValueError("duplicate release")
            rel[ver] = V.day(r["day"])
        for a in doc["advisories"]:
            V.obj(a, ["advisory_id", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day"])
            aid = V.ident(a["advisory_id"])
            if aid in s.advisories or not V.is_int(a["severity"]) or not V.is_int(a["likelihood"]):
                raise ValueError("advisory")
            ex = a["exploited_day"]
            s.advisories[aid] = Advisory(aid, V.name(a["package"]), parse_ranges(a["ranges"]), a["severity"],
                                         a["likelihood"], V.day(a["published_day"]),
                                         None if ex is None else V.day(ex))
        for e in doc["exposures"]:
            V.obj(e, ["deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by"])
            key = (e["deployment_id"], e["advisory_id"])
            if key[0] not in s.deployments or key[1] not in s.advisories or key in s.exposures:
                raise ValueError("exposure")
            s.exposures[key] = Exposure(key[0], key[1], e["package"], parse_version(e["version"]),
                                        V.day(e["opened_day"]), V.day(e["fix_by"]))
        for p in doc["plans"]:
            V.obj(p, ["day", "slots", "upgrades"])
            if p["day"] in s.plans:
                raise ValueError("plan")
            for u in p["upgrades"]:
                V.obj(u, ["deployment_id", "package", "version"])
            s.plans[V.day(p["day"])] = p
        idem = {}
        for c, k, fp, st, rs in doc["idempotency"]:
            if not isinstance(c, str) or not isinstance(k, str) or not isinstance(fp, str) or not V.is_int(st):
                raise ValueError("idempotency")
            idem[(c, k)] = (fp, st, rs)
        self.state, self.caller2tok, self.tok2caller, self.ever, self.idem = s, c2t, t2c, ever, idem

    def import_doc(self, doc):
        with self.lock:
            saved = (self.state, self.caller2tok, self.tok2caller, self.ever, self.idem)
            try:
                self._load_doc(doc)
            except ValueError:
                (self.state, self.caller2tok, self.tok2caller, self.ever, self.idem) = saved
                raise
            self._write_snapshot_file()
