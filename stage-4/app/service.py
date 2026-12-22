"""Service core: auth, check order, idempotency, durable journal, export/import. No HTTP here.

One global lock serialises everything. Every state change is appended to the journal and fsynced
before the response is handed back to the HTTP layer.
"""
import inspect
import itertools
import json
import os
import threading

from . import domain as D
from . import validate as V
from . import requires as RQ
from .planner import build_plan
from . import versions as VS
from .store import State, Deployment, Advisory

FORMAT = "exposure-state"
FORMAT_VERSION = 4     # 1, 2 and 3 = documents of the earlier stages, still accepted on import
_PLANNER_TAKES_REQUIRES = "requires" in inspect.signature(build_plan).parameters


class Refusal(Exception):
    def __init__(self, status, code, message=""):
        self.status, self.code, self.message = status, code, message or code


def err_body(code, message):
    return {"error": {"code": code, "message": message}}


def canon(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"))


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
        self.base_doc = None       # stage-3 style document the state was started from (reset / import)
        self.events = []           # [(op, args)] accepted since base_doc, in acceptance order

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
        s.seq += 1
        seq = s.seq
        if not s.mark_days or day > s.mark_days[-1]:
            s.mark_days.append(day)
            s.mark_seqs.append(seq)
        if op == "release":
            e = a["ecosystem"]
            rq = RQ.validate_requires(e, a.get("requires", []), a["package"])
            out = {"release": D.apply_release(s, e, a["package"], VS.parse(e, a["version"]), a["version"], day, rq)}
        elif op == "advisory":
            e = a["ecosystem"]
            out = {"advisory": D.apply_advisory(s, a["advisory_id"], e, a["package"], VS.parse_ranges(e, a["ranges"]),
                                                a["severity"], a["likelihood"], day, seq)}
        elif op == "exploited":
            out = {"advisory": D.apply_exploited(s, a["advisory_id"], day, a.get("since"), seq)}
        elif op == "amendment":
            rng = None
            if a.get("ranges") is not None:
                rng = VS.parse_ranges(s.advisories[a["advisory_id"]].ecosystem, a["ranges"])
            out = {"advisory": D.apply_amendment(s, a["advisory_id"], rng, a.get("severity"), day, seq)}
        elif op == "withdrawal":
            out = {"advisory": D.apply_withdrawal(s, a["advisory_id"], day, seq)}
        elif op == "acceptance":
            out = {"acceptance": D.apply_acceptance(s, a["deployment_id"], a["advisory_id"], day, a["until"], seq)}
        elif op == "scan":
            pk = [(e, n, VS.parse(e, t), t) for e, n, t in a["packages"]]
            out = {"deployment": D.apply_scan(s, a["deployment_id"], pk, day, seq)}
        elif op == "change":
            out = {"deployment": D.apply_change(s, a["deployment_id"], day, a["criticality"], a["windows"], seq)}
        elif op == "yank":
            e = a["ecosystem"]
            out = {"yank": D.apply_yank(s, e, a["package"], VS.parse(e, a["version"]), day)}
        elif op == "freeze":
            out = {"freeze": D.apply_freeze(s, a["deployment_id"], a["from"], a["until"], day)}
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
                    "upgrades": [{"deployment_id": d, "ecosystem": e, "package": p, "version": v}
                                 for d, e, p, v in a["upgrades"]]}
            s.plans[day] = plan
            out = {"plan": plan}
        else:
            raise ValueError(op)
        if day > s.day:
            s.day = day
        D.invalidate(s, op, a)
        self.events.append((op, a))
        return out

    # ------------------------------------------------------------ auth
    def caller_of(self, auth):
        if not isinstance(auth, str) or not auth.startswith("Bearer "):
            return None
        return self.tok2caller.get(auth[7:])

    # ------------------------------------------------------------ mutating endpoints
    MUT = {
        "release": (("feed",), V.release),
        "advisory": (("feed",), V.advisory),
        "exploited": (("feed",), V.exploited),
        "yank": (("feed",), V.yank),
        "scan": (("scanner",), V.scan),
        "change": (("ops",), V.change),
        "token": (("ops",), V.token),
        "plan": (("ops",), V.plan),
        "freeze": (("ops", "team"), V.freeze),
        "amendment": (("feed",), V.amendment),
        "withdrawal": (("feed",), V.withdrawal),
        "acceptance": (("ops", "team"), V.acceptance),
    }

    def mutate(self, op, caller, path, ids, raw_body, key):
        """raw_body: parsed JSON (or a non-dict sentinel the validators reject). Returns (status, body)."""
        want, validator = self.MUT[op]
        with self.lock:
            if caller not in want and not (caller.startswith("team:") and "team" in want):
                raise Refusal(403, "forbidden", "not allowed")
            if op in ("scan", "change") and ids not in self.state.deployments:
                raise Refusal(404, "not_found", "unknown deployment")
            if op in ("exploited", "amendment", "withdrawal") and ids not in self.state.advisories:
                raise Refusal(404, "not_found", "unknown advisory")
            try:
                a = validator(raw_body)
                if op == "amendment" and a.get("ranges") is not None:
                    VS.parse_ranges(self.state.advisories[ids].ecosystem, a["ranges"])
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
            if op in ("freeze", "acceptance"):
                dep = self.state.deployments.get(a["deployment_id"])
                if dep is None or (caller.startswith("team:") and dep.team_id != caller[5:]):
                    raise Refusal(404, "not_found", "unknown deployment")
            if op in ("scan", "change"):
                a["deployment_id"] = ids
            elif op in ("exploited", "amendment", "withdrawal"):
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
        floor = self.state.day
        if op == "scan":
            floor = max(self.state.day - 14, self.state.scan_floor)       # a scan may be up to 14 days late
        if a["day"] < floor:
            return 409, err_body("stale_time", "day is lower than the lowest day accepted"), None
        status, resp = self._precheck(op, a)
        if status:
            return status, resp, None
        return (201 if op in ("release", "advisory", "plan", "freeze", "acceptance") else 200), None, self._plan_args(op, a)

    def _plan_args(self, op, a):
        """JSON-able replay args for op (versions as the text that was written)."""
        if op == "release":
            return {"ecosystem": a["ecosystem"], "package": a["package"], "version": a["text"], "day": a["day"],
                    "requires": a["raw_requires"]}
        if op == "advisory":
            return {"advisory_id": a["advisory_id"], "ecosystem": a["ecosystem"], "package": a["package"],
                    "ranges": a["raw_ranges"], "severity": a["severity"], "likelihood": a["likelihood"],
                    "day": a["day"]}
        if op == "exploited":
            return {"advisory_id": a["advisory_id"], "day": a["day"], "since": a.get("since")}
        if op == "amendment":
            return {"advisory_id": a["advisory_id"], "day": a["day"], "ranges": a.get("ranges"),
                    "severity": a.get("severity")}
        if op == "withdrawal":
            return {"advisory_id": a["advisory_id"], "day": a["day"]}
        if op == "acceptance":
            return {"deployment_id": a["deployment_id"], "advisory_id": a["advisory_id"], "until": a["until"],
                    "day": a["day"]}
        if op == "scan":
            return {"deployment_id": a["deployment_id"], "day": a["day"],
                    "packages": [[e, n, t] for e, n, _k, t in a["packages"]]}
        if op == "change":
            return {"deployment_id": a["deployment_id"], "day": a["day"],
                    "criticality": a["criticality"], "windows": a["windows"]}
        if op == "yank":
            return {"ecosystem": a["ecosystem"], "package": a["package"], "version": a["text"], "day": a["day"]}
        if op == "freeze":
            return {"deployment_id": a["deployment_id"], "from": a["from"], "until": a["until"], "day": a["day"]}
        if op == "token":
            return {"who": a["who"], "token": a["token"], "day": a["day"]}
        if op == "plan":
            return {"day": a["day"], "slots": a["slots"], "upgrades": self._build_plan(a)}
        raise ValueError(op)

    def _precheck(self, op, a):
        s = self.state
        if op == "release":
            if a["key"] in s.releases.get((a["ecosystem"], a["package"]), {}):
                return 409, err_body("already_released", "already released")
        elif op == "advisory":
            if a["advisory_id"] in s.advisories:
                return 409, err_body("already_exists", "advisory exists")
        elif op in ("amendment", "withdrawal"):
            if s.advisories[a["advisory_id"]].withdrawn_day is not None:
                return 409, err_body("withdrawn", "advisory is withdrawn")
        elif op == "exploited":
            adv = s.advisories[a["advisory_id"]]
            if adv.withdrawn_day is not None:
                return 409, err_body("withdrawn", "advisory is withdrawn")
            if adv.exploited_day is not None:
                return 409, err_body("already_exploited", "already exploited")
            if a.get("since") is not None and a["since"] < adv.published_day:
                return 409, err_body("before_publication", "since is before the advisory was published")
        elif op == "acceptance":
            if D.open_exposure(s, a["deployment_id"], a["advisory_id"]) is None:
                return 409, err_body("not_exposed", "no open exposure of the deployment to the advisory")
        elif op == "scan":
            for e, n, k, _t in a["packages"]:
                if k not in s.releases.get((e, n), {}):
                    return 409, err_body("unknown_release", "package version not released")
        elif op == "yank":
            pkg = (a["ecosystem"], a["package"])
            if a["key"] not in s.releases.get(pkg, {}):
                return 409, err_body("unknown_release", "release not found")
            if (pkg, a["key"]) in s.yanks:
                return 409, err_body("already_yanked", "already yanked")
            a["text"] = s.releases[pkg][a["key"]][0]       # name the release as it was released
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
        yanked = {}
        for (pkg, key) in s.yanks:
            yanked.setdefault(pkg, set()).add(key)
        releases = {p: sorted(k for k in rel if k not in yanked.get(p, ())) for p, rel in s.releases.items()}
        exposures = [{"deployment_id": e["deployment_id"], "advisory_id": e["advisory_id"], "fix_by": e["fix_by"],
                      "accepted_until": D.accepted_until(s, e["deployment_id"], e["advisory_id"], a["day"])}
                     for e in D.compute(s, s.day, None)]
        extra = {"requires": s.requires} if _PLANNER_TAKES_REQUIRES else {}
        ups = build_plan(a["day"], a["slots"], s.deployments, releases, D.planner_view(s), exposures,
                         D.frozen_on(s, a["day"]), **extra)
        return [[d, pkg[0], pkg[1], s.releases[pkg][key][0]] for d, pkg, key in ups]

    # ------------------------------------------------------------ reads
    def _as_of(self, query):
        """Parsed as_of (an int) or None when absent. 422 for anything but a day in [history_floor, highest day]."""
        if "as_of" not in query:
            return None
        v = query["as_of"]
        if "as_of" in query.get("__dups__", ()) or not v.isascii() or not v.isdigit() or (len(v) > 1 and v[0] == "0") \
                or not self.state.history_floor <= int(v) <= self.state.day:
            raise Refusal(422, "validation_failed", "as_of must be a day from %d to %d"
                          % (self.state.history_floor, self.state.day))
        return int(v)

    def _known(self, query, as_of):
        """Parsed `known` (an int) or None. 422 unless as_of is given and known is a day from as_of to the highest."""
        if "known" not in query:
            return None
        v = query["known"]
        if as_of is None or "known" in query.get("__dups__", ()) or not v.isascii() or not v.isdigit() \
                or (len(v) > 1 and v[0] == "0"):
            raise Refusal(422, "validation_failed", "known needs as_of and must be a day")
        k = int(v)
        if k < as_of or k > self.state.day or k < self.state.known_floor:
            raise Refusal(422, "validation_failed", "known must be a day from %d to %d"
                          % (max(as_of, self.state.known_floor), self.state.day))
        return k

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
                return 200, {"deployment": D.deployment_view(s, ids, self._as_of(query))}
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
                as_of = self._as_of(query)
                return 200, D.summary(s, as_of, self._known(query, as_of))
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
                if set(query) - {"deployment_id", "limit", "after", "ecosystem", "as_of", "known", "__dups__"}:
                    raise Refusal(422, "validation_failed", "unknown query parameter")
                eco = query.get("ecosystem")
                if eco is not None and eco not in VS.ECOSYSTEMS:
                    raise Refusal(422, "validation_failed", "unknown ecosystem")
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
                as_of = self._as_of(query)
                items, more = D.list_exposures(s, team, dep_id, limit, after, eco, as_of, self._known(query, as_of))
                return 200, {"exposures": items, "has_more": more}
        raise Refusal(404, "not_found", "no such route")

    # ------------------------------------------------------------ reset / export / import
    def reset(self, body):
        r = V.reset(body)   # ValueError -> 422 by caller
        with self.lock:
            self._blank()
            toks = [["team:" + tid, tok] for tid, tok in r["teams"].items()]
            toks += [["feed", r["feed"]], ["scanner", r["scanner"]], ["ops", r["ops"]]]
            doc = {"format": FORMAT, "version": 3, "day": 0, "history_floor": 0, "scan_floor": 0, "known_floor": 0,
                   "tokens": {"current": toks, "ever": sorted(t for _w, t in toks)},
                   "deployments": [{"deployment_id": i, "team_id": t, "criticality": c, "windows": list(w),
                                    "packages": [], "last_scan_day": None, "history": [[0, c, list(w), [], None]]}
                                   for i, (t, c, w) in r["deployments"].items()],
                   "releases": [], "yanks": [], "freezes": [], "advisories": [], "exposures": [], "plans": [],
                   "idempotency": []}
            self._load_base(doc)
            self.base_doc = doc
            self._write_snapshot_file()

    def _set_token(self, who, tok):
        self.caller2tok[who] = tok
        self.tok2caller[tok] = who
        self.ever.add(tok)

    def export_doc(self):
        return {"format": FORMAT, "version": FORMAT_VERSION, "base": self.base_doc,
                "events": [[op, a] for op, a in self.events],
                "idempotency": [[c, k, fp, st, rs] for (c, k), (fp, st, rs) in self.idem.items()]}

    def export(self):
        with self.lock:
            return self.export_doc()

    def _load_doc(self, doc):
        """Strictly rebuild state from an export document. Raises ValueError on anything unexpected."""
        try:
            self._load_doc_inner(doc)
        except (KeyError, TypeError, AttributeError, IndexError, D.DomainError) as e:
            raise ValueError("bad document: %r" % (e,))

    @staticmethod
    def _from_stage1(doc):
        """A stage-1 document (version 1) read as a stage-2 one: every package is plain, no yanks, no freezes."""
        keys = {"format", "version", "day", "tokens", "deployments", "releases", "advisories",
                "exposures", "plans", "idempotency"}
        if set(doc) != keys:
            raise ValueError("not an export document")
        d = dict(doc)
        d["version"] = 2
        d["yanks"], d["freezes"] = [], []
        d["deployments"] = [dict(x, packages=[["plain", p, v] for p, v in x["packages"]]) for x in doc["deployments"]]
        d["releases"] = [dict(x, ecosystem="plain") for x in doc["releases"]]
        d["advisories"] = [dict(x, ecosystem="plain") for x in doc["advisories"]]
        d["exposures"] = [dict(x, ecosystem="plain") for x in doc["exposures"]]
        return d

    @staticmethod
    def _from_stage2(doc, keys):
        """A stage-2 document read as a stage-3 one: releases require nothing, history starts at its highest day."""
        if set(doc) != keys:
            raise ValueError("not an export document")
        floor = V.day(doc["day"])
        d = dict(doc)
        d["version"] = 3
        d["history_floor"] = floor
        d["releases"] = [dict(x, requires=[]) for x in doc["releases"]]
        d["deployments"] = [dict(x, history=[[floor, x["criticality"], x["windows"], x["packages"],
                                              x["last_scan_day"]]]) for x in doc["deployments"]]
        d["exposures"] = [dict(x, versions=[[x["opened_day"], x["version"]]], closed_day=None)
                          for x in doc["exposures"]]
        return d

    def _load_doc_inner(self, doc):
        if not isinstance(doc, dict) or doc.get("format") != FORMAT:
            raise ValueError("not an export document")
        v = doc.get("version")
        keys2 = {"format", "version", "day", "tokens", "deployments", "releases", "yanks", "freezes", "advisories",
                 "exposures", "plans", "idempotency"}
        if v == 4:
            if set(doc) != {"format", "version", "base", "events", "idempotency"}:
                raise ValueError("not an export document")
            base, events = doc["base"], doc["events"]
            if not isinstance(events, list):
                raise ValueError("events")
        else:
            if v == 1:
                doc = self._from_stage1(doc)
                v = 2
            if v == 2:
                doc = self._from_stage2(doc, keys2)
                v = 3
            if v != 3 or set(doc) != keys2 | {"history_floor"}:
                raise ValueError("not an export document")
            base, events = dict(doc, scan_floor=V.day(doc["day"]), known_floor=V.day(doc["day"])), []
        self._load_base(base)
        self.base_doc = base
        for ev in events:
            op, a = ev
            if op not in self.MUT or not isinstance(a, dict):
                raise ValueError("event")
            self._mutate(op, a)
        idem = {}
        for c, k, fp, st, rs in doc["idempotency"]:
            if not isinstance(c, str) or not isinstance(k, str) or not isinstance(fp, str) or not V.is_int(st):
                raise ValueError("idempotency")
            idem[(c, k)] = (fp, st, rs)
        self.idem = idem

    def _load_base(self, doc):
        """Build the state of a stage-3 style document; its history becomes synthetic log entries (negative seq)."""
        keys = {"format", "version", "day", "tokens", "deployments", "releases", "yanks", "freezes", "advisories",
                "exposures", "plans", "idempotency", "history_floor", "scan_floor", "known_floor"}
        if not isinstance(doc, dict) or set(doc) != keys or doc["version"] != 3:
            raise ValueError("not an export document")
        s = self.state
        syn = itertools.count(-(10 ** 9), 1)
        s.day = V.day(doc["day"])
        s.history_floor, s.scan_floor, s.known_floor = (V.day(doc[k]) for k in ("history_floor", "scan_floor",
                                                                                 "known_floor"))
        if s.history_floor > s.day:
            raise ValueError("history_floor")
        t = doc["tokens"]
        if set(t) != {"current", "ever"}:
            raise ValueError("tokens")
        c2t, t2c = {}, {}
        for who, tok in t["current"]:
            V.token_str(tok)
            if not isinstance(who, str) or tok in t2c or who in c2t:
                raise ValueError("tokens")
            c2t[who], t2c[tok] = tok, who
        ever = set(V.token_str(tok) for tok in t["ever"])
        if not set(t2c) <= ever or not {"feed", "scanner", "ops"} <= set(c2t):
            raise ValueError("tokens")
        self.caller2tok, self.tok2caller, self.ever = c2t, t2c, ever
        for d in doc["deployments"]:
            V.obj(d, ["deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day", "history"])
            did = V.ident(d["deployment_id"])
            if did in s.deployments or "team:" + V.ident(d["team_id"]) not in c2t or not d["history"]:
                raise ValueError("deployment")
            first = d["history"][0]
            dep = Deployment(did, d["team_id"], V.criticality(first[1]), V.windows(first[2]))
            prev_c, prev_w, prev_last, prev_day = first[1], tuple(first[2]), None, -1
            for hd, hc, hw, hp, hl in d["history"]:
                if V.day(hd) <= prev_day:
                    raise ValueError("history")
                prev_day = hd
                if (hc, tuple(hw)) != (prev_c, prev_w):
                    dep.changes.append((hd, next(syn), V.criticality(hc), tuple(V.windows(hw))))
                    prev_c, prev_w = hc, tuple(hw)
                if hl is not None and hl != prev_last:
                    pk = {}
                    for e, p, vt in hp:
                        V.eco({"ecosystem": e})
                        pk[(e, V.name(p))] = (VS.parse(e, vt), vt)
                    D.add_scan(dep, V.day(hl), next(syn), pk)
                    prev_last = hl
            dep.criticality, dep.windows = V.criticality(d["criticality"]), V.windows(d["windows"])
            if (dep.criticality, tuple(dep.windows)) != (prev_c, prev_w):
                raise ValueError("history")
            s.deployments[did] = dep
        for r in doc["releases"]:
            V.obj(r, ["ecosystem", "package", "version", "day", "requires"])
            e = V.eco(r)
            key = VS.parse(e, r["version"])
            pkg = (e, V.name(r["package"]))
            rel = s.releases.setdefault(pkg, {})
            if key in rel:
                raise ValueError("duplicate release")
            rel[key] = (r["version"], V.day(r["day"]))
            rq = RQ.validate_requires(e, r["requires"], pkg[1])
            if rq:
                s.requires[(pkg, key)] = tuple(rq)
        for y in doc["yanks"]:
            V.obj(y, ["ecosystem", "package", "version", "day"])
            e = V.eco(y)
            pkg = (e, V.name(y["package"]))
            key = VS.parse(e, y["version"])
            if key not in s.releases.get(pkg, {}) or (pkg, key) in s.yanks:
                raise ValueError("yank")
            s.yanks[(pkg, key)] = {"text": s.releases[pkg][key][0], "day": V.day(y["day"])}
        for f in doc["freezes"]:
            V.obj(f, ["deployment_id", "from", "until"])
            if f["deployment_id"] not in s.deployments or V.day(f["from"]) > V.day(f["until"]):
                raise ValueError("freeze")
            s.freezes.setdefault(f["deployment_id"], []).append((f["from"], f["until"]))
        for a in doc["advisories"]:
            V.obj(a, ["advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "published_day",
                      "exploited_day"])
            aid = V.ident(a["advisory_id"])
            e = V.eco(a)
            if aid in s.advisories or not V.is_int(a["severity"]) or not V.is_int(a["likelihood"]):
                raise ValueError("advisory")
            adv = D.add_advisory(s, aid, e, V.name(a["package"]), VS.parse_ranges(e, a["ranges"]), a["severity"],
                                 a["likelihood"], V.day(a["published_day"]), next(syn))
            if a["exploited_day"] is not None:
                adv.exploited_day, adv.exploited_seq = V.day(a["exploited_day"]), next(syn)
        for e in doc["exposures"]:
            V.obj(e, ["deployment_id", "advisory_id", "ecosystem", "package", "version", "opened_day", "fix_by"],
                  ["versions", "closed_day"])
            if e["deployment_id"] not in s.deployments or e["advisory_id"] not in s.advisories:
                raise ValueError("exposure")
            if e.get("closed_day") is None:
                s.base_open[(e["deployment_id"], e["advisory_id"])] = V.day(e["opened_day"])
        for p in doc["plans"]:
            V.obj(p, ["day", "slots", "upgrades"])
            if p["day"] in s.plans or not isinstance(p["upgrades"], list):
                raise ValueError("plan")
            for u in p["upgrades"]:
                if not isinstance(u, dict):
                    raise ValueError("plan")
            s.plans[V.day(p["day"])] = p

    def import_doc(self, doc):
        with self.lock:
            saved = (self.state, self.caller2tok, self.tok2caller, self.ever, self.idem, self.base_doc, self.events)
            try:
                self._blank()
                self._load_doc(doc)
            except ValueError:
                (self.state, self.caller2tok, self.tok2caller, self.ever, self.idem, self.base_doc,
                 self.events) = saved
                raise
            self._write_snapshot_file()
