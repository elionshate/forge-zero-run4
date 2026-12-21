# Stage 1 interfaces (W1 owner: codesmith-backup)

All logic modules are plain Python, stdlib only, under `stage-1/app/`. Tests import as `from app import ...`
(run pytest from `stage-1/`).

## store.py (written, see file)
`State` dataclass: `day` (highest accepted day), `deployments{id:Deployment}`, `releases{package:{Version:day}}`,
`advisories{id:Advisory}`, `exposures{(dep_id,adv_id):Exposure}` (open ones only), `plans{day:plan_dict}`.
`Version` = tuple `(major, minor, patch)`; `Range` = `(introduced|None, fixed|None)` of Versions.
Dataclasses: `Advisory`, `Deployment` (`packages{package:Version}`, `last_scan_day`), `Exposure`
(`deployment_id, advisory_id, package, version, opened_day, fix_by`).
Tokens, idempotency records, journal live in main.py/store only (not domain).
Build a state in tests: `State(deployments={"d1": Deployment("d1","t1",3,[0,3])})`.

## versions.py (ui-smith-backup) — pure
- `parse_version(s) -> Version`; raises `ValueError` for anything but strict MAJOR.MINOR.PATCH (non-str too, bool no).
- `format_version(v) -> str`.
- `parse_range(obj) -> Range`; raises ValueError (not a dict, missing/extra key, bad version, introduced >= fixed).
- `parse_ranges(lst) -> list[Range]`; ValueError unless list of 1..10 valid ranges.
- `in_range(v: Version, r: Range) -> bool`; `in_ranges(v, ranges) -> bool` (any).

## domain.py (ui-smith-backup) — mutates the given State, no day-ordering/stale checks (core does those and sets `state.day` after success)
Failures raise `domain.DomainError(status:int, code:str, message:str)`.
All inputs already validated by the core (versions parsed to tuples).
- `fix_by(opened_day, severity) -> int`
- `apply_release(state, package, version: Version, day) -> dict` → `{"package","version"(str),"day"}`; DomainError(409,"already_released").
- `apply_advisory(state, advisory_id, package, ranges: list[Range], severity, likelihood, day) -> dict` (advisory view, see below); DomainError(409,"already_exists"); opens exposures for deployments already running the package inside a range (opened_day=day).
- `apply_exploited(state, advisory_id, day) -> dict`; 404 not_found / 409 already_exploited.
- `apply_scan(state, deployment_id, packages: list[(package, Version)], day) -> dict` (deployment view). 404 not_found; 409 unknown_release (checked before any mutation; whole scan atomic). Replaces packages, sets last_scan_day, closes exposures that stop holding, opens new, keeps opened_day while continuously exposed (D2) and updates `version`. Duplicate package is core's 422.
- `apply_change(state, deployment_id, day, criticality=None, windows=None) -> dict` (deployment view); does not touch fix_by.
- `deployment_view(state, dep_id) -> dict` (packages sorted by package name, versions as strings).
- `advisory_view(adv) -> dict` (ranges as `{"introduced": str|None, "fixed": str|None}`, published_day, exploited_day).
- `exposure_view(state, exp) -> dict` (spec §9 fields; exploited = advisory.exploited_day is not None; overdue = state.day > fix_by).
- `weight(state, exp, d) -> int` (§11 using deployment's current criticality; exploited_day <= d).
- `list_exposures(state, team_id=None, deployment_id=None, limit=100, after=None) -> (list[dict], has_more)`; sorted by (deployment_id, advisory_id) string order; `after` is `(dep_id, adv_id)` tuple, exclusive; team_id filters to its deployments.
- `summary(state) -> {"day","open_exposures","overdue","exploited_open","risk"}`.
- `apply_plan_result(state, day, slots, upgrades)` is NOT in domain: core stores the plan; the planner is called as below.

## planner.py (strategist)
`build_plan(day, slots, deployments, releases, advisories, exposures) -> [(deployment_id, package, Version)]`
with `deployments=state.deployments`, `releases=state.releases`, `advisories=state.advisories`, `exposures=state.exposures` (the State dicts, read-only). Ordering of returned list is the plan order.

## main.py / store persistence (me)
HTTP, auth, validation order, idempotency, journal (SQLite, fsync before response), export/import. Plan: core calls `build_plan`, then records the plan {day, slots, upgrades} in `state.plans[day]` and raises `state.day`.
