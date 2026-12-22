# Stage 3 interfaces (owner: codesmith-backup; base: main 9b51b0a)

Stage-2 conventions hold: `pkg = (ecosystem, name)`; versions are keys from `versions.parse(eco, text)`;
text as written is kept next to the key. Spec: notes/stage-3/spec.md, ledger T1-T15, D13-D16.

## 1. requires.py (Y1, ui-smith-backup) — pure, stdlib, no State import
```python
Requirement = namedtuple("Requirement", "pkg lo hi lo_text hi_text")
# pkg = (eco, name) of the REQUIRED package (same eco as the requiring release); lo/hi = version keys or None;
# lo_text/hi_text = bounds as written (None when absent). "Inside" = lo is None or lo <= v, and hi is None or v < hi.
# reqs: dict {(pkg, key): tuple[Requirement, ...]}   # State.requires; absent key == requires nothing
```
- `validate_requires(eco, lst, package=None) -> list[Requirement]`: ValueError unless `lst` is a list of 0..10 dicts with
  exactly the keys `package` (str, valid package name as stage-1 `ident`/name rule) and `range` (exactly `introduced`
  and `fixed`, both keys required, each a version of `eco` or null; both given -> introduced older than fixed;
  an `ecosystem` key or any other key -> ValueError, D13); name != `package` when given; no name twice. Order kept.
- `requirement_view(r) -> {"package": name, "range": {"introduced": lo_text, "fixed": hi_text}}`.
- `inside(r, key) -> bool`.
- `needs(reqs, packages) -> {pkg: tuple[Requirement]}`: for a deployment's `packages {pkg: (key, text)}`, the requirements
  listed by the release of each running version (T3/D14: the release is looked up by the running key).
- `holds(r, packages) -> bool`: required package is run and its running key is inside the range.
- `top_level(reqs, packages) -> set[pkg]`: run packages that no OTHER run package requires (a listed requirement counts even
  if its range does not hold, but only when the required package is run; a self-loop is impossible).
- `via_map(reqs, packages) -> {pkg: list[str]}`: for every run package, names of the top-level packages that reach it by
  following requirements between run packages (itself included when top-level), sorted by name, no repeats; `[]` when none
  (e.g. a cycle with no top-level). Must terminate on cycles; O(packages x edges) is fine (<= 30 packages).
- `check_upgrade_set(reqs, packages, upgrades) -> bool`: `upgrades {pkg: new_key}` (each pkg run, new_key released).
  Post state = `packages` with those keys. True iff (a) for every upgraded P, every requirement listed by the release
  (P, new_key) holds in the post state, and (b) for every run package Q (upgraded or not, at its post key) and every
  requirement of Q's release naming an upgraded P, that requirement holds in the post state. Requirements among
  unchanged packages are not checked (T6). The spec's api/worker/libz example is the acceptance case.
- `oldest_allowed(reqs, packages, releases, pkg, accept) -> key|None`: oldest released key `k` of `pkg` (newer than the
  running one; `releases = {pkg: sorted keys}` as given to the planner, yanked already removed) with `accept(k)` true and
  `check_upgrade_set(reqs, packages, {pkg: k})` true. (§14 single-upgrade step.)
- `closing_sets(reqs, packages, releases, pkg, accept, max_size=6, budget=20000) -> list[dict]`: sets `{pkg: key}` containing
  an upgrade of `pkg` to some `k` with `accept(k)`, allowed by `check_upgrade_set`, every upgraded pkg moving to a
  released NEWER key, ordered by (number of upgrades, then oldest-first per package in package order). `[]` when none or the
  budget runs out. Minimal sets only (no strict subset also allowed and closing). Used by the planner for rule 4 /
  "set with the fewest upgrades". `accept` is "this version is outside every range of the advisory".

## 2. store.py / State (mine)
- `Requirement` is imported from requires.py (store only holds it).
- `State.requires: dict {(pkg, key): tuple[Requirement]}` filled by `apply_release` (empty requires -> no entry).
- History for `as_of` (cheap: bisect, no replay):
  - `Deployment.history: list[tuple(day, criticality, windows_tuple, packages_dict, last_scan_day)]` + parallel
    `Deployment.hist_days: list[int]`. A snapshot is appended on creation (day 0) and on every scan/change; a second one
    on the same day replaces the last. `packages_dict` objects are never mutated after being stored (scan builds a new dict).
    `snapshot_at(dep, d) -> tuple|None` = last snapshot with day <= d (bisect_right on hist_days).
  - `Exposure` gains `versions: list[tuple(day, key, text)]` (first = opened) and `closed_day: Optional[int]`.
    On close the object moves to `State.closed_exposures: list[Exposure]` (closed_day = day of the closing scan).
    Exposures open at end of day D: `opened_day <= D and (closed_day is None or closed_day > D)`; version = last of `versions`
    with day <= D; `via` from the deployment snapshot at D.
  - `State.history_floor: int = 0` (stage-2 import sets it to the document's highest day); `as_of < history_floor` -> 422.
- Export v3 (`FORMAT_VERSION = 3`) = v2 + `requires` on releases + per deployment `history` + exposure `versions`/closed list +
  `history_floor`. Stage-2 docs (version 2) load with requires=[], one snapshot at the highest day, floor = highest day.

## 3. domain.py (mine)
- `exposure_view(state, exp, via=None, as_of=None)` adds `"via"`; `list_exposures(..., as_of=None)`, `summary(state, as_of=None)`,
  `deployment_view(state, dep_id, as_of=None)` (snapshot at D). Weight at D uses the criticality snapshot at D.

## 4. Planner input extension (Y2, strategist)
`build_plan(day, slots, deployments, releases, advisories, exposures, frozen, requires=None) -> [(deployment_id, pkg, key)]`
- `requires` is `State.requires` as is (all releases including yanked ones; running versions may be yanked). `None` or `{}` =
  stage-2 behaviour. Everything else unchanged. Use `requires.check_upgrade_set` / `oldest_allowed` / `closing_sets` so the
  rule-3 meaning lives in one place (planner may keep its own faster copy but must agree on the test_requires cases).
- Slots: counted as stage 2 over the whole plan (plain 1 each; non-plain upgrades of the same (pkg, key) share one).
- A set added together must pass `check_upgrade_set` against the deployment's CURRENT packages plus its upgrades already in
  the plan (all of a deployment's upgrades on a day are carried out together).
