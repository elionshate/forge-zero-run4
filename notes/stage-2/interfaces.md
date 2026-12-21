# Stage 2 interfaces (owner: codesmith-backup)

Package key `pkg = (ecosystem, name)`, ecosystem in `versions.ECOSYSTEMS = ("plain","wren","heron","crane")`.
All versions inside the logic are **version keys** (hashable, totally ordered with `<`, `==` for one ecosystem; two
texts are "the same version" iff their keys are equal). Keys of different ecosystems are never compared.
Text as written is kept next to the key wherever a record shows it.

## versions.py (X1, ui-smith-backup) — pure, stdlib
- `ECOSYSTEMS`.
- `parse(eco, text) -> key`: raises `ValueError` when `text` is not a str, is longer than 64 chars, or is not a version
  of `eco` (spec "Versions", S6-S11). `eco` is a valid ecosystem (the validator checks it first).
- `parse_range(eco, obj) -> Range`: obj `{"introduced": text|None, "fixed": text|None}` exactly these keys, bounds parsed in `eco`,
  introduced older than fixed when both (equal or reversed -> ValueError). `Range = (lo_key|None, hi_key|None, lo_text|None, hi_text|None)`.
- `parse_ranges(eco, lst) -> list[Range]`: 1..10 ranges else ValueError.
- `in_range(key, range) -> bool`, `in_ranges(key, ranges) -> bool` (any); uses only the two keys.
- `range_view(range) -> {"introduced": text|None, "fixed": text|None}` (text as published).
- Stage-1 helpers `parse_version(text)->(a,b,c)`, `format_version` may stay only if still needed by the old domain; core will use `parse("plain", ...)`.
  `plain` key may be any ordered hashable (e.g. the (a,b,c) tuple).

## store.py (mine) — State changes
- `Advisory(advisory_id, ecosystem, package, ranges: list[Range], severity, likelihood, published_day, exploited_day)`.
- `Deployment.packages: {pkg: (key, text)}` (running version, text as the latest scan wrote it).
- `Exposure(deployment_id, advisory_id, ecosystem, package, key, text, opened_day, fix_by)`; key/text = running version.
- `State.releases: {pkg: {key: (text, day)}}` (text of the first release of that same version).
- `State.yanks: {(pkg, key): {"text": release text, "day": day}}`.
- `State.freezes: {deployment_id: [(from, until), ...]}` in creation order.
- `State.plans: {day: plan}`; plan upgrades carry `ecosystem`.
Domain functions in domain.py (mine, X2) get `ecosystem` arguments and return views with the `ecosystem` field always present.

## planner.py (X3, strategist) — build_plan
`build_plan(day, slots, deployments, releases, advisories, exposures, frozen) -> [(deployment_id, pkg, key)]`
- `deployments`: `{id: obj with criticality, windows, packages {pkg: (key, text)}}` (State objects passed as is).
- `releases`: `{pkg: sorted list of keys}` — **core already removes yanked versions** and has one entry per same version.
- `advisories`: `{id: obj with ecosystem, package, ranges [(lo_key, hi_key, lo_text, hi_text)], severity, likelihood, exploited_day}`;
  the advisory's package is `(adv.ecosystem, adv.package)`.
- `exposures`: list of `{"deployment_id","advisory_id","fix_by"}` (open only).
- `frozen`: set of deployment ids frozen on `day`; the plan has no upgrade of those (windows are checked inside the planner as before).
- Output order = plan order. Slots: each upgrade of a `plain` pkg takes one slot; upgrades of a non-plain pkg to equal keys share one slot
  (any number of deployments); total slots used <= `slots`; at most one upgrade per (deployment, pkg). Core maps `key` back to the release text.

## dashboard (X4, ui-smith-backup) and main.py
`app/dashboard.py` exposes `def page() -> str` (the whole HTML, self-contained, no external requests). main.py serves `GET /dashboard`
with `Content-Type: text/html; charset=utf-8`, status 200, no token. Everything else on the page uses the existing API with the ops token.
