# Stage 2 coverage map (inspector)

Every sentence of notes/stage-2/spec.md (branch foreman) that states a rule, limit, order, default, error case, format or visible state.
Stage-1 rules (notes/stage-1/coverage-inspector.md) continue to apply, with package = (ecosystem, name). Test column `-` = unmapped (blocks the owning item).

| ID | Spec part | Rule | Test | Verified |
|----|-----------|------|------|----------|
| E1 | Ecosystems | ecosystem in {plain, wren, heron, crane}; package = ecosystem + name; same name in two ecosystems = two packages with separate releases/advisories | - | - |
| E2 | Ecosystems | a deployment may run both (same name, two ecosystems) in one scan | - | - |
| E3 | Ecosystems | release / advisory / scan entry: optional "ecosystem", default plain; other value (case, null, non-string, "") -> 422 | - | - |
| E4 | Ecosystems | every record naming a package carries "ecosystem": release, advisory, deployment.packages, exposure, plan upgrade, yank (incl. plain) | - | - |
| E5 | Ecosystems | deployment `packages` ordered by ecosystem name then package name, string compare | - | - |
| E6 | Ecosystems | GET /exposures optional `ecosystem` filter; invalid value -> 422; combined with deployment_id/limit/after; has_more correct under filter | - | - |
| V1 | Versions | version text not valid for the package's ecosystem, or > 64 chars -> 422 (release, range bound, scan) | - | - |
| V2 | Versions | a range's bounds are in its advisory's ecosystem; introduced < fixed in that order (equal/same-version -> 422) | - | - |
| V3 | Versions | "same version" = neither older (e.g. 1.0 == 1.0.0 heron; build metadata wren; crane epoch/revision zeros) | - | - |
| V4 | Versions | every rule comparing versions uses the ecosystem order; "released version" means same version, not same text (duplicate release by equivalent text -> 409 already_released; scan of equivalent text accepted; unknown_release by order-equivalence) | - | - |
| V5 | Versions | records keep the version text as written: release as released, ranges as published, deployment packages and exposure version as latest scan wrote, upgrade as the plan wrote (= the release text) | - | - |
| V6 | Versions | number: <= 9 digits, no leading zero (except 0); applies to plain/wren/heron numbers and crane epoch | - | - |
| P1 | plain | as §3 (MAJOR.MINOR.PATCH) | - | - |
| W1 | wren | grammar: MAJOR.MINOR.PATCH[-pre][+build]; identifiers [0-9A-Za-z-]+, one or more, dot separated; empty identifier invalid; numeric pre-release identifier must be a number (no leading zero, <= 9 digits); alphanumeric any | - | - |
| W2 | wren | order: core; release newer than pre-release; pre-release identifiers left to right; numeric vs numeric as numbers; alnum vs alnum as strings (char by char, ASCII); numeric < alnum; shorter prefix older; build metadata ignored | - | - |
| H1 | heron | grammar: [epoch!]release[suffix]; epoch number; release 1-5 numbers; suffix a|b|rc N, .post N, .dev N; nothing else | - | - |
| H2 | heron | order: epoch; release component-wise, shorter padded with zeros; suffix order .dev < a < b < rc < none < .post; same kind by number | - | - |
| C1 | crane | grammar: [epoch:]upstream[-revision]; upstream starts with digit; chars [0-9A-Za-z.+~]; digit runs <= 9 digits, leading zeros ok; revision same charset; no revision = "0"; first/last hyphen handling (upstream may not contain '-') | - | - |
| C2 | crane | order: epoch; upstream parts; revisions; split into alternating non-digit/digit runs; digit runs numeric (empty = 0); non-digit runs char by char with ~ < end-of-run < letters < . < +; letters as strings | - | - |
| S1 | Plans | upgrades of one wren/heron/crane package to the same version (same version, not same text) share one slot, on any number of deployments | - | - |
| S2 | Plans | each upgrade of a plain package takes its own slot | - | - |
| S3 | Plans | rule 3: slots used <= slots; at most one upgrade per deployment and package | - | - |
| S4 | Plans | rule 4: fewer than slots slots only when no further allowed upgrade would close an open exposure (slot-counted) | - | - |
| S5 | Plans | slot example: heron libz 2.0 on d1,d2,d3 = 1 slot; heron libz 2.1 on d4 = 2nd; crane libz 2.0 = 3rd | - | - |
| Y1 | Yanks | POST /yanks feed only; body ecosystem?, package, version, day; 200 {"yank":{ecosystem,package,version-as-released,day}}; 403 others | - | - |
| Y2 | Yanks | unreleased version -> 409 unknown_release; already yanked (same version by order, different text) -> 409 already_yanked | - | - |
| Y3 | Yanks | Idempotency-Key required (422 if missing/invalid), replay, reuse -> 409, stale_time, check order | - | - |
| Y4 | Yanks | from the yank day on, plans never upgrade to a yanked release (rule 3); earlier plans unchanged | - | - |
| Y5 | Yanks | a scan may still report a yanked release (200) | - | - |
| F1 | Freezes | POST /freezes team (own deployments) or ops; 201 {"freeze":{deployment_id,from,until,day}}; feed/scanner 403 | - | - |
| F2 | Freezes | from >= day, until >= from (ints; violations 422); unknown deployment or another team's to a team -> 404 | - | - |
| F3 | Freezes | Idempotency-Key as §12; stale_time; day raises highest day | - | - |
| F4 | Freezes | deployment frozen on every day from..until inclusive of each of its freezes (union of freezes); on a frozen day a plan has no upgrade of it whatever its windows | - | - |
| U1 | Upgrades | POST /_test/import accepts a document exported by the stage-1 service; all packages plain; quarter continues (day, exposures, plans, tokens, keys) | - | - |
| U2 | Upgrades | responses completed before the export are repeated exactly as they were (no ecosystem key added to old responses) | - | - |
| U3 | Upgrades | stage-1 export fixtures: records without ecosystem keep their stage-1 response shape on replay; new requests show ecosystem | - | - |
| D1 | Dashboard | GET /dashboard served by the service, no token needed; loads nothing from another host (no external script/style/font/img/fetch) | - | - |
| D2 | Dashboard | markup, style, script are readable maintainable files (not strings inside server code); page looks presentation-ready (heading, type scale, spacing, labelled values, controls, feedback for loading/error/empty) | - | - |
| D3 | Dashboard | data-testid elements: dashboard-token, dashboard-open, dashboard-refresh, dashboard-error, summary-day/open-exposures/overdue/exploited-open/risk, exposures-ecosystem, exposures, exposure-{dep}/{adv} (+ -package, -version, -due, -state) exactly as named | - | - |
| D4 | Dashboard | dashboard-open reads the fleet with the token typed and shows it | - | - |
| D5 | Dashboard | non-ops token (team/feed/scanner/unknown/empty): dashboard-error visible with a message; no part of the fleet shown | - | - |
| D6 | Dashboard | dashboard-error absent or hidden otherwise (initially and after success) | - | - |
| D7 | Dashboard | summary fields shown as plain decimal integers (no separators; big risk values exact) | - | - |
| D8 | Dashboard | exposures-ecosystem: select with exactly five options, values "", plain, wren, heron, crane; choosing one shows matching exposures | - | - |
| D9 | Dashboard | `exposures` children are the rows: first 50 of GET /exposures in the chosen ecosystem, same order; 51st not shown | - | - |
| D10 | Dashboard | row texts: -package = "<ecosystem> <package>" (e.g. "heron libz"), -version as scan wrote, -due = fix_by integer, -state = exploited > overdue > open | - | - |
| D11 | Dashboard | dashboard-refresh re-reads the fleet keeping token and ecosystem filter (new data appears; filter stays) | - | - |
| D12 | Dashboard | before dashboard-open succeeds no summary-* or exposure-* element is visible (initial and after a failed open) | - | - |
| D13 | Dashboard | states to screenshot at 1280 and 375: initial, loading, token error, empty fleet, loaded, filtered, refreshed, full 50-row list | - | - |
| Q1 | Policy | §14 with ecosystems: ecosystem order, slots counted, no frozen deployment, no yanked release; target = oldest version that closes the exposure and keeps slots <= limit; exposure no such version closes is passed over, walk continues; upgrade names the release as released | - | - |
| Q2 | Plans (quality) | strategist's plans beat the §14 policy over judges' world_2 quarters; re-measured by inspector on 3 fresh seeds per variant; response time <= 0.5 s at §2 volume | - | - |
| R1 | Continuity | all stage-1 behaviour unchanged for plain-only traffic (stage-1 tests still pass against stage-2/) | - | - |
