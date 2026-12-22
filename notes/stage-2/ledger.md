# Stage 2 ledger (exposure track)

Spec: notes/stage-2/spec.md (stage-1 spec: notes/stage-1/spec.md; §refs are stage-1's). stage-2/ is a copy of the accepted stage-1 service; stage-1/ never changes again.
Stack/decisions from stage 1 stay (Python 3.12, global lock, fsynced journal, Dockerfile build context = stage folder).

## Requirements
S1 Ecosystems plain|wren|heron|crane; absent = plain; other value (also non-string) → 422 on releases, advisories, each scan entry, yanks, GET /exposures?ecosystem=.
S2 A package = (ecosystem, name): own releases, advisories, exposures; a deployment may run both libz in wren and libz in crane; scan duplicate check per (ecosystem,package).
S3 Every record naming a package carries "ecosystem" beside it: release, advisory, deployment.packages[], exposure, plan.upgrades[], yank. Field present even when plain.
S4 deployment.packages ordered by ecosystem name then package name (string order).
S5 GET /exposures optional ecosystem filter; order still deployment_id, advisory_id (cursor after = dep/adv unchanged); invalid ecosystem 422.
S6 Versions per ecosystem; text not valid in the package's ecosystem, or longer than 64 chars → 422 (releases, ranges (bounds in advisory's ecosystem), scans, yanks).
S7 "same version": neither older than the other even if written differently (e.g. heron 2.0 and 2.0.0; wren build metadata ignored; crane 1.2 and 1.2-0, leading zeros in digit runs). Every rule comparing versions uses that order; "released version" means the same version: duplicate release of same version in different text → 409 already_released; scan/yank referencing a release by an equal version works; range containment uses the order.
S8 Records keep the text as written: release as released, ranges as published, deployment packages and exposure `version` as the latest scan wrote them, plan upgrade as the plan wrote it (the release's text as released).
S9 plain: stage-1 rule. wren: semver-like (MAJOR.MINOR.PATCH numbers, optional -prerelease, optional +build; identifiers [0-9A-Za-z-]+; numeric-only identifier must be a number (no leading zero, ≤9 digits); prerelease older than release; identifier-wise compare, a numeric identifier is NEWER than an alphanumeric one (spec), shorter prefix older; build ignored; empty identifier invalid).
S10 heron: [epoch!]release[suffix]; epoch number; release 1..5 numbers dot separated, shorter padded with zeros; suffix at most one of a|b|rc + number, .post+number, .dev+number; nothing else; order epoch, release, suffix kind (.dev < a < b < rc < none < .post), same kind by number.
S11 crane: [epoch:]upstream[-revision]; upstream starts with a digit; chars 0-9A-Za-z.+~; digit runs ≤9 digits, leading zeros allowed; missing revision = "0"; compare epoch, upstream, revision with alternating non-digit/digit runs (empty digit run = 0; non-digit: ~ < end-of-run < letters < . < +; letters as strings). Revision split at the LAST? decision D6 below.
S12 Plans count slots: for wren/heron/crane, all upgrades of one package to the same version (same version by S7) share one slot on any number of deployments; each plain upgrade takes its own slot. Rule 3: slots used ≤ slots, ≤1 upgrade per (deployment, ecosystem, package). Rule 4: fewer slots used than `slots` only when no further allowed upgrade would close an open exposure.
S13 POST /yanks (feed): {ecosystem?, package, version, day} + Idempotency-Key; 200 {"yank":{ecosystem,package,version(as released),day}}; unreleased → 409 unknown_release; already yanked → 409 already_yanked; version equal to a released one counts. From the yank on no plan upgrades to it; scans may still report it. Check order of §4 applies; day raises highest day / stale_time.
S14 POST /freezes (team own deployments, ops): {deployment_id, from, until, day} + Idempotency-Key; from ≥ day, until ≥ from (days integers ≥ 0) else 422; unknown or other team's deployment 404 for team; 201 {"freeze":{deployment_id,from,until,day}}. Frozen on every day from..until of each freeze: plan has no upgrade of that deployment that day. feed/scanner 403.
S15 Import accepts a stage-1 service export (all packages plain, quarter continues, idempotent responses completed before the export repeat exactly as they were — responses without "ecosystem" fields stay exactly as exported). Stage-2 export/import round trips as before (incl. yanks, freezes). Foreign docs still 422.
S16 GET /dashboard: no token; served by the service itself; loads nothing from other hosts (no CDN, fonts, external scripts/styles); required data-testid elements: dashboard-token (input), dashboard-open (button), dashboard-refresh (button), dashboard-error, summary-day, summary-open-exposures, summary-overdue, summary-exploited-open, summary-risk (plain decimal integers), exposures-ecosystem (select with 5 options: "" + 4 ecosystems), exposures (container whose children are the first 50 exposure rows of GET /exposures for the chosen ecosystem in order), exposure-{dep}/{adv} (row), -package ("heron libz"), -version, -due (fix_by integer), -state (exploited | overdue | open, in that priority).
S17 Dashboard behaviour: before open succeeds no summary-*/exposure-* element visible; wrong (non-ops) token → dashboard-error visible with message and no fleet data shown (a team token is not ops); error absent/hidden otherwise; refresh re-reads keeping token and ecosystem filter; choosing an ecosystem shows matching rows only; page must show empty state, loading, error states cleanly, be responsive and presentable (App score).
S18 §14 policy generalised: per package in its ecosystem, order each version, slots counted per S12, deployment not frozen on plan day, no yanked releases; version chosen = oldest that closes the exposure AND leaves the plan's slots ≤ `slots`; exposures that no such version closes are passed over, walk continues. Upgrade names release as released.
S19 All stage-1 requirements (R1–R32 in notes/stage-1/ledger.md) still hold; stage-1 suites must pass unchanged against stage-2/ (with ecosystem fields now present in responses).
S20 Perf as §2 (1 s per request, 50 concurrent, 600 advisories, 3000 releases) with 4 ecosystems and dashboard.
Open points decided: see D6-D9.

## Work items
| ID | Item | Builder | Test author | Reqs | Files | depends-on | Status | Last commit |
|----|------|---------|-------------|------|-------|------------|--------|-------------|
| X1 | versions per ecosystem: parse(eco,text)->canonical sort key or ValueError; compare; same-version | ui-smith-backup | codesmith-backup (tests/test_versions_eco.py) | S6-S11 | stage-2/app/versions.py | - | accepted | main 50f2135 |
| X2 | service/domain/store/validate: ecosystem plumbing, yanks, freezes, stage-1 import, exports, wiring planner & dashboard route | codesmith-backup | testsmith-backup (tests/test_eco_api.py black-box) | S1-S8,S13-S15,S19,S20 | stage-2/app/main.py, service.py, store.py, validate.py, domain.py | X1 | accepted | main 50f2135 |
| X3 | planner: ecosystems, shared slots, yanks, freezes, better policy | strategist | ui-smith-backup (tests/test_planner_eco.py invariants checker, slots-sharing) | S12,S18 | stage-2/app/planner.py | interfaces note | accepted | main 50f2135 |
| X4 | dashboard page /dashboard (single self-contained HTML/CSS/JS, module app/dashboard.py) | ui-smith-backup | testsmith-backup (tests/test_dashboard.py) | S16,S17 | stage-2/app/dashboard.py | X2 (API shapes) | accepted | main 50f2135 |
| X5 | Dockerfile/RUN.md updates, checks | prover | - | S20 | stage-2/Dockerfile, RUN.md | all | accepted | main 50f2135 |
Interface note first: codesmith-backup writes notes/stage-2/interfaces.md (package key (eco,name); version objects; planner input shapes incl. yanks/freezes) so strategist, ui-smith-backup can proceed in parallel.

## Decisions
D6 crane: revision = text after the LAST "-" when the part after it is non-empty (upstream may not contain "-" per its character set, so the first "-" is the only one; a second "-" is invalid). Epoch = digits before the FIRST ":" ; ":" in later position invalid.
D7 Ecosystem field on a record is ALWAYS emitted (including "plain"); stage-1 export documents imported keep their stored responses byte-for-byte.
D8 Plan upgrade order unchanged conceptually; output "version" = release text as released (first released text of that same version).
D9 Dashboard: vanilla JS in one inline page, system fonts, no external requests; rows are children of `exposures`; team tokens are rejected as non-ops (GET /summary 403 → dashboard-error).
## Known gaps
none yet
S21 (from testsmith list 15,16) Rule 4 with slot sharing: once a non-plain (ecosystem,package,version) takes a slot, further upgrades of that same package to the same version (any deployment) are free and a plan that leaves one out while it closes an exposure violates rule 4 even when slots are used up. A target equal (same version) to the running version is not an upgrade.
D10 "ecosystem": null → 422. Freeze/yank `day` participates in stale_time and raises highest day on success.
D11 testsmith-backup independent list merged (reqs-testsmith.md 09f0b84): no other gaps.
D9 (revised, inspector mandate wins): dashboard markup/style/script are readable files stage-2/app/static/dashboard.html, dashboard.css, dashboard.js; app/dashboard.py only routes and reads them; no markup/CSS/JS as strings in server code; still no external hosts. Inspector screenshots states at 1280 and 375 px into notes/stage-2/screens/.
D12 S9 corrected: wren numeric identifier is newer than an alphanumeric one (spec "Versions" wren rule 3); my earlier wording was wrong.

Stage-2 status: X1-X4 accepted and merged (main 50f2135); host check s2-01 pass; isolated s2-final4 pass (stages 1 and 2). Known gaps: none. Docker credential helper in WSL needs a DOCKER_CONFIG without credsStore for isolated runs.
