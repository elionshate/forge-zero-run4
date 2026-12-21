# Stage 2 requirements (testsmith, independent list; stage-1 rules continue)

## Ecosystems
1. Ecosystems: plain, wren, heron, crane. Package identity = (ecosystem, name); two ecosystems with the same name are separate packages (releases, advisories, exposures, plans).
2. Release, advisory and scan-package entries accept optional "ecosystem"; default plain; any other value (unknown, wrong case, non-string, null?) -> 422. Yank takes it too.
3. Every record naming a package carries "ecosystem": release, advisory, deployment packages, exposure, plan upgrade, yank.
4. Deployment packages order: ecosystem name then package name, string compare. A deployment may run libz in two ecosystems. Duplicate check in a scan is on (ecosystem, package).
5. GET /exposures ?ecosystem=<one of 4> filter; other value -> 422; combines with deployment_id, limit, after. Order stays deployment_id, advisory_id.
6. Exposure for advisory only matches deployment packages in the advisory's ecosystem.

## Versions
7. Per-ecosystem grammar; invalid text or length >64 -> 422 (release, range bounds, scan, yank). Range bounds are in the advisory's ecosystem. Introduced < fixed rule holds in that ecosystem's order (equal-by-order e.g. heron 2.0 / 2.0.0 -> 422).
8. "Same version": neither older. Everything comparing versions uses order: duplicate release (heron 2.0 vs 2.0.0 -> 409 already_released), unknown_release lookup, range containment, plan "newer than running", exposure closing, yank target.
9. Versions are kept as written: release/yank answer as released, ranges as published, deployment packages and exposure version as last scan wrote, plan upgrade as release was written.
10. plain: stage-1 grammar. wren: semver with pre-release and +build; numeric ident must be number (no leading zeros); idents [0-9A-Za-z-]+; compare per rules (release > pre-release; numeric < alnum; shorter prefix older; build ignored => 1.0.0+a == 1.0.0+b). Edge: empty identifiers, "1.0.0-", "1.0.0+", leading-zero numeric prerelease, 10-digit numbers.
11. heron: [epoch!]release[suffix]; release 1..5 numbers; suffix a|b|rc N or .post N or .dev N; order epoch, release (zero-padded), suffix kind dev<a<b<rc<none<post, then number. 2.0 == 2.0.0 == 2.0.0.0.0; 1!0.1 > 9.9; 2.0.dev0 < 2.0a1 < 2.0b1 < 2.0rc1 < 2.0 < 2.0.post1. Invalid: 6 components, "2.0a", "2.0.rc1", "v2", empty, two suffixes.
12. crane: [epoch:]upstream[-revision]; upstream starts with a digit; chars 0-9A-Za-z.+~; digit runs <=9 digits, leading zeros allowed; no revision == revision 0 (1.2 == 1.2-0); Debian-like compare: runs alternate non-digit/digit; "~" < end < letters < "." < "+". 1.0~rc1 < 1.0; 1.2 == 1.02; 1.10 > 1.9. Revision may contain '-'? (splitting: revision after the LAST/first '-' — ambiguity to ask: does upstream allow '-'? Per charset no, so exactly one '-').
13. Max 64 chars boundary: 64 ok, 65 -> 422.

## Plans
14. Slot counting: upgrades of one non-plain package to the same version share one slot across deployments; each plain upgrade is its own slot. Different version or different ecosystem = another slot. Rules 3/4 count slots. slots=0 -> no upgrades. At most one upgrade per (deployment, ecosystem, package).
15. Rule 4 with slots: fewer slots used only if no further allowed upgrade would close an open exposure (a further upgrade to an already-taken (pkg,version) is free, so must be included even if slots are used up).
16. Same-version semantics in plans: target newer than running by ecosystem order; target "same as running" not allowed (wren 1.0.0+b vs running 1.0.0+a is same).
17. Plan upgrades name release as released. Plan target from §14: oldest version closing exposure while staying within slots; exposure passed over if no such version.

## Yanks
18. POST /yanks feed: {ecosystem?, package, version, day}; 200 {"yank":{ecosystem,package,version(as released),day}}. Version equal by order to a release counts (heron 2.0.0 yanks release "2.0"). Unreleased -> 409 unknown_release. Already yanked -> 409 already_yanked (also via same-version spelling). Idempotency-Key required (422 if missing), replay, reuse 409; caller-scoped. Only feed (403 others, 401 none). Stale day -> 409 stale_time; raises highest day on 200; order of checks per §4.
19. After yank, plans never upgrade to it; scan may still report a yanked release; yank doesn't open/close exposures; a deployment running a yanked release stays as is.
20. Yank validation: unknown fields 422, bad package/version/ecosystem 422.

## Freezes
21. POST /freezes team(own)/ops: {deployment_id, from, until, day}; from >= day, until >= from, ints >=0; else 422; 201 {"freeze":{deployment_id,from,until,day}}. Unknown deployment -> 404; another team's -> 404 for team; feed/scanner 403. Idempotency-Key required, replay, reuse. Stale -> 409; raises day on 201. Team keys scoped per team.
22. Frozen on every day from..until inclusive of each freeze; multiple freezes union; plans on frozen day have no upgrade for that deployment regardless of windows; other deployments unaffected; freeze doesn't affect exposures.
23. Team token calling /freezes for own deployment works; stage-1 rule: team 403 elsewhere unchanged.

## Upgrade (import)
24. POST /_test/import accepts a stage-1 export: all packages plain, quarter continues from the export state (day, plans, exposures, tokens, idempotent responses). Responses completed before export repeat exactly as they were (no ecosystem field injected into stored replays — stage-1 shapes preserved byte-for-byte). New responses after import carry ecosystem.
25. Export/import of stage-2 state round-trips (yanks, freezes, ecosystems) and still rejects foreign docs with 422, state unchanged.

## Dashboard
26. GET /dashboard: no token, 200 HTML, served by the service, no external hosts referenced (no http(s):// to other hosts, no CDN, fonts, scripts).
27. data-testid elements: dashboard-token (input), dashboard-open, dashboard-refresh, dashboard-error, summary-day/open-exposures/overdue/exploited-open/risk (plain decimal ints), exposures-ecosystem select with exactly 5 options (values "", plain, wren, heron, crane), exposures container with children = first 50 exposures in chosen ecosystem in order, per-row ids exposure-{dep}/{adv} and -package ("heron libz"), -version, -due (fix_by int), -state (exploited > overdue > open).
28. Before open succeeds no summary-* or exposure-* element visible. Wrong token: dashboard-error visible with a message, no fleet data shown; absent/hidden otherwise. Refresh keeps token and ecosystem filter and shows updated data. Ecosystem change filters rows (uses ?ecosystem). Only first 50 rows even if more exist.
29. Dashboard uses the ops token via Authorization header to the same service; summary values equal GET /summary; no token stored beyond page.

## Carry-over
30. All stage-1 behaviour (check order, stale, idempotency, validation, durability, performance 1 s, 50 concurrent) still holds at max volume with four ecosystems; 64-char versions; stage-1 tests keep passing for plain-only requests, except shapes now include "ecosystem":"plain".

## Open ambiguities
- Do stage-1 shaped responses now include "ecosystem":"plain" (yes per "every record").
- Is "ecosystem": null accepted? (assume 422.)
- crane revision charset includes no '-', so exactly one '-' splits.
- Does a freeze's `day` participate in stale_time (yes, "every request that changes state carries day").
