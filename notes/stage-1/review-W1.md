# W1 review (inspector) — codesmith 9ae0968 — REJECTED (one defect, one test gap)

Run by me: service from stage-1/app/main.py (python 3.15 here), tests test_core.py + test_api.py@083fc7d vs live service:
325 passed, 1 failed, 2 skipped (restart tests need RESTART_CMD). I also killed the process (Stop-Process -Force) twice and
restarted it on the same DATA_DIR: export before == export after (snapshot case and event-journal case), repeat of keys
returns the first response, rotated token still valid, plan stays.
Probes (scripts not committed): check order, key scope/replay/reuse, token_taken history, 1080 import mutations (0 5xx, 0 state change),
body fuzz on the 7 POSTs (0 5xx), export->import->export equal, bad imports leave state unchanged.
Load at §2 maximum (300 dep x 30 pkg, 3000 releases, 600 adv, 8957 exposures): 50 concurrent scans max 65 ms, mixed 50-way max 47 ms,
plan(1000 slots) 10 ms, export 57 ms (3.7 MB), import 89 ms.

## Defects
D-W1-1 §4 "An invalid body is 422 validation_failed and changes nothing" (reset): POST /_test/reset with a deployment whose
`team_id` is a list/dict (e.g. {"deployment_id":"d1","team_id":["x"],...}) returns 500 internal_error
(validate.py reset(): `d["team_id"] not in teams` raises TypeError, unhashable). Require 422. State is unchanged (good).
No test covers it -> gap: testsmith-backup must add a reset test with non-string team_id types (list, dict, int, null) and
other wrong types in each reset field expecting 422, committed before the fix.

## Not W1 defects (for other seats)
- test_api.py::test_R3_one_per_deployment_package asserts version == "1.3.0" (closing both advisories). §1 rules 3/4 and the §14
  policy allow 1.2.0 (one upgrade per deployment+package; no further upgrade is allowed, so rule 4 holds). It asserts a quality
  preference, not a rule. testsmith-backup: assert len==1 and version newer than 1.0.0 (optionally that it closes >=1 exposure).
- ui-smith acf0bc6 tests/test_load.py is broken (`rnd.Random` is the module name shadowed: AttributeError). Fix before it merges.
- Order note: codesmith-backup's first W1 commit 1ed4b67 (store.py dataclasses + interfaces.md, no behaviour) is dated before the
  tests (caef84a). Accepted as the ledger-mandated contract commit; behaviour commit 234b111 is after the tests.

## Nits (no action required)
- body read uses Content-Length only (chunked uploads would read as empty -> 422).
- With real fsync on Linux each mutation costs one fsync under the global lock; 50 queued mutations is the §2 worst case. Re-measure in the container (prover).
