# W3 review (inspector) — strategist 2b5b9a0 (planner.py a1e9452) — REJECTED on response time

Checked out in a scratch worktree: W1 9ae0968 + W3 2b5b9a0 merged (service + planner). My runs:
- tests: tests/test_planner.py + test_domain.py, lookahead, `-m "not baseline_14"`: 509 passed, 4 deselected; EXPOSURE_PLANNER=baseline: 433 passed. Tests-first OK (2a5bed8 ui-smith-backup 23:31 < planner a1e9452 23:41).
- Scoring (item 8): judges' world_1 over real HTTP (service + planner, `World.play` + `world_1.audit`, tools/e2e_world1.py), fresh seeds not in the notes:
  | seed | sizes | baseline loss | lookahead loss | score | slowest request |
  | 8101 | default | 82413933 | 33107276 | 59.8 | 0.024 s |
  | 8102 | default | 60304299 | 25588861 | 57.6 | 0.013 s |
  | 8103 | default | 55126680 | 28548970 | 48.2 | 0.024 s |
  | 8201 | §2 largest | 205437669 | 89210000 | 56.6 | 0.031 s |
  | 8202 | §2 largest | 313119478 | 121479746 | 61.2 | 0.030 s |
  | 8203 | §2 largest | 226157575 | 93937194 | 58.5 | 0.034 s |
  No WorldError, no audit failure, no rule breach, lookahead beats baseline in every run.
- Response time at §2 volume with the data NOT shaped like world_1 (tools/planperf_heavy.py, pure build_plan, 300 deployments x 30
  packages, 600 advisories with 1-3 ranges, 100 releases per package, 47,109 open exposures, slots 1000):
  baseline 0.26 s, **lookahead 3.09 s** (limit 1 s; reject threshold 0.5 s). tools/planperf_all_exposed.py (180,000 exposures): baseline 2.95 s, lookahead 4.57 s.

## Defect
D-W3-1 §2 "Per-request timeout 1 s" (inspector rule: reject > 0.5 s): POST /plans with a heavy but §2-legal state takes 3 s+ with the
default strategy. Cause: `_lookahead` loops groups x newer versions x all advisories of the package, calling `inside()` per triple
(up to ~9M `inside` calls); `_baseline` also re-scans `newer` per exposure. world_1 hides it (few exposures per package).
Required: build_plan <= 0.25 s on both tools/planperf_*.py scripts (so the service stays < 0.5 s). Suggested fix: per call, precompute
for each advisory the set of released versions of its package that lie outside its ranges (<= 600 x 100 x 10 range tests), then per
(group, version) use set membership; cache `_expected_weight` per (advisory, criticality). Results must stay identical.
Gap: no test guards plan time. ui-smith-backup: add a test_planner timing test at that volume (heavy dataset in planperf_heavy.py) before the fix.
