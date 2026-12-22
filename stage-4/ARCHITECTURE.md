# Stage 4 architecture (starts as the stage 3 service)

## Planner (W3, `app/planner.py`)

`build_plan(day, slots, deployments, releases, advisories, exposures, strategy=None)` is a pure
function over the service's state. It accepts plain dicts or `store.py`'s dataclasses and
returns `[(deployment_id, package, version_tuple)]` in plan order. The strategy comes from the
`strategy` argument, else env `EXPOSURE_PLANNER`, else `lookahead`.

- **`baseline`** is spec §14, word for word. The Exposure score is measured from this zero
  mark.
- **`lookahead`** (the default) treats each (deployment, package) that is in window and has a
  closable open exposure as one candidate. For each released version newer than the running
  one that closes at least one of the candidate's exposures, it scores the version as follows.
  Add the expected weight over the next 7 days (one window cycle) of the exposures the version
  closes. Overdue ×5 is counted from fix-by on, and exploitation ×10 is forecast from likelihood
  and the days since publication. Subtract the same for the known advisories whose ranges
  contain the version, which the upgrade would open. The candidate takes its best-scoring
  version, the newest on a tie. Candidates are ranked by that score and the top `slots` are
  taken.

Why it works: slots bind hard. Every day is full and about 2,000 exposures are open by day 20.
Under that backlog the plan should close the most foreseeable weight per slot. §14 wastes value
in three ways. It ranks single exposures and so ignores the others that the same upgrade closes.
It moves to the oldest closer, which is often inside another known advisory and opens a new
exposure. It also leaves the deployment on an old version that later advisories hit.

Rules 3 and 4 hold by construction. There is one candidate per (deployment, package), only in
window, only for running packages, and only for released versions newer than the running one.
Every candidate closes an exposure, every closable (deployment, package) is a candidate, and the
top `min(slots, candidates)` are taken.

Measured with `bench/planner_bench.py`, which runs the judges' `world_1` simulator against an
in-process stand-in. The simulator checks rules 3 and 4 and the exposures every day. Results
per seed are in `notes/stage-1/W3.md`. On 12 fresh seeds (301-312) the mean quarter score
against the baseline is 48.8, with every seed better (41.1 to 55.7). At spec §2's largest
sizes (300 deployments, 600 advisories, 180 days) it is 59.9, and the slowest `build_plan` is
18 ms.

**Speed.** `build_plan` never tests a version against ranges one by one.
- Per package, each advisory's ranges become merged intervals of release indexes, found by
  bisect. Exposures are grouped by (deployment, package) in one pass.
- §14 needs the oldest closer: jump over the advisory's intervals from the first newer index.
- Lookahead only needs the newest index of each segment between interval boundaries. Its gain
  is (held cost) minus (cost of every advisory whose intervals cover the segment), as exact
  integers.
- Criticality scales every term, so each choice is cached by (package, start, held
  exposures).

The worst §2-legal case measured is 180,000 open exposures with 1000 slots, at 0.155 s.
`bench/equivalence_check.py` checks these results against the first, direct version
(`bench/planner_v1.py`).

## Planner at stage 2 (X3)
- `build_plan(day, slots, deployments, releases, advisories, exposures, frozen)` takes packages
  as `(ecosystem, name)` and versions as the ecosystem's sort keys. Yanked releases are already
  left out of `releases`. Frozen deployments and those out of window are skipped.
- Slots: a `plain` upgrade takes one slot. Upgrades of a shared-ecosystem package to one
  version take one slot together.
- `baseline` is the stage-2 starting policy, exactly. Once the slots are full, an exposure can
  still be closed for free by a version already planned for its package, and the walk goes on
  to the end.
- `lookahead` (the default) keeps stage 1's gain: the 7-day expected weight closed minus the
  weight opened.
  - A shared package's slot is a (package, version) group. Its value is the summed improvement
    of every deployment it would move.
  - Deployments that run the same version with the same exposures share one gain curve.
  - A heap picks the best group or plain upgrade per slot. A group re-scores after each pick,
    and deployments move to a later pick when it is better for them.
  - Rule 4 is then filled, joining planned versions for free when they close the exposure.
- On world_2 the mean score against the baseline is 59.6 over 10 fresh seeds, every seed
  better. At the largest sizes it is 72.7.
- Speed: 0.143 s at 180k exposures. Details and per-seed rows are in `notes/stage-2/X3.md`.

## Planner at stage 3 (Y2)
- `build_plan(..., frozen, requires)` takes `requires` as `State.requires`
  (`{(pkg, key): (Requirement, ...)}`). `None` or `{}` gives the stage-2 behaviour.
- Rule 3 in both directions:
  - `_Ctx.broken(moves)` checks a set of moves carried out together.
  - `_Ctx.joins(base, pkg, key)` checks one added move incrementally.
  - Both agree with `requires.check_upgrade_set` on 20k fuzzed cases.
- Sets: a capped DFS mends the first broken requirement. It moves the required package into the
  range, or moves the requirer to a newer release.
- `baseline` is the stage-3 starting policy:
  - Walk the list, and walk again after any addition.
  - When a walk adds nothing, add a set with the fewest upgrades (iterative deepening) for the
    first exposure that one closes.
  - A failed try is retried only after something it depends on has changed.
- `lookahead` (the default) is stage 2's value-per-slot greedy under rule 3:
  - Shared classes are limited to the versions their users' ranges allow.
  - Set candidates are built for pairs whose best single move breaks rule 3, most valuable first,
    with a bounded node budget.
  - Then come the S21 free joins and an exact rule-4 set search while slots are left.
  - After 0.1 s, optional work stops: set candidates and lazy re-scoring. The fill always runs.
- On world_3 (10 fresh seeds per profile), every seed beats the baseline. Mean scores: standard
  68.4, shared 70.3, staggered 71.8. The slowest plan took 0.026 s.
- At max volume with requirements (52k exposures): lookahead takes about 0.13–0.16 s.
- Details are in `notes/stage-3/Y2.md`.
