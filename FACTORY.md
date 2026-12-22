# The FORGE ZERO factory

Eight agent seats in one Band room take a staged specification and build it stage by stage.
Every stage gets tests written first, independent review, a measured planner and an isolated
final check. One human message starts the run; the band then works without people until the
Lead posts `FINAL REPORT`.

The mandates name no track. To point the factory at another problem, change the dispatch (the
paths, the track name and the remote) and leave `mandates/` as it is.

## Seats

| Seat (room name) | Role | Harness, model, effort | Ran in the judged run |
|---|---|---|---|
| Foreman | Lead: splits each stage into work items, keeps `notes/stage-N/ledger.md`, hands work out, closes stages, writes the final report | Claude Code, `claude-sonnet-5-5`, medium | yes |
| Testsmith | Test Writer: writes the tests first, from the spec, plus an independent coverage map | Claude Code, `claude-sonnet-5-5`, medium | via Testsmith Backup |
| Codesmith | Implementer: service, domain and storage | Codex, `gpt-6-sol`, medium | via Codesmith Backup |
| UI Smith | Implementer 2: owns every user-facing page | Codex, `gpt-6-sol`, medium | via UI Smith Backup |
| Strategist | Planner: the optimising part of the service, measured with the task's own simulator and scoring | Claude Code, `claude-opus-5-5`, medium | yes |
| Inspector | Reviewer: reviews every change in a clean checkout, keeps its own coverage map, and is the only seat that merges `main` | Claude Code, `claude-sonnet-5-5`, high | yes |
| Prover | Verifier: the only seat that runs the harness checks, one at a time, in host mode and then isolated mode | Claude Code, `claude-sonnet-5-5`, medium | yes |
| Watchdog | Heartbeat: a scheduled task posts a keep-alive as this seat every 15 minutes | Claude Code, `claude-haiku-5-5`, low | yes |
| `<seat>-backup` | Takes over a seat when the Lead names it acting, and uses that seat's mandate | Claude Code, `claude-sonnet-5-5`, as the seat | Testsmith, Codesmith and UI Smith backups worked; the Codex seats stayed idle as backups |

Each mandate starts with its harness, model and effort lines. A backup has a short mandate of
its own (`<seat>-backup.md`) that says only when it acts; while acting it follows the seat's
mandate in full.

### Who hosted what in the judged run

Everything that worked ran on one Windows host (Elion, Claude Max), under one Claude account,
with Docker and WSL 2 for the isolated checks. The two Codex seats (`teddy23ai/codesmith`,
`teddy23ai/ui-smith`) ran on Theodore's Mac as idle backups. We had planned a four-host split
(see "What we tried that failed"). The teammates' seats were not ready before the dispatch, so
we ran the Claude backups as the acting seats from the start. The dispatch names that mapping.

## Setting it up

1. **Repositories.** Create an empty result repository with branch `main`, and clone the
   task's kickoff repository next to it. Give each seat its own worktree of the result
   repository (`run/wt/<seat>`) and its own branch named after the seat.
2. **Clean seat configuration.** Claude Code seats run through
   [`setup/claude-seat.cmd`](setup/claude-seat.cmd), which points `CLAUDE_CONFIG_DIR` at
   `~/.claude-seats`: no global `CLAUDE.md`, skills, hooks, MCP servers or memory reach a seat.
   Empty its `projects/` folder before a run. On Codex seats, turn memories off in
   `~/.codex/config.toml` and allow network access in the workspace sandbox, so `git push` works.
3. **Band.** Create one agent per seat in Band Desktop with the harness and model from its
   mandate, and each backup on another account where you can. Put all seats and the people in
   one room before the dispatch, and nothing else.
4. **Heartbeat.** Schedule [`setup/heartbeat.ps1`](setup/heartbeat.ps1) every 15 minutes (the
   command is at the top of the script). It posts as the Watchdog seat, never as a person. It
   names the Lead's backup acting when the Lead's last message is an error or the Lead stops
   answering, and it stops posting once the Lead posts `FINAL REPORT`. Because it keeps
   posting through a usage-limit window, the first post after the window resets wakes the band.
5. **Rehearse** on a toy problem in a separate room with the same seats, then recreate the
   seats so the judged run starts with no conversation history.
6. **Dispatch.** Send one message to the Lead: the track, the roster with backups, the result
   remote, the paths on each host, the check commands and the deadline. Then post nothing.

## How a stage runs

1. **Open.** The Lead reads the stage spec, writes the ledger with numbered work items, owners
   and acceptance, and hands them out in the room. The Planner starts on the baseline within
   the first hour, in parallel with the builders.
2. **Tests first.** The Test Writer commits failing tests for each item. Every test cites the
   spec sentence it checks. A test whose only basis is a supplied sample's expected value is
   rejected.
3. **Build.** The implementers and the Planner work on their own branches and push after every
   commit. A handoff carries the whole task: branch, commit, tests and what is open.
4. **Review.** The Reviewer checks out the posted commit in a clean worktree and runs the tests
   itself. It rejects with the failing case named, and the fix comes back through the room.
   Only the Reviewer merges.
5. **Coverage.** The Test Writer and the Reviewer each map every rule-bearing spec sentence
   to a test, separately. An unmapped sentence becomes a work item.
6. **Verify.** The Verifier runs the harness check in host mode while the band iterates, then
   in isolated mode, the way judges run it (2 vCPU, 3 GiB, no network, `kill -9` restarts).
7. **Close.** A stage closes only when every requirement maps to a test, every earlier
   stage's suite is green, the Reviewer has accepted, the isolated check passes, and the
   Planner's measurement shows no broken run. Then the Lead copies the folder forward, and the
   old folder is never touched again.

### The Planner's rule for shipping

The score is the mean over a few held scenarios, each clamped at the starting policy, and a
broken scenario scores zero. So the Planner ships a smarter strategy only when all of these hold:

- zero broken runs across every trial;
- the worst response is at most half the time limit, measured in the isolated container;
- another seat's property tests pass;
- its mean beats the baseline's in every scenario variant, on at least 10 fresh inputs each.

Otherwise it ships the baseline.

## How the factory catches bad work (from this run)

| What went wrong | Who caught it | What happened |
|---|---|---|
| A reset request with a list or dict `team_id` returned a 500 (stage 1, W1) | Inspector rejected W1 | Testsmith wrote the failing tests first, then Codesmith fixed it |
| The planner took 3 s at 47k exposures (stage 1, W3) | Inspector rejected W3 on response time | Timing tests first, then Strategist's fix |
| A chunked request body was not handled safely (stage 1) | Review | Hardened before the stage closed |
| Wrong version order for one product in the dashboard (stage 2, X1) | Inspector rejected X1 | The cause was the Lead's own ledger. Foreman corrected the ledger, the tests and the code |
| Two deployments in the same set could not share slots (stage 3, T7) | Coverage-map gap tests | Fixed before the merge |
| 13 wrong tests found by the first stage-4 service run | Testsmith against the spec | Fixed against the spec. No service bug turned up |

The room log holds each rejection with the failing case, and the commit that fixed it.

## Cost and time

**Time** (from `room.json`):
- dispatch at 21 Dec 22:28:26 UTC;
- `FINAL REPORT` at 22 Dec 02:51 UTC, about **4 h 23 min**;
- last seat message at 03:11:57 UTC, a late Strategist measurement.

The room's first event, at 18:04 UTC, is the room's creation and set-up before the dispatch.

| Stage | Opened (UTC) | Accepted, checks pass (UTC) | Duration |
|---|---|---|---|
| 1 | 22:29 | 23:17 | 48 min |
| 2 | 23:26 | 00:06 | 40 min |
| 3 | 00:08 | 01:34 | 1 h 26 min |
| 4 | 01:34 | 02:51 | 1 h 17 min |

These times come from the `ledger:` and `stage-N: copy` commits on `main`.

**Model spend** (`usage.json`; the API-equivalent cost uses the harness's own price table):

| Model | Seats | Output tokens | Cache read | API-equivalent |
|---|---|---|---|---|
| `claude-sonnet-5-5` | 6 | 1,176,488 | 263.8 M | $46.81 |
| `claude-opus-5-5` | 1 (Strategist) | 267,542 | 64.3 M | $21.48 |
| `claude-haiku-5-5` | 1 (Watchdog) | 3,100 | 2.3 M | $0.03 |
| **Total** | 8 | | | **≈ $68** |

The whole run was paid by one Claude Max subscription, with no API key, and no seat hit a
usage limit. The two Codex backups only started up and took no work. Their logs are on
Theodore's machine and are not in `usage.json`.

**How `usage.json` was made:** `harness usage` matches a session by the workspace path. On
Windows the seats' working folders are `C:\dev\band-work\run4\wt\<seat>`, which that match
misses, so it counted no sessions. We built the file with the harness's own reader
(`harness.usage._claude`) over exactly the judged seats' session logs:
- the seven `run4-wt-*` folders;
- the Watchdog's single session, whose working folder was an earlier rehearsal folder.

Every rehearsal log was moved out first. The format is the same as `harness usage` writes.

## Design choices and what they cost

- **Separate Test Writer, Reviewer and Verifier.** The seat that writes the code never judges
  it. This costs a review round per item (most rejections came back within 15 minutes). It is
  where every defect in the table above was caught.
- **Two independent coverage maps.** The supplied checks are a sample, and the graded tests
  come from the spec. Two maps, made separately, found gaps that neither seat found alone
  (stage 3, T7).
- **Opus only for the Planner.** It is the seat whose quality moves the score most. Opus at
  medium effort cost about a third of the run's spend, and Sonnet carried the rest.
- **One merger, one checker.** Only the Reviewer pushes `main`, and only the Verifier runs the
  harness, one check at a time. This avoids races on `main` and timing failures from
  overlapping checks.
- **Backups on another account.** A usage limit or an outage moves a seat to its backup
  instead of stopping the band. In this run they also let us start on time when teammates'
  seats were not ready.
- **The heartbeat is a script, not a model.** A scheduled task posts the keep-alive, so it
  costs no tokens, cannot drift, and still wakes the band after a usage limit resets.

## What we tried that failed

- **Run 3: remote primaries hardly worked.** Seats on teammates' machines sent 1–2 messages
  each, and the backups did all the work. Run 4 required every host to pass a rehearsal first.
  The teammates' seats were not ready in time, so the backups were the acting seats from the
  dispatch.
- **Run 2: a Pro account carrying three seats hit its 5-hour limit** mid-run. Run 4 kept the
  heavy seats on one Max account, with a heartbeat that survives a limit window.
- **Run 3: human input in the room** (three messages and a manual heartbeat stop), and seats
  posting hours after the final report. This made the delivery time look three times longer.
  In run 4 every mandate says to post nothing after `FINAL REPORT`, and the heartbeat stops by
  itself.
- **Isolated checks from native Windows** passed backslash paths into the Linux container and
  failed. The Verifier runs isolated mode from WSL.
- **A seat resumed an old conversation** after being re-added in an earlier run. Seats are now
  recreated before a judged run, with an empty `projects/` folder.

## Known gaps

From the final report:
- two points the spec leaves open are not tested: which of two equal-size upgrade sets a
  plan picks, and `known` on a deployment read (ignored, as in stage 3);
- the Strategist's last measurement was on planner commit `1579e5c`, which is identical to the
  planner in the final `main`.
