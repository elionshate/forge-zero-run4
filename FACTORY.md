# Rebuilding the FORGE ZERO factory

Give the team a staged specification, one shared Git remote, a build command and an independent way to check a release. A single Band dispatch starts the run. At each stage, a builder publishes a change, a reviewer checks it against the original specification, and a verifier exercises the merged release in the target environment. Git holds the work. The room records who owns it and why it passed or came back.

To use the factory for another problem, keep the [seat mandates](https://github.com/elionshate/forge-zero-run4/tree/main/mandates). Change the specification paths, target environment, baseline and acceptance commands in the dispatch. The Exposure run below is a worked example.

## Give each decision an owner

| Seat | What it owns | Judged run 4 configuration |
|---|---|---|
| Foreman | Number the requirements, assign each item, resolve disputes and declare the stage finished. | Claude Code, Sonnet 5.5, medium |
| Testsmith | Derive tests from the specification and independently map rules to tests. Distribute test writing so each item has a test author other than its builder. | Testsmith Backup acting, Sonnet 5.5, medium |
| Codesmith | Build the service and storage. Commit failing tests for another builder’s items when assigned. | Codesmith Backup acting, Sonnet 5.5, medium |
| UI Smith | Build the user-facing pages and assigned interface work. Exercise the UI at desktop and phone widths. | UI Smith Backup acting, Sonnet 5.5, medium |
| Strategist | Implement a baseline, propose a better policy and measure quality, correctness and worst-case latency. | Claude Code, Opus 5.5, medium |
| Inspector | Reproduce each item on its published commit, make a second coverage map and control acceptance and integration into main. | Claude Code, Sonnet 5.5, high |
| Prover | Own the build image, run instructions and full harness. Test the merged revision under the judging limits. | Claude Code, Sonnet 5.5, medium |
| Watchdog | Wake the acting Lead to check stalled handoffs. Use the dispatch’s succession plan when the Lead is unavailable. | Host timer and Band seat, Haiku 5.5, low |

All eight acting seats ran on Elion’s Windows host under one Claude Max subscription. The two Codex seats on Theodore’s Mac, `teddy23ai/codesmith` and `teddy23ai/ui-smith` (GPT-6 Sol, medium), were reserves. The dispatch gave their work to the available Claude builders from the start. A handle ending in `-backup` can therefore own the main assignment. Record the **acting handle and Git branch** together. A substitute takes over only when named.

## Stand up a room

1. **Prepare the two repositories.** Clone the organizer’s kickoff kit on each host. Create a separate result repository with a shared `main`. Give each writer an independent checkout and seat branch, with its own Git author. Everyone must be able to fetch another seat’s published commit. Keep stage code in `stage-N/` and working records in `notes/stage-N/`.
2. **Configure the seats.** Start each with a fresh conversation, its mandate, the specified harness, model and effort, and its working directory. An acting backup needs both its activation mandate and the primary mandate. On Windows, the [Claude launcher](https://github.com/elionshate/forge-zero-run4/blob/main/setup/claude-seat.cmd) points seats at a dedicated configuration directory. Use a clean run configuration without prior project memory, personal instructions or hooks. Configure Codex reserves in their own workspaces.
3. **Rehearse outside the judged room.** From each actual runtime, fetch the shared remote, publish a disposable branch in the rehearsal repository, and have a second seat fetch its commit. Start the service and run its HTTP tests. Have Prover build and restart the constrained container. A successful host login alone leaves the sandbox’s Git credentials and network access untested. Use a fresh room and conversation history for the judged run.
4. **Schedule the heartbeat.** On Windows, schedule the [heartbeat script](https://github.com/elionshate/forge-zero-run4/blob/main/setup/heartbeat.ps1) every 15 minutes, passing the room ID, Watchdog and Lead handles. Supply a Lead backup only when the roster names one. The script posts as Watchdog and stops after the acting Lead’s final report. Its dry-run option previews the action.
5. **Dispatch once.** Put the acting seats and reserves in the room first. Give Foreman the stage sequence and spec paths, remote, working paths as seen by each runtime, seat-to-branch map, resource limits, acceptance commands and deadline. Name who can take over and when the human will stop posting. For a host shared by several seats, reserve the constrained check runner for Prover.

## Take one stage from specification to release

| Step | Record the next seat can use |
|---|---|
| Open the stage | Foreman writes one ledger row per item with requirement IDs, acceptance conditions, builder, independent test author, file ownership and dependencies. Agree on shared interfaces before parallel work. |
| Establish the failure | The test author cites the original rule, commits a failing case, pushes the branch and tags the builder. A sample output alone is insufficient grounds for a rule. |
| Implement and hand off | The builder fetches the test commit, implements the item, runs focused checks and pushes. The handoff gives the item, branch, commit, test command and result, plus remaining gaps. |
| Review against the source | Inspector fetches the exact commit in a clean checkout, reads the original rule and tries a boundary case or independent comparison. A rejection names a reproducible input and expected behavior. The author fixes and republishes. Inspector controls the merge. |
| Verify the integrated change | Prover fetches merged main, builds it and runs cumulative checks. Run host checks during iteration. For a release, use a fresh output directory and the target container limits. Exercise restart, concurrency, maximum supported load and upgrades from earlier builds where applicable. |
| Close and freeze | Foreman reconciles the test author’s coverage map with Inspector’s independently derived map. Assign every uncovered rule. Record the accepted revision, check results, planner measurements and any outstanding exceptions. Copy the accepted folder forward and freeze the earlier stage. |

For the Exposure kit, run the following from the kickoff checkout with its harness environment active. Set `RESULT_CHECKOUT` to the checkout of merged main, `STAGE` to the current stage number and `OUTPUT_DIR` to a fresh checks directory. Prover serialized these runs so another full check could not distort the timing. On Windows, run isolated checks under WSL so container paths resolve correctly.

```sh
python -m harness run --track exposure --repo "$RESULT_CHECKOUT" \
  --stage "$STAGE" --mode isolated --out "$OUTPUT_DIR"
```

**If a policy is scored**, start the baseline in parallel with the first build. Compare the candidate and baseline on the same fresh inputs, with at least ten per scenario variant. The shipping rule asks for zero broken trials, another seat’s property tests passing, a better mean in every variant, and a worst response within half the request limit in the constrained container. Keep the baseline available if the candidate misses a gate. Report the internal planner budget separately from end-to-end request latency. [Strategist mandate](https://github.com/elionshate/forge-zero-run4/blob/main/mandates/strategist.md)

## Recover the work

- **A handoff goes quiet.** Foreman checks the remote branch for progress after 15 minutes, then resends the complete handoff if needed. For an unavailable seat, name the acting replacement in the room. It fetches the last pushed commit and reads the item notes and ledger before resuming. Give a returning primary a new assignment so two seats cannot own the same unfinished item.
- **The team repeats a failed approach.** Record attempted fixes and their results in the item notes. After two failed approaches, escalate to Foreman. After three review rejections, split or reassign the item and record any remaining gap.
- **A passing test contradicts the specification.** Reopen the ledger entry, correct the expectation and reproduce the failure before changing the implementation. In run 4, 396 tests agreed with a reversed version-order rule. Inspector found 24 differences against the reference. Correcting the expectations turned four tests red. After the builder’s fix, Inspector found zero differences on fresh inputs. [Independent review](https://github.com/elionshate/forge-zero-run4/blob/main/notes/stage-2/review-X1.md)
- **A builder disputes a failing test.** Return the input to the independent test author with the relevant rule. In stage 4, that process corrected 13 erroneous tests, including stale request dates. Inspector still reviewed the combined change and Prover verified merged main. [Test correction](https://github.com/elionshate/forge-zero-run4/commit/32b590e)

## What the design cost

Run 4 reached **stage 4 in 4 h 23 min**, from the human dispatch at 22:28:26 UTC on December 21, 2026 to the final report at 02:51:26 UTC on December 22. Prover’s team suite passed 987, 1,942, 2,854 and 4,032 tests at the four stage closures. The last suite had 34 skips and zero failures. Separately, the final isolated harness passed stages 1–4 at `deadd7c` with 2 vCPUs, 3 GiB, network disabled and hard-kill restarts. A post-report measurement on the integrated planner beat the baseline in 48 of 48 team comparisons. At about 52,000 exposures it took up to 0.23 s against a 0.25 s target and reached 0.29 s under competing load. [Stage ledger](https://github.com/elionshate/forge-zero-run4/blob/main/notes/stage-4/ledger.md) · [Full room record](https://github.com/elionshate/forge-zero-run4/blob/main/room.json)

| Model | Active sessions | Output tokens | API-equivalent estimate |
|---|---:|---:|---:|
| Sonnet 5.5 | 6 | 1,176,488 | $46.81 |
| Opus 5.5 | 1 | 267,542 | $21.48 |
| Haiku 5.5 | 1 | 3,100 | $0.03 |
| **Total** | **8** | **1,447,130** | **$68.32** |

The subscription covered the active seats. The estimate applies model rates to usage, including cache activity. The default harness workspace match missed the Windows seat paths, so the team used the harness’s Claude reader on the seven judged workspaces and the Watchdog session, excluding rehearsal logs. The idle Mac reserves are outside this figure. [Usage record](https://github.com/elionshate/forge-zero-run4/blob/main/usage.json)

Independent tests and review add a handoff per item. They paid off when the team’s own ledger was wrong. A single reviewer and a serialized verifier make integration slower, but preserve a clear record of which revision passed. Spending roughly a third of the model estimate on Strategist made sense for a task scored on decision quality. Earlier runs exposed the cost of distributing seats before checking their Git access, concentrating several seats behind one usage limit and depending on human reminders. Rehearse on each host, name available owners at dispatch and keep enough Git and room evidence for a replacement to resume mid-stage.
