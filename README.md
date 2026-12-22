# FORGE ZERO: Exposure track

Team **FORGE ZERO** in the Starfield × Band "Dark Factory" buildathon, **Exposure** track.

| Member | Band | GitHub |
|---|---|---|
| Elion Shate | shateelion | elionshate |
| Ridwan Ambali | oladelebidemiweb | iamRed-One |
| Theodore L. | teddy23ai | fluckydog232 |
| Josue Perez | josuepa936 | josuepa936-hue |

A band of eight agent seats built everything in this repository from a single human dispatch.
It reached **all four stages**, and each stage closed with a passing isolated check
(2 vCPU, 3 GiB, no network).

## How to read this repository

| Path | What it is |
|---|---|
| [`FACTORY.md`](FACTORY.md) | The factory: seats, setup, design choices, cost, time, and how it catches bad work |
| [Run 4 presentation (PDF)](FORGE-ZERO-Exposure-Run-4.pdf) | Illustrated account of the judged run and the three development runs that shaped it |
| [`mandates/`](mandates/) | One mandate per seat, each starting with its harness, model and effort |
| [`room.json`](room.json) | The judged room, downloaded unchanged from Band (full transcript) |
| [`usage.json`](usage.json) | Tokens per model used by the seats (see FACTORY.md, "Cost") |
| `stage-1/` … `stage-4/` | One complete service per stage, each with its `Dockerfile`, `RUN.md` and `ARCHITECTURE.md` |
| `notes/stage-N/` | The band's working notes: `ledger.md` (the Lead's stage record), the work items, reviews and coverage maps |

Start with `notes/stage-4/ledger.md` for the final state. Then open `stage-4/RUN.md` to run
the service. The dashboard, introduced in stage 2, is served by the service at `GET /dashboard`.
Its markup, style and script are in `stage-N/app/static/`.

## Result

| Stage | Closed at `main` | Final isolated check | Band's own suite |
|---|---|---|---|
| 1 | `7a777f1` | pass | 987 passed |
| 2 | `9b51b0a` | pass (stages 1–2) | 1942 passed |
| 3 | `830b279` | pass (stages 1–3) | 2854 passed |
| 4 | `1f586f7` (tests and notes at `deadd7c`) | pass (stages 1–4) | 4032 passed, 0 failed |

These figures are the Lead's final report in `room.json`, checked against `git log` and the
ledgers. The suite counts are the band's own tests, not the judges' hidden ones.
