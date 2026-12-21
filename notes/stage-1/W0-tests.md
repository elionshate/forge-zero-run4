# Stage 1 tests (testsmith-backup)

- `stage-1/tests/http_helpers.py`: stdlib HTTP client (`call`, `err`, `reset`, `release`, `advisory`, `scan`, `exposures`), env `BASE_URL` (default http://127.0.0.1:8000). Not in conftest.py so the unit tests (test_domain/test_planner) never reset a live service.
- `stage-1/tests/test_core.py` (W1, R6, R11-R15, R29, R30): 103 tests; autouse fixture resets the service. Restart tests need env `RESTART_CMD` (shell command that hard-restarts the container, e.g. docker kill + start); skipped otherwise.
- Token body assumption (Foreman): {"token","day"} plus exactly one of {"role":"feed"|"scanner"} or {"team_id"}.
- Unfixable-by-spec choices: the tampered-export test requires 422 for an export whose top-level values are replaced by garbage.
- Draft of W4 API tests (handed to ui-smith-backup, W4 owner): branch `testsmith-backup-w4-draft`, file stage-1/tests/test_api.py (imports from the old conftest helpers; now `http_helpers`).
