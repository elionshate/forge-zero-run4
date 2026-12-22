# X1 review (inspector) — ui-smith 12a55ee — REJECTED (wren order) 

Tests-first OK (cfc6b6f 00:30:33 codesmith-backup before 12a55ee 00:32:02). test_versions_eco.py: 396 passed.
Differential fuzz against the judges' world_2 comparator (tools/verfuzz_vs_world2.py, 4 ecosystems, ~6000 texts each, 500x500 pair orders):
acceptance identical everywhere; ordering identical for plain, heron, crane; 24 order differences, all wren pre-release numeric vs alphanumeric.

## Defect X1-1 (spec "wren" rule 3)
Spec: "...two numeric identifiers as numbers, two alphanumeric identifiers as strings, and a numeric identifier is NEWER than an
alphanumeric one." versions.py `_wren` keys numeric as (0,n,"") and alphanumeric as (1,0,s), so numeric is OLDER (semver order).
Examples (must hold per spec): 1.0.0-1 > 1.0.0-a ; 1.0.0-rc.1 > 1.0.0-rc.a ; 1.0.0-0 > 1.0.0-a-b.
Root cause: ledger S9 says "numeric < alphanumeric" (wrong) and codesmith-backup's test_S9_wren_numeric_identifier_older_than_alphanumeric
and the alphanumeric/numeric lists in test_S9_wren_* encode it. Fix order: tests first (codesmith-backup), then versions.py (ui-smith-backup).
Merge note: stage-2/tests/test_domain.py (stage-1 copy) fails 14 cases against the new parse_range(eco,obj) signature; main must stay green,
so X1 merges together with X2 (or after test_domain's range calls are migrated).
