"""State object shared by domain.py (pure logic) and service.py (durability). Plain data only.

A package is the pair pkg = (ecosystem, name). Versions are the sort keys of versions.parse(eco, text);
the text as written is kept next to the key wherever a record shows it.

Stage 4 keeps an ordered log of what was accepted instead of "the current exposures": every accepted mutating
request has a sequence number `seq` (1, 2, 3, ... in acceptance order). A *moment* is the pair (day, seq); moments
order requests by day, then by acceptance. Late scans are the only requests whose moment is not the latest one.
Synthetic history that came from an import has negative seq numbers, below every real request.
Exposures are derived from this log (domain.compute) and cached until the next mutation.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Advisory:
    advisory_id: str
    ecosystem: str
    package: str
    ranges: list            # CURRENT ranges: list of versions.Range (lo_key, hi_key, lo_text, hi_text)
    severity: int           # CURRENT severity
    likelihood: int
    published_day: int
    exploited_day: Optional[int] = None
    exploited_seq: int = 0
    amended_day: Optional[int] = None
    withdrawn_day: Optional[int] = None
    pub_seq: int = 0
    cov: list = field(default_factory=list)   # [(day, seq, ranges | None)] what the advisory covers, moment order
    sev: list = field(default_factory=list)   # [(day, seq, severity)] severity points, moment order


@dataclass
class Deployment:
    deployment_id: str
    team_id: str
    criticality: int        # current
    windows: list           # current, list[int] as given
    packages: dict = field(default_factory=dict)   # current: pkg -> (key, text) of the scan last by moment
    last_scan_day: Optional[int] = None            # highest day among its scans
    crit0: int = 0
    windows0: tuple = ()
    changes: list = field(default_factory=list)    # [(day, seq, criticality, windows tuple)] after each change
    scans: list = field(default_factory=list)      # [(day, seq, packages dict)] sorted by moment
    scan_keys: list = field(default_factory=list)  # [(day, seq)] parallel to scans (for bisect)
    ordered: bool = True                           # moment order == acceptance order for all its scans
    pkgchg: dict = field(default_factory=dict)     # pkg -> [(day, seq, key | None, text | None)] changes of what runs
    ver: int = 0

    def __post_init__(self):
        self.crit0 = self.criticality
        self.windows0 = tuple(self.windows)


@dataclass
class State:
    day: int = 0                                    # highest accepted day
    seq: int = 0                                    # last sequence number handed out
    deployments: dict = field(default_factory=dict) # id -> Deployment
    releases: dict = field(default_factory=dict)    # pkg -> {key: (text, day)} (text of the first release)
    yanks: dict = field(default_factory=dict)       # (pkg, key) -> {"text": release text, "day": day}
    freezes: dict = field(default_factory=dict)     # deployment_id -> [(from, until)]
    advisories: dict = field(default_factory=dict)  # id -> Advisory
    adv_by_pkg: dict = field(default_factory=dict)  # pkg -> [advisory_id] in publication order
    plans: dict = field(default_factory=dict)       # day -> plan dict
    requires: dict = field(default_factory=dict)    # (pkg, key) -> tuple[requires.Requirement] (absent = none)
    acceptances: list = field(default_factory=list) # [(deployment_id, advisory_id, from, until, seq)]
    acc_by: dict = field(default_factory=dict)      # (deployment_id, advisory_id) -> [(from, until, seq)]
    mark_days: list = field(default_factory=list)   # days that raised the highest day (strictly increasing)
    mark_seqs: list = field(default_factory=list)   # seq of the request that did it
    base_open: dict = field(default_factory=dict)   # (dep, adv) -> opened_day of exposures open in an imported base
    history_floor: int = 0                          # as_of below this is unknown (import)
    scan_floor: int = 0                             # a scan dated below this is stale (import)
    known_floor: int = 0                            # known below this is refused (import)
    cache: dict = field(default_factory=dict)       # derived reads, cleared by every mutation
    dcache: dict = field(default_factory=dict)      # per-deployment exposure records (dep -> {(as_of, cutoff): [...]})
