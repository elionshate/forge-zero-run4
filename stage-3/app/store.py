"""State object shared by domain.py (pure logic) and service.py (durability). Plain data only.

A package is the pair pkg = (ecosystem, name). Versions are the sort keys of versions.parse(eco, text);
the text as written is kept next to the key wherever a record shows it.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Advisory:
    advisory_id: str
    ecosystem: str
    package: str
    ranges: list            # list of versions.Range (lo_key, hi_key, lo_text, hi_text)
    severity: int
    likelihood: int
    published_day: int
    exploited_day: Optional[int] = None


@dataclass
class Deployment:
    deployment_id: str
    team_id: str
    criticality: int
    windows: list           # list[int], as given
    packages: dict = field(default_factory=dict)   # pkg -> (key, text) running, text as the latest scan wrote it
    last_scan_day: Optional[int] = None
    # as_of history: snapshots (day, criticality, windows tuple, packages dict, last_scan_day), at most one per day,
    # days ascending in hist_days. A stored packages dict is never mutated afterwards (scan builds a new one).
    history: list = field(default_factory=list)
    hist_days: list = field(default_factory=list)

    def __post_init__(self):
        if not self.history:
            self.history.append((0, self.criticality, tuple(self.windows), self.packages, self.last_scan_day))
            self.hist_days.append(0)


@dataclass
class Exposure:
    deployment_id: str
    advisory_id: str
    ecosystem: str
    package: str
    key: object             # running version key
    text: str               # running version text (latest scan)
    opened_day: int
    fix_by: int
    versions: list = field(default_factory=list)    # [(day, key, text)] running version from opened_day on
    closed_day: Optional[int] = None


@dataclass
class State:
    day: int = 0                                    # highest accepted day
    deployments: dict = field(default_factory=dict) # id -> Deployment
    releases: dict = field(default_factory=dict)    # pkg -> {key: (text, day)} (text of the first release)
    yanks: dict = field(default_factory=dict)       # (pkg, key) -> {"text": release text, "day": day}
    freezes: dict = field(default_factory=dict)     # deployment_id -> [(from, until)]
    advisories: dict = field(default_factory=dict)  # id -> Advisory
    exposures: dict = field(default_factory=dict)   # (dep_id, adv_id) -> Exposure (open only)
    plans: dict = field(default_factory=dict)       # day -> plan dict
    requires: dict = field(default_factory=dict)    # (pkg, key) -> tuple[requires.Requirement] (absent = none)
    closed_exposures: list = field(default_factory=list)   # Exposure objects with closed_day set
    history_floor: int = 0                          # as_of below this is unknown (stage-2 import)
