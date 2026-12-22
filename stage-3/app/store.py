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
