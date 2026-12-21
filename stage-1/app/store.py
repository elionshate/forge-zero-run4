"""State object shared by domain.py (pure logic) and main.py (HTTP + durability).

Owned by W1. Plain data only; no I/O here. Versions are tuples (major, minor, patch).
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Optional

Version = tuple  # (int, int, int)
Range = tuple    # (introduced: Version|None, fixed: Version|None)


@dataclass
class Advisory:
    advisory_id: str
    package: str
    ranges: list            # list[Range]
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
    packages: dict = field(default_factory=dict)   # package -> Version (running)
    last_scan_day: Optional[int] = None


@dataclass
class Exposure:
    deployment_id: str
    advisory_id: str
    package: str
    version: Version        # currently running version
    opened_day: int
    fix_by: int


@dataclass
class State:
    day: int = 0                                    # highest accepted day
    deployments: dict = field(default_factory=dict) # id -> Deployment
    releases: dict = field(default_factory=dict)    # package -> {Version: day}
    advisories: dict = field(default_factory=dict)  # id -> Advisory
    exposures: dict = field(default_factory=dict)   # (dep_id, adv_id) -> Exposure (open only)
    plans: dict = field(default_factory=dict)       # day -> plan dict
