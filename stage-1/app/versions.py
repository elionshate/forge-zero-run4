"""Version, range parsing and comparison (spec section 3). Pure."""
import re

_VER = re.compile(r"\A(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\Z")


def parse_version(s):
    if not isinstance(s, str):
        raise ValueError("version must be a string")
    m = _VER.match(s)
    if not m:
        raise ValueError("invalid version")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def format_version(v):
    return "%d.%d.%d" % tuple(v)


def parse_range(obj):
    if not isinstance(obj, dict) or set(obj) != {"introduced", "fixed"}:
        raise ValueError("range must have exactly introduced and fixed")
    intro = None if obj["introduced"] is None else parse_version(obj["introduced"])
    fixed = None if obj["fixed"] is None else parse_version(obj["fixed"])
    if intro is not None and fixed is not None and not intro < fixed:
        raise ValueError("introduced must be older than fixed")
    return (intro, fixed)


def parse_ranges(lst):
    if not isinstance(lst, list) or not 1 <= len(lst) <= 10:
        raise ValueError("ranges must be a list of 1 to 10")
    return [parse_range(r) for r in lst]


def in_range(v, r):
    intro, fixed = r
    return (intro is None or tuple(v) >= tuple(intro)) and (fixed is None or tuple(v) < tuple(fixed))


def in_ranges(v, ranges):
    return any(in_range(v, r) for r in ranges)
