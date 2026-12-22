"""Versions per ecosystem (stage-2 spec "Versions", S6-S11). Pure, stdlib only.

``parse(eco, text)`` returns a hashable sort key. Two texts are the same version exactly when their
keys are equal; keys of one ecosystem are totally ordered with ``<``. Keys of different ecosystems are
never compared. Text is not kept in the key: callers keep the text as written next to it.

Ranges are ``(lo_key|None, hi_key|None, lo_text|None, hi_text|None)``; containment uses only the keys.
"""
import re
from functools import lru_cache

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
MAX_LEN = 64

_NUM = r"(?:0|[1-9][0-9]{0,8})"
_ID = r"[0-9A-Za-z-]+"

_PLAIN = re.compile(r"\A(%s)\.(%s)\.(%s)\Z" % (_NUM, _NUM, _NUM))
_WREN = re.compile(r"\A(%s)\.(%s)\.(%s)(?:-(%s(?:\.%s)*))?(?:\+(%s(?:\.%s)*))?\Z"
                   % (_NUM, _NUM, _NUM, _ID, _ID, _ID, _ID))
_NUM_ONLY = re.compile(r"\A[0-9]+\Z")
_NUM_OK = re.compile(r"\A%s\Z" % _NUM)
_HERON = re.compile(r"\A(?:(%s)!)?(%s(?:\.%s){0,4})(?:(a|b|rc)(%s)|\.(post|dev)(%s))?\Z"
                    % (_NUM, _NUM, _NUM, _NUM, _NUM))
_CRANE = re.compile(r"\A(?:([0-9]+):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?\Z")
_RUNS = re.compile(r"([^0-9]*)([0-9]*)")
_DIGITS = re.compile(r"[0-9]+")

_HERON_SUFFIX = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}


def _plain(text):
    m = _PLAIN.match(text)
    if not m:
        raise ValueError("not a plain version")
    return tuple(int(g) for g in m.groups())


def _wren(text):
    m = _WREN.match(text)
    if not m:
        raise ValueError("not a wren version")
    major, minor, patch, pre, _build = m.groups()
    if pre is None:
        return (int(major), int(minor), int(patch), (1,))
    ids = []
    for ident in pre.split("."):
        if _NUM_ONLY.match(ident):
            if not _NUM_OK.match(ident):
                raise ValueError("numeric pre-release identifier must be a number")
            ids.append((1, int(ident), ""))   # numeric is newer than alphanumeric
        else:
            ids.append((0, 0, ident))
    return (int(major), int(minor), int(patch), (0, tuple(ids)))


def _heron(text):
    m = _HERON.match(text)
    if not m:
        raise ValueError("not a heron version")
    epoch, release, kind, kn, kind2, kn2 = m.groups()
    rel = [int(x) for x in release.split(".")]
    while rel and rel[-1] == 0:      # a shorter release is followed by zeros
        rel.pop()
    kind = kind or kind2
    n = kn if kn is not None else kn2
    return (int(epoch) if epoch else 0, tuple(rel), _HERON_SUFFIX[kind], int(n) if n else 0)


_CH_TILDE, _CH_END, _CH_LETTER, _CH_DOT, _CH_PLUS = 0, 1, 10, 200, 201
_PAD = ((_CH_END,), 0)
_PAIRS = 66


def _nondigit_key(s):
    out = []
    for c in s:
        if c == "~":
            out.append(_CH_TILDE)
        elif c == ".":
            out.append(_CH_DOT)
        elif c == "+":
            out.append(_CH_PLUS)
        else:
            out.append(_CH_LETTER + ord(c))
    out.append(_CH_END)
    return tuple(out)


def _crane_part(s):
    pairs = []
    for m in _RUNS.finditer(s):
        nd, dg = m.group(1), m.group(2)
        if nd == "" and dg == "":
            continue
        if len(dg) > 9:
            raise ValueError("digit run too long")
        pairs.append((_nondigit_key(nd), int(dg) if dg else 0))
    while pairs and pairs[-1] == _PAD:
        pairs.pop()
    # pad with the empty run so that a shorter part compares against the end-of-string pair by pair
    # (a part has at most 64 characters, hence fewer than 65 pairs)
    pairs.extend([_PAD] * (_PAIRS - len(pairs)))
    return tuple(pairs)


def _crane(text):
    m = _CRANE.match(text)
    if not m:
        raise ValueError("not a crane version")
    epoch, upstream, revision = m.groups()
    if epoch is not None and not _NUM_OK.match(epoch):
        raise ValueError("bad epoch")
    return (int(epoch) if epoch else 0, _crane_part(upstream), _crane_part(revision if revision else "0"))


_PARSERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


@lru_cache(maxsize=65536)
def _parse(eco, text):
    return _PARSERS[eco](text)


def parse(eco, text):
    if not isinstance(text, str):
        raise ValueError("version must be a string")
    if len(text) > MAX_LEN:
        raise ValueError("version longer than 64 characters")
    if eco not in _PARSERS:
        raise ValueError("unknown ecosystem")
    return _parse(eco, text)


def _bound(eco, v):
    return None if v is None else parse(eco, v)


def parse_range(eco, obj):
    if not isinstance(obj, dict) or set(obj) != {"introduced", "fixed"}:
        raise ValueError("range must have exactly introduced and fixed")
    lo_t, hi_t = obj["introduced"], obj["fixed"]
    lo, hi = _bound(eco, lo_t), _bound(eco, hi_t)
    if lo is not None and hi is not None and not lo < hi:
        raise ValueError("introduced must be older than fixed")
    return (lo, hi, lo_t, hi_t)


def parse_ranges(eco, lst):
    if not isinstance(lst, list) or not 1 <= len(lst) <= 10:
        raise ValueError("ranges must be a list of 1 to 10")
    return [parse_range(eco, r) for r in lst]


def in_range(key, r):
    lo, hi = r[0], r[1]
    return (lo is None or not key < lo) and (hi is None or key < hi)


def in_ranges(key, ranges):
    return any(in_range(key, r) for r in ranges)


def range_view(r):
    return {"introduced": r[2], "fixed": r[3]}


# Stage-1 helpers kept for the unchanged stage-1 domain code (plain ecosystem only).
def parse_version(s):
    return _plain(s) if isinstance(s, str) else (_ for _ in ()).throw(ValueError("version must be a string"))


def format_version(v):
    return "%d.%d.%d" % tuple(v)
