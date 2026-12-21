"""X1 unit tests: per-ecosystem versions (spec "Versions", S6-S11, S7 same-version).

Contract (notes/stage-2/interfaces.md): versions.parse(eco, text) -> hashable sort key, ValueError when invalid
(non-str, > 64 chars, not a version of eco); two texts are the same version iff their keys are equal;
parse_range / parse_ranges / in_range / in_ranges / range_view for ranges.
"""
import random

import pytest

from app import versions as V

ECOS = ["plain", "wren", "heron", "crane"]


def k(eco, text):
    return V.parse(eco, text)


def bad(eco, text):
    with pytest.raises(ValueError):
        V.parse(eco, text)


def strictly_increasing(eco, chain):
    keys = [k(eco, t) for t in chain]
    for a, b, ta, tb in zip(keys, keys[1:], chain, chain[1:]):
        assert a < b, (eco, ta, tb)
        assert not b < a and a != b, (eco, ta, tb)
    shuffled = list(zip(keys, chain))
    random.Random(5).shuffle(shuffled)
    assert [t for _, t in sorted(shuffled)] == chain


def same(eco, *texts):
    keys = [k(eco, t) for t in texts]
    for x in keys[1:]:
        assert x == keys[0] and hash(x) == hash(keys[0]) and not x < keys[0] and not keys[0] < x, (eco, texts)
    assert len(set(keys)) == 1


# ------------------------------------------------------------------ general
def test_S6_ecosystems_constant():
    assert tuple(V.ECOSYSTEMS) == ("plain", "wren", "heron", "crane")


@pytest.mark.parametrize("eco", ECOS)
@pytest.mark.parametrize("val", [None, 1, 1.5, True, [], {}, ["1.2.3"], b"1.2.3"])
def test_S6_non_string_is_invalid(eco, val):
    bad(eco, val)


@pytest.mark.parametrize("eco", ECOS)
@pytest.mark.parametrize("txt", ["", " ", " 1.2.3", "1.2.3 ", "1.2.3\n", "\t1.2.3", "v1.2.3", "1.2.3\x00", "１.２.３"])
def test_S6_blank_or_padded_invalid(eco, txt):
    bad(eco, txt)


def test_S6_the_same_text_is_valid_in_several_ecosystems():
    for eco in ECOS:
        assert k(eco, "1.2.3") is not None
    assert k("heron", "1.2") is not None and k("crane", "1.2") is not None
    bad("plain", "1.2")
    bad("wren", "1.2")


def test_S6_text_of_one_ecosystem_is_invalid_in_others():
    bad("plain", "1.4.0-rc.2")
    bad("plain", "1.4.0+exp.7")
    bad("heron", "1.4.0-rc.2")
    bad("crane", "1.4.0-rc.2-1")
    bad("wren", "2.0rc1")
    bad("plain", "2.0rc1")
    bad("wren", "1!0.3")
    bad("plain", "1!0.3")
    bad("heron", "2:0.9~rc1-1")
    bad("wren", "2:0.9~rc1-1")
    bad("plain", "1.10+dfsg.1")
    bad("heron", "1.10+dfsg.1")


def test_S6_keys_are_hashable_and_usable_in_dicts():
    for eco, t in [("plain", "1.2.3"), ("wren", "1.2.3-rc.1"), ("heron", "1!2.0rc1"), ("crane", "2:1.0~rc1-1")]:
        d = {k(eco, t): 1}
        assert d[k(eco, t)] == 1


# ------------------------------------------------------------------ plain
def test_S9_plain_valid():
    for t in ["0.0.0", "1.2.3", "999999999.999999999.999999999", "10.0.0", "0.10.0", "0.0.10"]:
        k("plain", t)


@pytest.mark.parametrize("txt", ["1.2", "1", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", "+1.2.3", "-1.2.3", "1.2.x",
                                 "a", "1..3", ".1.2", "1.2.", "1.2.3-rc1", "1.2.3+b", "1000000000.0.0",
                                 "0.1000000000.0", "0.0.1000000000", "1,2,3", "1.2.3a", "0x1.0.0", "00.0.0"])
def test_S9_plain_invalid(txt):
    bad("plain", txt)


def test_S9_plain_order():
    strictly_increasing("plain", ["0.0.0", "0.0.1", "0.0.9", "0.0.10", "0.1.0", "0.9.9", "0.10.0", "1.0.0", "1.9.0",
                                  "1.10.0", "2.0.0", "9.9.9", "10.0.0", "999999999.999999999.999999999"])


# ------------------------------------------------------------------ wren
@pytest.mark.parametrize("txt", ["1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7", "0.0.0", "1.0.0-0",
                                 "1.0.0-0.3.7", "1.0.0-x.7.z.92", "1.0.0-a-b", "1.0.0--", "1.0.0-rc-1", "1.0.0-0a",
                                 "1.0.0-01a", "1.0.0-a01", "1.0.0-999999999", "1.0.0+001", "1.0.0+a-b", "1.0.0+0.0",
                                 "1.0.0-alpha+001", "1.0.0-A.b.C9", "1.0.0-1-1", "1.0.0-1a.2b", "1.0.0+01",
                                 "1.0.0-x+y.z", "1.0.0-rc.1.2.3.4.5.6.7.8.9"])
def test_S9_wren_valid(txt):
    k("wren", txt)


@pytest.mark.parametrize("txt", ["1.0", "1", "1.0.0.0", "01.0.0", "1.00.0", "1.0.00", "v1.0.0", "1.0.0-", "1.0.0+",
                                 "1.0.0-rc.", "1.0.0-.rc", "1.0.0-rc..1", "1.0.0+a.", "1.0.0+.a", "1.0.0+a..b",
                                 "1.0.0-rc_1", "1.0.0-rc 1", "1.0.0-rc+", "1.0.0-rc+a+b", "1.0.0+a+b", "1.0.0-01",
                                 "1.0.0-1.01", "1.0.0-1000000000", "1.0.0-rc.1000000000", "1.0.0-rc.00",
                                 "1.0.0+é", "1.0.0-é", "1.0.0-+a", "-1.0.0", "1.0.0 -rc", "1000000000.0.0",
                                 "1.0.0-rc.1+", "1.0.0--+", "1.0.0-0.00", "1.0.0-rc!1", "1.0.0-rc#"])
def test_S9_wren_invalid(txt):
    bad("wren", txt)


def test_S9_wren_order_semver_chain():
    strictly_increasing("wren", ["1.0.0-alpha", "1.0.0-alpha.beta", "1.0.0-alpha.1", "1.0.0-beta", "1.0.0-beta.2",
                                 "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0"])


def test_S9_wren_numeric_identifier_newer_than_alphanumeric():
    # spec: "a numeric identifier is newer than an alphanumeric one"
    strictly_increasing("wren", ["1.0.0-0a", "1.0.0-1a", "1.0.0-a", "1.0.0-a-b", "1.0.0-1", "1.0.0-999999999"])
    strictly_increasing("wren", ["1.0.0-rc.a", "1.0.0-rc.1", "1.0.0-rc.2", "1.0.0-rc.10"])
    strictly_increasing("wren", ["1.0.0-a-b", "1.0.0-0"])


def test_S9_wren_numeric_identifiers_compare_as_numbers():
    strictly_increasing("wren", ["1.0.0-0", "1.0.0-1", "1.0.0-2", "1.0.0-9", "1.0.0-10", "1.0.0-99", "1.0.0-100"])


def test_S9_wren_alphanumeric_identifiers_compare_as_strings():
    # ASCII: digits < uppercase < lowercase; '-' (45) is below digits (48)
    strictly_increasing("wren", ["1.0.0-1-", "1.0.0-1a", "1.0.0-A", "1.0.0-Z", "1.0.0-a", "1.0.0-a-b", "1.0.0-b"])
    strictly_increasing("wren", ["1.0.0-Beta", "1.0.0-alpha"])
    strictly_increasing("wren", ["1.0.0-a", "1.0.0-aa", "1.0.0-ab", "1.0.0-b"])
    strictly_increasing("wren", ["1.0.0-a1", "1.0.0-a10", "1.0.0-a2"])   # string compare, not numeric


def test_S9_wren_shorter_prerelease_prefix_is_older():
    strictly_increasing("wren", ["1.0.0-a", "1.0.0-a.0", "1.0.0-a.0.0", "1.0.0-a.1", "1.0.0-a.1.0"])


def test_S9_wren_release_newer_than_any_prerelease_of_same_triple():
    strictly_increasing("wren", ["0.9.9", "1.0.0-zzzz", "1.0.0-0", "1.0.0-999999999", "1.0.0", "1.0.1-0", "1.0.1"])


def test_S9_wren_major_minor_patch_numeric():
    strictly_increasing("wren", ["1.9.0", "1.10.0", "2.0.0-rc.1", "2.0.0", "2.0.1", "2.0.10", "10.0.0"])


def test_S7_wren_build_metadata_ignored():
    same("wren", "1.0.0", "1.0.0+a", "1.0.0+b.c", "1.0.0+001", "1.0.0+0")
    same("wren", "1.0.0-rc.1", "1.0.0-rc.1+x", "1.0.0-rc.1+y.7")
    strictly_increasing("wren", ["1.0.0-rc.1+zzz", "1.0.0+aaa"])
    strictly_increasing("wren", ["1.0.0+zzz", "1.0.1+aaa"])


def test_S9_wren_numeric_identifier_is_not_the_same_as_alphanumeric_with_zero():
    strictly_increasing("wren", ["1.0.0-01a", "1.0.0-1"])


# ------------------------------------------------------------------ heron
@pytest.mark.parametrize("txt", ["2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0", "0", "1", "0.0",
                                 "1.2.3.4.5", "0!1", "1!2.0a1", "2.0a0", "2.0b12", "2.0.post0", "2.0.dev0",
                                 "999999999!999999999.999999999.999999999.999999999.999999999", "2.0rc999999999",
                                 "2.0.dev999999999", "10.20.30", "0.0.0.0.0", "1!0", "2.0b0", "2.0rc0", "2.0a999",
                                 "999999999"])
def test_S10_heron_valid(txt):
    k("heron", txt)


@pytest.mark.parametrize("txt", ["1.2.3.4.5.6", "!1", "1!", "a1", "2.0c1", "2.0rc", "2.0.post", "2.0.dev", "2.0a",
                                 "2.0b", "2.0a1b2", "2.0rc1.post1", "2.0.post1.dev1", "2.0.dev1.post1", "2.0-1",
                                 "2.0+local", "v2.0", "01.0", "1.02", "1!01.0", "01!1.0", "2.0rc01", "2.0.post03",
                                 "2.0 rc1", "1..2", "1.", ".1", "2.0.rc1", "2.0.a1", "2.0.b1", "1!2!3", "1.0alpha1",
                                 "1.0beta1", "1.0.0.0.0.0", "2.0.POST1", "2.0RC1", "2.0A1", "2.0.Dev1", "1.0-rc1",
                                 "1.0_1", "1.0rc1_1", "1000000000!1.0", "1.1000000000", "2.0rc1000000000",
                                 "2.0.post1000000000", "2.0.dev1000000000", "1:2.0", "-1", "+1", "1.0a-1", "00",
                                 "0!01", "2.0.post-1", "2.0 ", "2.0rc1.", "2.0.post1."])
def test_S10_heron_invalid(txt):
    bad("heron", txt)


def test_S10_heron_epoch_dominates():
    strictly_increasing("heron", ["9.9.9", "1!0.0", "1!0.1", "2!0.0.dev0", "2!0.0"])


def test_S10_heron_release_numeric_componentwise():
    strictly_increasing("heron", ["1", "1.0.1", "1.1", "1.2", "1.9", "1.10", "1.10.1", "2", "2.0.0.0.1", "10"])


def test_S10_heron_suffix_order():
    strictly_increasing("heron", ["2.0.dev0", "2.0a0", "2.0a1", "2.0b0", "2.0rc0", "2.0rc1", "2.0", "2.0.post0",
                                  "2.0.post1"])
    strictly_increasing("heron", ["2.0.dev1", "2.0.dev2", "2.0.dev10", "2.0a0", "2.0a2", "2.0a10", "2.0b2", "2.0b10",
                                  "2.0rc2", "2.0rc10", "2.0.post2", "2.0.post10"])


def test_S10_heron_suffix_of_lower_release_is_older_than_next_release():
    strictly_increasing("heron", ["1.9.9", "2.0.dev0", "2.0.post5", "2.0.0.1", "2.0.1.dev0", "2.0.1"])
    strictly_increasing("heron", ["2.0.post999", "2.1.dev0"])


def test_S7_heron_zero_padding_and_epoch_zero():
    same("heron", "2.0", "2.0.0", "2.0.0.0", "2.0.0.0.0", "2")
    same("heron", "1", "1.0", "1.0.0.0.0")
    same("heron", "2.0", "0!2.0", "0!2.0.0")
    same("heron", "2.0rc1", "2.0.0rc1", "0!2.0.0.0.0rc1")
    same("heron", "2.0.post3", "2.0.0.post3")
    same("heron", "3.1.dev0", "3.1.0.dev0")
    same("heron", "0", "0.0", "0.0.0.0.0", "0!0")
    strictly_increasing("heron", ["2.0", "2.0.0.0.1"])
    strictly_increasing("heron", ["2.0.0rc1", "2.0.0"])


# ------------------------------------------------------------------ crane
@pytest.mark.parametrize("txt", ["1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1", "1", "0", "1a", "1.0~", "1.2.3-0",
                                 "007", "1.007", "1-007", "10:1.0", "1:2", "0:1.2", "1.2-~", "1.2-1ubuntu1",
                                 "1.2-a", "1.2-.", "1.2-+", "1.0+", "1.0.", "1~~", "1A", "2.0Z.a+b~c", "999999999",
                                 "1:0", "999999999:1", "1.2-999999999", "1.999999999a999999999", "000000000", "1.0-0.0",
                                 "1.2-1~rc1", "00012", "1a0"])
def test_S11_crane_valid(txt):
    k("crane", txt)


@pytest.mark.parametrize("txt", ["", "a1", ".1", "~1", "+1", "1.2-", "1.2-3-4", "1:2:3", ":1", "1:", "1_2", "1.2 ",
                                 "1.2-3_", "1.2-é", "1234567890", "1.1234567890", "1-1234567890", "1234567890:1",
                                 "a:1", "01:2", "-1:2", "1.2--1", "1-", "-1", "1.2-3-", "1.2:3", "1.0!2", "1.0 2",
                                 "1,0", "1.0/1", "1.0@1", "1.0#1", "1:-1", "1:~1", "1:a", "1.2-1:2", "1a:2", "1.0\x00",
                                 "x", "1.2-3\n", "1.0*", "1.0_a", "1.0=", "1.0-1-1", "1.a1234567890", "9999999999",
                                 "1.0~1234567890", "1-a1234567890", "1.0%"])
def test_S11_crane_invalid(txt):
    bad("crane", txt)


def test_S11_crane_epoch_dominates_and_is_numeric():
    strictly_increasing("crane", ["99.9", "1:0.1", "1:1", "2:0~", "2:0", "10:0"])
    strictly_increasing("crane", ["2:9", "10:0"])


def test_S11_crane_digit_runs_compare_as_numbers():
    strictly_increasing("crane", ["1.1", "1.2", "1.9", "1.10", "1.100", "2"])
    strictly_increasing("crane", ["1a9", "1a10", "1b1"])


def test_S11_crane_tilde_older_than_end_older_than_letter_older_than_dot_older_than_plus():
    strictly_increasing("crane", ["1.0~~", "1.0~", "1.0~rc1", "1.0~rc2", "1.0", "1.0a", "1.0ab", "1.0b", "1.0.", "1.0+"])
    strictly_increasing("crane", ["1.0~rc1", "1.0~z", "1.0"])
    strictly_increasing("crane", ["1a", "1a.", "1a+"])
    strictly_increasing("crane", ["1.0a", "1.0.", "1.0.1", "1.0+", "1.0+1"])
    same("crane", "1.0.", "1.0.0", "1.0.00")


def test_S11_crane_letters_compare_as_strings():
    strictly_increasing("crane", ["1.0A", "1.0Z", "1.0a", "1.0ab", "1.0b", "1.0z"])
    strictly_increasing("crane", ["1.0a", "1.0aa", "1.0ab", "1.0b"])


def test_S11_crane_longer_dotted_part_is_newer():
    strictly_increasing("crane", ["1", "1.0", "1.0.0", "1.0.0.0"])
    strictly_increasing("crane", ["1.2.3", "1.2.3.0", "1.2.3.1", "1.2.4"])


def test_S11_crane_revision_order_and_upstream_dominates():
    strictly_increasing("crane", ["1.2", "1.2-1", "1.2-2", "1.2-9", "1.2-10", "1.2-10a", "1.3", "1.3-1"])
    strictly_increasing("crane", ["1.2-9", "1.3-0"])
    strictly_increasing("crane", ["1.2-1~rc", "1.2-1", "1.2-1a", "1.2-1.", "1.2-1+"])
    strictly_increasing("crane", ["1.2-1ubuntu1", "1.2-1ubuntu2", "1.2-1ubuntu10", "1.2-2"])


def test_S11_crane_mixed_runs():
    strictly_increasing("crane", ["1.10+dfsg2", "1.10+dfsg.1", "1.10+dfsg.2", "1.10+dfsg.10"])
    strictly_increasing("crane", ["2:0.9~rc1-1", "2:0.9~rc1-2", "2:0.9-0", "2:0.9+1", "2:1.0~"])
    strictly_increasing("crane", ["1.9", "1.10~", "1.10", "1.11"])


def test_S7_crane_missing_revision_is_zero_and_leading_zeros():
    same("crane", "1.2", "1.2-0", "1.2-00", "1.2-000000000", "0:1.2", "0:1.2-0")
    same("crane", "1.007", "1.7", "1.0007", "01.7", "1.7-0", "001.007")
    same("crane", "1-007", "1-7")
    same("crane", "1.2-1", "1.2-01", "1.002-1", "1.2-001", "0:1.002-01")
    same("crane", "0", "00", "0-0")
    same("crane", "1a", "1a0", "1a00")
    strictly_increasing("crane", ["1.2", "1.2-1"])
    strictly_increasing("crane", ["1.2-0~", "1.2"])


def test_S7_crane_epoch_leading_zero_text_is_not_a_number():
    bad("crane", "01:2")
    bad("crane", "00:2")


# ------------------------------------------------------------------ 64 chars
def test_S6_64_char_limit_per_ecosystem():
    ok = {
        "wren": "1.0.0-" + "a" * 58,
        "heron": "999999999!999999999.999999999.999999999.999999999.999999999a9999",
        "crane": "1" + "a" * 63,
    }
    for eco, t in ok.items():
        assert len(t) == 64, eco
        k(eco, t)
    over = {
        "wren": "1.0.0-" + "a" * 59,
        "heron": "999999999!999999999.999999999.999999999.999999999.999999999a99999",
        "crane": "1" + "a" * 64,
    }
    for eco, t in over.items():
        assert len(t) == 65, eco
        bad(eco, t)
    # build metadata counts toward the length too
    assert len("1.0.0+" + "b" * 58) == 64
    k("wren", "1.0.0+" + "b" * 58)
    bad("wren", "1.0.0+" + "b" * 59)
    bad("crane", "1.2-" + "a" * 62)         # 66 chars
    k("crane", "1.2-" + "a" * 60)           # 64 chars
    bad("plain", "1.2.3" + " " * 60)


# ------------------------------------------------------------------ 9-digit limit
def test_S6_nine_digit_limits():
    k("plain", "999999999.0.0")
    bad("plain", "1000000000.0.0")
    k("wren", "999999999.999999999.999999999-999999999")
    bad("wren", "1.0.0-1000000000")
    bad("wren", "1000000000.0.0")
    k("heron", "999999999!999999999")
    bad("heron", "1000000000!1")
    bad("heron", "1.1000000000")
    k("crane", "999999999:999999999")
    bad("crane", "1000000000:1")
    bad("crane", "1.1000000000")
    bad("crane", "1-1000000000")
    k("crane", "1.000000001")        # nine digits with leading zeros is fine
    bad("crane", "1.0000000001")     # ten digits


# ------------------------------------------------------------------ ranges
@pytest.mark.parametrize("eco,lo,hi", [
    ("plain", "1.0.0", "1.2.0"), ("wren", "1.0.0-rc.1", "1.0.0"), ("heron", "1.0", "2.0rc1"),
    ("crane", "1.0~rc1", "1.0"), ("crane", "1:0.1", "2:0.1-1"),
])
def test_S6_range_valid_and_view_keeps_text(eco, lo, hi):
    r = V.parse_range(eco, {"introduced": lo, "fixed": hi})
    assert V.range_view(r) == {"introduced": lo, "fixed": hi}


@pytest.mark.parametrize("eco", ECOS)
def test_S6_range_null_bounds(eco):
    t = {"plain": "1.0.0", "wren": "1.0.0", "heron": "1.0", "crane": "1.0"}[eco]
    for obj in [{"introduced": None, "fixed": None}, {"introduced": t, "fixed": None}, {"introduced": None, "fixed": t}]:
        r = V.parse_range(eco, obj)
        assert V.range_view(r) == obj


@pytest.mark.parametrize("eco,obj", [
    ("plain", {"introduced": "1.2.0", "fixed": "1.2.0"}),
    ("plain", {"introduced": "1.3.0", "fixed": "1.2.0"}),
    ("wren", {"introduced": "1.0.0+a", "fixed": "1.0.0+b"}),         # equal versions
    ("wren", {"introduced": "1.0.0", "fixed": "1.0.0-rc.1"}),        # reversed
    ("heron", {"introduced": "2.0", "fixed": "2.0.0"}),              # equal, written differently
    ("heron", {"introduced": "2.0.1", "fixed": "2.0"}),
    ("heron", {"introduced": "1!0.1", "fixed": "9.9"}),              # epoch makes introduced newer
    ("crane", {"introduced": "1.2", "fixed": "1.2-0"}),
    ("crane", {"introduced": "1.007", "fixed": "1.7"}),
    ("crane", {"introduced": "1.0", "fixed": "1.0~"}),
    ("plain", {"introduced": "1.0.0"}), ("plain", {"fixed": "1.0.0"}), ("plain", {}),
    ("plain", {"introduced": "1.0.0", "fixed": None, "x": 1}),
    ("plain", {"introduced": 1, "fixed": None}), ("plain", {"introduced": "1.0", "fixed": None}),
    ("heron", {"introduced": "1.4.0-rc.2", "fixed": None}),          # wren text in heron
    ("wren", {"introduced": None, "fixed": "2.0rc1"}),
    ("crane", {"introduced": None, "fixed": "1.2-"}),
    ("plain", {"introduced": None, "fixed": "x" * 65}),
    ("plain", "1.0.0"), ("plain", None), ("plain", []), ("plain", 5), ("heron", [["1.0", "2.0"]]),
])
def test_S6_range_invalid(eco, obj):
    with pytest.raises(ValueError):
        V.parse_range(eco, obj)


def test_S6_ranges_count_limits():
    ok = {"introduced": None, "fixed": "1.0.0"}
    assert len(V.parse_ranges("plain", [ok] * 10)) == 10
    assert len(V.parse_ranges("plain", [ok])) == 1
    for badv in ([], [ok] * 11, "x", None, {}, 5):
        with pytest.raises(ValueError):
            V.parse_ranges("plain", badv)
    with pytest.raises(ValueError):
        V.parse_ranges("plain", [ok, {"introduced": "2.0.0", "fixed": "1.0.0"}])


def test_S6_range_bounds_are_parsed_in_the_advisorys_ecosystem():
    V.parse_ranges("heron", [{"introduced": "1.0", "fixed": "2.0"}])
    with pytest.raises(ValueError):
        V.parse_ranges("plain", [{"introduced": "1.0", "fixed": "2.0"}])
    V.parse_ranges("wren", [{"introduced": "1.0.0-rc.1", "fixed": "1.0.0"}])
    with pytest.raises(ValueError):
        V.parse_ranges("heron", [{"introduced": "1.0.0-rc.1", "fixed": "1.0.0"}])


def test_S7_in_range_uses_the_ecosystems_order():
    r = V.parse_range("heron", {"introduced": "1.0", "fixed": "2.0"})
    for t, inside in [("1.0", True), ("1.0.0", True), ("1.5", True), ("1.9.9", True), ("2.0rc1", True),
                      ("2.0.dev0", True), ("2.0", False), ("2.0.0", False), ("2.0.post1", False),
                      ("0.9", False), ("1.0.dev0", False), ("1!0.1", False), ("0!1.5", True)]:
        assert V.in_range(k("heron", t), r) is inside, t
    r = V.parse_range("wren", {"introduced": "1.0.0-rc.1", "fixed": "1.0.0"})
    for t, inside in [("1.0.0-rc.1", True), ("1.0.0-rc.1+x", True), ("1.0.0-rc.2", True), ("1.0.0-beta", False),
                      ("1.0.0", False), ("1.0.0+build", False), ("0.9.0", False)]:
        assert V.in_range(k("wren", t), r) is inside, t
    r = V.parse_range("crane", {"introduced": "1.0~rc1", "fixed": "1.0"})
    for t, inside in [("1.0~rc1", True), ("1.0~rc2", True), ("1.0~", False), ("1.0", False), ("1.0-0", False),
                      ("1.0-1", False), ("0.9", False), ("0:1.0~rc1-0", True)]:
        assert V.in_range(k("crane", t), r) is inside, t
    r = V.parse_range("plain", {"introduced": "1.0.0", "fixed": "1.2.0"})
    for t, inside in [("1.0.0", True), ("1.1.9", True), ("1.2.0", False), ("0.9.9", False), ("1.10.0", False)]:
        assert V.in_range(k("plain", t), r) is inside, t


@pytest.mark.parametrize("eco,t", [("plain", "5.0.0"), ("wren", "5.0.0-x"), ("heron", "5!1"), ("crane", "9:9~")])
def test_S6_open_ended_ranges(eco, t):
    key = k(eco, t)
    assert V.in_range(key, V.parse_range(eco, {"introduced": None, "fixed": None}))


def test_S6_open_ended_semantics():
    r = V.parse_range("heron", {"introduced": "2.0", "fixed": None})
    assert V.in_range(k("heron", "2.0.0"), r) and V.in_range(k("heron", "999"), r)
    assert not V.in_range(k("heron", "1.9"), r)
    r = V.parse_range("heron", {"introduced": None, "fixed": "2.0"})
    assert V.in_range(k("heron", "0"), r) and V.in_range(k("heron", "1.99"), r)
    assert not V.in_range(k("heron", "2.0.0"), r)


def test_S6_in_ranges_any_of_several():
    rs = V.parse_ranges("crane", [{"introduced": "1.0", "fixed": "1.1"}, {"introduced": "2:0", "fixed": None},
                                  {"introduced": None, "fixed": "0.5"}])
    for t, inside in [("1.0.5", True), ("1.1", False), ("1.5", False), ("2:0", True), ("3:9", True), ("0.4", True),
                      ("0.5", False), ("0.5-0", False), ("0.4~", True)]:
        assert V.in_ranges(k("crane", t), rs) is inside, t


def test_S8_range_view_is_as_published():
    rs = V.parse_ranges("heron", [{"introduced": "0!1.0.0", "fixed": "2.0.0.0"}, {"introduced": "3.0rc1", "fixed": None}])
    assert [V.range_view(r) for r in rs] == [{"introduced": "0!1.0.0", "fixed": "2.0.0.0"},
                                              {"introduced": "3.0rc1", "fixed": None}]


# ------------------------------------------------------------------ random total-order sanity
@pytest.mark.parametrize("eco,pool", [
    ("plain", ["0.0.0", "0.0.1", "0.1.0", "1.0.0", "1.0.10", "1.9.0", "1.10.0", "2.0.0"]),
    ("wren", ["1.0.0-0", "1.0.0-1", "1.0.0-a", "1.0.0-a.1", "1.0.0-b", "1.0.0", "1.0.0+x", "1.0.1-rc.1", "1.0.1", "2.0.0"]),
    ("heron", ["0.9", "1.0.dev0", "1.0a1", "1.0rc1", "1.0", "1.0.0", "1.0.post1", "1.1", "1!0.1", "2.0"]),
    ("crane", ["0.9", "1.0~rc1", "1.0", "1.0-0", "1.0a", "1.0.", "1.0+", "1.0-1", "1.1", "1:0.1", "2:0"]),
])
def test_order_is_a_consistent_total_preorder(eco, pool):
    keys = [(t, k(eco, t)) for t in pool]
    for ta, a in keys:
        for tb, b in keys:
            assert (a < b) + (a == b) + (b < a) == 1, (ta, tb)
            for tc, c in keys:
                if a < b and b < c:
                    assert a < c, (ta, tb, tc)
                if a == b and b == c:
                    assert a == c
