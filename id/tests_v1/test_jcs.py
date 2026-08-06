"""
Canonicalization is where two conforming implementations most easily part
company without either one noticing, so these tests pin the properties the
signing bytes depend on: one ordering, one escaping, one number domain.
"""
from __future__ import annotations

import json
from decimal import Decimal

import pytest

from aida_id.errors import CanonicalizationError
from aida_id.jcs import MAX_SAFE_INTEGER, MIN_SAFE_INTEGER, canonicalize, is_canonical


def test_object_keys_are_sorted():
    assert canonicalize({"b": 1, "a": 2, "A": 3}) == b'{"A":3,"a":2,"b":1}'


def test_key_ordering_is_by_utf16_code_units_not_code_points():
    # U+1F600 is the surrogate pair D83D DE00, so it sorts before U+FFFF under
    # RFC 8785 and after it under naive code-point ordering.
    high = chr(0x1F600)
    top_of_bmp = chr(0xFFFF)
    raw = canonicalize({top_of_bmp: 1, high: 2})
    assert raw.index(high.encode()) < raw.index(top_of_bmp.encode())


def test_non_ascii_strings_are_emitted_as_utf8_not_escaped():
    name = "caf" + chr(0xE9)
    raw = canonicalize({"name": name})
    assert name.encode() in raw
    assert b"\\u" not in raw


def test_control_characters_use_the_rfc8785_escapes():
    value = chr(9) + chr(10) + chr(1)
    assert canonicalize({"c": value}) == b'{"c":"\\t\\n\\u0001"}'


def test_nested_structures_canonicalize_recursively():
    obj = {"z": 0, "a": [{"n": 2, "m": 1}, [], {}]}
    assert canonicalize(obj) == b'{"a":[{"m":1,"n":2},[],{}],"z":0}'


def test_booleans_and_null_are_preserved():
    canonical = canonicalize({"t": True, "f": False, "n": None})
    assert canonical == b'{"f":false,"n":null,"t":true}'


def test_empty_object_and_array():
    assert canonicalize({}) == b"{}"
    assert canonicalize([]) == b"[]"


def test_reparsing_canonical_output_reproduces_it():
    obj = {"b": [1, {"y": None, "x": chr(0xE9)}], "a": True}
    once = canonicalize(obj)
    assert canonicalize(json.loads(once)) == once


def test_is_canonical_compares_bytes():
    obj = {"a": 1, "b": 2}
    assert is_canonical(canonicalize(obj), obj)
    assert not is_canonical(b'{"b":2,"a":1}', obj)


@pytest.mark.parametrize(
    "obj",
    [
        1.5,
        {"f": 1.5},
        {"a": [1, 2.5]},
        {"a": {"b": [{"c": 0.1}]}},
    ],
)
def test_fractional_floats_are_rejected(obj):
    with pytest.raises(CanonicalizationError) as exc:
        canonicalize(obj)
    assert "float" in exc.value.rule


def test_whole_valued_float_is_rejected_rather_than_rounded():
    # RFC 8785 would serialise this as `1`; silently doing so signs bytes the
    # producer never wrote.
    with pytest.raises(CanonicalizationError):
        canonicalize({"generation": 1.0})


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_non_finite_floats_are_rejected(value):
    with pytest.raises(CanonicalizationError):
        canonicalize({"x": value})


def test_integers_at_the_safe_boundary_are_accepted():
    assert canonicalize({"x": MAX_SAFE_INTEGER}) == b'{"x":%d}' % MAX_SAFE_INTEGER
    assert canonicalize({"x": MIN_SAFE_INTEGER}) == b'{"x":%d}' % MIN_SAFE_INTEGER


@pytest.mark.parametrize("value", [MAX_SAFE_INTEGER + 1, MIN_SAFE_INTEGER - 1, 2 ** 64])
def test_integers_outside_the_safe_range_are_rejected(value):
    with pytest.raises(CanonicalizationError) as exc:
        canonicalize({"x": value})
    assert "safe range" in exc.value.rule


def test_non_string_keys_are_rejected():
    with pytest.raises(CanonicalizationError) as exc:
        canonicalize({1: "one"})
    assert "keys" in exc.value.rule


@pytest.mark.parametrize("value", [{1, 2}, b"bytes", Decimal("1"), object()])
def test_non_json_types_are_rejected(value):
    with pytest.raises(CanonicalizationError):
        canonicalize({"x": value})


def test_rejection_path_names_the_offending_member():
    with pytest.raises(CanonicalizationError) as exc:
        canonicalize({"payload": {"devices": [{"added_at": 1.0}]}})
    assert "$.payload.devices[0].added_at" in exc.value.message
