"""RFC 8785 canonical JSON and SEF record digest tests."""
import hashlib
import math
import struct

import pytest

from app import sef


def test_canonical_bytes_sorts_keys_recursively_and_keeps_array_order():
    value = {"b": [2, 1], "a": {"d": 4, "c": 3}}
    assert sef.canonical_bytes(value) == b'{"a":{"c":3,"d":4},"b":[2,1]}'


def test_unicode_keys_sort_by_utf16_code_units():
    value = {"\uffff": 1, "\U00010000": 2}
    expected = '{"\U00010000":2,"\uffff":1}'.encode("utf-8")
    assert sef.canonical_bytes(value) == expected


def test_number_vectors():
    vectors = [
        (0.0, "0"),
        (-0.0, "0"),
        (struct.unpack(">d", bytes.fromhex("0000000000000001"))[0], "5e-324"),
        (struct.unpack(">d", bytes.fromhex("7fefffffffffffff"))[0], "1.7976931348623157e+308"),
        (1.0, "1"),
        (1e30, "1e+30"),
        (2e-3, "0.002"),
        (1e-27, "1e-27"),
        (struct.unpack(">d", bytes.fromhex("43143ff3c1cb0959"))[0], "1424953923781206.2"),
    ]
    for value, expected in vectors:
        assert sef.canonical_bytes(value).decode("utf-8") == expected


def test_string_escapes_and_controls():
    value = {"s": 'a"b\\c\n\x0f'}
    assert sef.canonical_bytes(value) == b'{"s":"a\\"b\\\\c\\n\\u000f"}'


def test_record_sha256_is_stable_across_formatting():
    doc = {"schema_version": "1.0", "note": "fixture", "n": 1}
    other = {"n": 1.0, "note": "fixture", "schema_version": "1.0"}
    expected = hashlib.sha256(b'{"n":1,"note":"fixture","schema_version":"1.0"}').hexdigest()
    assert sef.record_sha256(doc) == expected
    assert sef.record_sha256(other) == expected


def test_rejects_non_finite_and_lone_surrogates():
    for value in (math.nan, math.inf, -math.inf):
        with pytest.raises(ValueError):
            sef.canonical_bytes({"n": value})
    with pytest.raises(ValueError):
        sef.canonical_bytes({"s": "\ud800"})
    with pytest.raises(ValueError):
        sef.canonical_bytes({"\ud800": 1})
