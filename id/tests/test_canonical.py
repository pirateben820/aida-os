"""
Tests for identity.canonical — the bytes every signature covers.

If two implementations disagree about these bytes they disagree about
every signature in the system, so the format is pinned here explicitly
rather than asserted by round-trip.
"""
import importlib.util
import os
import unittest
from datetime import datetime, timedelta, timezone

_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "identity",
    "canonical.py",
)
_spec = importlib.util.spec_from_file_location("aida_canonical_under_test", _PATH)
canonical = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(canonical)


class TestCanonicalBytes(unittest.TestCase):
    def test_exact_wire_format(self):
        """Sorted keys, no whitespace. Pinned, not merely round-tripped."""
        self.assertEqual(
            canonical.canonical_bytes({"b": 2, "a": 1}),
            b'{"a":1,"b":2}',
        )

    def test_key_order_does_not_change_the_bytes(self):
        self.assertEqual(
            canonical.canonical_bytes({"a": 1, "b": 2}),
            canonical.canonical_bytes({"b": 2, "a": 1}),
        )

    def test_non_ascii_is_escaped(self):
        """Escaping keeps the bytes identical whatever the reader's encoding."""
        self.assertEqual(
            canonical.canonical_bytes({"name": "Bené"}),
            b'{"name":"Ben\\u00e9"}',
        )

    def test_exclude_drops_top_level_keys(self):
        self.assertEqual(
            canonical.canonical_bytes({"a": 1, "hash": "x"}, exclude=("hash",)),
            b'{"a":1}',
        )

    def test_exclude_of_absent_key_is_harmless(self):
        self.assertEqual(
            canonical.canonical_bytes({"a": 1}, exclude=("sig", "hash")),
            b'{"a":1}',
        )

    def test_nested_keys_are_sorted_too(self):
        self.assertEqual(
            canonical.canonical_bytes({"outer": {"z": 1, "a": 2}}),
            b'{"outer":{"a":2,"z":1}}',
        )

    def test_digest_matches_the_bytes(self):
        import hashlib
        doc = {"a": 1, "hash": "ignored"}
        self.assertEqual(
            canonical.digest(doc, exclude=("hash",)),
            hashlib.sha256(b'{"a":1}').hexdigest(),
        )


class TestTimestamps(unittest.TestCase):
    def test_to_iso_shape(self):
        moment = datetime(2026, 8, 14, 9, 30, 0, tzinfo=timezone.utc)
        self.assertEqual(canonical.to_iso(moment), "2026-08-14T09:30:00Z")

    def test_subsecond_precision_is_dropped(self):
        """Signatures must not depend on microseconds nobody can reproduce."""
        moment = datetime(2026, 8, 14, 9, 30, 0, 123456, tzinfo=timezone.utc)
        self.assertEqual(canonical.to_iso(moment), "2026-08-14T09:30:00Z")

    def test_non_utc_input_is_converted(self):
        moment = datetime(2026, 8, 14, 11, 30, 0,
                          tzinfo=timezone(timedelta(hours=2)))
        self.assertEqual(canonical.to_iso(moment), "2026-08-14T09:30:00Z")

    def test_parses_both_spellings(self):
        """Existing .id files used +00:00; new documents use Z."""
        self.assertEqual(
            canonical.parse_iso("2026-08-14T09:30:00Z"),
            canonical.parse_iso("2026-08-14T09:30:00+00:00"),
        )

    def test_naive_input_is_assumed_utc(self):
        self.assertEqual(
            canonical.parse_iso("2026-08-14T09:30:00"),
            datetime(2026, 8, 14, 9, 30, tzinfo=timezone.utc),
        )

    def test_round_trip(self):
        now = canonical.utcnow()
        self.assertEqual(canonical.parse_iso(canonical.to_iso(now)), now)

    def test_utcnow_is_aware_and_whole_seconds(self):
        now = canonical.utcnow()
        self.assertIsNotNone(now.tzinfo)
        self.assertEqual(now.microsecond, 0)

    def test_expiry_is_in_the_future(self):
        base = datetime(2026, 8, 14, 0, 0, 0, tzinfo=timezone.utc)
        self.assertEqual(canonical.expiry(90, now=base), "2026-11-12T00:00:00Z")

    def test_empty_timestamp_raises(self):
        with self.assertRaises(ValueError):
            canonical.parse_iso("")


if __name__ == "__main__":
    unittest.main()
