"""Tests for identity.ain.normalize() — AIDA prefix handling."""
import importlib.util
import os
import unittest

# Load ain.py straight from disk: it only needs the stdlib, while the
# `identity` package __init__ pulls in pydantic and friends.
_AIN_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "identity",
    "ain.py",
)
_spec = importlib.util.spec_from_file_location("aida_ain_under_test", _AIN_PATH)
ain = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ain)

EXPECTED = "AIDA-8840-8H7R-7S4K-C"


class TestNormalize(unittest.TestCase):
    def test_full_ain_with_prefix(self):
        """The AIDA prefix must not be counted as significant chars."""
        self.assertEqual(ain.normalize("AIDA-8840-8H7R-7S4K-C"), EXPECTED)

    def test_prefix_less_body(self):
        """A bare 13-char body+checksum is re-hyphenated as-is."""
        self.assertEqual(ain.normalize("88408H7R7S4KC"), EXPECTED)

    def test_lowercase_and_spaces(self):
        """Loosely typed input: lowercase, spaces instead of hyphens."""
        self.assertEqual(ain.normalize("  aida 8840 8h7r 7s4k c "), EXPECTED)

    def test_too_short_raises(self):
        with self.assertRaises(ValueError):
            ain.normalize("AIDA-8840-8H7R")

    def test_too_long_raises(self):
        with self.assertRaises(ValueError):
            ain.normalize("AIDA-8840-8H7R-7S4K-CC")

    def test_empty_raises(self):
        with self.assertRaises(ValueError):
            ain.normalize("")

    def test_ambiguous_letters_are_not_significant(self):
        """I/L/O/U are outside Crockford base-32, so they never pad the count."""
        with self.assertRaises(ValueError):
            ain.normalize("AIDA-88I0-8H7R-7S4K-C")

    def test_prefix_only_raises(self):
        with self.assertRaises(ValueError):
            ain.normalize("AIDA")

    def test_roundtrip_generate_normalize_validate(self):
        """A generated AIN survives a sloppy-typing round trip."""
        original = ain.generate()
        sloppy = original.lower().replace("-", " ")
        normalized = ain.normalize(sloppy)
        self.assertEqual(normalized, original)
        self.assertTrue(ain.validate(normalized))


if __name__ == "__main__":
    unittest.main()
