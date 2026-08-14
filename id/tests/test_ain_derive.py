"""
Tests for key-derived AINs (identity.ain.derive).

Bug #3: AINs were `secrets.choice` output stored in
/var/lib/aida/ain_registry.json. Delete the file and every "permanent"
number on the box was gone; two instances could mint the same one
because neither knew what the other had issued.

Derivation removes the file from the trust path entirely — the number
is a function of the key, so it is recomputable anywhere and collides
only if the keys collide.

Loaded straight from disk like test_ain_normalize: `ain.py` must stay
importable with nothing but the stdlib so a bot can validate and derive
without installing anything.
"""
import base64
import hashlib
import importlib.util
import os
import unittest

_AIN_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "identity",
    "ain.py",
)
_spec = importlib.util.spec_from_file_location("aida_ain_derive_under_test", _AIN_PATH)
ain = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ain)


def fake_key(seed: int) -> str:
    """
    A well-formed 32-byte key spec, distinct for every seed.

    Derivation only hashes the bytes, so these do not need to be real
    curve points — which is the whole reason `ain.py` needs no
    `cryptography` import.
    """
    raw = hashlib.sha256(f"aida-test-key-{seed}".encode()).digest()
    return "ed25519:" + base64.b64encode(raw).decode()


KEY_A = fake_key(0)
KEY_B = fake_key(7)


class TestDerive(unittest.TestCase):
    def test_deterministic(self):
        """Same key, same number — on this run and on any other machine."""
        self.assertEqual(ain.derive(KEY_A), ain.derive(KEY_A))

    def test_output_is_a_valid_ain(self):
        """Derivation keeps the format, so every existing bot still works."""
        derived = ain.derive(KEY_A)
        self.assertTrue(ain.validate(derived))
        self.assertEqual(ain.normalize(derived), derived)
        self.assertTrue(derived.startswith("AIDA-"))
        self.assertEqual(len(derived.split("-")), 5)

    def test_distinct_keys_give_distinct_numbers(self):
        self.assertNotEqual(ain.derive(KEY_A), ain.derive(KEY_B))

    def test_prefix_is_optional(self):
        """"ed25519:<b64>" and a bare "<b64>" name the same key."""
        bare = KEY_A.split(":", 1)[1]
        self.assertEqual(ain.derive(KEY_A), ain.derive(bare))

    def test_spread_over_many_keys(self):
        """A thousand keys produce a thousand numbers — no clustering."""
        derived = {ain.derive(fake_key(i)) for i in range(1000)}
        self.assertEqual(len(derived), 1000)

    def test_rejects_malformed_keys(self):
        for bad in ("", "ed25519:", "not-base64!!", "ed25519:c2hvcnQ=",
                    "rsa:" + base64.b64encode(bytes(32)).decode()):
            with self.subTest(key=bad):
                with self.assertRaises(ValueError):
                    ain.derive(bad)

    def test_rejects_wrong_length_key(self):
        short = "ed25519:" + base64.b64encode(bytes(31)).decode()
        with self.assertRaises(ValueError):
            ain.derive(short)


class TestBinding(unittest.TestCase):
    def test_is_derived_from_own_key(self):
        self.assertTrue(ain.is_derived_from(ain.derive(KEY_A), KEY_A))

    def test_is_not_derived_from_another_key(self):
        """The check a verifier runs: does this number belong to this key?"""
        self.assertFalse(ain.is_derived_from(ain.derive(KEY_A), KEY_B))

    def test_random_ain_is_not_bound(self):
        self.assertFalse(ain.is_derived_from(ain.generate(), KEY_A))

    def test_sloppy_typing_still_binds(self):
        derived = ain.derive(KEY_A)
        self.assertTrue(ain.is_derived_from(derived.lower().replace("-", " "), KEY_A))

    def test_malformed_input_is_false_not_an_exception(self):
        """A verifier feeding in junk gets 'no', never a traceback."""
        self.assertFalse(ain.is_derived_from("nonsense", KEY_A))
        self.assertFalse(ain.is_derived_from(ain.derive(KEY_A), "nonsense"))

    def test_derivation_of_labels_both_cases(self):
        self.assertEqual(ain.derivation_of(ain.derive(KEY_A), KEY_A), ain.DERIVATION_V1)
        self.assertEqual(ain.derivation_of(ain.generate(), KEY_A), ain.LEGACY)


class TestGenerateStillWorks(unittest.TestCase):
    def test_random_ains_remain_valid(self):
        """Guest passes and pre-derivation identities keep working."""
        for _ in range(50):
            self.assertTrue(ain.validate(ain.generate()))


if __name__ == "__main__":
    unittest.main()
