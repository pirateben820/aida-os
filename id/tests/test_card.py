"""
Tests for the self-signed member card.

Bug #1: cards were signed by /etc/aida/identity/private.key and
verified against the system public key, so `payload.public_key` was
decoration — nothing checked it. That made a card a server-custodied
session cookie: worthless on another instance, gone if the machine
died. These tests pin the fix: a card is verified against the key
inside itself, by a verifier that shares no state with the issuer.
"""
import os
import sys
import unittest
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _support import requires_full, HAVE_FULL  # noqa: E402

if HAVE_FULL:
    from identity import ain as ain_mod, canonical, card as card_mod, keys


@requires_full
class TestIssueAndVerify(unittest.TestCase):
    def setUp(self):
        self.key = keys.generate()
        self.pub = keys.public_of(self.key)
        self.card = card_mod.issue_card(self.key, display_name="Ben")

    def test_verifies_against_its_own_key(self):
        """The whole point: no system key, no registry, no network."""
        verdict = card_mod.verify_card(self.card)
        self.assertTrue(verdict.ok, verdict.reasons)
        self.assertTrue(verdict.signature_valid)

    def test_ain_is_derived_from_the_signing_key(self):
        self.assertEqual(self.card.payload.ain, ain_mod.derive(self.pub))
        self.assertEqual(self.card.payload.ain_derivation, ain_mod.DERIVATION_V1)
        self.assertTrue(card_mod.verify_card(self.card).ain_bound)

    def test_survives_a_json_round_trip(self):
        """A card is a file people email each other. It must reload exactly."""
        clone = card_mod.MemberCard.from_json(self.card.to_json())
        self.assertEqual(clone.canonical_bytes(), self.card.canonical_bytes())
        self.assertTrue(card_mod.verify_card(clone).ok)

    def test_expiry_is_about_ninety_days_out(self):
        issued = canonical.parse_iso(self.card.payload.issued_at)
        expires = canonical.parse_iso(self.card.payload.expires_at)
        self.assertEqual((expires - issued).days, card_mod.DEFAULT_TTL_DAYS)


@requires_full
class TestTampering(unittest.TestCase):
    def setUp(self):
        self.key = keys.generate()
        self.card = card_mod.issue_card(self.key, display_name="Ben")

    def test_edited_name_breaks_the_signature(self):
        self.card.payload.display_name = "Mallory"
        verdict = card_mod.verify_card(self.card)
        self.assertFalse(verdict.ok)
        self.assertFalse(verdict.signature_valid)

    def test_edited_ain_breaks_the_signature(self):
        self.card.payload.ain = ain_mod.generate()
        self.assertFalse(card_mod.verify_card(self.card).signature_valid)

    def test_another_key_cannot_sign_your_card(self):
        """Screenshot-proof and copy-proof: the key has to match the payload."""
        attacker = keys.generate()
        self.card.signature = keys.sign(attacker, self.card.canonical_bytes())
        self.assertFalse(card_mod.verify_card(self.card).signature_valid)

    def test_swapping_in_the_attacker_key_changes_the_ain(self):
        """
        Re-pointing a card at your own key re-signs cleanly — and lands
        you on a different AIN, which is exactly the intended outcome.
        You can always make a valid card; you cannot make one for
        somebody else's number.
        """
        attacker = keys.generate()
        self.card.payload.public_key = keys.public_of(attacker)
        self.card.signature = keys.sign(attacker, self.card.canonical_bytes())
        verdict = card_mod.verify_card(self.card)
        self.assertTrue(verdict.signature_valid)
        self.assertFalse(verdict.ok)
        self.assertFalse(verdict.ain_bound)

    def test_empty_signature_fails(self):
        self.card.signature = ""
        self.assertFalse(card_mod.verify_card(self.card).signature_valid)

    def test_garbage_signature_fails_without_raising(self):
        self.card.signature = "not hex at all"
        self.assertFalse(card_mod.verify_card(self.card).signature_valid)


@requires_full
class TestFreshness(unittest.TestCase):
    def setUp(self):
        self.key = keys.generate()
        self.card = card_mod.issue_card(self.key)

    def test_expired_card_is_rejected(self):
        later = canonical.utcnow() + timedelta(days=91)
        verdict = card_mod.verify_card(self.card, now=later)
        self.assertTrue(verdict.expired)
        self.assertFalse(verdict.ok)
        # Still authentic — a verifier can tell "stale" from "forged".
        self.assertTrue(verdict.signature_valid)

    def test_card_issued_in_the_future_is_rejected(self):
        earlier = canonical.utcnow() - timedelta(days=1)
        verdict = card_mod.verify_card(self.card, now=earlier)
        self.assertFalse(verdict.ok)

    def test_reissue_bumps_the_sequence(self):
        newer = card_mod.reissue(self.key, self.card, display_name="Ben P")
        self.assertEqual(newer.payload.seq, self.card.payload.seq + 1)
        self.assertEqual(newer.payload.ain, self.card.payload.ain)
        self.assertTrue(card_mod.verify_card(newer).ok)

    def test_higher_seq_wins(self):
        """The entire conflict-resolution story. No consensus required."""
        newer = card_mod.reissue(self.key, self.card)
        self.assertIs(card_mod.choose_newer(self.card, newer), newer)
        self.assertIs(card_mod.choose_newer(newer, self.card), newer)

    def test_identical_cards_do_not_conflict(self):
        clone = card_mod.MemberCard.from_json(self.card.to_json())
        self.assertIsNotNone(card_mod.choose_newer(self.card, clone))

    def test_two_different_cards_at_one_seq_is_equivocation(self):
        """One key, one seq, two payloads — detected, not silently merged."""
        other = card_mod.issue_card(self.key, display_name="Someone Else")
        self.assertEqual(other.payload.seq, self.card.payload.seq)
        with self.assertRaises(card_mod.EquivocationError):
            card_mod.choose_newer(self.card, other)

    def test_cards_from_different_members_are_not_comparable(self):
        stranger = card_mod.issue_card(keys.generate())
        with self.assertRaises(ValueError):
            card_mod.choose_newer(self.card, stranger)


@requires_full
class TestRevocation(unittest.TestCase):
    def setUp(self):
        self.key = keys.generate()
        self.card = card_mod.issue_card(self.key)

    def test_revoked_key_is_rejected(self):
        verdict = card_mod.verify_card(
            self.card, revoked_keys={self.card.payload.public_key}
        )
        self.assertTrue(verdict.revoked)
        self.assertFalse(verdict.ok)

    def test_a_newer_card_cannot_undo_a_revocation(self):
        """
        Sticky revocation closes the revocation race. Whoever holds a
        stolen key can always sign something newer; they cannot unsay
        what this verifier already recorded.
        """
        deny = {self.card.payload.public_key}
        newer = card_mod.reissue(self.key, self.card)
        self.assertGreater(newer.payload.seq, self.card.payload.seq)
        self.assertFalse(card_mod.verify_card(newer, revoked_keys=deny).ok)


@requires_full
class TestLegacyNumbers(unittest.TestCase):
    def test_grandfathered_ain_verifies_but_is_not_bound(self):
        key = keys.generate()
        legacy = ain_mod.generate()
        card = card_mod.issue_card(key, ain=legacy)

        self.assertEqual(card.payload.ain, legacy)
        self.assertEqual(card.payload.ain_derivation, ain_mod.LEGACY)

        verdict = card_mod.verify_card(card)
        self.assertTrue(verdict.ok, verdict.reasons)
        self.assertFalse(verdict.ain_bound)

    def test_strict_verifiers_can_require_derivation(self):
        card = card_mod.issue_card(keys.generate(), ain=ain_mod.generate())
        self.assertFalse(card_mod.verify_card(card, require_derived_ain=True).ok)

    def test_claiming_derivation_you_do_not_have_is_caught(self):
        """Relabelling a random AIN as key-derived fails even when re-signed."""
        key = keys.generate()
        card = card_mod.issue_card(key, ain=ain_mod.generate())
        card.payload.ain_derivation = ain_mod.DERIVATION_V1
        card.signature = keys.sign(key, card.canonical_bytes())

        verdict = card_mod.verify_card(card)
        self.assertTrue(verdict.signature_valid)
        self.assertFalse(verdict.ok)
        self.assertTrue(
            any("does not produce" in r for r in verdict.reasons), verdict.reasons
        )


@requires_full
class TestNoSelfAssertedAuthority(unittest.TestCase):
    """
    The rule that makes self-signed documents safe: a card carries no
    claim it could benefit from lying about.
    """

    def test_forbidden_fields_are_absent(self):
        for name in card_mod.FORBIDDEN_FIELDS:
            with self.subTest(field=name):
                self.assertNotIn(name, card_mod.CardPayload.model_fields)

    def test_serialised_card_contains_no_authority_keys(self):
        card = card_mod.issue_card(keys.generate(), display_name="Ben")
        body = card.to_json()
        for name in ("rank", "trust_score", "capabilities", "roles"):
            with self.subTest(field=name):
                self.assertNotIn(f'"{name}"', body)

    def test_extra_fields_do_not_survive_parsing(self):
        """
        Someone hand-editing "rank": "admiral" into a card gets it
        dropped by the model, so it can never reach a reader.
        """
        card = card_mod.issue_card(keys.generate())
        raw = card.model_dump()
        raw["payload"]["rank"] = "admiral"
        reloaded = card_mod.MemberCard.model_validate(raw)
        self.assertFalse(hasattr(reloaded.payload, "rank"))


@requires_full
class TestDeviceKeys(unittest.TestCase):
    def test_devices_are_listed_and_signed_over(self):
        key = keys.generate()
        phone = card_mod.DeviceKey(
            label="phone",
            public_key=keys.public_of(keys.generate()),
            added_at=canonical.to_iso(canonical.utcnow()),
        )
        card = card_mod.issue_card(key, device_keys=[phone])
        self.assertTrue(card_mod.verify_card(card).ok)
        self.assertTrue(card.payload.device_keys[0].is_active())

        # Adding a device after the fact without re-signing is tampering.
        card.payload.device_keys.append(
            card_mod.DeviceKey(label="attacker", public_key=phone.public_key,
                               added_at=phone.added_at)
        )
        self.assertFalse(card_mod.verify_card(card).signature_valid)

    def test_revoking_a_device_keeps_the_record(self):
        key = keys.generate()
        laptop = card_mod.DeviceKey(
            label="laptop",
            public_key=keys.public_of(keys.generate()),
            added_at=canonical.to_iso(canonical.utcnow()),
            revoked_at=canonical.to_iso(canonical.utcnow()),
        )
        card = card_mod.issue_card(key, device_keys=[laptop])
        self.assertFalse(card.payload.device_keys[0].is_active())
        self.assertTrue(card_mod.verify_card(card).ok)


if __name__ == "__main__":
    unittest.main()
