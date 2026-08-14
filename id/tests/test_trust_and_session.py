"""
Tests for the session token: member countersignature, and the rank
change that used to be lost.

`.id` files are LOCAL — an instance-signed session, not an identity.
What is tested here is that the local file stays internally consistent,
and that `payload.public_key` finally means something.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _support import requires_full, HAVE_FULL  # noqa: E402

if HAVE_FULL:
    from identity import (
        ain as ain_mod, card as card_mod, issuer, keys, ledger, trust, verify,
    )
    from identity.model import IdentityFile


@requires_full
class SessionCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.key = keys.generate()
        self.pub = keys.public_of(self.key)

    def tearDown(self):
        self._tmp.cleanup()

    def a_session(self, **kwargs):
        params = dict(
            username="ben", display_name="Ben",
            session_dir=self.dir, member_private_key=self.key,
            ain_registry=self.dir / "ain_registry.json",
        )
        params.update(kwargs)
        return issuer.issue(**params)


class TestMemberCountersignature(SessionCase):
    def test_the_member_key_is_no_longer_decoration(self):
        """Bug #1's smaller half: something finally checks public_key."""
        session = self.a_session()
        self.assertEqual(session.payload.public_key, self.pub)
        self.assertTrue(verify.verify_member_signature(session))

    def test_an_uncountersigned_session_is_not_accepted_as_one(self):
        # Without a member key the AIN comes from the registry, which
        # also writes an `enrolled` observation — stubbed so the test
        # stays inside its temp directory.
        with mock.patch.object(ledger, "append_local"):
            session = self.a_session(member_private_key=None)
        self.assertFalse(verify.verify_member_signature(session))
        self.assertEqual(session.payload.public_key, "ed25519:")

    def test_a_countersignature_from_the_wrong_key_fails(self):
        session = self.a_session()
        session.member_signature = keys.sign(
            keys.generate(), session.canonical_bytes()
        )
        self.assertFalse(verify.verify_member_signature(session))

    def test_editing_the_payload_breaks_the_countersignature(self):
        session = self.a_session()
        session.payload.display_name = "Mallory"
        self.assertFalse(verify.verify_member_signature(session))

    def test_countersigning_someone_elses_session_is_refused(self):
        session = self.a_session()
        with self.assertRaises(ValueError):
            session.sign_as_member(keys.generate())

    def test_a_bound_session_derives_its_ain_from_the_member_key(self):
        session = self.a_session()
        self.assertEqual(session.payload.ain, ain_mod.derive(self.pub))


class TestSessionToCard(SessionCase):
    def test_a_card_cut_from_a_session_drops_the_authority_fields(self):
        session = self.a_session(roles=["user", "admin"])
        session.payload.rank = "admiral"
        session.payload.trust_score = 10

        card = session.to_card(self.key)

        self.assertTrue(card_mod.verify_card(card).ok)
        self.assertEqual(card.payload.ain, session.payload.ain)
        self.assertEqual(card.payload.display_name, "Ben")
        body = card.to_json()
        for leaked in ("admiral", '"rank"', '"trust_score"', '"roles"',
                       session.payload.session_id):
            with self.subTest(leaked=leaked):
                self.assertNotIn(leaked, body)


class TestTrustEvents(SessionCase):
    def apply(self, session, event):
        """
        Run a trust event with the ledger stubbed out.

        `apply_event` writes to the real /var/lib/aida ledger, which a
        test has no business creating. The stub doubles as the assertion
        that these events go to the observation log and not the member's
        signed chain.
        """
        with mock.patch.object(ledger, "append_local") as append_local, \
                mock.patch.object(ledger, "append_member") as append_member:
            trust.apply_event(session, event, session_dir=self.dir,
                              private_key_path=self.dir / "missing.key")
        self.assertFalse(append_member.called,
                         "an instance must not write the member's chain")
        return [call.args[1] for call in append_local.call_args_list]

    def test_a_tier_crossing_reaches_the_file(self):
        """
        The rank used to be assigned after the file had been signed and
        written, so it never landed on disk.
        """
        session = self.a_session()
        session.payload.trust_score = 2
        self.assertEqual(session.payload.rank, "user")

        events = self.apply(session, "first_login")

        self.assertEqual(session.payload.trust_score, 4)
        self.assertEqual(session.payload.rank, "pathfinder")
        self.assertEqual(events, ["trust_event", "rank_changed"])

        on_disk = IdentityFile.from_file(
            self.dir / f"{session.payload.session_id}.id"
        )
        self.assertEqual(on_disk.payload.rank, "pathfinder")
        self.assertEqual(on_disk.payload.trust_score, 4)

    def test_the_signature_matches_the_payload_afterwards(self):
        session = self.a_session()
        self.apply(session, "first_login")
        on_disk = IdentityFile.from_file(
            self.dir / f"{session.payload.session_id}.id"
        )
        self.assertEqual(on_disk.canonical_bytes(), session.canonical_bytes())
        self.assertEqual(on_disk.signature, session.signature)

    def test_an_instance_edit_drops_the_member_countersignature(self):
        """
        The member did not agree to a trust change and must not appear
        to have signed one.
        """
        session = self.a_session()
        self.assertTrue(verify.verify_member_signature(session))
        self.apply(session, "first_login")
        self.assertEqual(session.member_signature, "")

    def test_a_no_op_event_changes_nothing(self):
        session = self.a_session()
        session.payload.trust_score = 10
        before = session.signature
        events = self.apply(session, "first_login")
        self.assertEqual(session.payload.trust_score, 10)
        self.assertEqual(session.signature, before)
        self.assertEqual(events, [])


@requires_full
class TestStrictSigning(unittest.TestCase):
    def test_the_hmac_stub_is_refused_when_a_real_signature_is_required(self):
        """
        A document that looks signed and is not is worse than one that
        failed to sign, so anything portable asks for strict.
        """
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(issuer.InsecureSigningRefused):
                issuer._sign(Path(tmp) / "absent.key", b"payload", strict=True)

    def test_the_stub_still_serves_local_sessions(self):
        with tempfile.TemporaryDirectory() as tmp:
            sig = issuer._sign(Path(tmp) / "absent.key", b"payload")
            self.assertEqual(len(sig), 64)   # hex sha256

    def test_the_portable_path_has_no_stub_at_all(self):
        card = card_mod.issue_card(keys.generate())
        self.assertEqual(len(card.signature), 128)   # hex Ed25519


if __name__ == "__main__":
    unittest.main()
