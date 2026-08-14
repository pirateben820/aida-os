"""
Tests for attestations — the only way rank ever travels.

Two rules are load-bearing and both are pinned here:

  * an attestation from a non-allowlisted issuer has weight EXACTLY
    zero, so running your own instance and declaring yourself Admiral
    produces a valid document that is inert everywhere but your box;

  * art is cosmetic and needs only a valid signature, because letting
    an unknown server grant a background costs nothing while letting it
    grant rank would cost everything.
"""
import os
import sys
import unittest
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _support import requires_full, HAVE_FULL  # noqa: E402

if HAVE_FULL:
    from identity import attest, canonical, card as card_mod, keys


@requires_full
class AttestationCase(unittest.TestCase):
    def setUp(self):
        self.member_key = keys.generate()
        self.member_pub = keys.public_of(self.member_key)
        self.card = card_mod.issue_card(self.member_key, display_name="Ben")

        self.server_key = keys.generate()
        self.server_pub = keys.public_of(self.server_key)

        self.art = attest.AttestationArt(
            background_id="pantheon-deepwater",
            background_sha256="a" * 64,
            accent="#1B4B5A",
            badge_label="Pantheon",
        )
        self.att = attest.issue_attestation(
            self.server_key,
            subject_public_key=self.member_pub,
            subject_ain=self.card.payload.ain,
            membership="pantheon",
            issuer_label="Pantheon",
            home_rank="captain",
            home_trust=7,
            art=self.art,
        )


class TestWeight(AttestationCase):
    def test_unknown_issuer_has_weight_exactly_zero(self):
        verdict = attest.verify_attestation(self.att, allowlist=[])
        self.assertTrue(verdict.signature_valid)
        self.assertTrue(verdict.usable)
        self.assertEqual(verdict.weight, 0.0)
        self.assertFalse(bool(verdict))

    def test_allowlisted_issuer_has_full_weight(self):
        verdict = attest.verify_attestation(self.att, allowlist=[self.server_pub])
        self.assertEqual(verdict.weight, attest.WEIGHT_ALLOWLISTED)
        self.assertTrue(bool(verdict))

    def test_there_is_no_middle_weight(self):
        """"Low" would make spinning up instances a strategy. Zero does not."""
        for allowlist in ([], [self.server_pub], ["ed25519:" + "A" * 43 + "="]):
            with self.subTest(allowlist=allowlist):
                weight = attest.verify_attestation(self.att, allowlist=allowlist).weight
                self.assertIn(weight, (attest.WEIGHT_NONE, attest.WEIGHT_ALLOWLISTED))

    def test_self_promotion_is_valid_and_worthless(self):
        """
        The attack the design has to survive: run your own instance,
        sign yourself Admiral. The document is genuinely valid — and
        buys nothing anywhere except the box that made it.
        """
        vanity = attest.issue_attestation(
            self.member_key,                       # signing about themself
            subject_public_key=self.member_pub,
            membership="my-own-server",
            home_rank="admiral",
            home_trust=10,
        )
        verdict = attest.verify_attestation(
            vanity, subject_public_key=self.member_pub, allowlist=[self.server_pub]
        )
        self.assertTrue(verdict.signature_valid)
        self.assertEqual(verdict.weight, 0.0)
        self.assertEqual(attest.suggest_local_rank([(vanity, verdict)]), [])

    def test_expired_attestation_is_worthless_even_when_allowlisted(self):
        later = canonical.utcnow() + timedelta(days=31)
        verdict = attest.verify_attestation(
            self.att, allowlist=[self.server_pub], now=later
        )
        self.assertTrue(verdict.expired)
        self.assertEqual(verdict.weight, 0.0)

    def test_attestation_about_someone_else_is_worthless(self):
        """Bound to the KEY, so a stolen document cannot be re-pointed."""
        stranger_pub = keys.public_of(keys.generate())
        verdict = attest.verify_attestation(
            self.att, subject_public_key=stranger_pub, allowlist=[self.server_pub]
        )
        self.assertFalse(verdict.subject_matches)
        self.assertEqual(verdict.weight, 0.0)

    def test_tampering_with_the_rank_breaks_the_signature(self):
        self.att.payload.home_rank = "admiral"
        verdict = attest.verify_attestation(self.att, allowlist=[self.server_pub])
        self.assertFalse(verdict.signature_valid)
        self.assertEqual(verdict.weight, 0.0)

    def test_default_ttl_is_thirty_days(self):
        issued = canonical.parse_iso(self.att.payload.issued_at)
        expires = canonical.parse_iso(self.att.payload.expires_at)
        self.assertEqual((expires - issued).days, attest.DEFAULT_TTL_DAYS)


class TestArt(AttestationCase):
    def test_joining_earns_the_background(self):
        """Ben's framing: if you joined, you can have it."""
        verdict = attest.verify_attestation(self.att, allowlist=[self.server_pub])
        art = attest.wearable_art(self.att, verdict)
        self.assertIsNotNone(art)
        self.assertEqual(art.background_id, "pantheon-deepwater")

    def test_art_does_not_need_the_allowlist(self):
        """
        An unrecognised server may hand out backgrounds. It buys the
        member a picture, not a permission — and the picture is
        attributed to a key nobody recognises, so a fake "Pantheon"
        background renders as somebody else's server.
        """
        verdict = attest.verify_attestation(self.att, allowlist=[])
        self.assertEqual(verdict.weight, 0.0)
        self.assertTrue(verdict.art_ok)
        self.assertIsNotNone(attest.wearable_art(self.att, verdict))

    def test_expired_membership_takes_the_background_back(self):
        later = canonical.utcnow() + timedelta(days=31)
        verdict = attest.verify_attestation(self.att, allowlist=[self.server_pub],
                                            now=later)
        self.assertFalse(verdict.art_ok)
        self.assertIsNone(attest.wearable_art(self.att, verdict))

    def test_forged_art_fails_with_the_signature(self):
        """You cannot wear a background you were not given."""
        self.att.payload.art.background_id = "someone-elses-fancy-art"
        verdict = attest.verify_attestation(self.att, allowlist=[self.server_pub])
        self.assertFalse(verdict.signature_valid)
        self.assertFalse(verdict.art_ok)

    def test_an_attestation_without_art_grants_none(self):
        plain = attest.issue_attestation(
            self.server_key, subject_public_key=self.member_pub, membership="quiet"
        )
        verdict = attest.verify_attestation(plain, allowlist=[self.server_pub])
        self.assertTrue(verdict.usable)
        self.assertFalse(verdict.art_ok)
        self.assertIsNone(attest.wearable_art(plain, verdict))

    def test_image_bytes_are_pinned_by_hash(self):
        """
        The hash is inside the signed payload, so swapping the file for
        a fancier one breaks the signature. `asset_url` is only a hint
        about where to fetch bytes; the hash decides if they are right.
        """
        self.att.payload.art.background_sha256 = "b" * 64
        self.assertFalse(
            attest.verify_attestation(self.att, allowlist=[self.server_pub])
            .signature_valid
        )


class TestNamespacing(AttestationCase):
    def test_no_un_namespaced_authority_fields(self):
        for name in attest.NAMESPACED_ONLY:
            with self.subTest(field=name):
                self.assertNotIn(name, attest.AttestationPayload.model_fields)

    def test_serialised_attestation_uses_home_prefixes(self):
        body = self.att.to_json()
        self.assertIn('"home_rank"', body)
        self.assertIn('"home_trust"', body)
        self.assertNotIn('"rank"', body)
        self.assertNotIn('"trust_score"', body)

    def test_suggestions_cannot_be_splatted_into_a_grant(self):
        """
        `suggest_local_rank` returns admin candidates, and deliberately
        returns no key named `rank` or `trust_score` — there is no shape
        here that a careless update() could turn into authority.
        """
        verdict = attest.verify_attestation(self.att, allowlist=[self.server_pub])
        suggestions = attest.suggest_local_rank([(self.att, verdict)])
        self.assertEqual(len(suggestions), 1)
        entry = suggestions[0]
        self.assertNotIn("rank", entry)
        self.assertNotIn("trust_score", entry)
        self.assertEqual(entry["suggested_home_rank"], "captain")
        self.assertTrue(entry["requires_admin_approval"])

    def test_weightless_attestations_never_reach_the_admin_screen(self):
        verdict = attest.verify_attestation(self.att, allowlist=[])
        self.assertEqual(attest.suggest_local_rank([(self.att, verdict)]), [])


@requires_full
class TestRoundTrip(unittest.TestCase):
    def test_json_round_trip_preserves_the_signature(self):
        server = keys.generate()
        member_pub = keys.public_of(keys.generate())
        att = attest.issue_attestation(
            server, subject_public_key=member_pub, membership="pantheon",
            art=attest.AttestationArt(background_id="x", background_sha256="c" * 64),
        )
        clone = attest.Attestation.from_json(att.to_json())
        self.assertEqual(clone.sha256(), att.sha256())
        self.assertTrue(
            attest.verify_attestation(clone, allowlist=[keys.public_of(server)]).weight
        )

    def test_malformed_subject_key_is_rejected_before_signing(self):
        with self.assertRaises(keys.KeyFormatError):
            attest.issue_attestation(keys.generate(), subject_public_key="nope")


if __name__ == "__main__":
    unittest.main()
