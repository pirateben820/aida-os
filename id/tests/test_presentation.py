"""
Tests for presentations — choosing which version of yourself to hand over.

    "you give someone a card with x background, you can kinda show what
     you want to show — maybe you're a billionaire but want to look
     normal, or you're in a pinch and want some help. you can pick the
     card art but still have control of what they can do."

Two halves, tested separately because they are separate systems:
selective disclosure lives here, and "what they can do" is untouched by
anything a member chooses — see test_store_boundary.
"""
import os
import sys
import unittest
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _support import requires_full, HAVE_FULL  # noqa: E402

if HAVE_FULL:
    from identity import attest, canonical, card as card_mod, keys
    from identity import presentation as pres_mod


@requires_full
class PresentationCase(unittest.TestCase):
    def setUp(self):
        self.key = keys.generate()
        self.pub = keys.public_of(self.key)
        self.card = card_mod.issue_card(self.key, display_name="Ben Palmer")

        self.server_key = keys.generate()
        self.server_pub = keys.public_of(self.server_key)
        self.att = attest.issue_attestation(
            self.server_key,
            subject_public_key=self.pub,
            subject_ain=self.card.payload.ain,
            membership="pantheon",
            issuer_label="Pantheon",
            home_rank="captain",
            home_trust=8,
            art=attest.AttestationArt(background_id="pantheon-deepwater",
                                      background_sha256="a" * 64,
                                      badge_label="Pantheon"),
        )


class TestBuildAndVerify(PresentationCase):
    def test_a_plain_presentation_verifies(self):
        pres = pres_mod.build_presentation(self.key, self.card)
        verdict = pres_mod.verify_presentation(pres)
        self.assertTrue(verdict.ok, verdict.reasons)

    def test_it_survives_a_json_round_trip(self):
        pres = pres_mod.build_presentation(
            self.key, self.card, disclose=["display_name"], attestations=[self.att],
            background=self.server_pub, audience="the door",
        )
        clone = pres_mod.Presentation.from_json(pres.to_json())
        self.assertTrue(pres_mod.verify_presentation(clone).ok)

    def test_only_the_card_holder_can_present_it(self):
        with self.assertRaises(ValueError):
            pres_mod.build_presentation(keys.generate(), self.card)

    def test_swapping_the_card_is_caught(self):
        pres = pres_mod.build_presentation(self.key, self.card)
        pres.card = card_mod.reissue(self.key, self.card, display_name="Someone")
        verdict = pres_mod.verify_presentation(pres)
        self.assertFalse(verdict.ok)
        self.assertTrue(any("pins" in r for r in verdict.reasons), verdict.reasons)

    def test_adding_an_attestation_after_signing_is_caught(self):
        pres = pres_mod.build_presentation(self.key, self.card)
        pres.attestations.append(self.att)
        verdict = pres_mod.verify_presentation(pres)
        self.assertFalse(verdict.ok)
        self.assertTrue(
            any("signed list" in r for r in verdict.reasons), verdict.reasons
        )

    def test_an_expired_presentation_is_rejected(self):
        pres = pres_mod.build_presentation(self.key, self.card)
        later = canonical.utcnow() + timedelta(days=8)
        verdict = pres_mod.verify_presentation(pres, now=later)
        self.assertTrue(verdict.expired)
        self.assertFalse(verdict.ok)

    def test_presentations_are_short_lived_by_default(self):
        pres = pres_mod.build_presentation(self.key, self.card)
        issued = canonical.parse_iso(pres.payload.issued_at)
        expires = canonical.parse_iso(pres.payload.expires_at)
        self.assertEqual((expires - issued).days, pres_mod.DEFAULT_TTL_DAYS)

    def test_a_forged_attestation_fails_the_bundle(self):
        self.att.payload.home_rank = "admiral"
        pres = pres_mod.build_presentation(
            self.key, self.card, attestations=[self.att]
        )
        verdict = pres_mod.verify_presentation(pres)
        self.assertFalse(verdict.ok)

    def test_a_lapsed_attestation_does_not_fake_the_identity(self):
        """An extra that expired makes the extra worthless, not the person."""
        pres = pres_mod.build_presentation(
            self.key, self.card, attestations=[self.att],
            background=self.server_pub, ttl_days=60,
        )
        # Past the attestation's 30 days, inside the presentation's 60.
        later = canonical.utcnow() + timedelta(days=31)
        verdict = pres_mod.verify_presentation(
            pres, allowlist=[self.server_pub], now=later
        )
        self.assertTrue(verdict.ok, verdict.reasons)
        self.assertTrue(verdict.art_unavailable)
        self.assertIsNone(pres_mod.render(pres, verdict)["art"])


class TestSelectiveDisclosure(PresentationCase):
    def test_the_identity_anchor_always_shows(self):
        """You may withhold your name. You may not withhold your key."""
        pres = pres_mod.build_presentation(self.key, self.card, disclose=[])
        shown = pres_mod.render(pres, pres_mod.verify_presentation(pres))
        self.assertEqual(shown["ain"], self.card.payload.ain)
        self.assertEqual(shown["public_key"], self.pub)
        self.assertIn("fingerprint", shown)

    def test_look_normal(self):
        """Ben's billionaire case: hand over the minimum and still verify."""
        pres = pres_mod.build_presentation(self.key, self.card)
        verdict = pres_mod.verify_presentation(pres)
        shown = pres_mod.render(pres, verdict)

        self.assertTrue(verdict.ok, verdict.reasons)
        self.assertNotIn("display_name", shown)
        self.assertEqual(shown["claims"], [])
        self.assertEqual(shown["badges"], [])
        self.assertIsNone(shown["art"])

    def test_show_everything(self):
        pres = pres_mod.build_presentation(
            self.key, self.card,
            disclose=["display_name", "ledger_tip"],
            attestations=[self.att], background=self.server_pub,
        )
        shown = pres_mod.render(
            pres, pres_mod.verify_presentation(pres, allowlist=[self.server_pub])
        )
        self.assertEqual(shown["display_name"], "Ben Palmer")
        self.assertIn("ledger_tip", shown)
        self.assertEqual(shown["art"]["background_id"], "pantheon-deepwater")
        self.assertEqual(shown["claims"][0]["home_rank"], "captain")

    def test_two_presentations_from_one_card(self):
        """
        The same identity, two faces, both authentic. Nothing was
        forked and no second key exists — this is one card, presented
        differently.
        """
        quiet = pres_mod.build_presentation(self.key, self.card, audience="a stranger")
        loud = pres_mod.build_presentation(
            self.key, self.card, disclose=["display_name"],
            attestations=[self.att], background=self.server_pub, audience="pantheon",
        )
        for pres in (quiet, loud):
            self.assertTrue(pres_mod.verify_presentation(pres).ok)

        quiet_shown = pres_mod.render(quiet, pres_mod.verify_presentation(quiet))
        loud_shown = pres_mod.render(loud, pres_mod.verify_presentation(loud))
        self.assertEqual(quiet_shown["ain"], loud_shown["ain"])
        self.assertNotIn("display_name", quiet_shown)
        self.assertIn("display_name", loud_shown)

    def test_undisclosable_fields_are_refused_at_build_time(self):
        for field in ("rank", "trust_score", "email", "capabilities"):
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    pres_mod.build_presentation(self.key, self.card, disclose=[field])

    def test_render_only_ever_selects_known_fields(self):
        pres = pres_mod.build_presentation(
            self.key, self.card, disclose=list(pres_mod.DISCLOSABLE)
        )
        shown = pres_mod.render(pres, pres_mod.verify_presentation(pres))
        allowed = set(pres_mod.ALWAYS_DISCLOSED) | set(pres_mod.DISCLOSABLE) | {
            "fingerprint", "verified", "audience", "art", "art_issuer",
            "art_issuer_label", "claims", "badges",
        }
        self.assertEqual(set(shown) - allowed, set())


class TestArtAndAuthority(PresentationCase):
    def test_you_may_only_wear_art_you_can_prove(self):
        with self.assertRaises(ValueError):
            pres_mod.build_presentation(
                self.key, self.card, background=self.server_pub
            )

    def test_art_shows_without_the_allowlist_but_rank_does_not(self):
        """
        The split that makes free card-picking safe: a background is
        decoration, a rank is authority.
        """
        pres = pres_mod.build_presentation(
            self.key, self.card, attestations=[self.att], background=self.server_pub
        )
        shown = pres_mod.render(pres, pres_mod.verify_presentation(pres, allowlist=[]))
        self.assertEqual(shown["art"]["background_id"], "pantheon-deepwater")
        self.assertEqual(shown["claims"], [])
        self.assertEqual(shown["badges"][0]["recognised"], False)

    def test_recognised_issuers_produce_claims(self):
        pres = pres_mod.build_presentation(
            self.key, self.card, attestations=[self.att]
        )
        shown = pres_mod.render(
            pres, pres_mod.verify_presentation(pres, allowlist=[self.server_pub])
        )
        self.assertEqual(len(shown["claims"]), 1)
        self.assertEqual(shown["claims"][0]["issuer"], self.server_pub)
        self.assertTrue(shown["badges"][0]["recognised"])

    def test_a_rendered_presentation_carries_no_local_authority_names(self):
        pres = pres_mod.build_presentation(
            self.key, self.card, disclose=["display_name"],
            attestations=[self.att], background=self.server_pub,
        )
        shown = pres_mod.render(
            pres, pres_mod.verify_presentation(pres, allowlist=[self.server_pub])
        )
        self.assertNotIn("rank", shown)
        self.assertNotIn("trust_score", shown)
        for claim in shown["claims"]:
            self.assertNotIn("rank", claim)
            self.assertNotIn("trust_score", claim)

    def test_a_revoked_card_fails_however_it_is_presented(self):
        pres = pres_mod.build_presentation(
            self.key, self.card, attestations=[self.att], background=self.server_pub
        )
        verdict = pres_mod.verify_presentation(pres, revoked_keys={self.pub})
        self.assertFalse(verdict.ok)
        self.assertTrue(verdict.card.revoked)


if __name__ == "__main__":
    unittest.main()
