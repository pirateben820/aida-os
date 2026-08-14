"""
Tests for the wall between evidence and authority.

The design rule is that rank is ALWAYS computed locally: importing a
stranger's card must not be able to grant them anything. The point of
these tests is that the rule is enforced by the database rather than by
everyone remembering it — a permission query that reaches into
`known_identities` raises instead of returning a wrong answer.
"""
import os
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _support import requires_full, HAVE_FULL  # noqa: E402

if HAVE_FULL:
    from identity import attest, card as card_mod, keys, store


@requires_full
class StoreCase(unittest.TestCase):
    def setUp(self):
        self.conn = store.open_db(":memory:")
        self.member_key = keys.generate()
        self.member_pub = keys.public_of(self.member_key)
        self.card = card_mod.issue_card(self.member_key, display_name="Ben")
        self.ain = self.card.payload.ain

        self.server_key = keys.generate()
        self.server_pub = keys.public_of(self.server_key)

    def tearDown(self):
        self.conn.close()

    def an_attestation(self, **kwargs):
        params = dict(
            subject_public_key=self.member_pub,
            subject_ain=self.ain,
            membership="pantheon",
            home_rank="admiral",
            home_trust=10,
        )
        params.update(kwargs)
        return attest.issue_attestation(self.server_key, **params)


class TestAuthorizer(StoreCase):
    def test_permission_scope_denies_evidence_tables(self):
        """The wall, as the database sees it."""
        with store.permission_scope(self.conn):
            for table in store.EVIDENCE_TABLES:
                with self.subTest(table=table):
                    with self.assertRaises(sqlite3.DatabaseError):
                        self.conn.execute(f"SELECT * FROM {table}").fetchall()

    def test_permission_scope_still_allows_local_members(self):
        store.admit_local_member(self.conn, ain=self.ain,
                                 public_key=self.member_pub, rank="captain")
        with store.permission_scope(self.conn):
            row = self.conn.execute("SELECT rank FROM local_members").fetchone()
        self.assertEqual(row["rank"], "captain")

    def test_a_join_across_the_wall_fails(self):
        """
        The mistake this is here to catch: someone helpfully joining
        foreign claims into the permission query. It does not produce a
        subtle privilege bug — it raises, in the test suite.
        """
        with store.permission_scope(self.conn):
            with self.assertRaises(sqlite3.DatabaseError):
                self.conn.execute(
                    "SELECT m.rank FROM local_members m "
                    "JOIN known_identities k ON k.ain = m.ain"
                ).fetchall()

    def test_the_authorizer_is_cleared_afterwards(self):
        with store.permission_scope(self.conn):
            pass
        self.conn.execute("SELECT * FROM known_identities").fetchall()

    def test_the_authorizer_is_cleared_after_an_error(self):
        with self.assertRaises(sqlite3.DatabaseError):
            with store.permission_scope(self.conn):
                self.conn.execute("SELECT * FROM revoked_keys").fetchall()
        self.conn.execute("SELECT * FROM revoked_keys").fetchall()

    def test_permission_and_evidence_tables_do_not_overlap(self):
        self.assertEqual(store.PERMISSION_TABLES & store.EVIDENCE_TABLES, frozenset())


class TestImportGrantsNothing(StoreCase):
    def test_importing_a_card_creates_no_local_member(self):
        result = store.import_card(self.conn, self.card)
        self.assertEqual(result["state"], "new")
        self.assertFalse(result["rank_transferred"])
        self.assertFalse(result["local_member"])
        self.assertIsNone(store.permission_view(self.conn, self.ain))

    def test_an_admiral_attestation_grants_nothing(self):
        """
        The full self-promotion path, end to end: stranger runs an
        instance, signs themself Admiral, hands over card plus
        attestation. Everything verifies. Nothing is granted.
        """
        att = self.an_attestation()
        result = store.import_card(self.conn, self.card, attestations=[att])

        self.assertEqual(result["attestations_stored"], 1)
        self.assertEqual(result["recognised_issuers"], 0)
        self.assertIsNone(store.permission_view(self.conn, self.ain))

        stored = store.attestations_for(self.conn, self.member_pub)
        self.assertEqual(stored[0].payload.home_rank, "admiral")
        verdict = attest.verify_attestation(stored[0],
                                            allowlist=store.allowlist(self.conn))
        self.assertEqual(verdict.weight, 0.0)

    def test_allowlisting_the_issuer_still_grants_nothing_automatically(self):
        """Weight 1 makes it a suggestion. A human still has to act."""
        store.allowlist_add(self.conn, self.server_pub, label="Pantheon", added_by="ben")
        att = self.an_attestation()
        store.import_card(self.conn, self.card, attestations=[att])

        self.assertIsNone(store.permission_view(self.conn, self.ain))
        verdict = attest.verify_attestation(att, allowlist=store.allowlist(self.conn))
        self.assertEqual(verdict.weight, attest.WEIGHT_ALLOWLISTED)

    def test_a_suggestion_cannot_be_splatted_into_a_grant(self):
        store.allowlist_add(self.conn, self.server_pub, added_by="ben")
        att = self.an_attestation()
        verdict = attest.verify_attestation(att, allowlist=store.allowlist(self.conn))
        suggestion = attest.suggest_local_rank([(att, verdict)])[0]

        with self.assertRaises(TypeError):
            store.admit_local_member(self.conn, **suggestion)

    def test_foreign_field_names_are_refused_outright(self):
        with self.assertRaises(store.BoundaryViolation):
            store._reject_foreign_keys({"home_rank": "admiral"})

    def test_pasting_an_attestation_into_the_admin_path_is_refused(self):
        """
        The realistic mistake: an admin (or an admin UI) forwards the
        attestation payload it was shown straight into the grant.
        """
        payload = self.an_attestation().payload.model_dump()
        payload["ain"] = self.ain
        payload["public_key"] = self.member_pub
        with self.assertRaises(store.BoundaryViolation):
            store.admit_from_review(self.conn, payload, approved_by="ben")
        self.assertIsNone(store.permission_view(self.conn, self.ain))

    def test_a_clean_review_admits_at_the_stated_rank(self):
        store.admit_from_review(
            self.conn,
            {"ain": self.ain, "public_key": self.member_pub,
             "display_name": "Ben", "rank": "pathfinder", "trust_score": 3},
            approved_by="ben",
        )
        view = store.permission_view(self.conn, self.ain)
        self.assertEqual(view["rank"], "pathfinder")

    def test_a_review_without_a_rank_defaults_to_the_bottom(self):
        """Silence is not a promotion."""
        store.admit_from_review(
            self.conn,
            {"ain": self.ain, "public_key": self.member_pub},
            approved_by="ben",
        )
        self.assertEqual(store.permission_view(self.conn, self.ain)["rank"], "crew")

    def test_local_and_foreign_columns_share_no_names(self):
        """
        `INSERT INTO local_members SELECT ... FROM foreign_attestations`
        cannot line up, because the two tables spell authority
        differently on purpose.
        """
        def columns(table):
            return {r[1] for r in self.conn.execute(f"PRAGMA table_info({table})")}

        local = columns("local_members")
        foreign = columns("foreign_attestations")
        self.assertIn("rank", local)
        self.assertIn("trust_score", local)
        self.assertIn("home_rank", foreign)
        self.assertIn("home_trust", foreign)
        self.assertEqual(local & {"home_rank", "home_trust"}, set())
        self.assertEqual(foreign & {"rank", "trust_score"}, set())


class TestLocalAuthority(StoreCase):
    def test_admitted_member_is_visible_to_the_permission_check(self):
        store.admit_local_member(self.conn, ain=self.ain,
                                 public_key=self.member_pub,
                                 rank="pathfinder", trust_score=4,
                                 approved_by="ben")
        view = store.permission_view(self.conn, self.ain)
        self.assertEqual(view["rank"], "pathfinder")
        self.assertEqual(view["trust_score"], 4)
        self.assertFalse(view["suspended"])

    def test_rank_changes_must_name_a_human(self):
        store.admit_local_member(self.conn, ain=self.ain, public_key=self.member_pub)
        with self.assertRaises(store.BoundaryViolation):
            store.set_local_rank(self.conn, self.ain, "admiral", approved_by="")
        self.assertTrue(
            store.set_local_rank(self.conn, self.ain, "captain", approved_by="ben")
        )
        self.assertEqual(store.permission_view(self.conn, self.ain)["rank"], "captain")

    def test_allowlist_entries_must_name_a_human(self):
        with self.assertRaises(store.BoundaryViolation):
            store.allowlist_add(self.conn, self.server_pub, added_by="")

    def test_allowlist_can_be_withdrawn(self):
        store.allowlist_add(self.conn, self.server_pub, added_by="ben")
        self.assertIn(self.server_pub, store.allowlist(self.conn))
        self.assertTrue(store.allowlist_remove(self.conn, self.server_pub))
        self.assertNotIn(self.server_pub, store.allowlist(self.conn))


class TestRevocation(StoreCase):
    def test_revocation_is_sticky_against_newer_cards(self):
        store.remember_identity(self.conn, self.card)
        store.record_revocation(self.conn, self.member_pub, source="self-signed")

        newer = card_mod.reissue(self.member_key, self.card)
        with self.assertRaises(store.RevokedIdentity):
            store.remember_identity(self.conn, newer)

    def test_revocation_suspends_a_local_member(self):
        """Evidence may subtract authority. It may never add it."""
        store.admit_local_member(self.conn, ain=self.ain,
                                 public_key=self.member_pub,
                                 rank="admiral", trust_score=10)
        store.record_revocation(self.conn, self.member_pub, source="admin",
                                evidence="key found on a lost laptop")
        view = store.permission_view(self.conn, self.ain)
        self.assertTrue(view["suspended"])
        self.assertEqual(view["rank"], "crew")
        self.assertEqual(view["trust_score"], 0)

    def test_unsourced_revocations_are_refused(self):
        """Otherwise 'please revoke X' from anywhere is a DoS primitive."""
        with self.assertRaises(store.BoundaryViolation):
            store.record_revocation(self.conn, self.member_pub, source="rumour")

    def test_revocation_is_idempotent(self):
        store.record_revocation(self.conn, self.member_pub, source="admin")
        store.record_revocation(self.conn, self.member_pub, source="admin")
        self.assertEqual(store.stats(self.conn)["revoked_keys"], 1)


class TestFreshnessAndEquivocation(StoreCase):
    def test_first_sight_is_new_and_a_repeat_is_stale(self):
        self.assertEqual(store.remember_identity(self.conn, self.card), "new")
        self.assertEqual(store.remember_identity(self.conn, self.card), "stale")

    def test_a_newer_card_updates(self):
        store.remember_identity(self.conn, self.card)
        newer = card_mod.reissue(self.member_key, self.card, display_name="Ben P")
        self.assertEqual(store.remember_identity(self.conn, newer), "updated")
        self.assertEqual(
            store.known_card(self.conn, self.ain).payload.display_name, "Ben P"
        )

    def test_an_older_card_cannot_roll_state_back(self):
        newer = card_mod.reissue(self.member_key, self.card, display_name="Ben P")
        store.remember_identity(self.conn, newer)
        self.assertEqual(store.remember_identity(self.conn, self.card), "stale")
        self.assertEqual(
            store.known_card(self.conn, self.ain).payload.display_name, "Ben P"
        )

    def test_two_cards_at_one_seq_are_caught(self):
        """
        Certificate Transparency's trick: remember the last tip per key
        and shout when a new document contradicts it. One extra column,
        and it covers the one thing single-writer genuinely cannot.
        """
        store.remember_identity(self.conn, self.card)
        forked = card_mod.issue_card(self.member_key, display_name="Different")
        with self.assertRaises(card_mod.EquivocationError):
            store.remember_identity(self.conn, forked)

    def test_unsigned_cards_are_not_stored(self):
        self.card.signature = ""
        with self.assertRaises(ValueError):
            store.remember_identity(self.conn, self.card)

    def test_attestations_with_bad_signatures_are_not_stored(self):
        att = self.an_attestation()
        att.payload.home_rank = "emperor"
        with self.assertRaises(ValueError):
            store.store_attestation(self.conn, att)

    def test_import_counts_rejected_attestations(self):
        good = self.an_attestation()
        bad = self.an_attestation(membership="other")
        bad.payload.home_rank = "emperor"
        result = store.import_card(self.conn, self.card, attestations=[good, bad])
        self.assertEqual(result["attestations_stored"], 1)
        self.assertEqual(result["attestations_rejected"], 1)


if __name__ == "__main__":
    unittest.main()
