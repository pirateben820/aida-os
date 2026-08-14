"""
Tests for the split, signed ledger.

Bug #2: blocks carried no signature, so `verify_chain()` only re-linked
SHA-256 hashes — anyone with write access could rebuild the file from
block 0 and it verified clean. And `trust`, `enroll` and the HTTP API
all appended into the *member's* chain, so single-writer was an
intention rather than a property.

Both are the same bug: two different kinds of fact sharing one file.
"""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _support import requires_full, HAVE_FULL  # noqa: E402

if HAVE_FULL:
    from identity import ain as ain_mod, canonical, keys, ledger


@requires_full
class TestRouting(unittest.TestCase):
    """Which chain a fact belongs in is decided by what kind of fact it is."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.key = keys.generate()
        self.ain = ain_mod.derive(keys.public_of(self.key))

    def tearDown(self):
        self._tmp.cleanup()

    def test_instance_cannot_author_a_member_event(self):
        with self.assertRaises(ledger.LedgerError):
            ledger.append_local(self.ain, "genesis", ledger_dir=self.dir)

    def test_member_chain_rejects_observations(self):
        with self.assertRaises(ledger.LedgerError):
            ledger.append_member(self.ain, "login", private_key=self.key,
                                 ledger_dir=self.dir)

    def test_legacy_append_routes_observations_to_the_instance_log(self):
        """Every existing caller writes observations, so nothing breaks."""
        for event in ("lookup", "trust_event", "rank_changed", "member_joined",
                      "enrolled", "login"):
            with self.subTest(event=event):
                ledger.append(self.ain, event, ledger_dir=self.dir)

        self.assertEqual(ledger.read(self.ain, self.dir), [])
        self.assertEqual(len(ledger.read_local(self.ain, self.dir)), 6)

    def test_legacy_append_refuses_to_forge_member_events(self):
        with self.assertRaises(ledger.LedgerError):
            ledger.append(self.ain, "agreement_signed", ledger_dir=self.dir)

    def test_lookups_never_reach_the_published_chain(self):
        """
        The privacy leak. Lookups used to land in the member's chain,
        and that chain is served at /identity/ledger/{ain} — so asking
        who somebody was published everyone who had ever asked.
        """
        ledger.open_chain(self.ain, private_key=self.key, ledger_dir=self.dir)
        for who in ("discord:guild/1", "discord:guild/2", "example.com"):
            ledger.append_local(self.ain, "lookup", actor=who, ledger_dir=self.dir)

        published = json.dumps(ledger.read(self.ain, self.dir))
        self.assertNotIn("lookup", published)
        self.assertNotIn("discord:guild/1", published)

        private = ledger.read_local(self.ain, self.dir)
        self.assertEqual(sum(1 for b in private if b["event"] == "lookup"), 3)

    def test_the_two_chains_are_different_files(self):
        self.assertNotEqual(
            ledger.member_path(self.ain, self.dir),
            ledger.local_path(self.ain, self.dir),
        )


@requires_full
class TestMemberChain(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.key = keys.generate()
        self.pub = keys.public_of(self.key)
        self.ain = ain_mod.derive(self.pub)
        ledger.open_chain(self.ain, private_key=self.key, ledger_dir=self.dir)

    def tearDown(self):
        self._tmp.cleanup()

    def _add_device(self, label="phone"):
        return ledger.append_member(
            self.ain, "device_added", private_key=self.key,
            detail={"label": label}, ledger_dir=self.dir,
        )

    def test_a_fresh_chain_verifies(self):
        self._add_device()
        ok, bad = ledger.verify_chain(self.ain, self.dir)
        self.assertTrue(ok)
        self.assertEqual(bad, -1)

    def test_every_block_is_signed(self):
        self._add_device()
        for block in ledger.read(self.ain, self.dir):
            with self.subTest(index=block["index"]):
                self.assertEqual(block["signer"], self.pub)
                self.assertTrue(keys.verify(
                    block["signer"],
                    canonical.canonical_bytes(block, exclude=("sig", "hash")),
                    block["sig"],
                ))

    def test_first_block_must_be_genesis(self):
        path = ledger.member_path(self.ain, self.dir)
        blocks = ledger.read(self.ain, self.dir)
        blocks[0]["event"] = "device_added"
        path.write_text(
            json.dumps(blocks[0], sort_keys=True, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
        ok, _ = ledger.verify_chain(self.ain, self.dir)
        self.assertFalse(ok)

    def test_editing_a_block_is_detected(self):
        self._add_device()
        path = ledger.member_path(self.ain, self.dir)
        blocks = ledger.read(self.ain, self.dir)
        blocks[1]["detail"] = {"label": "attacker-laptop"}
        path.write_text(
            "".join(json.dumps(b, sort_keys=True, separators=(",", ":")) + "\n"
                    for b in blocks),
            encoding="utf-8",
        )
        ok, bad = ledger.verify_chain(self.ain, self.dir)
        self.assertFalse(ok)
        self.assertEqual(bad, 1)

    def test_disk_access_alone_no_longer_lets_you_rewrite_history(self):
        """
        The bug, precisely. An attacker with write access rebuilds the
        chain so that every hash and every link is internally perfect —
        and it still fails, because they cannot produce the signatures.
        """
        self._add_device()
        blocks = ledger.read(self.ain, self.dir)

        forged = dict(blocks[1])
        forged["detail"] = {"label": "attacker-laptop"}
        forged["hash"] = canonical.digest(forged, exclude=("hash",))

        # The old verifier re-linked hashes and nothing else. Show that
        # it would have waved this through, so the test is measuring the
        # signature rather than a broken hash.
        def links_and_hashes_only(chain):
            prev = "0" * 64
            for block in chain:
                if block["prev_hash"] != prev:
                    return False
                if canonical.digest(block, exclude=("hash",)) != block["hash"]:
                    return False
                prev = block["hash"]
            return True

        self.assertTrue(links_and_hashes_only([blocks[0], forged]))

        ledger.member_path(self.ain, self.dir).write_text(
            "".join(json.dumps(b, sort_keys=True, separators=(",", ":")) + "\n"
                    for b in (blocks[0], forged)),
            encoding="utf-8",
        )
        ok, bad = ledger.verify_chain(self.ain, self.dir)
        self.assertFalse(ok)
        self.assertEqual(bad, 1)

    def test_truncation_is_detected_by_the_card_tip(self):
        """
        Dropping the last block leaves a chain that self-verifies — the
        card's `ledger_tip` is what makes the loss visible.
        """
        self._add_device()
        tip_before = ledger.anchor(self.ain, self.dir)

        blocks = ledger.read(self.ain, self.dir)
        ledger.member_path(self.ain, self.dir).write_text(
            json.dumps(blocks[0], sort_keys=True, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
        ok, _ = ledger.verify_chain(self.ain, self.dir)
        self.assertTrue(ok)
        self.assertNotEqual(ledger.anchor(self.ain, self.dir), tip_before)

    def test_a_second_writer_is_rejected(self):
        """Single-writer is now checked, not assumed."""
        stranger = keys.generate()
        ledger.append_member(self.ain, "device_added", private_key=stranger,
                             detail={"label": "not-yours"}, ledger_dir=self.dir)
        ok, bad = ledger.verify_chain(self.ain, self.dir)
        self.assertFalse(ok)
        self.assertEqual(bad, 1)

    def test_expected_signer_can_be_pinned(self):
        stranger_pub = keys.public_of(keys.generate())
        ok, bad = ledger.verify_chain(self.ain, self.dir, public_key=stranger_pub)
        self.assertFalse(ok)
        self.assertEqual(bad, 0)

    def test_key_rotation_moves_authority(self):
        new_key = keys.generate()
        new_pub = keys.public_of(new_key)
        # The rotation is signed by the OUTGOING key — no gap in authority.
        ledger.append_member(self.ain, "key_rotated", private_key=self.key,
                             detail={"new_public_key": new_pub},
                             ledger_dir=self.dir)
        ledger.append_member(self.ain, "device_added", private_key=new_key,
                             detail={"label": "phone"}, ledger_dir=self.dir)
        ok, bad = ledger.verify_chain(self.ain, self.dir)
        self.assertTrue(ok, f"failed at block {bad}")

    def test_rotation_without_a_successor_key_is_rejected(self):
        ledger.append_member(self.ain, "key_rotated", private_key=self.key,
                             detail={}, ledger_dir=self.dir)
        ok, bad = ledger.verify_chain(self.ain, self.dir)
        self.assertFalse(ok)
        self.assertEqual(bad, 1)

    def test_genesis_records_the_binding(self):
        genesis = ledger.read(self.ain, self.dir)[0]
        self.assertEqual(genesis["event"], "genesis")
        self.assertEqual(genesis["detail"]["public_key"], self.pub)

    def test_grandfathering_a_legacy_number_is_a_signed_claim(self):
        tmp = tempfile.TemporaryDirectory()
        try:
            legacy = ain_mod.generate()
            ledger.open_chain(legacy, private_key=self.key,
                              ledger_dir=Path(tmp.name), legacy_ain=legacy)
            ok, _ = ledger.verify_chain(legacy, Path(tmp.name))
            self.assertTrue(ok)
            genesis = ledger.read(legacy, Path(tmp.name))[0]
            self.assertEqual(genesis["detail"]["legacy_ain"], legacy)
        finally:
            tmp.cleanup()

    def test_anchor_is_the_tip(self):
        block = self._add_device()
        self.assertEqual(ledger.anchor(self.ain, self.dir), block["hash"])

    def test_empty_chain_verifies_trivially(self):
        tmp = tempfile.TemporaryDirectory()
        try:
            ok, bad = ledger.verify_chain("AIDA-0000-0000-0000-0", Path(tmp.name))
            self.assertTrue(ok)
            self.assertEqual(bad, -1)
        finally:
            tmp.cleanup()


@requires_full
class TestInstanceLog(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.ain = ain_mod.generate()

    def tearDown(self):
        self._tmp.cleanup()

    def test_local_log_links_and_verifies(self):
        ledger.append_local(self.ain, "login", ledger_dir=self.dir)
        ledger.append_local(self.ain, "logout", ledger_dir=self.dir)
        ok, bad = ledger.verify_local(self.ain, self.dir)
        self.assertTrue(ok)
        self.assertEqual(bad, -1)

    def test_local_edits_are_visible(self):
        ledger.append_local(self.ain, "login", ledger_dir=self.dir)
        ledger.append_local(self.ain, "logout", ledger_dir=self.dir)
        path = ledger.local_path(self.ain, self.dir)
        blocks = [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines()]
        blocks[1]["actor"] = "somebody-else"
        path.write_text(
            "".join(json.dumps(b, sort_keys=True, separators=(",", ":")) + "\n"
                    for b in blocks),
            encoding="utf-8",
        )
        ok, bad = ledger.verify_local(self.ain, self.dir)
        self.assertFalse(ok)
        self.assertEqual(bad, 1)

    def test_two_instances_keep_separate_logs(self):
        ledger.append_local(self.ain, "login", ledger_dir=self.dir, inst="node-a")
        ledger.append_local(self.ain, "login", ledger_dir=self.dir, inst="node-b")
        self.assertEqual(
            len(ledger.read_local(self.ain, self.dir, inst="node-a")), 1
        )
        self.assertEqual(
            len(ledger.read_local(self.ain, self.dir, inst="node-b")), 1
        )

    def test_pre_split_blocks_are_read_as_observations(self):
        """
        Old blocks were unsigned and multi-writer. Folding them into the
        observation log is the only honest place for them — promoting
        them would assert the member authored things they never signed.
        """
        legacy = ledger.legacy_path(self.ain, self.dir)
        legacy.parent.mkdir(parents=True, exist_ok=True)
        legacy.write_text(
            json.dumps({"index": 0, "prev_hash": "0" * 64, "ts": "2026-01-01T00:00:00Z",
                        "ain": self.ain, "event": "enrolled", "actor": "aidad",
                        "detail": {}, "hash": "deadbeef"}) + "\n",
            encoding="utf-8",
        )
        blocks = ledger.read_local(self.ain, self.dir)
        self.assertEqual(len(blocks), 1)
        self.assertEqual(blocks[0]["event"], "enrolled")
        # And they are NOT in the portable chain.
        self.assertEqual(ledger.read(self.ain, self.dir), [])


if __name__ == "__main__":
    unittest.main()
