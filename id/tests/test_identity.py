"""
Core identity system — AIN, signing, tamper detection, ledger, trust,
admission.

The two that matter most are the tamper tests. Everything else in the
system rests on the claim that an edited .id file or an edited ledger
block is detectable.
"""
from __future__ import annotations

import json

import pytest

from identity import ain, enroll, issuer, ledger, trust, verify
from identity.model import CapabilityGrant, IdentityFile


@pytest.fixture
def issued(paths):
    """A freshly issued .id, using the HMAC dev fallback (no system key)."""
    return issuer.issue(
        username="pirateben",
        display_name="Ben",
        roles=["user"],
        capabilities=CapabilityGrant(can=["pim_message"], cannot=["execute_shell"]),
        session_dir=paths["session_dir"],
        private_key_path=paths["private_key_path"],
        ain_registry_path=paths["ain_registry_path"],
        ledger_dir=paths["ledger_dir"],
    )


# ---------------------------------------------------------------------------
# AIN
# ---------------------------------------------------------------------------

def test_ain_round_trips_through_sloppy_input():
    """
    Regression: normalize() used to raise on every valid AIN, because it
    filtered against the Crockford alphabet without stripping the "AIDA"
    prefix — I is not in the alphabet but A and D are, so three phantom
    characters survived. It crashed the Discord /join path on every input.
    """
    for _ in range(500):
        a = ain.generate()
        assert ain.validate(a)
        for probe in (a, a.lower(), a.replace("-", ""), f"  {a.lower()}  ",
                      a.replace("-", " ")):
            assert ain.normalize(probe) == a


def test_ain_checksum_rejects_a_typo():
    a = ain.generate()
    wrong = a[:-1] + ("X" if a[-1] != "X" else "Y")
    assert not ain.validate(wrong)


def test_ain_rejects_junk():
    for junk in ("", "AIDA", "hello", "AIDA-XXXX", "AIDA-IIII-IIII-IIII-I"):
        assert not ain.validate(junk)
    with pytest.raises(ValueError):
        ain.normalize("AIDA-XXXX")


def test_ain_is_permanent_for_a_uid(paths):
    first = issuer._ain_for_uid("fixed-uid", paths["ain_registry_path"], paths["ledger_dir"])
    second = issuer._ain_for_uid("fixed-uid", paths["ain_registry_path"], paths["ledger_dir"])
    assert first == second, "an AIN must never be regenerated for an existing uid"


# ---------------------------------------------------------------------------
# Signing and tampering
# ---------------------------------------------------------------------------

def test_issued_id_verifies(issued, paths):
    loaded = verify.load(
        issued.payload.session_id,
        session_dir=paths["session_dir"],
        public_key_path=paths["public_key_path"],
    )
    assert loaded.payload.ain == issued.payload.ain


def test_tampering_with_trust_score_is_detected(issued, paths):
    path = paths["session_dir"] / f"{issued.payload.session_id}.id"
    raw = json.loads(path.read_text(encoding="utf-8"))
    raw["payload"]["trust_score"] = 10
    path.write_text(json.dumps(raw), encoding="utf-8")

    with pytest.raises(verify.IdentityError, match="signature"):
        verify.load(issued.payload.session_id, session_dir=paths["session_dir"],
                    public_key_path=paths["public_key_path"])


def test_tampering_with_capabilities_is_detected(issued, paths):
    path = paths["session_dir"] / f"{issued.payload.session_id}.id"
    raw = json.loads(path.read_text(encoding="utf-8"))
    raw["payload"]["capabilities"]["can"].append("execute_shell")
    path.write_text(json.dumps(raw), encoding="utf-8")

    with pytest.raises(verify.IdentityError, match="signature"):
        verify.load(issued.payload.session_id, session_dir=paths["session_dir"],
                    public_key_path=paths["public_key_path"])


def test_expired_id_is_rejected(paths):
    id_file = issuer.issue(
        username="ghost", display_name="Ghost", ttl_hours=-1,
        session_dir=paths["session_dir"],
        private_key_path=paths["private_key_path"],
        ain_registry_path=paths["ain_registry_path"],
        ledger_dir=paths["ledger_dir"],
    )
    with pytest.raises(verify.IdentityError, match="expired"):
        verify.load(id_file.payload.session_id, session_dir=paths["session_dir"],
                    public_key_path=paths["public_key_path"])


def test_real_ed25519_signing_round_trip(system_keys):
    """With a real system keypair on disk, not the HMAC fallback."""
    id_file = issuer.issue(
        username="pirateben", display_name="Ben",
        session_dir=system_keys["session_dir"],
        private_key_path=system_keys["private_key_path"],
        ain_registry_path=system_keys["ain_registry_path"],
        ledger_dir=system_keys["ledger_dir"],
    )
    assert len(bytes.fromhex(id_file.signature)) == 64, "Ed25519 sigs are 64 bytes"

    loaded = verify.load(id_file.payload.session_id,
                         session_dir=system_keys["session_dir"],
                         public_key_path=system_keys["public_key_path"])
    assert loaded.payload.username == "pirateben"


def test_resign_after_payload_edit(issued, paths):
    """Any payload edit invalidates the signature, so edits must end in resign()."""
    issued.payload.title = "System Architect"

    stale = IdentityFile(payload=issued.payload, signature=issued.signature)
    path = paths["session_dir"] / f"{issued.payload.session_id}.id"
    stale.to_file(path)
    with pytest.raises(verify.IdentityError, match="signature"):
        verify.load(issued.payload.session_id, session_dir=paths["session_dir"],
                    public_key_path=paths["public_key_path"])

    issuer.resign(issued, private_key_path=paths["private_key_path"],
                  session_dir=paths["session_dir"])
    loaded = verify.load(issued.payload.session_id, session_dir=paths["session_dir"],
                         public_key_path=paths["public_key_path"])
    assert loaded.payload.title == "System Architect"


# ---------------------------------------------------------------------------
# Capabilities
# ---------------------------------------------------------------------------

def test_capabilities_default_deny(issued):
    assert issued.can("pim_message")
    assert not issued.can("read_files"), "absent capability must be denied"


def test_cannot_beats_can():
    id_file = IdentityFile(
        payload=__import__("identity").IdPayload(
            uid="u", username="u", display_name="U", session_id="s",
            issued_at="2026-01-01T00:00:00+00:00",
            expires_at="2030-01-01T00:00:00+00:00",
            public_key="ed25519:",
            capabilities=CapabilityGrant(can=["x"], cannot=["x"]),
        ),
        signature="",
    )
    assert not id_file.can("x")


# ---------------------------------------------------------------------------
# Ledger
# ---------------------------------------------------------------------------

def test_ledger_chain_verifies(issued, paths):
    a = issued.payload.ain
    ledger.append(a, "login", ledger_dir=paths["ledger_dir"])
    ledger.append(a, "card_shared", ledger_dir=paths["ledger_dir"])
    ok, bad = ledger.verify_chain(a, ledger_dir=paths["ledger_dir"])
    assert ok, f"chain broken at {bad}"


def test_edited_ledger_block_is_detected(issued, paths):
    a = issued.payload.ain
    ledger.append(a, "login", ledger_dir=paths["ledger_dir"])
    ledger.append(a, "logout", ledger_dir=paths["ledger_dir"])

    path = ledger._chain_path(a, paths["ledger_dir"])
    lines = path.read_text(encoding="utf-8").splitlines()

    # Rewrite block 0's event through JSON rather than string replacement,
    # so the edit can't silently match nothing and pass by accident.
    block = json.loads(lines[0])
    assert block["event"] != "rank_changed"
    block["event"] = "rank_changed"
    lines[0] = json.dumps(block, sort_keys=True, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok, bad = ledger.verify_chain(a, ledger_dir=paths["ledger_dir"])
    assert not ok and bad == 0


def test_truncated_ledger_is_detected(issued, paths):
    """Deleting the tail must not silently pass — history is append-only."""
    a = issued.payload.ain
    for event in ("login", "stamp_earned", "logout"):
        ledger.append(a, event, ledger_dir=paths["ledger_dir"])

    path = ledger._chain_path(a, paths["ledger_dir"])
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join(lines[:-1] + [lines[-1]]) + "\n", encoding="utf-8")
    ok, _ = ledger.verify_chain(a, ledger_dir=paths["ledger_dir"])
    assert ok, "sanity: unmodified chain still verifies"

    # Now drop a block from the middle — the links must break.
    path.write_text("\n".join([lines[0]] + lines[2:]) + "\n", encoding="utf-8")
    ok, bad = ledger.verify_chain(a, ledger_dir=paths["ledger_dir"])
    assert not ok, f"removing a block went undetected (reported bad={bad})"


def test_anchor_commits_to_history(issued, paths):
    a = issued.payload.ain
    ledger.append(a, "login", ledger_dir=paths["ledger_dir"])
    before = ledger.anchor(a, ledger_dir=paths["ledger_dir"])
    ledger.append(a, "logout", ledger_dir=paths["ledger_dir"])
    after = ledger.anchor(a, ledger_dir=paths["ledger_dir"])
    assert before != after and len(after) == 64


# ---------------------------------------------------------------------------
# Trust and rank
# ---------------------------------------------------------------------------

def test_trust_event_moves_score_and_resigns(issued, paths):
    trust.apply_event(issued, "first_login", session_dir=paths["session_dir"],
                      private_key_path=paths["private_key_path"])
    assert issued.payload.trust_score == 2

    loaded = verify.load(issued.payload.session_id, session_dir=paths["session_dir"],
                         public_key_path=paths["public_key_path"])
    assert loaded.payload.trust_score == 2, "re-signed file must still verify"


def test_trust_is_clamped(issued, paths):
    for _ in range(10):
        trust.apply_event(issued, "uptime_7d", session_dir=paths["session_dir"],
                          private_key_path=paths["private_key_path"])
    assert issued.payload.trust_score == 10

    for _ in range(10):
        trust.apply_event(issued, "signature_tamper", session_dir=paths["session_dir"],
                          private_key_path=paths["private_key_path"])
    assert issued.payload.trust_score == 0


def test_rank_tiers():
    assert trust.rank_for_score(0) == "crew"
    assert trust.rank_for_score(2) == "crew"
    assert trust.rank_for_score(3) == "pathfinder"
    assert trust.rank_for_score(6) == "captain"
    assert trust.rank_for_score(10) == "admiral"


# ---------------------------------------------------------------------------
# The door
# ---------------------------------------------------------------------------

def test_fresh_card_is_one_step_short_of_the_pim_door(issued, paths):
    """
    Claiming leaves you at crew. PIM asks for pathfinder. That gap is the
    design: Discord gets you a card, not a room.
    """
    trust.apply_event(issued, "first_login", session_dir=paths["session_dir"],
                      private_key_path=paths["private_key_path"])

    pim = enroll.PlaceRequirement(place_id="pim", label="PIM", min_stage="verified",
                                  required_agreements=["pim-terms-v1"], min_trust=3)
    ok, missing = enroll.check_admission(issued, pim)
    assert not ok
    assert any("trust score to 3" in m for m in missing)


def test_missing_list_is_actionable(issued):
    pim = enroll.PlaceRequirement(place_id="pim", min_stage="real",
                                  required_agreements=["pim-terms-v1"], min_trust=3)
    ok, missing = enroll.check_admission(issued, pim)
    assert not ok
    assert any("external channel" in m for m in missing)
    assert any("onion" in m for m in missing)
    assert any("pim-terms-v1" in m for m in missing)


def test_guest_is_not_admitted():
    ok, missing = enroll.check_admission(None, enroll.PlaceRequirement(
        place_id="pim", min_stage="verified", min_trust=3))
    assert not ok and missing
