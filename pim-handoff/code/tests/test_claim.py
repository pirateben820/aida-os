"""
The claim flow — how a wallet gets a card.

Most of these are attack tests. The happy path is one function; the rest
of the file is everything that must be refused, because `issuer.issue()`
will write any public key it is handed and `claim` is the only thing
standing between that and a forged identity.
"""
from __future__ import annotations

import json
import time
import uuid

import pytest

from identity import claim, keys, ledger, verify
from identity.model import CapabilityGrant, Device


def _make_claim(claim_args, **overrides) -> str:
    kwargs = dict(
        channel_kind="discord",
        channel_id="1234567890",
        handle="pirateben",
        display_name="Ben",
        username="pirateben",
        roles=["user"],
        capabilities=CapabilityGrant(can=["pim_message"]),
    )
    kwargs.update(overrides)
    return claim.create_claim(**kwargs, **claim_args)


# ---------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------

def test_claim_issues_a_card_bound_to_the_wallet_key(wallet, claim_args, redeem_args):
    code = _make_claim(claim_args)

    id_file = claim.redeem(
        code=code,
        root_public_key=wallet.public_key,
        signature=wallet.sign(code.encode()),
        **redeem_args,
    )

    p = id_file.payload
    assert p.public_key == wallet.public_key, "card must carry the wallet's root key"
    assert p.public_key_fingerprint == keys.fingerprint(wallet.public_key)
    assert p.ain and p.ain.startswith("AIDA-")
    assert p.kind == "human"
    assert p.trust_score == 2, "first_login is +2"
    assert p.rank == "crew", "a claimed card lands at crew, one short of the PIM door"
    assert [c.kind for c in p.verified_channels] == ["discord"]
    assert p.verified_channels[0].handle == "pirateben"
    assert id_file.can("pim_message")
    assert not id_file.can("execute_shell")


def test_claim_code_is_accepted_in_sloppy_forms(wallet, claim_args, redeem_args):
    code = _make_claim(claim_args)
    sloppy = f"  {code.replace('-', '').lower()}  "

    id_file = claim.redeem(
        code=sloppy,
        root_public_key=wallet.public_key,
        signature=wallet.sign(code.encode()),
        **redeem_args,
    )
    assert id_file.payload.ain


def test_claimed_card_verifies_and_resists_tampering(wallet, system_keys, claim_args):
    """End-to-end with REAL Ed25519 system signing, not the HMAC fallback."""
    code = _make_claim(claim_args)
    id_file = claim.redeem(
        code=code,
        root_public_key=wallet.public_key,
        signature=wallet.sign(code.encode()),
        claim_dir=system_keys["claim_dir"],
        citizen_registry=system_keys["citizen_registry"],
        session_dir=system_keys["session_dir"],
        private_key_path=system_keys["private_key_path"],
        ain_registry_path=system_keys["ain_registry_path"],
        ledger_dir=system_keys["ledger_dir"],
    )

    loaded = verify.load(
        id_file.payload.session_id,
        session_dir=system_keys["session_dir"],
        public_key_path=system_keys["public_key_path"],
    )
    assert loaded.payload.ain == id_file.payload.ain
    assert len(bytes.fromhex(loaded.signature)) == 64, "must be a real Ed25519 signature"

    path = system_keys["session_dir"] / f"{id_file.payload.session_id}.id"
    raw = json.loads(path.read_text(encoding="utf-8"))
    raw["payload"]["trust_score"] = 10
    raw["payload"]["rank"] = "admiral"
    path.write_text(json.dumps(raw), encoding="utf-8")

    with pytest.raises(verify.IdentityError, match="signature"):
        verify.load(
            id_file.payload.session_id,
            session_dir=system_keys["session_dir"],
            public_key_path=system_keys["public_key_path"],
        )


# ---------------------------------------------------------------------------
# The signature is the whole point
# ---------------------------------------------------------------------------

def test_wrong_signature_is_refused(wallet, claim_args, redeem_args):
    code = _make_claim(claim_args)
    with pytest.raises(claim.ClaimError, match="signature"):
        claim.redeem(
            code=code,
            root_public_key=wallet.public_key,
            signature=wallet.sign(b"something else entirely"),
            **redeem_args,
        )


def test_cannot_claim_someone_elses_key(wallet, other_wallet, claim_args, redeem_args):
    """The attack `issue()` alone is wide open to: assert a key you don't hold."""
    code = _make_claim(claim_args)
    with pytest.raises(claim.ClaimError, match="signature"):
        claim.redeem(
            code=code,
            root_public_key=wallet.public_key,        # victim's key...
            signature=other_wallet.sign(code.encode()),  # ...attacker's signature
            **redeem_args,
        )


def test_failed_signature_does_not_burn_the_code(wallet, claim_args, redeem_args):
    """A fumbled signature must be retryable — verify before consuming."""
    code = _make_claim(claim_args)
    with pytest.raises(claim.ClaimError):
        claim.redeem(code=code, root_public_key=wallet.public_key,
                     signature="00" * 64, **redeem_args)

    id_file = claim.redeem(
        code=code,
        root_public_key=wallet.public_key,
        signature=wallet.sign(code.encode()),
        **redeem_args,
    )
    assert id_file.payload.ain


def test_malformed_key_is_rejected_clearly(claim_args, redeem_args):
    code = _make_claim(claim_args)
    with pytest.raises(claim.ClaimError, match="malformed root public key"):
        claim.redeem(code=code, root_public_key="ed25519:not-base64!!",
                     signature="00" * 64, **redeem_args)


def test_short_key_is_rejected(claim_args, redeem_args):
    code = _make_claim(claim_args)
    with pytest.raises(claim.ClaimError, match="malformed root public key"):
        claim.redeem(code=code, root_public_key="ed25519:AAAA",
                     signature="00" * 64, **redeem_args)


# ---------------------------------------------------------------------------
# Codes are single use and short lived
# ---------------------------------------------------------------------------

def test_code_cannot_be_reused(wallet, claim_args, redeem_args):
    code = _make_claim(claim_args)
    claim.redeem(code=code, root_public_key=wallet.public_key,
                 signature=wallet.sign(code.encode()), **redeem_args)

    with pytest.raises(claim.ClaimError, match="not found"):
        claim.redeem(code=code, root_public_key=wallet.public_key,
                     signature=wallet.sign(code.encode()), **redeem_args)


def test_expired_code_is_refused(wallet, claim_args, redeem_args):
    code = _make_claim(claim_args, ttl_seconds=1)
    path = claim_args["claim_dir"] / f"{code.replace('-', '')}.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["created"] = time.time() - 3600
    path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(claim.ClaimError, match="expired"):
        claim.redeem(code=code, root_public_key=wallet.public_key,
                     signature=wallet.sign(code.encode()), **redeem_args)
    assert not path.exists(), "expired claim should be cleaned up"


def test_unknown_code_is_refused(wallet, redeem_args):
    with pytest.raises(claim.ClaimError, match="not found"):
        claim.redeem(code="ZZZZ-ZZZZ-ZZZZ", root_public_key=wallet.public_key,
                     signature=wallet.sign(b"ZZZZ-ZZZZ-ZZZZ"), **redeem_args)


def test_purge_expired_removes_only_stale_claims(claim_args):
    fresh = _make_claim(claim_args, channel_id="111")
    stale = _make_claim(claim_args, channel_id="222")
    path = claim_args["claim_dir"] / f"{stale.replace('-', '')}.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["created"] = time.time() - 99999
    path.write_text(json.dumps(data), encoding="utf-8")

    assert claim.purge_expired(claim_args["claim_dir"]) == 1
    assert (claim_args["claim_dir"] / f"{fresh.replace('-', '')}.json").exists()


# ---------------------------------------------------------------------------
# Devices
# ---------------------------------------------------------------------------

def test_device_registered_when_root_signed(wallet, claim_args, redeem_args):
    code = _make_claim(claim_args)
    device_key = keys.format_public_key(bytes(range(32)))
    device_id = str(uuid.uuid4())
    added_at = "2026-07-30T12:00:00+00:00"

    probe = Device(id=device_id, label="ignored", public_key=device_key, added_at=added_at)

    id_file = claim.redeem(
        code=code,
        root_public_key=wallet.public_key,
        signature=wallet.sign(code.encode()),
        device_id=device_id,
        device_public_key=device_key,
        device_added_at=added_at,
        device_root_signature=wallet.sign(probe.signing_bytes()),
        device_label="Ben's phone",
        **redeem_args,
    )

    assert len(id_file.active_devices()) == 1
    device = id_file.active_devices()[0]
    assert device.public_key == device_key
    assert device.label == "Ben's phone"
    assert keys.verify(wallet.public_key, device.signing_bytes(), device.root_signature)


def test_unsigned_device_is_refused(wallet, other_wallet, claim_args, redeem_args):
    code = _make_claim(claim_args)
    device_key = keys.format_public_key(bytes(range(32)))
    device_id = str(uuid.uuid4())
    added_at = "2026-07-30T12:00:00+00:00"
    probe = Device(id=device_id, label="x", public_key=device_key, added_at=added_at)

    with pytest.raises(claim.ClaimError, match="not signed by the root key"):
        claim.redeem(
            code=code,
            root_public_key=wallet.public_key,
            signature=wallet.sign(code.encode()),
            device_id=device_id,
            device_public_key=device_key,
            device_added_at=added_at,
            device_root_signature=other_wallet.sign(probe.signing_bytes()),
            **redeem_args,
        )


def test_device_added_at_must_be_supplied_by_the_wallet(wallet, claim_args, redeem_args):
    """The node must not invent a value the root signature is meant to cover."""
    code = _make_claim(claim_args)
    with pytest.raises(claim.ClaimError, match="device_added_at"):
        claim.redeem(
            code=code,
            root_public_key=wallet.public_key,
            signature=wallet.sign(code.encode()),
            device_public_key=keys.format_public_key(bytes(range(32))),
            device_root_signature="00" * 64,
            **redeem_args,
        )


def test_device_label_stays_out_of_the_public_record(wallet, claim_args, redeem_args):
    code = _make_claim(claim_args)
    device_key = keys.format_public_key(bytes(range(32)))
    device_id = str(uuid.uuid4())
    added_at = "2026-07-30T12:00:00+00:00"
    probe = Device(id=device_id, label="x", public_key=device_key, added_at=added_at)

    id_file = claim.redeem(
        code=code, root_public_key=wallet.public_key,
        signature=wallet.sign(code.encode()),
        device_id=device_id, device_public_key=device_key,
        device_added_at=added_at,
        device_root_signature=wallet.sign(probe.signing_bytes()),
        device_label="Ben's bedroom laptop",
        **redeem_args,
    )

    record = id_file.public_record()
    assert "Ben's bedroom laptop" not in json.dumps(record)
    assert record["devices"][0]["public_key"] == device_key


# ---------------------------------------------------------------------------
# Discord can never recover an identity
# ---------------------------------------------------------------------------

def test_discord_cannot_reissue_a_card(wallet, other_wallet, claim_args, redeem_args):
    """
    The rule that protects the whole ladder: if re-running /card rebound
    an AIN to a new key, every identity would be exactly as strong as its
    owner's Discord account.
    """
    code = _make_claim(claim_args)
    claim.redeem(code=code, root_public_key=wallet.public_key,
                 signature=wallet.sign(code.encode()), **redeem_args)

    with pytest.raises(claim.ClaimError, match="already holds identity"):
        _make_claim(claim_args)


def test_different_discord_accounts_get_different_identities(wallet, other_wallet,
                                                             claim_args, redeem_args):
    a = _make_claim(claim_args, channel_id="111", handle="ben")
    first = claim.redeem(code=a, root_public_key=wallet.public_key,
                         signature=wallet.sign(a.encode()), **redeem_args)

    b = _make_claim(claim_args, channel_id="222", handle="someone")
    second = claim.redeem(code=b, root_public_key=other_wallet.public_key,
                          signature=other_wallet.sign(b.encode()), **redeem_args)

    assert first.payload.ain != second.payload.ain
    assert first.payload.uid != second.payload.uid


def test_uid_is_stable_for_the_same_account():
    a = claim.uid_for_channel("discord", "1234567890")
    b = claim.uid_for_channel("discord", "1234567890")
    c = claim.uid_for_channel("discord", "9999999999")
    assert a == b, "same account must map to the same uid — AINs depend on it"
    assert a != c
    assert "1234567890" not in a, "raw account id must not leak into the uid"


# ---------------------------------------------------------------------------
# Ledger
# ---------------------------------------------------------------------------

def test_claim_is_recorded_on_the_ledger(wallet, claim_args, redeem_args):
    code = _make_claim(claim_args)
    id_file = claim.redeem(code=code, root_public_key=wallet.public_key,
                           signature=wallet.sign(code.encode()), **redeem_args)

    blocks = ledger.read(id_file.payload.ain, ledger_dir=redeem_args["ledger_dir"])
    events = [b["event"] for b in blocks]
    assert "enrolled" in events
    assert "card_claimed" in events
    assert "channel_verified" in events

    ok, bad = ledger.verify_chain(id_file.payload.ain, ledger_dir=redeem_args["ledger_dir"])
    assert ok, f"chain broken at block {bad}"


def test_claimed_card_is_one_step_short_of_the_pim_door(wallet, claim_args, redeem_args):
    """The gap is the design — Discord gets you a card, not a room."""
    from identity import enroll

    code = _make_claim(claim_args)
    id_file = claim.redeem(code=code, root_public_key=wallet.public_key,
                           signature=wallet.sign(code.encode()), **redeem_args)

    pim = enroll.PlaceRequirement(place_id="pim", min_stage="verified",
                                  required_agreements=["pim-terms-v1"], min_trust=3)
    ok, missing = enroll.check_admission(id_file, pim)
    assert not ok
    assert any("trust score to 3" in m for m in missing)
    assert enroll.stage_of(id_file) == "verified", "Discord proof reaches verified"
