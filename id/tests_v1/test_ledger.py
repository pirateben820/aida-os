"""
Tests for the AIDA-ID v1 ledger.

Two halves. The **synthetic** half mints its own keys and its own chain, so
every rejection can be provoked precisely: a tamper at genesis, a tamper in
the middle, a truncated tail, an event outside the vocabulary, a `detail`
missing a preimage member, an index that disagrees with its position, a block
signed by a key outside its validity window. The **vector-driven** half runs
the same code against the paper's published chain, checkpoints and key
history, loaded at runtime through the harness -- no value from `VECTORS.md`
is written down here, and a vector the paper has not published yet produces a
skip rather than a pass.

The truncation tests are the ones worth reading. A hash chain cannot detect
its own truncation: the shortened chain verifies perfectly, and that is
asserted rather than glossed over. What detects it is a remembered checkpoint,
so the pair of tests shows the property arriving exactly when the pin does.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

import pytest

from aida_id import ain as ain_mod
from aida_id import ledger as ledger_mod
from aida_id import store as store_mod
from aida_id.errors import AidaIdError
from aida_id.keys import SigningKey
from aida_id.ledger import (
    EVENTS,
    KEYCHAIN,
    KEYCHAIN_EVENTS,
    LEDGER_CHAIN,
    ZERO_HASH,
    ChainError,
    Consistency,
    IssuerKey,
    KeySet,
    LedgerStore,
    LedgerWriteError,
    Pin,
    block_body,
    block_hash,
    block_preimage,
    check_consistency,
    check_detail_members,
    checkpoint_for,
    default_store_root,
    detail_conforms,
    make_block,
    make_checkpoint,
    make_keychain_block,
    pin_survives_revocation,
    reconstruct_preimages,
    seal_block,
    unresolved_recoveries,
    verify_chain,
    verify_checkpoint,
    verify_keychain,
)
from aida_id.tags import TAG_BINDING, TAG_DEVICE, TAG_LEDGER, Signer, signing_bytes

ISSUER = "https://id.example.test"


def _ain(body: str) -> str:
    """A canonical AIN over a chosen body, with the check character computed.

    No AIN in this suite is transcribed from the published vector set: the
    twelve body symbols are arbitrary, the thirteenth is recomputed here, and
    a regenerated vector file therefore cannot change what these tests mean.
    """
    return ain_mod.normalize("AIDA" + body + ain_mod.check_char(body))


AIN = _ain("TESTCHA1N001")
OTHER_AIN = _ain("0THERCHA1N00")

T0 = "2026-03-01T10:00:00Z"
T1 = "2026-03-01T10:00:05Z"
T2 = "2026-03-02T09:00:00Z"
T3 = "2026-03-03T09:00:00Z"
KEY_START = "2026-01-01T00:00:00Z"


# --------------------------------------------------------------------------
# a synthetic chain, minted here so every rejection can be provoked exactly
# --------------------------------------------------------------------------


@dataclass
class Chain:
    """One issuer, one holder, one device and the blocks they produce."""

    issuer_key: SigningKey
    root_key: SigningKey
    device_key: SigningKey
    dh_key: str
    blocks: list[dict]

    @property
    def key_set(self) -> KeySet:
        return KeySet(
            [
                IssuerKey(
                    key_id=self.issuer_key.fingerprint,
                    public_key=self.issuer_key.public_key,
                    not_before=KEY_START,
                )
            ]
        )

    @property
    def device_id(self) -> str:
        return self.device_key.fingerprint

    def sealed(self, index: int, event: str, detail: dict, ts: str) -> dict:
        prev = self.blocks[index - 1]["hash"] if index else ZERO_HASH
        body = make_block(
            index=index,
            subject=AIN,
            issuer_key_id=self.issuer_key.fingerprint,
            event=event,
            detail=detail,
            ts=ts,
            prev_hash=prev,
        )
        return seal_block(body, self.issuer_key)

    def reseal(self, block: dict) -> dict:
        """Re-hash and re-sign a mutated block, so only the mutation is on trial."""
        return seal_block(block_body(block), self.issuer_key)


def _binding_detail(root: SigningKey) -> dict:
    statement = {
        "ain": AIN,
        "issuer": ISSUER,
        "root_key": root.public_key,
        "generation": 1,
        "bound_at": T0,
    }
    return {
        "issuer": ISSUER,
        "root_key": root.public_key,
        "generation": 1,
        "bound_at": T0,
        "binding_sig": root.sign(TAG_BINDING, statement, signer=Signer.ROOT_KEY),
    }


def _device_detail(root: SigningKey, device: SigningKey, dh_key: str) -> dict:
    attestation = {
        "ain": AIN,
        "issuer": ISSUER,
        "id": device.fingerprint,
        "sign_key": device.public_key,
        "dh_key": dh_key,
        "added_at": T1,
    }
    return {
        "issuer": ISSUER,
        "device_id": device.fingerprint,
        "sign_key": device.public_key,
        "dh_key": dh_key,
        "added_at": T1,
        "root_sig": root.sign(TAG_DEVICE, attestation, signer=Signer.ROOT_KEY),
    }


@pytest.fixture
def chain() -> Chain:
    """A four-block chain: binding, device_added, login, trust_event."""
    from aida_id.keys import derive_x25519_from_seed

    built = Chain(
        issuer_key=SigningKey.generate(),
        root_key=SigningKey.generate(),
        device_key=SigningKey.generate(),
        dh_key=derive_x25519_from_seed(bytes(range(32)), label="device 1").public_key,
        blocks=[],
    )
    built.blocks.append(built.sealed(0, "binding", _binding_detail(built.root_key), T0))
    built.blocks.append(
        built.sealed(
            1,
            "device_added",
            _device_detail(built.root_key, built.device_key, built.dh_key),
            T1,
        )
    )
    built.blocks.append(
        built.sealed(
            2,
            "login",
            {"audience": "https://members.example.test", "device_id": built.device_id},
            T2,
        )
    )
    built.blocks.append(
        built.sealed(
            3,
            "trust_event",
            {"event": "first_login", "old": 0, "new": 0, "granted_by": "automatic"},
            T3,
        )
    )
    return built


@pytest.fixture
def keychain() -> tuple[list[dict], SigningKey, SigningKey]:
    """A three-block key history: genesis, a rollover, and the retirement."""
    old = SigningKey.generate()
    new = SigningKey.generate()

    def block(index, issuer_key_id, event, detail, ts, prev, signer):
        body = make_keychain_block(
            index=index,
            subject=ISSUER,
            issuer_key_id=issuer_key_id,
            event=event,
            detail=detail,
            ts=ts,
            prev_hash=prev,
        )
        return seal_block(body, signer, KEYCHAIN)

    genesis = block(
        0,
        old.fingerprint,
        "issuer_key_added",
        {
            "key_id": old.fingerprint,
            "public_key": old.public_key,
            "alg": "ed25519",
            "not_before": "2025-01-01T00:00:00Z",
            "self_signed": True,
        },
        "2025-01-01T00:00:00Z",
        ZERO_HASH,
        old,
    )
    rollover = block(
        1,
        old.fingerprint,
        "issuer_key_added",
        {
            "key_id": new.fingerprint,
            "public_key": new.public_key,
            "alg": "ed25519",
            "not_before": KEY_START,
        },
        KEY_START,
        genesis["hash"],
        old,
    )
    retirement = block(
        2,
        new.fingerprint,
        "issuer_key_retired",
        {"key_id": old.fingerprint, "not_after": KEY_START},
        KEY_START,
        rollover["hash"],
        new,
    )
    return [genesis, rollover, retirement], old, new


# --------------------------------------------------------------------------
# the block, the hash and the signature
# --------------------------------------------------------------------------


def test_a_block_has_exactly_nine_members(chain: Chain):
    assert set(chain.blocks[0]) == set(LEDGER_CHAIN.members)
    assert len(LEDGER_CHAIN.members) == 9


def test_hash_and_signature_cover_the_same_bytes(chain: Chain):
    block = chain.blocks[1]
    preimage = block_preimage(block)
    assert preimage.startswith(TAG_LEDGER.encode() + b"\x00")
    assert block["hash"] == hashlib.sha256(preimage).hexdigest()
    assert block["hash"] == block_hash(block)


def test_the_hash_does_not_cover_the_signature(chain: Chain):
    block = dict(chain.blocks[1])
    block["sig"] = chain.blocks[0]["sig"]
    assert block_hash(block) == chain.blocks[1]["hash"]


def test_an_unsigned_block_cannot_be_produced_without_a_signing_key(chain: Chain):
    body = block_body(chain.blocks[0])
    with pytest.raises(ChainError):
        seal_block(body, "not-a-key")  # type: ignore[arg-type]


def test_blocks_are_signed_so_a_rewrite_needs_the_issuer_key(chain: Chain):
    """The v0 defect: anyone with write access could rewrite and re-hash."""
    attacker = SigningKey.generate()
    forged = list(chain.blocks)
    tampered = dict(forged[3])
    tampered["detail"] = dict(tampered["detail"], new=9)
    forged[3] = seal_block(block_body(tampered), attacker)
    with pytest.raises(ChainError) as excinfo:
        verify_chain(forged, key_set=chain.key_set)
    assert excinfo.value.index == 3


# --------------------------------------------------------------------------
# the closed event vocabulary
# --------------------------------------------------------------------------


def test_the_vocabulary_is_closed_at_thirteen_events():
    """Charter v1.7 adds `anchor_added` and `anchor_revoked` to the eleven."""
    assert len(EVENTS) == 13
    assert {"anchor_added", "anchor_revoked"} <= set(EVENTS)
    assert "stage_changed" not in EVENTS
    assert "logout" not in EVENTS
    assert "rebind_matured" not in EVENTS
    assert "enrolled" not in EVENTS


def test_the_keychain_vocabulary_is_closed_at_three_events():
    assert set(KEYCHAIN_EVENTS) == {
        "issuer_key_added",
        "issuer_key_retired",
        "issuer_key_revoked",
    }
    assert not set(KEYCHAIN_EVENTS) & set(EVENTS)


@pytest.mark.parametrize("event", ["logout", "rebind_matured", "enrolled", "lookup", ""])
def test_an_event_outside_the_vocabulary_is_refused_at_construction(
    chain: Chain, event: str
):
    with pytest.raises(ChainError) as excinfo:
        make_block(
            index=4,
            subject=AIN,
            issuer_key_id=chain.issuer_key.fingerprint,
            event=event,
            detail={"audience": "https://x.example.test", "device_id": chain.device_id},
            ts=T3,
            prev_hash=chain.blocks[3]["hash"],
        )
    assert "closed" in excinfo.value.rule


def test_an_event_outside_the_vocabulary_is_refused_by_the_verifier(chain: Chain):
    rogue = dict(chain.blocks[3])
    rogue["event"] = "logout"
    forged = chain.blocks[:3] + [chain.reseal(rogue)]
    with pytest.raises(ChainError) as excinfo:
        verify_chain(forged, key_set=chain.key_set)
    assert "logout" in excinfo.value.message


def test_a_keychain_event_is_not_a_ledger_event(chain: Chain):
    rogue = dict(chain.blocks[3])
    rogue["event"] = "issuer_key_added"
    with pytest.raises(ChainError):
        verify_chain(chain.blocks[:3] + [chain.reseal(rogue)], key_set=chain.key_set)


# --------------------------------------------------------------------------
# detail: the closed whitelist
# --------------------------------------------------------------------------


def test_an_unregistered_detail_member_is_invalid(chain: Chain):
    leaky = dict(chain.blocks[2])
    leaky["detail"] = dict(leaky["detail"], uid="discord:pirateben")
    with pytest.raises(ChainError) as excinfo:
        check_detail_members(leaky)
    assert "uid" in excinfo.value.message


def test_a_missing_detail_member_is_invalid(chain: Chain):
    thin = dict(chain.blocks[2])
    thin["detail"] = {"audience": "https://members.example.test"}
    with pytest.raises(ChainError) as excinfo:
        check_detail_members(thin)
    assert "device_id" in excinfo.value.message


def test_a_non_canonical_timestamp_inside_a_block_is_not_normalized(chain: Chain):
    block = dict(chain.blocks[0])
    block["detail"] = dict(block["detail"], bound_at="2026-03-01T10:00:00.000Z")
    with pytest.raises(ChainError) as excinfo:
        check_detail_members(block)
    assert "canonical-in" in excinfo.value.rule


def test_device_id_is_recomputed_from_sign_key(chain: Chain):
    block = dict(chain.blocks[1])
    block["detail"] = dict(block["detail"], device_id=chain.root_key.fingerprint)
    with pytest.raises(ChainError) as excinfo:
        check_detail_members(block)
    assert "fingerprint of sign_key" in excinfo.value.message


def test_a_float_never_reaches_a_signed_block(chain: Chain):
    block = dict(chain.blocks[3])
    block["detail"] = dict(block["detail"], new=1.0)
    with pytest.raises(ChainError):
        check_detail_members(block)


# --------------------------------------------------------------------------
# detail_conforms: the preimage rebuilt from the block alone
# --------------------------------------------------------------------------


def test_genesis_preimage_is_rebuilt_from_the_block_with_nothing_else(chain: Chain):
    named = reconstruct_preimages(chain.blocks[0])
    assert [item.member for item in named] == ["binding_sig"]
    statement = named[0]
    assert set(statement.obj) == {"ain", "issuer", "root_key", "generation", "bound_at"}
    assert statement.tag == TAG_BINDING
    assert statement.public_key == chain.root_key.public_key
    assert statement.preimage.startswith(TAG_BINDING.encode() + b"\x00")
    assert detail_conforms(chain.blocks[0]) == ()


def test_device_attestation_preimage_is_six_members_with_id_renamed(chain: Chain):
    named = reconstruct_preimages(chain.blocks[1])[0]
    assert set(named.obj) == {"ain", "issuer", "id", "sign_key", "dh_key", "added_at"}
    assert named.obj["id"] == chain.blocks[1]["detail"]["device_id"]
    assert named.tag == TAG_DEVICE


def test_a_detail_missing_a_preimage_member_fails_detail_conforms(chain: Chain):
    """`issuer` is in the signed bytes and is not a block member; without it the
    six-member attestation is unreconstructible and the block is invalid."""
    stripped = dict(chain.blocks[1])
    stripped["detail"] = {
        name: value
        for name, value in stripped["detail"].items()
        if name != "issuer"
    }
    resealed = chain.reseal(stripped)
    with pytest.raises(ChainError) as excinfo:
        detail_conforms(resealed, keys=_holder(chain))
    assert "issuer" in excinfo.value.message
    with pytest.raises(ChainError):
        verify_chain(chain.blocks[:1] + [resealed], key_set=chain.key_set)


def test_a_detail_whose_preimage_no_longer_matches_fails_detail_conforms(chain: Chain):
    """The member set is intact; only a covered value moved. The rebuild catches it."""
    moved = dict(chain.blocks[1])
    moved["detail"] = dict(moved["detail"], added_at=T2)
    resealed = chain.reseal(moved)
    check_detail_members(resealed)
    with pytest.raises(ChainError) as excinfo:
        detail_conforms(resealed, keys=_holder(chain))
    assert "does not verify" in excinfo.value.message


def test_a_fabricated_holder_signature_is_detected(chain: Chain):
    forged = dict(chain.blocks[1])
    forged["detail"] = dict(forged["detail"], root_sig="A" * 85 + "A")
    with pytest.raises(ChainError):
        detail_conforms(chain.reseal(forged), keys=_holder(chain))


def test_a_holder_signature_by_the_wrong_key_is_detected(chain: Chain):
    impostor = SigningKey.generate()
    attestation = {
        "ain": AIN,
        "issuer": ISSUER,
        "id": chain.device_id,
        "sign_key": chain.device_key.public_key,
        "dh_key": chain.dh_key,
        "added_at": T1,
    }
    forged = dict(chain.blocks[1])
    forged["detail"] = dict(
        forged["detail"], root_sig=impostor.sign(TAG_DEVICE, attestation, signer=Signer.ROOT_KEY)
    )
    with pytest.raises(ChainError):
        verify_chain(chain.blocks[:1] + [chain.reseal(forged)], key_set=chain.key_set)


def test_there_is_no_declared_preimage_exception():
    """Charter v1.5 REVERSES v1.2: `guardian_policy` was the one exception and
    there is now none.

    The withheld preimage was the load-bearing member of a forgery -- the
    signature it withheld is the one that fixes `threshold`, so an issuer could
    publish `policy_seq: 1, threshold: 1, n: 1` under a signature no reader can
    check and then exercise the authority that policy grants. That is the exact
    residual FIX-ORDERS-2's Ruling 3 named and said it could not close in code;
    the charter closed it by splitting the signed object instead.
    """
    row = EVENTS["guardian_policy"]
    assert row.exempt == ()
    assert row.signs == ("root_sig",)
    assert "issuer" in row.required
    exempt = [name for name, item in EVENTS.items() if item.exempt]
    assert exempt == [], f"{exempt} still withhold a preimage"


def _holder(chain: Chain) -> ledger_mod.HolderKeys:
    keys = ledger_mod.HolderKeys(root_key=chain.root_key.public_key)
    keys.learn(chain.root_key.public_key)
    keys.learn(chain.device_key.public_key)
    return keys


# --------------------------------------------------------------------------
# chain verification
# --------------------------------------------------------------------------


def test_a_well_formed_chain_verifies(chain: Chain):
    verdict = verify_chain(chain.blocks, key_set=chain.key_set, subject=AIN)
    assert verdict.tip_index == 3
    assert verdict.tip_hash == chain.blocks[3]["hash"]
    assert verdict.generation == 1
    assert verdict.root_key == chain.root_key.public_key
    assert verdict.active_devices == (chain.device_id,)
    assert verdict.unverified == ()


def test_an_empty_chain_is_invalid():
    with pytest.raises(ChainError):
        verify_chain([], key_set=KeySet())


def test_a_chain_whose_genesis_is_not_a_binding_is_invalid(chain: Chain):
    with pytest.raises(ChainError) as excinfo:
        verify_chain(chain.blocks[1:], key_set=chain.key_set)
    assert excinfo.value.index == 0


def test_tampering_at_genesis_is_detected(chain: Chain):
    """A substituted root key breaks the binding preimage before it breaks a hash."""
    attacker = SigningKey.generate()
    tampered = dict(chain.blocks[0])
    tampered["detail"] = dict(tampered["detail"], root_key=attacker.public_key)
    forged = [chain.reseal(tampered)] + chain.blocks[1:]
    with pytest.raises(ChainError) as excinfo:
        verify_chain(forged, key_set=chain.key_set)
    assert excinfo.value.index == 0


def test_tampering_at_genesis_breaks_the_hash_when_left_unsealed(chain: Chain):
    tampered = dict(chain.blocks[0])
    tampered["ts"] = T1
    with pytest.raises(ChainError) as excinfo:
        verify_chain([tampered] + chain.blocks[1:], key_set=chain.key_set)
    assert "hash" in excinfo.value.message


def test_tampering_in_the_middle_breaks_the_link(chain: Chain):
    tampered = dict(chain.blocks[2])
    tampered["detail"] = dict(tampered["detail"], audience="https://evil.example.test")
    forged = chain.blocks[:2] + [chain.reseal(tampered)] + chain.blocks[3:]
    with pytest.raises(ChainError) as excinfo:
        verify_chain(forged, key_set=chain.key_set)
    assert excinfo.value.index == 3
    assert "prev_hash" in excinfo.value.message


def test_tampering_in_the_middle_without_resealing_breaks_the_hash(chain: Chain):
    tampered = dict(chain.blocks[2])
    tampered["detail"] = dict(tampered["detail"], audience="https://evil.example.test")
    forged = chain.blocks[:2] + [tampered] + chain.blocks[3:]
    with pytest.raises(ChainError) as excinfo:
        verify_chain(forged, key_set=chain.key_set)
    assert excinfo.value.index == 2


def test_an_index_that_disagrees_with_its_position_is_invalid(chain: Chain):
    lying = dict(chain.blocks[2])
    lying["index"] = 7
    forged = chain.blocks[:2] + [chain.reseal(lying)] + chain.blocks[3:]
    with pytest.raises(ChainError) as excinfo:
        verify_chain(forged, key_set=chain.key_set)
    assert excinfo.value.index == 2
    assert "position" in excinfo.value.rule


def test_a_reordered_chain_is_invalid(chain: Chain):
    swapped = [chain.blocks[0], chain.blocks[2], chain.blocks[1], chain.blocks[3]]
    with pytest.raises(ChainError):
        verify_chain(swapped, key_set=chain.key_set)


def test_a_non_monotonic_timestamp_is_invalid(chain: Chain):
    early = dict(chain.blocks[3])
    early["ts"] = T0
    forged = chain.blocks[:3] + [chain.reseal(early)]
    with pytest.raises(ChainError) as excinfo:
        verify_chain(forged, key_set=chain.key_set)
    assert "non-decreasing" in excinfo.value.rule


def test_a_second_ain_in_one_chain_is_invalid(chain: Chain):
    other = dict(chain.blocks[3])
    other["ain"] = OTHER_AIN
    forged = chain.blocks[:3] + [chain.reseal(other)]
    with pytest.raises(ChainError):
        verify_chain(forged, key_set=chain.key_set)


def test_a_chain_for_another_ain_is_refused(chain: Chain):
    with pytest.raises(ChainError):
        verify_chain(chain.blocks, key_set=chain.key_set, subject=OTHER_AIN)


def test_a_device_revoked_without_a_device_added_is_invalid(chain: Chain):
    revoke_stmt = {
        "ain": AIN,
        "issuer": ISSUER,
        "nonce": "PtIhwqQGjHXNq5cnhMvSTA",
        "requested_at": T3,
        "target_device_id": chain.root_key.fingerprint,
    }
    detail = {
        "authority": "root",
        "device_id": chain.root_key.fingerprint,
        "revoked_at": T3,
        "revoke_stmt": revoke_stmt,
        "revoke_sig": chain.root_key.sign(
            "aida-id.v1.device_revoke", revoke_stmt, signer=Signer.ROOT_KEY
        ),
        "revoked_by": chain.device_id,
    }
    forged = chain.blocks + [chain.sealed(4, "device_revoked", detail, T3)]
    with pytest.raises(ChainError) as excinfo:
        verify_chain(forged, key_set=chain.key_set)
    assert excinfo.value.index == 4


# --------------------------------------------------------------------------
# key selection, status and validity window
# --------------------------------------------------------------------------


def test_key_selection_is_by_identifier_never_by_trial(chain: Chain):
    other = SigningKey.generate()
    key_set = KeySet(
        [
            IssuerKey(
                key_id=other.fingerprint,
                public_key=other.public_key,
                not_before=KEY_START,
            )
        ]
    )
    with pytest.raises(ChainError) as excinfo:
        verify_chain(chain.blocks, key_set=key_set)
    assert "not in the resolved key set" in excinfo.value.message


def test_a_block_signed_by_a_key_outside_its_validity_window_is_invalid(chain: Chain):
    late = KeySet(
        [
            IssuerKey(
                key_id=chain.issuer_key.fingerprint,
                public_key=chain.issuer_key.public_key,
                not_before="2026-06-01T00:00:00Z",
            )
        ]
    )
    with pytest.raises(ChainError) as excinfo:
        verify_chain(chain.blocks, key_set=late)
    assert "window" in excinfo.value.rule
    assert excinfo.value.index == 0


def test_a_block_after_a_keys_not_after_is_invalid(chain: Chain):
    """Block 1 is five seconds past `not_after` and survives on the skew
    tolerance; block 2 is a day past it and does not."""
    retired = KeySet(
        [
            IssuerKey(
                key_id=chain.issuer_key.fingerprint,
                public_key=chain.issuer_key.public_key,
                not_before=KEY_START,
                not_after=T0,
                status="retired",
            )
        ]
    )
    with pytest.raises(ChainError) as excinfo:
        verify_chain(chain.blocks, key_set=retired)
    assert excinfo.value.index == 2
    assert "window" in excinfo.value.rule
    assert verify_chain(chain.blocks[:2], key_set=retired).tip_index == 1


def test_a_retired_key_still_verifies_inside_its_window(chain: Chain):
    retired = KeySet(
        [
            IssuerKey(
                key_id=chain.issuer_key.fingerprint,
                public_key=chain.issuer_key.public_key,
                not_before=KEY_START,
                not_after="2026-06-01T00:00:00Z",
                status="retired",
            )
        ]
    )
    assert verify_chain(chain.blocks, key_set=retired).tip_index == 3


def test_a_revoked_key_verifies_nothing_ever(chain: Chain):
    revoked = KeySet(
        [
            IssuerKey(
                key_id=chain.issuer_key.fingerprint,
                public_key=chain.issuer_key.public_key,
                not_before=KEY_START,
                status="revoked",
                revoked_at=T2,
            )
        ]
    )
    with pytest.raises(ChainError) as excinfo:
        verify_chain(chain.blocks, key_set=revoked)
    assert "revoked" in excinfo.value.rule


def test_a_key_id_that_is_not_its_public_keys_fingerprint_is_refused(chain: Chain):
    with pytest.raises(ChainError):
        IssuerKey(
            key_id=chain.root_key.fingerprint, public_key=chain.issuer_key.public_key
        )


def test_a_key_set_refuses_a_duplicate_key_id(chain: Chain):
    key = IssuerKey(
        key_id=chain.issuer_key.fingerprint, public_key=chain.issuer_key.public_key
    )
    key_set = KeySet([key])
    with pytest.raises(ChainError):
        key_set.add(key)


def test_a_non_ed25519_alg_is_refused(chain: Chain):
    with pytest.raises(ChainError):
        IssuerKey(
            key_id=chain.issuer_key.fingerprint,
            public_key=chain.issuer_key.public_key,
            alg="hmac-sha256",
        )


# --------------------------------------------------------------------------
# the issuer key-history chain
# --------------------------------------------------------------------------


def test_a_key_history_chain_verifies_and_yields_its_key_set(keychain):
    blocks, old, new = keychain
    verdict = verify_keychain(blocks, subject=ISSUER)
    assert verdict.subject == ISSUER
    assert verdict.tip_index == 2
    assert verdict.key_chain_tip == blocks[2]["hash"]
    assert verdict.key_set.select(old.fingerprint).status == "retired"
    assert verdict.key_set.select(new.fingerprint).status == "active"


def test_the_keychain_carries_subject_not_ain(keychain):
    blocks, _, _ = keychain
    assert KEYCHAIN.subject_member == "subject"
    assert blocks[0]["subject"] == ISSUER
    assert "ain" not in blocks[0]
    with pytest.raises(ChainError):
        verify_chain(blocks, key_set=KeySet(), spec=LEDGER_CHAIN)


def test_genesis_is_identified_structurally_not_by_its_flag(keychain):
    """A block at position 0 that does not carry the zero `prev_hash` is not
    genesis, whatever its `detail` declares -- the structure decides."""
    blocks, old, _ = keychain
    detached = dict(blocks[0])
    detached["prev_hash"] = "a" * 64
    detached["detail"] = {
        name: value
        for name, value in detached["detail"].items()
        if name != "self_signed"
    }
    forged = [seal_block(block_body(detached, KEYCHAIN), old, KEYCHAIN)] + blocks[1:]
    with pytest.raises(ChainError) as excinfo:
        verify_keychain(forged)
    assert "genesis" in excinfo.value.rule


def test_a_declared_genesis_at_a_non_genesis_position_is_refused(keychain):
    """The declaration alone buys nothing: keeping `self_signed` while moving
    off the zero `prev_hash` fails the whitelist instead."""
    blocks, old, _ = keychain
    detached = dict(blocks[0])
    detached["prev_hash"] = "a" * 64
    forged = [seal_block(block_body(detached, KEYCHAIN), old, KEYCHAIN)] + blocks[1:]
    with pytest.raises(ChainError) as excinfo:
        verify_keychain(forged)
    assert "self_signed" in excinfo.value.message


def test_a_later_block_claiming_the_genesis_mark_is_invalid(keychain):
    blocks, old, new = keychain
    marked = dict(blocks[2])
    marked["prev_hash"] = ZERO_HASH
    forged = blocks[:2] + [seal_block(block_body(marked, KEYCHAIN), new, KEYCHAIN)]
    with pytest.raises(ChainError):
        verify_keychain(forged)


def test_genesis_must_declare_self_signed(keychain):
    blocks, old, _ = keychain
    quiet = dict(blocks[0])
    quiet["detail"] = {
        name: value for name, value in quiet["detail"].items() if name != "self_signed"
    }
    forged = [seal_block(block_body(quiet, KEYCHAIN), old, KEYCHAIN)] + blocks[1:]
    with pytest.raises(ChainError) as excinfo:
        verify_keychain(forged)
    assert "self_signed" in excinfo.value.message


def test_a_false_self_signed_declaration_is_refused(keychain):
    blocks, old, _ = keychain
    lying = dict(blocks[0])
    lying["detail"] = dict(lying["detail"], self_signed=False)
    forged = [seal_block(block_body(lying, KEYCHAIN), old, KEYCHAIN)] + blocks[1:]
    with pytest.raises(ChainError):
        verify_keychain(forged)


def test_self_signed_must_not_appear_after_genesis(keychain):
    blocks, old, _ = keychain
    noisy = dict(blocks[1])
    noisy["detail"] = dict(noisy["detail"], self_signed=True)
    forged = [blocks[0], seal_block(block_body(noisy, KEYCHAIN), old, KEYCHAIN)]
    with pytest.raises(ChainError) as excinfo:
        verify_keychain(forged)
    assert "self_signed" in excinfo.value.message


def test_genesis_issuer_key_id_must_be_the_fingerprint_of_its_public_key(keychain):
    blocks, old, new = keychain
    mislabelled = dict(blocks[0])
    mislabelled["issuer_key_id"] = new.fingerprint
    forged = [seal_block(block_body(mislabelled, KEYCHAIN), old, KEYCHAIN)] + blocks[1:]
    with pytest.raises(ChainError) as excinfo:
        verify_keychain(forged)
    assert "FPR(detail.public_key)" in excinfo.value.message


def test_a_genesis_signed_by_another_key_is_refused(keychain):
    blocks, _, new = keychain
    forged = [seal_block(block_body(blocks[0], KEYCHAIN), new, KEYCHAIN)] + blocks[1:]
    with pytest.raises(ChainError) as excinfo:
        verify_keychain(forged)
    assert "genesis" in excinfo.value.rule


def test_a_key_signed_in_by_a_key_nobody_attested_is_refused(keychain):
    blocks, _, new = keychain
    self_added = dict(blocks[1])
    self_added["issuer_key_id"] = new.fingerprint
    forged = [blocks[0], seal_block(block_body(self_added, KEYCHAIN), new, KEYCHAIN)]
    with pytest.raises(ChainError) as excinfo:
        verify_keychain(forged)
    assert "not in the resolved key set" in excinfo.value.message


def test_only_genesis_is_self_signed(keychain):
    blocks, old, _ = keychain
    self_added = dict(blocks[1])
    self_added["detail"] = {
        "key_id": old.fingerprint,
        "public_key": old.public_key,
        "alg": "ed25519",
        "not_before": KEY_START,
    }
    forged = [blocks[0], seal_block(block_body(self_added, KEYCHAIN), old, KEYCHAIN)]
    with pytest.raises(ChainError) as excinfo:
        verify_keychain(forged)
    assert "old key signs new" in excinfo.value.rule


def test_a_revoked_issuer_key_stops_verifying_its_own_history(keychain):
    blocks, old, new = keychain
    revocation = make_block(
        index=3,
        subject=ISSUER,
        issuer_key_id=new.fingerprint,
        event="issuer_key_revoked",
        detail={
            "key_id": old.fingerprint,
            "revoked_at": T0,
            "reason": "key material disclosed in a backup",
        },
        ts=T0,
        prev_hash=blocks[2]["hash"],
        spec=KEYCHAIN,
    )
    extended = blocks + [seal_block(revocation, new, KEYCHAIN)]
    verdict = verify_keychain(extended)
    assert verdict.key_set.select(old.fingerprint).status == "revoked"
    with pytest.raises(ChainError):
        verdict.key_set.check(old.fingerprint, T0)


# --------------------------------------------------------------------------
# checkpoints
# --------------------------------------------------------------------------


def test_a_checkpoint_commits_to_a_prefix_and_verifies(chain: Chain):
    checkpoint = checkpoint_for(
        chain.blocks,
        key=chain.issuer_key,
        issuer_key_id=chain.issuer_key.fingerprint,
        issuer=ISSUER,
        ts=T3,
        index=1,
    )
    assert checkpoint["index"] == 1
    assert checkpoint["tip_hash"] == chain.blocks[1]["hash"]
    key = verify_checkpoint(checkpoint, key_set=chain.key_set, subject=AIN)
    assert key.key_id == chain.issuer_key.fingerprint


def test_a_checkpoint_carries_issuer_and_issuer_key_id_inside_its_signed_bytes(
    chain: Chain,
):
    checkpoint = checkpoint_for(
        chain.blocks,
        key=chain.issuer_key,
        issuer_key_id=chain.issuer_key.fingerprint,
        issuer=ISSUER,
        ts=T3,
    )
    assert set(checkpoint) == {
        "ain",
        "index",
        "issuer",
        "issuer_key_id",
        "tip_hash",
        "ts",
        "sig",
    }


def test_a_per_ain_checkpoint_without_an_issuer_cannot_be_built(chain: Chain):
    with pytest.raises(ChainError) as excinfo:
        make_checkpoint(
            subject=AIN,
            index=0,
            tip_hash=chain.blocks[0]["hash"],
            ts=T0,
            issuer_key_id=chain.issuer_key.fingerprint,
        )
    assert "issuer" in excinfo.value.message
    keychain_checkpoint = make_checkpoint(
        subject=ISSUER,
        index=0,
        tip_hash=chain.blocks[0]["hash"],
        ts=T0,
        issuer_key_id=chain.issuer_key.fingerprint,
        spec=KEYCHAIN,
    )
    assert set(keychain_checkpoint) == {
        "subject",
        "index",
        "issuer_key_id",
        "tip_hash",
        "ts",
    }


def test_a_checkpoint_with_an_extra_member_is_refused(chain: Chain):
    checkpoint = checkpoint_for(
        chain.blocks,
        key=chain.issuer_key,
        issuer_key_id=chain.issuer_key.fingerprint,
        issuer=ISSUER,
        ts=T3,
    )
    with pytest.raises(ChainError):
        verify_checkpoint({**checkpoint, "note": "hello"}, key_set=chain.key_set)


def test_a_checkpoint_without_an_ain_is_refused(chain: Chain):
    checkpoint = checkpoint_for(
        chain.blocks,
        key=chain.issuer_key,
        issuer_key_id=chain.issuer_key.fingerprint,
        issuer=ISSUER,
        ts=T3,
    )
    del checkpoint["ain"]
    with pytest.raises(ChainError):
        verify_checkpoint(checkpoint, key_set=chain.key_set)


def test_a_tampered_checkpoint_does_not_verify(chain: Chain):
    checkpoint = checkpoint_for(
        chain.blocks,
        key=chain.issuer_key,
        issuer_key_id=chain.issuer_key.fingerprint,
        issuer=ISSUER,
        ts=T3,
    )
    checkpoint["tip_hash"] = chain.blocks[0]["hash"]
    with pytest.raises(ChainError) as excinfo:
        verify_checkpoint(checkpoint, key_set=chain.key_set)
    assert "does not verify" in excinfo.value.message


# --------------------------------------------------------------------------
# the consistency rule -- and truncation
# --------------------------------------------------------------------------


def _pin(chain: Chain, index: int, ts: str = T3) -> Pin:
    return Pin.from_checkpoint(
        checkpoint_for(
            chain.blocks,
            key=chain.issuer_key,
            issuer_key_id=chain.issuer_key.fingerprint,
            issuer=ISSUER,
            ts=ts,
            index=index,
        )
    )


def test_a_truncated_chain_still_verifies_which_is_why_pins_exist(chain: Chain):
    """Stated rather than glossed: the hash chain alone cannot see its own tail go."""
    verdict = verify_chain(chain.blocks[:2], key_set=chain.key_set)
    assert verdict.tip_index == 1


def test_tail_truncation_is_an_alarm_against_a_remembered_checkpoint(chain: Chain):
    pin = _pin(chain, 3)
    result = check_consistency(pin, blocks=chain.blocks[:2])
    assert result.verdict is Consistency.ALARM_ROLLBACK
    assert result.is_alarm
    with pytest.raises(ChainError):
        result.require_consistent()


def test_tail_truncation_is_an_alarm_against_a_shorter_checkpoint(chain: Chain):
    pin = _pin(chain, 3)
    shorter = checkpoint_for(
        chain.blocks,
        key=chain.issuer_key,
        issuer_key_id=chain.issuer_key.fingerprint,
        issuer=ISSUER,
        ts=T3,
        index=1,
    )
    assert check_consistency(pin, checkpoint=shorter).verdict is Consistency.ALARM_ROLLBACK


def test_a_fork_at_the_pinned_index_is_an_alarm(chain: Chain):
    pin = _pin(chain, 3)
    forked = dict(
        checkpoint_for(
            chain.blocks,
            key=chain.issuer_key,
            issuer_key_id=chain.issuer_key.fingerprint,
            issuer=ISSUER,
            ts=T3,
        )
    )
    forked["tip_hash"] = "b" * 64
    assert check_consistency(pin, checkpoint=forked).verdict is Consistency.ALARM_FORK


def test_a_rewritten_history_beneath_a_longer_chain_is_an_alarm(chain: Chain):
    pin = _pin(chain, 2)
    rewritten = list(chain.blocks)
    swapped = dict(rewritten[2])
    swapped["detail"] = dict(swapped["detail"], audience="https://evil.example.test")
    rewritten[2] = chain.reseal(swapped)
    result = check_consistency(pin, blocks=rewritten)
    assert result.verdict is Consistency.ALARM_REWRITE
    assert result.pin == pin


def test_a_confirmed_extension_advances_the_pin(chain: Chain):
    pin = _pin(chain, 1)
    tip = checkpoint_for(
        chain.blocks,
        key=chain.issuer_key,
        issuer_key_id=chain.issuer_key.fingerprint,
        issuer=ISSUER,
        ts=T3,
    )
    result = check_consistency(pin, checkpoint=tip, blocks=chain.blocks)
    assert result.verdict is Consistency.EXTENDED
    assert result.verdict.advances_pin
    assert result.pin.index == 3
    assert result.pin.tip_hash == chain.blocks[3]["hash"]


def test_a_longer_checkpoint_with_no_chain_does_not_advance_the_pin(chain: Chain):
    pin = _pin(chain, 1)
    tip = checkpoint_for(
        chain.blocks,
        key=chain.issuer_key,
        issuer_key_id=chain.issuer_key.fingerprint,
        issuer=ISSUER,
        ts=T3,
    )
    result = check_consistency(pin, checkpoint=tip)
    assert result.verdict is Consistency.UNCONFIRMED
    assert not result.verdict.advances_pin
    assert result.pin == pin


def test_a_heartbeat_at_the_same_tip_is_not_an_alarm(chain: Chain):
    pin = _pin(chain, 3, ts=T3)
    heartbeat = checkpoint_for(
        chain.blocks,
        key=chain.issuer_key,
        issuer_key_id=chain.issuer_key.fingerprint,
        issuer=ISSUER,
        ts="2026-03-04T09:00:00Z",
    )
    assert check_consistency(pin, checkpoint=heartbeat).verdict is Consistency.UNCHANGED


def test_nothing_retrievable_retains_the_pin(chain: Chain):
    pin = _pin(chain, 3)
    result = check_consistency(pin)
    assert result.verdict is Consistency.UNAVAILABLE
    assert not result.is_alarm
    assert result.pin == pin


def test_a_pin_yields_to_a_revocation_of_the_key_that_signed_it(chain: Chain):
    pin = _pin(chain, 3, ts=T3)
    assert not pin_survives_revocation(
        pin, revoked_key_id=pin.issuer_key_id, compromised_at=T0
    )
    assert pin_survives_revocation(
        pin, revoked_key_id=pin.issuer_key_id, compromised_at="2026-04-01T00:00:00Z"
    )
    assert pin_survives_revocation(
        pin, revoked_key_id=chain.root_key.fingerprint, compromised_at=T0
    )


# --------------------------------------------------------------------------
# storage: configurable root, fail-closed writes
# --------------------------------------------------------------------------


def test_the_store_root_is_configurable_and_has_no_compiled_in_path(tmp_path: Path):
    explicit = tmp_path / "elsewhere"
    store = LedgerStore(explicit)
    assert store.root == explicit
    assert store.chain_path(AIN).is_relative_to(explicit)


def test_the_default_root_comes_from_the_environment(store_root: Path):
    assert default_store_root() == store_root
    assert LedgerStore().root == store_root


def test_the_default_root_never_falls_back_to_a_posix_literal(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    for name in ledger_mod.STORE_ROOT_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    assert default_store_root() == tmp_path / "xdg" / "aida-id"
    monkeypatch.delenv("XDG_DATA_HOME")
    assert default_store_root().is_absolute()
    assert not str(default_store_root()).lower().startswith("c:\\var")


def test_a_chain_file_is_named_by_its_canonical_ain(store_root: Path):
    """A path is a lookup key, not a signed value, so input is normalized once
    at the boundary and the canonical form is what everything downstream sees."""
    store = LedgerStore()
    assert store.chain_path(AIN).name == f"{AIN}.chain"
    assert store.chain_path(AIN.replace("-", "").lower()).name == f"{AIN}.chain"
    assert store.chain_path(AIN.lower()).name == f"{AIN}.chain"
    with pytest.raises(ChainError):
        store.chain_path("not-an-ain")


def test_a_keychain_file_name_carries_no_reserved_characters(store_root: Path):
    name = LedgerStore().keychain_path("https://id.example.org:8443").name
    assert ":" not in name and "/" not in name


def test_append_and_verify_round_trip(chain: Chain, store_root: Path):
    store = LedgerStore()
    store.append(AIN, "binding", _binding_detail(chain.root_key), key=chain.issuer_key, ts=T0)
    store.append(
        AIN,
        "device_added",
        _device_detail(chain.root_key, chain.device_key, chain.dh_key),
        key=chain.issuer_key,
        ts=T1,
    )
    blocks = store.read(AIN)
    assert [block["index"] for block in blocks] == [0, 1]
    assert blocks[0]["prev_hash"] == ZERO_HASH
    assert blocks[1]["prev_hash"] == blocks[0]["hash"]
    verdict = store.verify(AIN, key_set=chain.key_set)
    assert verdict.tip_index == 1
    assert store.tip(AIN) == (1, blocks[1]["hash"])


def test_an_empty_store_reports_an_empty_tip(store_root: Path):
    store = LedgerStore()
    assert store.read(AIN) == []
    assert store.tip(AIN) == (-1, ZERO_HASH)


def test_a_stored_block_is_written_canonically(chain: Chain, store_root: Path):
    store = LedgerStore()
    block = store.append(
        AIN, "binding", _binding_detail(chain.root_key), key=chain.issuer_key, ts=T0
    )
    raw = store.chain_path(AIN).read_text(encoding="utf-8").strip()
    assert json.loads(raw) == block
    assert raw == json.dumps(block, sort_keys=True, separators=(",", ":"))


def test_an_append_that_cannot_be_flushed_fails_the_operation(
    chain: Chain, store_root: Path, monkeypatch: pytest.MonkeyPatch
):
    """v0 logged and continued; the observable result was a chain with no genesis."""
    store = LedgerStore()
    store.append(AIN, "binding", _binding_detail(chain.root_key), key=chain.issuer_key, ts=T0)
    before = store.chain_path(AIN).read_bytes()

    def refuse(_fd):
        raise OSError("no space left on device")

    monkeypatch.setattr(os, "fsync", refuse)
    with pytest.raises(LedgerWriteError):
        store.append(
            AIN,
            "device_added",
            _device_detail(chain.root_key, chain.device_key, chain.dh_key),
            key=chain.issuer_key,
            ts=T1,
        )
    monkeypatch.undo()
    assert store.chain_path(AIN).read_bytes() == before
    assert store.verify(AIN, key_set=chain.key_set).tip_index == 0


def test_an_append_into_an_unusable_location_raises_rather_than_logging(
    chain: Chain, store_root: Path
):
    store = LedgerStore()
    blocked = store.root / "ledger"
    blocked.parent.mkdir(parents=True, exist_ok=True)
    blocked.write_text("not a directory", encoding="utf-8")
    with pytest.raises(LedgerWriteError):
        store.append(
            AIN, "binding", _binding_detail(chain.root_key), key=chain.issuer_key, ts=T0
        )


def test_an_append_with_an_earlier_timestamp_is_refused(chain: Chain, store_root: Path):
    store = LedgerStore()
    store.append(AIN, "binding", _binding_detail(chain.root_key), key=chain.issuer_key, ts=T2)
    with pytest.raises(ChainError):
        store.append(
            AIN,
            "device_added",
            _device_detail(chain.root_key, chain.device_key, chain.dh_key),
            key=chain.issuer_key,
            ts=T0,
        )


def test_a_prebuilt_block_that_does_not_link_is_refused(chain: Chain, store_root: Path):
    # `chain.blocks[2]` is a `login` block, so the store declares the serving
    # mode charter section 9.5 requires for one; the subject here is the link
    # rule, and a chain that cannot record the block cannot exercise it.
    store = LedgerStore(serving=ledger_mod.SERVING_AUTHENTICATED)
    store.append_block(chain.blocks[0])
    with pytest.raises(ChainError):
        store.append_block(chain.blocks[2])
    assert store.append_block(chain.blocks[1])["index"] == 1


def test_a_malformed_chain_file_is_rejected_not_partially_read(
    chain: Chain, store_root: Path
):
    store = LedgerStore()
    store.append(AIN, "binding", _binding_detail(chain.root_key), key=chain.issuer_key, ts=T0)
    with store.chain_path(AIN).open("a", encoding="utf-8") as handle:
        handle.write("{not json\n")
    with pytest.raises(ChainError):
        store.read(AIN)


def test_a_pin_round_trips_through_the_store(chain: Chain, store_root: Path):
    store = LedgerStore()
    pin = _pin(chain, 3)
    store.write_pin(pin)
    assert store.read_pin(ISSUER, AIN) == pin
    assert store.read_pin(ISSUER, OTHER_AIN) is None


def test_a_checkpoint_round_trips_through_the_store(chain: Chain, store_root: Path):
    store = LedgerStore()
    checkpoint = checkpoint_for(
        chain.blocks,
        key=chain.issuer_key,
        issuer_key_id=chain.issuer_key.fingerprint,
        issuer=ISSUER,
        ts=T3,
    )
    store.write_checkpoint(checkpoint)
    assert store.read_checkpoint(AIN) == checkpoint
    assert verify_checkpoint(
        store.read_checkpoint(AIN), key_set=chain.key_set, subject=AIN
    )


def test_a_concurrent_append_cannot_produce_two_blocks_at_one_index(
    chain: Chain, store_root: Path
):
    """A lock held by a live writer keeps the second one out.

    The lock record names its holder and the instant it was taken, so this
    writes one that is live rather than the ownerless marker the first draft
    used -- an anonymous marker is now correctly treated as broken, which is
    the whole of B-7.
    """
    import os as _os
    import time as _time

    store = LedgerStore()
    path = store.chain_path(AIN)
    path.parent.mkdir(parents=True, exist_ok=True)
    lock = path.with_name(path.name + ".lock")
    lock.write_text(
        json.dumps({"pid": _os.getpid(), "taken_at": int(_time.time())}),
        encoding="utf-8",
    )
    try:
        with pytest.raises(LedgerWriteError):
            ledger_mod._exclusive(path, timeout=0.05).__enter__()
    finally:
        lock.unlink()


# --------------------------------------------------------------------------
# the published vectors, through the harness
# --------------------------------------------------------------------------


@pytest.fixture
def published_keychain(vector):
    blocks = [part.object for part in vector("V17").parts]
    if not blocks:
        pytest.skip("V17 publishes no blocks")
    return blocks


@pytest.fixture
def published_chain(vector):
    blocks = [part.object for part in vector("V15").parts]
    if not blocks:
        pytest.skip("V15 publishes no blocks")
    return blocks


@pytest.fixture
def published_key_set(published_keychain):
    return verify_keychain(published_keychain).key_set


def test_the_published_key_history_verifies(published_keychain, vector):
    verdict = verify_keychain(published_keychain)
    assert verdict.tip_index == len(published_keychain) - 1
    assert verdict.tip_hash == published_keychain[-1]["hash"]
    declared = vector("V17").get("tip")
    if declared:
        assert verdict.key_chain_tip == declared


@pytest.fixture
def published_gfpr_key(vector_set):
    """The `gfpr_key` of the policy in force on the published chain.

    Charter v1.6 §4.11 keys the guardian fingerprint under a member of the
    withheld guardian membership object, published in `VECTORS.md` §0.4's
    keyed-secret table and in V11's record and nowhere else. It is read through
    the harness; no literal reaches this suite.
    """
    key = vector_set.keyed_secrets.get("gfpr_key")
    if key is None:
        pytest.skip("the vector set publishes no gfpr_key")
    return key


def test_the_published_chain_verifies_under_the_published_key_history(
    published_chain, published_key_set, vector_set, published_gfpr_key
):
    guardians = {
        row["fingerprint"]: row["public_key"] for row in vector_set.key_material
    }
    verdict = verify_chain(
        published_chain,
        key_set=published_key_set,
        guardian_keys=guardians,
        gfpr_key=published_gfpr_key,
        require_guardian_keys=True,
    )
    assert verdict.tip_index == len(published_chain) - 1
    assert verdict.tip_hash == published_chain[-1]["hash"]
    assert verdict.unverified == ()


def test_every_published_block_hashes_to_its_published_hash(published_chain):
    for block in published_chain:
        assert block_hash(block) == block["hash"]


def test_every_published_block_reproduces_its_published_signing_bytes(vector):
    published = vector("V15")
    checked = 0
    for part in published.parts:
        if part.signing_bytes is None:
            continue
        checked += 1
        assert block_preimage(part.object) == part.signing_bytes
        declared = part.get("preimage_len")
        if declared:
            assert int(declared) == len(part.signing_bytes)
    if not checked:
        pytest.skip("V15 publishes no signing bytes")


def test_every_published_block_rebuilds_its_holder_preimages(
    published_chain, vector_set, published_gfpr_key
):
    keys = {row["fingerprint"]: row["public_key"] for row in vector_set.key_material}
    holder = ledger_mod.HolderKeys(
        require_guardian_keys=True, gfpr_key=published_gfpr_key
    )
    for public_key in keys.values():
        holder.learn(public_key)
        holder.learn_guardian(public_key)
    holder.root_key = published_chain[0]["detail"]["root_key"]
    rebuilt = 0
    for block in published_chain:
        for named in reconstruct_preimages(block):
            rebuilt += 1
            assert named.preimage.startswith(named.tag.encode() + b"\x00")
        if block["event"] == "rebind":
            holder.root_key = block["detail"]["new_root_key"]
        assert detail_conforms(block, keys=holder) == ()
    assert rebuilt >= 5


def test_the_published_chain_stays_inside_the_closed_vocabulary(published_chain):
    events = {block["event"] for block in published_chain}
    assert events <= set(EVENTS)
    assert len(events) >= 9


def test_the_published_guardian_signatures_are_unverified_without_their_keys(
    published_chain, published_key_set
):
    verdict = verify_chain(published_chain, key_set=published_key_set)
    rebinds = [b for b in published_chain if b["event"] == "rebind"]
    if not rebinds:
        pytest.skip("the published chain has no rebind block")
    assert verdict.unverified
    assert all("guardian_sigs" in member for member in verdict.unverified)


def test_the_published_checkpoints_verify_over_the_published_chain(
    vector, published_chain, published_key_set
):
    checkpoints = [
        part for part in vector("V16").parts if part.object and "tip_hash" in part.object
    ]
    if not checkpoints:
        pytest.skip("V16 publishes no checkpoints")
    ain = published_chain[0]["ain"]
    for part in checkpoints:
        checkpoint = part.object
        verify_checkpoint(checkpoint, key_set=published_key_set, subject=ain)
        assert checkpoint["tip_hash"] == published_chain[checkpoint["index"]]["hash"]


def test_a_published_checkpoint_commits_to_a_prefix_of_its_chain(
    vector, published_chain, published_key_set
):
    checkpoints = [
        part.object
        for part in vector("V16").parts
        if part.object and "tip_hash" in part.object
    ]
    if not checkpoints:
        pytest.skip("V16 publishes no checkpoints")
    earliest = min(checkpoints, key=lambda item: item["index"])
    prefix = published_chain[: earliest["index"] + 1]
    assert verify_chain(prefix, key_set=published_key_set).tip_hash == earliest["tip_hash"]


def test_truncating_the_published_chain_is_caught_by_the_published_tip_checkpoint(
    vector, published_chain, published_key_set
):
    checkpoints = [
        part.object
        for part in vector("V16").parts
        if part.object and "tip_hash" in part.object
    ]
    if not checkpoints:
        pytest.skip("V16 publishes no checkpoints")
    tip = max(checkpoints, key=lambda item: item["index"])
    pin = Pin.from_checkpoint(tip)
    truncated = published_chain[: tip["index"]]
    assert verify_chain(truncated, key_set=published_key_set).tip_index == tip["index"] - 1
    result = check_consistency(pin, blocks=truncated)
    assert result.verdict is Consistency.ALARM_ROLLBACK
    with pytest.raises(ChainError):
        result.require_consistent()


def test_tampering_with_a_published_middle_block_is_detected(
    published_chain, published_key_set
):
    middle = len(published_chain) // 2
    forged = list(published_chain)
    tampered = dict(forged[middle])
    tampered["ts"] = "2027-01-01T00:00:00Z"
    forged[middle] = tampered
    with pytest.raises(ChainError) as excinfo:
        verify_chain(forged, key_set=published_key_set)
    assert excinfo.value.index == middle


def test_tampering_with_the_published_genesis_is_detected(
    published_chain, published_key_set
):
    forged = list(published_chain)
    tampered = dict(forged[0])
    tampered["detail"] = dict(tampered["detail"], generation=1, bound_at="2026-08-04T12:19:51Z")
    forged[0] = tampered
    with pytest.raises(ChainError) as excinfo:
        verify_chain(forged, key_set=published_key_set)
    assert excinfo.value.index == 0


def test_an_index_lie_on_the_published_chain_is_detected(
    published_chain, published_key_set
):
    forged = list(published_chain)
    lying = dict(forged[2])
    lying["index"] = 9
    forged[2] = lying
    with pytest.raises(ChainError) as excinfo:
        verify_chain(forged, key_set=published_key_set)
    assert "position" in excinfo.value.rule


def test_the_published_chain_leaves_no_recovery_unresolved(published_chain):
    long_after = "2030-01-01T00:00:00Z"
    assert unresolved_recoveries(published_chain, now=long_after) == ()
    opened = [b for b in published_chain if b["event"] == "rebind_requested"]
    if not opened:
        pytest.skip("the published chain opens no recovery")
    stalled = [b for b in published_chain if b["event"] != "rebind"]
    assert unresolved_recoveries(stalled, now=long_after)


def test_the_published_blocks_are_signed_by_a_key_inside_its_window(
    published_chain, published_key_set
):
    for block in published_chain:
        key = published_key_set.check(block["issuer_key_id"], block["ts"])
        assert key.status in ("active", "retired")


def test_a_published_block_outside_its_keys_window_is_refused(
    published_chain, published_keychain
):
    verdict = verify_keychain(published_keychain)
    key = verdict.key_set.select(published_chain[0]["issuer_key_id"])
    narrowed = KeySet(
        [
            IssuerKey(
                key_id=key.key_id,
                public_key=key.public_key,
                not_before="2030-01-01T00:00:00Z",
            )
        ]
    )
    with pytest.raises(ChainError) as excinfo:
        verify_chain(published_chain, key_set=narrowed)
    assert "window" in excinfo.value.rule


def test_every_error_this_module_raises_names_its_rule(chain: Chain):
    with pytest.raises(AidaIdError) as excinfo:
        verify_chain(chain.blocks[1:], key_set=chain.key_set)
    assert excinfo.value.rule
    assert "[rule:" in str(excinfo.value)


# --------------------------------------------------------------------------
# Cluster B regressions: advisory revocation, revoked-key authority, the
# registry's signer column, the writer/verifier agreement, the recovery
# predicate's clock, the recovery invariants, and the chain lock.
#
# Every chain below is minted here from freshly generated keys. Nothing is
# transcribed from the published vector set and no timestamp is a literal
# taken from anywhere: `_shift` computes them all from one base instant.
# --------------------------------------------------------------------------

import time  # noqa: E402  (section-local, kept beside its use)
from datetime import timedelta  # noqa: E402

from aida_id.keys import derive_x25519_from_seed  # noqa: E402
from aida_id.tags import (  # noqa: E402
    REGISTRY,
    TAG_AGREEMENT,
    TAG_CANCEL,
    TAG_DEVICE_REVOKE,
    TAG_GUARDIANS,
    TAG_REBIND,
    Signer,
)
from aida_id.tags import row as tag_row  # noqa: E402
from aida_id.timefmt import SKEW_SECONDS, format_ts, parse_ts  # noqa: E402

BASE_TS = "2026-03-01T09:00:00Z"
_GENESIS_RULE = "genesis is block 0 and only block 0"


def _shift(ts: str, seconds: int) -> str:
    """A canonical timestamp `seconds` after `ts`, computed rather than typed."""
    return format_ts(parse_ts(ts) + timedelta(seconds=seconds))


def _device(seed: int) -> tuple[SigningKey, str]:
    key = SigningKey.generate()
    dh = derive_x25519_from_seed(bytes([seed]) * 32, label=f"device {seed}").public_key
    return key, dh


class Built:
    """A chain under construction, one issuer key and one live root key."""

    def __init__(self) -> None:
        self.issuer_key = SigningKey.generate()
        self.root_key = SigningKey.generate()
        self.blocks: list[dict] = []
        self.clock = BASE_TS

    @property
    def key_set(self) -> KeySet:
        return KeySet(
            [
                IssuerKey(
                    key_id=self.issuer_key.fingerprint,
                    public_key=self.issuer_key.public_key,
                    not_before=KEY_START,
                )
            ]
        )

    def tick(self, seconds: int = 60) -> str:
        self.clock = _shift(self.clock, seconds)
        return self.clock

    def nonce(self) -> str:
        return f"nonce-{len(self.blocks)}"

    def add(self, event: str, detail: dict, ts: str) -> dict:
        index = len(self.blocks)
        body = make_block(
            index=index,
            subject=AIN,
            issuer_key_id=self.issuer_key.fingerprint,
            event=event,
            detail=detail,
            ts=ts,
            prev_hash=self.blocks[-1]["hash"] if index else ZERO_HASH,
        )
        block = seal_block(body, self.issuer_key)
        self.blocks.append(block)
        return block

    def seal_unchecked(self, event: str, detail: dict, ts: str) -> dict:
        """Seal a block WITHOUT `make_block`'s row check, and append it.

        `add` goes through `make_block`, so the writer refuses a malformed
        `detail` before a block exists -- which is correct, and which would
        hide whether the *verifier* refuses it too. A block an attacker
        assembles by hand never passes through this package's writer, so a
        must-reject fixture that only ever fails at `make_block` proves the
        writer is careful and nothing about `verify_chain`. This is the forged
        block: hash and signature are real and cover the same bytes, and only
        the row check is skipped.
        """
        block = {
            "index": len(self.blocks),
            "ain": AIN,
            "issuer_key_id": self.issuer_key.fingerprint,
            "event": event,
            "detail": dict(detail),
            "ts": ts,
            "prev_hash": self.blocks[-1]["hash"] if self.blocks else ZERO_HASH,
        }
        sealed = seal_block(block, self.issuer_key)
        self.blocks.append(sealed)
        return sealed

    # -- the events these regressions need ---------------------------------

    def binding(self) -> dict:
        ts = self.clock
        statement = {
            "ain": AIN,
            "issuer": ISSUER,
            "root_key": self.root_key.public_key,
            "generation": 1,
            "bound_at": ts,
        }
        return self.add(
            "binding",
            {
                "issuer": ISSUER,
                "root_key": self.root_key.public_key,
                "generation": 1,
                "bound_at": ts,
                "binding_sig": self.root_key.sign(TAG_BINDING, statement, signer=Signer.ROOT_KEY),
            },
            ts,
        )

    def device_added(self, key: SigningKey, dh: str, ts: str | None = None) -> dict:
        ts = ts or self.tick()
        attestation = {
            "ain": AIN,
            "issuer": ISSUER,
            "id": key.fingerprint,
            "sign_key": key.public_key,
            "dh_key": dh,
            "added_at": ts,
        }
        return self.add(
            "device_added",
            {
                "issuer": ISSUER,
                "device_id": key.fingerprint,
                "sign_key": key.public_key,
                "dh_key": dh,
                "added_at": ts,
                "root_sig": self.root_key.sign(TAG_DEVICE, attestation, signer=Signer.ROOT_KEY),
            },
            ts,
        )

    def revoke_statement(self, target: str, ts: str) -> dict:
        return {
            "ain": AIN,
            "issuer": ISSUER,
            "target_device_id": target,
            "nonce": self.nonce(),
            "requested_at": ts,
        }

    def device_revoked(
        self,
        target: str,
        signer: SigningKey,
        revoked_by: str,
        ts: str | None = None,
        role: Signer = Signer.ROOT_KEY,
    ) -> dict:
        ts = ts or self.tick()
        statement = self.revoke_statement(target, ts)
        return self.add(
            "device_revoked",
            {
                "device_id": target,
                "revoked_at": ts,
                "authority": "root",
                "revoke_stmt": statement,
                "revoke_sig": signer.sign(TAG_DEVICE_REVOKE, statement, signer=role),
                "revoked_by": revoked_by,
            },
            ts,
        )

    def device_revoked_by_guardians(
        self, target: str, guardians: list, ts: str | None = None, *,
        forged: bool = False,
    ) -> dict:
        """The MUST-REJECT fixture: a `device_revoked` claiming `guardians`.

        Charter v1.5 deletes this authority from the event (Ruling 5), so the
        builder is kept as the thing the tree has to refuse rather than as a
        way to build a chain -- deleting it would erase the record that the
        branch existed and was once reachable.

        Two layers refuse it, and the fixture is built to reach the second.
        `.device_revoke`'s registry row no longer attributes a signature to a
        guardian role at all, so `sign(TAG_DEVICE_REVOKE, ...,
        signer=GUARDIAN_ROOT_KEY)` is a `PolicyError` before any block exists.
        The approvals are therefore minted under `Signer.ROOT_KEY`, which the
        row does name -- each guardian's key signing in its own right, real
        Ed25519 through `tags.py`, the strongest form of this block v1.5 still
        lets anyone construct. It is refused anyway, and that is the point.

        `forged=True` skips the writer's row check so the *verifier* is the
        thing under test; the default asserts the writer refuses it first.
        """
        ts = ts or self.tick()
        statement = self.revoke_statement(target, ts)
        detail = {
            "device_id": target,
            "revoked_at": ts,
            "authority": "guardians",
            "revoke_stmt": statement,
            "guardian_sigs": [
                {
                    "fpr": guardian.fingerprint,
                    "sig": guardian.sign(
                        TAG_DEVICE_REVOKE,
                        statement,
                        signer=Signer.ROOT_KEY,
                    ),
                }
                for guardian in guardians
            ],
        }
        if forged:
            return self.seal_unchecked("device_revoked", detail, ts)
        return self.add("device_revoked", detail, ts)

    def advisory_revoked(
        self, target: str, reason: str = "operational", ts: str | None = None
    ) -> dict:
        ts = ts or self.tick()
        return self.add(
            "device_revoked",
            {
                "device_id": target,
                "revoked_at": ts,
                "authority": "issuer",
                "reason": reason,
            },
            ts,
        )

    def guardian_policy(
        self,
        policy_seq: int,
        ts: str | None = None,
        *,
        threshold: int = 2,
        n: int = 3,
        effective_at: str | None = None,
    ) -> dict:
        """Publish a policy commitment. `effective_at` defaults to the block's `ts`.

        `threshold`, `n` and `effective_at` are parameters because Rulings 3 and
        4 make the published policy the thing every quorum is measured against,
        so a regression needs to move them independently of the block that
        exercises them.
        """
        ts = ts or self.tick()
        effective_at = effective_at or ts
        policy_hash = hashlib.sha256(f"policy {policy_seq}".encode()).hexdigest()
        # Charter v1.5: the tag signs the seven-member *public statement*, not
        # the withheld membership object, and `root_sig` MUST verify over it.
        # `issuer` is a REQUIRED member of the block because the statement
        # needs it and the block is all a mirror reader has.
        statement = {
            "ain": AIN,
            "issuer": ISSUER,
            "policy_seq": policy_seq,
            "threshold": threshold,
            "n": n,
            "effective_at": effective_at,
            "policy_hash": policy_hash,
        }
        return self.add(
            "guardian_policy",
            {
                "recovery_id": f"policy-{policy_seq}",
                "issuer": ISSUER,
                "policy_hash": policy_hash,
                "policy_seq": policy_seq,
                "threshold": threshold,
                "n": n,
                "effective_at": effective_at,
                "root_sig": self.root_key.sign(
                    TAG_GUARDIANS, statement, signer=Signer.ROOT_KEY
                ),
            },
            ts,
        )

    def rebind(
        self,
        recovery_id: str,
        guardians: list,
        *,
        request: dict,
        policy_hash: str,
        threshold: int,
        new_root: SigningKey | None = None,
        ts: str | None = None,
        method: str = "guardian_recovery",
        effective_at_delay: int = ledger_mod.REBIND_DELAY_SECONDS,
    ) -> SigningKey:
        """Execute `request`'s recovery, returning the new root key.

        Everything the block declares about the policy -- `policy_hash` and
        `threshold` -- is a parameter, because the whole of Ruling 4 is that a
        block declaring them is not evidence for them.

        `effective_at_delay` is charter section 10.5.2's fixed 259 200 s and is
        a parameter for the same reason: F5-01's whole finding is that this
        helper wrote `quorum_at == effective_at == executed_at`, which made the
        rule untestable and was then quoted as the reason not to land it. It
        defaults to the conforming value, so every rebind in this suite carries
        the delay unless a test is about not carrying it.
        """
        ts = ts or self.tick()
        new_root = new_root or SigningKey.generate()
        opened = request["detail"]
        statement = {
            "ain": AIN,
            "issuer": ISSUER,
            "new_root_key": new_root.public_key,
            "generation": opened["generation"],
            "requested_at": opened["requested_at"],
            "expires_at": opened["expires_at"],
            "recovery_id": recovery_id,
        }
        new_binding = {
            "ain": AIN,
            "issuer": ISSUER,
            "root_key": new_root.public_key,
            "generation": opened["generation"],
            "bound_at": ts,
        }
        self.add(
            "rebind",
            {
                "method": method,
                "recovery_id": recovery_id,
                "generation": opened["generation"],
                "old_root_fpr": self.root_key.fingerprint,
                "new_root_key": new_root.public_key,
                "policy_hash": policy_hash,
                "threshold": threshold,
                "statement": statement,
                "guardian_sigs": [
                    {
                        "fpr": guardian.fingerprint,
                        "sig": guardian.sign(TAG_REBIND, statement, signer=Signer.GUARDIAN_ROOT_KEY),
                    }
                    for guardian in guardians
                ],
                "pop_sig": new_root.sign(TAG_REBIND, statement, signer=Signer.NEW_ROOT_KEY),
                "binding_sig": new_root.sign(TAG_BINDING, new_binding, signer=Signer.ROOT_KEY),
                "bound_at": ts,
                "requested_at": opened["requested_at"],
                "quorum_at": ts,
                "effective_at": _shift(ts, effective_at_delay),
                "executed_at": ts,
            },
            ts,
        )
        return new_root

    def trust_event(
        self,
        granted_by: str = "automatic",
        *,
        old: int = 0,
        new: int = 2,
        event: str = "first_login",
        ts: str | None = None,
    ) -> dict:
        ts = ts or self.tick()
        return self.add(
            "trust_event",
            {"event": event, "old": old, "new": new, "granted_by": granted_by},
            ts,
        )

    def login(self, device_id: str, ts: str | None = None) -> dict:
        ts = ts or self.tick()
        return self.add(
            "login",
            {"audience": "https://members.example.test", "device_id": device_id},
            ts,
        )

    def rebind_requested(
        self,
        recovery_id: str,
        generation: int = 2,
        window: int = 7 * 24 * 3600,
        ts: str | None = None,
    ) -> dict:
        ts = ts or self.tick()
        return self.add(
            "rebind_requested",
            {
                "recovery_id": recovery_id,
                "requested_at": ts,
                "expires_at": _shift(ts, window),
                "generation": generation,
                "guardian_count": 3,
            },
            ts,
        )

    def rebind_cancelled(
        self,
        recovery_id: str,
        actor: SigningKey,
        actor_class: str = "device",
        ts: str | None = None,
        *,
        fpr: str | None = None,
    ) -> dict:
        """A veto. `fpr` is the actor's fingerprint under section 3.2's rule.

        A device-class `actor_fpr` is the unkeyed `FPR(K)`, which is the
        default; a guardian-class one is `GFPR(gfpr_key, K)` under the policy
        in force at this block, which no builder can compute for the caller
        because the key is the caller's. Passing the unkeyed value for a
        guardian is a real chain a verifier has to leave in `unverified`, so
        the parameter is how a test says which of the two it is writing.
        """
        ts = ts or self.tick()
        statement = {
            "ain": AIN,
            "issuer": ISSUER,
            "recovery_id": recovery_id,
            "cancelled_at": ts,
            "nonce": self.nonce(),
        }
        return self.add(
            "rebind_cancelled",
            {
                "recovery_id": recovery_id,
                "cancelled_at": ts,
                "actor_class": actor_class,
                "cancel_stmt": statement,
                "cancel_sig": actor.sign(TAG_CANCEL, statement, signer=Signer.GUARDIAN_ROOT_KEY),
                "actor_fpr": fpr or actor.fingerprint,
            },
            ts,
        )


def _one_device_chain() -> tuple[Built, SigningKey]:
    built = Built()
    built.binding()
    key, dh = _device(1)
    built.device_added(key, dh)
    return built, key


# -- B-1: an issuer-authority revocation is advisory ------------------------


def test_an_issuer_authority_revocation_leaves_the_device_active():
    """Charter section 9: a verifier MUST NOT by itself invalidate a device."""
    built, device = _one_device_chain()
    built.advisory_revoked(device.fingerprint, "operational")
    verdict = verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert verdict.active_devices == (device.fingerprint,)
    assert verdict.devices[device.fingerprint].revoked_at is None
    advisory = verdict.advisory_revocations[device.fingerprint]
    assert advisory.reason == "operational"
    assert advisory.index == 2
    assert advisory.device_id == device.fingerprint


def test_a_device_advisorily_revoked_by_its_issuer_can_be_re_attested():
    """An advisory retires nothing, so the holder can re-attest the same key."""
    built, device = _one_device_chain()
    built.advisory_revoked(device.fingerprint)
    _unused, dh = _device(1)
    built.device_added(device, dh)
    verdict = verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert verdict.active_devices == (device.fingerprint,)
    assert verdict.advisory_revocations == {}


def test_a_holder_authority_revocation_still_retires_the_identifier():
    """The correction MUST NOT reach root- or guardian-authorized revocations."""
    built, device = _one_device_chain()
    built.device_revoked(
        device.fingerprint, built.root_key, built.root_key.fingerprint
    )
    verdict = verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert verdict.active_devices == ()
    assert verdict.devices[device.fingerprint].revoked_at is not None
    _unused, dh = _device(1)
    built.device_added(device, dh)
    with pytest.raises(ChainError) as excinfo:
        verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert "re-added" in excinfo.value.message


# -- B-2: a revoked device key authorizes nothing ---------------------------


def test_a_revoked_device_cannot_authorize_a_further_revocation():
    """Device 1 is revoked at index 3 and used at index 4 to revoke device 2."""
    built = Built()
    built.binding()
    first, first_dh = _device(1)
    second, second_dh = _device(2)
    built.device_added(first, first_dh)
    built.device_added(second, second_dh)
    built.device_revoked(
        first.fingerprint, built.root_key, built.root_key.fingerprint
    )
    built.device_revoked(second.fingerprint, first, first.fingerprint)
    with pytest.raises(ChainError) as excinfo:
        verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert excinfo.value.index == 4
    assert "revoked device key authorizes nothing" in excinfo.value.rule


def test_a_revoked_device_cannot_veto_a_recovery():
    """The same authority, reached through `rebind_cancelled.actor_fpr`."""
    built = Built()
    built.binding()
    first, first_dh = _device(3)
    built.device_added(first, first_dh)
    built.device_revoked(
        first.fingerprint, built.root_key, built.root_key.fingerprint
    )
    built.rebind_requested("recovery-a")
    built.rebind_cancelled("recovery-a", first)
    with pytest.raises(ChainError) as excinfo:
        verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert excinfo.value.index == 4
    assert "revoked device key authorizes nothing" in excinfo.value.rule


# -- B-3: the registry's signer column is read, not decoration --------------


def _signing_chain() -> Built:
    """One block of every event that names a holder signature, on one chain.

    Returns the builder rather than the blocks, so a caller can reach the
    issuer key set and hold the corpus to being a chain that verifies.
    """
    built = Built()
    built.binding()
    first, first_dh = _device(4)
    second, second_dh = _device(5)
    built.device_added(first, first_dh)
    built.device_added(second, second_dh)
    guardians = [SigningKey.generate() for _ in range(2)]
    policy = built.guardian_policy(1, threshold=2, n=3)
    built.device_revoked(
        first.fingerprint, built.root_key, built.root_key.fingerprint
    )
    # `second` used to leave the set by a guardians-authority revocation. That
    # authority is gone (Ruling 5), and `device_revoked` is still represented
    # here by the root-authority block above, which is now the only branch that
    # names a signature at all. The guardian keys stay: they sign the `rebind`
    # below, which is where `Signer.GUARDIAN_ROOT_KEY` still belongs.
    signed_at = built.tick()
    agreement = {
        "type": "agreement",
        "ain": AIN,
        "issuer": ISSUER,
        "agreement_id": "terms-v1",
        "doc_sha256": hashlib.sha256(b"the terms").hexdigest(),
        "signed_at": signed_at,
    }
    built.add(
        "agreement_signed",
        {
            "agreement": agreement,
            "root_sig": built.root_key.sign(TAG_AGREEMENT, agreement, signer=Signer.ROOT_KEY),
        },
        signed_at,
    )
    third, third_dh = _device(6)
    built.device_added(third, third_dh)
    built.rebind_requested("recovery-b")
    built.rebind_cancelled("recovery-b", third)

    requested_at = built.tick()
    expires_at = _shift(requested_at, 7 * 24 * 3600)
    built.add(
        "rebind_requested",
        {
            "recovery_id": "recovery-c",
            "requested_at": requested_at,
            "expires_at": expires_at,
            "generation": 2,
            "guardian_count": 3,
        },
        requested_at,
    )
    new_root = SigningKey.generate()
    executed_at = built.tick()
    statement = {
        "ain": AIN,
        "issuer": ISSUER,
        "new_root_key": new_root.public_key,
        "generation": 2,
        "requested_at": requested_at,
        "expires_at": expires_at,
        "recovery_id": "recovery-c",
    }
    new_binding = {
        "ain": AIN,
        "issuer": ISSUER,
        "root_key": new_root.public_key,
        "generation": 2,
        "bound_at": executed_at,
    }
    built.add(
        "rebind",
        {
            "method": "guardian_recovery",
            "recovery_id": "recovery-c",
            "generation": 2,
            "old_root_fpr": built.root_key.fingerprint,
            "new_root_key": new_root.public_key,
            "policy_hash": policy["detail"]["policy_hash"],
            "threshold": policy["detail"]["threshold"],
            "statement": statement,
            "guardian_sigs": [
                {
                    "fpr": guardian.fingerprint,
                    "sig": guardian.sign(TAG_REBIND, statement, signer=Signer.GUARDIAN_ROOT_KEY),
                }
                for guardian in guardians
            ],
            "pop_sig": new_root.sign(TAG_REBIND, statement, signer=Signer.NEW_ROOT_KEY),
            "binding_sig": new_root.sign(TAG_BINDING, new_binding, signer=Signer.ROOT_KEY),
            "bound_at": executed_at,
            "requested_at": requested_at,
            # Section 10.5.2's fixed relation, between two members of this one
            # block: the corpus has to be a chain that verifies.
            "quorum_at": executed_at,
            "effective_at": _shift(executed_at, ledger_mod.REBIND_DELAY_SECONDS),
            "executed_at": executed_at,
        },
        executed_at,
    )
    return built


def _signing_blocks() -> list[dict]:
    return _signing_chain().blocks


def test_every_named_signature_role_is_in_its_registry_row():
    """A row and a call site can no longer disagree without this failing."""
    events = set()
    checked = 0
    for block in _signing_blocks():
        for named in reconstruct_preimages(block):
            checked += 1
            events.add(block["event"])
            assert named.signers, f"{block['event']}.{named.member} names no signer role"
            assert set(named.signers) <= set(tag_row(named.tag).signers), (
                f"{block['event']}.{named.member} claims {named.signers},"
                f" outside {tag_row(named.tag).signers}"
            )
    assert checked >= 8
    assert events == {
        "binding",
        "device_added",
        "device_revoked",
        "agreement_signed",
        "guardian_policy",
        "rebind_cancelled",
        "rebind",
    }


def test_the_signature_corpus_is_a_chain_that_actually_verifies():
    """The corpus claims to be one block of every signing event; hold it to that.

    Before Ruling 3 and Ruling 4 it carried a guardian revocation with no
    published policy and a `rebind` naming a commitment nothing had published,
    and nothing noticed because the corpus is only ever walked for its
    preimages. A corpus that could not verify is a trap for the next reader.
    """
    built = _signing_chain()
    verdict = verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert verdict.generation == 2
    assert verdict.guardian_policy is not None


def test_the_device_revoke_row_no_longer_names_the_guardian_role():
    """Ruling 5 / charter v1.5 section 3.1: the column narrows back to two roles.

    Replaces `test_the_device_revoke_row_names_the_guardian_role`, which
    asserted the v1.4 widening. The second half is the guard against an
    over-broad edit: `Signer.GUARDIAN_ROOT_KEY` stays in the enum and stays on
    `.rebind` and `.cancel`, where recovery still lives, and no published count
    moves.
    """
    assert tuple(tag_row(TAG_DEVICE_REVOKE).signers) == (
        Signer.ROOT_KEY,
        Signer.DEVICE_KEY,
    )
    assert Signer.GUARDIAN_ROOT_KEY in tag_row(TAG_REBIND).signers
    assert Signer.GUARDIAN_ROOT_KEY in tag_row(TAG_CANCEL).signers
    # Charter v1.6 registers `aida-id.v1.withdrawal` as the eighteenth tag
    # (section 3.1, section 9.13). This line is one of the "every site stating
    # them moves in the same round" sites, and it was missed when the registry
    # moved -- which is the defect section 0.5 exists to catch, reproduced
    # inside our own repair. Charter v1.7 moves it again, to twenty-one, with
    # the three anchor tags (`.anchor`, `.link_proof`, `.play`).
    assert len(REGISTRY) == 21


# -- A-4: the `guardians` authority leaves `device_revoked` (Ruling 5) -------


def _names_the_deleted_authority(error: ChainError) -> None:
    """The refusal is the row's closed set, not a quorum and not a signature."""
    assert "device_revoked.detail.authority" in error.message
    assert "'guardians'" in error.message
    assert "['issuer', 'root']" in error.message
    assert error.rule == "detail carries exactly the members its event's row lists"


def test_a_guardians_authority_revocation_is_no_longer_a_permitted_value():
    """Charter v1.5 section 1 / 3.1: `authority` is `{root, issuer}` and nothing else.

    This is the chain that VERIFIED before this ruling: a `guardian_policy` in
    force at the block's `ts` declaring `threshold: 1`, and one approval
    against it, which is the quorum Ruling 3 demanded. Red before the edit and
    green after, which is the only proof that matters here -- a chain that was
    already refused for its quorum would prove nothing about the branch being
    gone.
    """
    built, device, _policy = _guarded_chain(threshold=1, n=1)
    forged = built.device_revoked_by_guardians(
        device.fingerprint, [SigningKey.generate()], forged=True
    )
    assert forged["detail"]["authority"] == "guardians"
    with pytest.raises(ChainError) as excinfo:
        verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    _names_the_deleted_authority(excinfo.value)


def test_the_writer_refuses_a_guardians_authority_revocation_too():
    """The same block, offered to `make_block` instead of to the verifier."""
    built, device, _policy = _guarded_chain(threshold=1, n=1)
    with pytest.raises(ChainError) as excinfo:
        built.device_revoked_by_guardians(
            device.fingerprint, [SigningKey.generate()]
        )
    _names_the_deleted_authority(excinfo.value)


def test_a_device_revoked_block_may_not_carry_guardian_sigs():
    """`guardian_sigs` is not a member of any `device_revoked` branch.

    `authority: "root"`, a complete and correct root revocation, plus a
    well-formed `guardian_sigs` array alongside it. Section 9.6's whitelist
    rejects it on sight as an unregistered member, so there is no route by
    which a `device_revoked` block carries guardian approvals at all.
    """
    built, device = _one_device_chain()
    ts = built.tick()
    statement = built.revoke_statement(device.fingerprint, ts)
    guardian = SigningKey.generate()
    detail = {
        "device_id": device.fingerprint,
        "revoked_at": ts,
        "authority": "root",
        "revoke_stmt": statement,
        "revoke_sig": built.root_key.sign(
            TAG_DEVICE_REVOKE, statement, signer=Signer.ROOT_KEY
        ),
        "revoked_by": built.root_key.fingerprint,
        "guardian_sigs": [
            {
                "fpr": guardian.fingerprint,
                "sig": guardian.sign(
                    TAG_DEVICE_REVOKE, statement, signer=Signer.ROOT_KEY
                ),
            }
        ],
    }
    built.seal_unchecked("device_revoked", detail, ts)
    with pytest.raises(ChainError) as excinfo:
        verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert "unregistered: ['guardian_sigs']" in excinfo.value.message


def test_a_root_authority_revocation_without_a_revoked_by_moves_no_state():
    """The slack A-4 left behind, closed: absence must not skip the check.

    `_state_device_revoked` guarded the `revoked_by` liveness check with
    `if revoked_by is not None`, and that guard was load-bearing while the
    `guardians` branch existed -- that branch carried no `revoked_by`. With the
    branch gone the guard can only ever *skip* the check that decides whether
    the revoking key was live, which is standing rule 1's exact shape: the
    omitted member removing the check.

    The row's whitelist makes it unreachable from `verify_chain`, so the
    handler is called directly. That is the point: a second whitelist is not
    what makes a state rule safe, and this is the layer that retires the
    identifier.
    """
    built, device = _one_device_chain()
    verdict = verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    holder = ledger_mod.HolderKeys()
    holder.root_key = built.root_key.public_key
    state = ledger_mod._ChainState()
    state.devices.update(verdict.devices)
    block = {"ts": built.clock}
    detail = {
        "device_id": device.fingerprint,
        "revoked_at": built.clock,
        "authority": "root",
    }
    with pytest.raises(ChainError) as excinfo:
        ledger_mod._STATE_RULES["device_revoked"](block, detail, holder, state, 2)
    assert "revoked_by" in excinfo.value.message
    assert state.devices[device.fingerprint].revoked_at is None
    assert device.fingerprint not in state.retired_device_ids


def test_a_device_revoked_block_names_no_guardian_preimage():
    """`_device_revoked_preimages` has no guardian fan-out left to reach.

    The forged block carries `guardian_sigs` and no `revoke_sig`. This test is
    one of the two that prove Ruling 5 did not regress, and its property is
    unchanged: **no guardian preimage is ever produced from this block.**

    What changed is the answer that establishes it. It used to assert
    `reconstruct_preimages(...) == ()`; after Ruling 15(a) the call raises,
    because the row's enum and member checks run before any builder does. The
    assertion is converted rather than deleted or weakened -- *refused* is a
    stronger answer than *empty*, and the fan-out returning would still show
    here, as a set of named signatures instead of a refusal.
    """
    built, device = _one_device_chain()
    forged = built.device_revoked_by_guardians(
        device.fingerprint, [SigningKey.generate()], forged=True
    )
    with pytest.raises(ChainError) as excinfo:
        reconstruct_preimages(forged)
    assert "guardians" in excinfo.value.message


# -- B-4: the writer refuses what its own verifier would reject -------------


def test_the_writer_refuses_a_second_binding_block(chain: Chain, store_root: Path):
    """Deterministic twin of the reviewer's F-02: two sequential genesis appends."""
    store = LedgerStore()
    detail = _binding_detail(chain.root_key)
    store.append(AIN, "binding", detail, key=chain.issuer_key, ts=T0)
    with pytest.raises(ChainError) as excinfo:
        store.append(AIN, "binding", detail, key=chain.issuer_key, ts=T1)
    assert excinfo.value.rule == _GENESIS_RULE
    assert len(store.read(AIN)) == 1


def _refusal_rule(action) -> str | None:
    """The rule a rejection names, or None when the action was accepted."""
    try:
        action()
    except ChainError as exc:
        return exc.rule
    return None


def _agree(writer: str | None, verifier: str | None, where: str) -> bool:
    """The writer never accepts what the verifier rejects for a genesis reason.

    Nor does it reject what the verifier accepts. When the verifier rejects for
    some *other* reason the two are unconstrained: `append` does not run
    `_advance_state`, so a login naming an unknown device stays a verify-time
    rejection, and that is not what this corpus is about.
    """
    if verifier == _GENESIS_RULE:
        assert writer == _GENESIS_RULE, f"{where}: verifier {verifier}, writer {writer}"
        return True
    if verifier is None:
        assert writer is None, f"{where}: verifier accepted, writer said {writer}"
    return False


def test_append_and_verify_chain_agree_on_one_corpus(chain: Chain, store_root: Path):
    """At index 0 and at index 1, the writer's genesis verdict is the verifier's.

    Scoped to the genesis predicate, which is the position-dependent rule the
    writer was missing. `append` still does not run `_advance_state`, so the
    later state rules (a login naming an unknown device, say) remain verify-time
    only and are deliberately not what this corpus compares.
    """
    details = {
        "binding": _binding_detail(chain.root_key),
        "device_added": _device_detail(chain.root_key, chain.device_key, chain.dh_key),
        "login": {
            "audience": "https://members.example.test",
            "device_id": chain.device_id,
        },
        "trust_event": {
            "event": "first_login",
            "old": 0,
            "new": 1,
            "granted_by": "automatic",
        },
        "ain_recheck": {"old_ain": AIN, "new_ain": AIN},
    }
    assert set(details) <= set(EVENTS)
    genesis = chain.blocks[0]
    genesis_rule_seen = 0
    for event in sorted(details):
        detail = details[event]
        # The corpus compares the *writer's* refusal rule against the
        # *verifier's*, and section 9.5's serving rule is deliberately not a
        # chain-validity rule -- a chain carrying a `login` block is valid;
        # serving it publicly is what is forbidden -- so the writer declares a
        # serving mode rather than the corpus asserting a disagreement that is
        # by design.
        store = LedgerStore(
            store_root / f"corpus-{event}-0", serving=ledger_mod.SERVING_AUTHENTICATED
        )
        writer_at_0 = _refusal_rule(
            lambda: store.append(AIN, event, detail, key=chain.issuer_key, ts=T0)
        )
        block_at_0 = seal_block(
            make_block(
                index=0,
                subject=AIN,
                issuer_key_id=chain.issuer_key.fingerprint,
                event=event,
                detail=detail,
                ts=T0,
                prev_hash=ZERO_HASH,
            ),
            chain.issuer_key,
        )
        verifier_at_0 = _refusal_rule(
            lambda: verify_chain([block_at_0], key_set=chain.key_set)
        )
        genesis_rule_seen += _agree(writer_at_0, verifier_at_0, f"{event} at index 0")

        later = LedgerStore(
            store_root / f"corpus-{event}-1", serving=ledger_mod.SERVING_AUTHENTICATED
        )
        later.append_block(genesis)
        writer_at_1 = _refusal_rule(
            lambda: later.append(AIN, event, detail, key=chain.issuer_key, ts=T1)
        )
        block_at_1 = seal_block(
            make_block(
                index=1,
                subject=AIN,
                issuer_key_id=chain.issuer_key.fingerprint,
                event=event,
                detail=detail,
                ts=T1,
                prev_hash=genesis["hash"],
            ),
            chain.issuer_key,
        )
        verifier_at_1 = _refusal_rule(
            lambda: verify_chain([genesis, block_at_1], key_set=chain.key_set)
        )
        genesis_rule_seen += _agree(writer_at_1, verifier_at_1, f"{event} at index 1")
    assert genesis_rule_seen >= 4, "the corpus never reached the genesis rule"


# -- B-5: `unresolved_recoveries` takes a clock ----------------------------


def test_an_open_immature_recovery_is_not_reported_unresolved():
    """A recovery inside its approval window is open, not unresolved."""
    built, _device_key = _one_device_chain()
    requested_at = built.tick()
    built.rebind_requested("recovery-open", window=3600, ts=requested_at)
    assert unresolved_recoveries(built.blocks, now=requested_at) == ()
    assert unresolved_recoveries(built.blocks, now=_shift(requested_at, 3600)) == ()


def test_a_matured_unresolved_recovery_is_reported():
    built, _device_key = _one_device_chain()
    requested_at = built.tick()
    built.rebind_requested("recovery-open", window=3600, ts=requested_at)
    expires_at = _shift(requested_at, 3600)
    matured = _shift(expires_at, ledger_mod.REBIND_DELAY_SECONDS + SKEW_SECONDS + 1)
    assert unresolved_recoveries(built.blocks, now=matured) == ("recovery-open",)


def test_unresolved_recoveries_refuses_to_report_without_a_clock():
    built, _device_key = _one_device_chain()
    with pytest.raises(TypeError):
        unresolved_recoveries(built.blocks)


def test_a_rebind_requested_without_a_canonical_expiry_is_malformed():
    built, _device_key = _one_device_chain()
    built.rebind_requested("recovery-open")
    broken = list(built.blocks)
    tail = dict(broken[-1])
    tail["detail"] = {
        name: value for name, value in tail["detail"].items() if name != "expires_at"
    }
    broken[-1] = tail
    with pytest.raises(ChainError):
        unresolved_recoveries(broken, now=_shift(BASE_TS, 10 * 24 * 3600))


def test_a_block_without_a_recovery_id_is_skipped_not_a_type_error():
    built, _device_key = _one_device_chain()
    assert unresolved_recoveries(built.blocks, now=_shift(BASE_TS, 3600)) == ()


# -- B-6: the two unenforced recovery invariants ---------------------------


def test_policy_seq_never_goes_backwards():
    built, _device_key = _one_device_chain()
    built.guardian_policy(5)
    built.guardian_policy(2)
    with pytest.raises(ChainError) as excinfo:
        verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert excinfo.value.index == 3
    assert "policy_seq" in excinfo.value.message


def test_a_cancellation_names_a_recovery_that_was_opened():
    built, device = _one_device_chain()
    built.rebind_cancelled("never-opened", device)
    with pytest.raises(ChainError) as excinfo:
        verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert excinfo.value.index == 2
    assert "never-opened" in excinfo.value.message


def test_a_device_added_after_the_request_may_not_veto_it():
    """Charter section 10: a device attested after `requested_at` cannot veto."""
    built, _first = _one_device_chain()
    built.rebind_requested("recovery-late")
    latecomer, dh = _device(7)
    built.device_added(latecomer, dh)
    built.rebind_cancelled("recovery-late", latecomer)
    with pytest.raises(ChainError) as excinfo:
        verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert excinfo.value.index == 4
    assert "veto" in excinfo.value.rule or "veto" in excinfo.value.message


def test_a_device_added_before_the_request_may_veto_it():
    """Guards against over-correcting: the ordinary veto still works."""
    built, first = _one_device_chain()
    built.rebind_requested("recovery-ok")
    built.rebind_cancelled("recovery-ok", first)
    verdict = verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert verdict.open_recoveries == ()
    assert verdict.policy_seq == 0


def test_the_policy_sequence_and_open_recoveries_reach_the_verdict():
    built, _first = _one_device_chain()
    built.guardian_policy(1)
    built.guardian_policy(4)
    built.rebind_requested("recovery-still-open")
    verdict = verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert verdict.policy_seq == 4
    assert verdict.open_recoveries == ("recovery-still-open",)


# -- B-7: the chain lock has an owner and a staleness rule -----------------


def test_a_dead_writers_chain_lock_does_not_block_forever(
    chain: Chain, store_root: Path
):
    """A process that died holding the lock must not kill the AIN.

    **Converted, not weakened, for Ruling 7 (A-7).** The property is unchanged
    and is the one that matters: a crashed writer is not a permanent denial of
    service on one identity. What changed is the *evidence* that establishes
    it. The record used to carry an hour-old `taken_at` and the lock was broken
    by subtracting this process's wall clock from another process's -- the
    subtraction that broke every live lock in a deployment on an NTP step and
    made every lock unbreakable on a backward one.

    A lock is now debris because the deciding process can itself prove the
    holder is gone: the record names **this host** and a pid the platform
    probe says is absent. The record still carries `taken_at`, which is now
    what it should always have been -- evidence for an operator reading a
    broken lock, read by nothing that decides.
    """
    store = LedgerStore()
    path = store.chain_path(AIN)
    path.parent.mkdir(parents=True, exist_ok=True)
    lock = path.with_name(path.name + ".lock")
    dead = dict(store_mod.process_identity())
    dead["pid"] = 999999
    dead["start"] = None
    # The record carries an ownership token because every record a real holder
    # publishes carries one, and the break re-proves ownership against it. A
    # tokenless record is no longer breakable -- `_unlink_if_token` refuses a
    # proof satisfied by the absence of the thing it proves -- so a fixture
    # without one would be testing a lock no deployment can produce.
    lock.write_text(
        json.dumps(
            {**dead, "token": "a-dead-writers-lock-token", "taken_at": int(time.time()) - 3600}
        ),
        encoding="utf-8",
    )
    assert store_mod.holder_liveness(dead) == "dead"
    block = store.append(
        AIN, "binding", _binding_detail(chain.root_key), key=chain.issuer_key, ts=T0
    )
    assert block["index"] == 0
    assert len(store.read(AIN)) == 1


def test_a_live_chain_lock_still_serializes_writers(chain: Chain, store_root: Path):
    """Guards against over-correcting: a fresh lock is not broken."""
    store = LedgerStore()
    path = store.chain_path(AIN)
    path.parent.mkdir(parents=True, exist_ok=True)
    lock = path.with_name(path.name + ".lock")
    lock.write_text(
        json.dumps({"pid": os.getpid(), "taken_at": int(time.time())}),
        encoding="utf-8",
    )
    with pytest.raises(LedgerWriteError):
        with ledger_mod._exclusive(path, timeout=0.2):
            pass


# --------------------------------------------------------------------------
# Cluster A regressions (round 2): the policy in force is the thing a quorum
# is measured against, and a login is a record the chain may contradict.
#
# Every chain here is minted from freshly generated keys and every timestamp
# is computed by `_shift` from one base instant. No value is transcribed from
# the published vector set.
# --------------------------------------------------------------------------


def _guarded_chain(
    *, threshold: int = 3, n: int = 5, effective_at: str | None = None
) -> tuple[Built, SigningKey, dict]:
    """binding, device_added, guardian_policy -- and the policy block itself."""
    built, device = _one_device_chain()
    policy = built.guardian_policy(
        1, threshold=threshold, n=n, effective_at=effective_at
    )
    return built, device, policy


# -- A-1, CONVERTED by A-4: the branch these six constrained is now gone -----
#
# Ruling 3 bound a guardians-authority revocation to the policy the chain
# published, and these six tests are the record of that. Charter v1.5 answers
# the same question by deleting the authority (Ruling 5), so each one now
# asserts that its chain is refused for the *authority* rather than for the
# quorum. They are converted and not deleted: deleting them would erase the
# record that this branch existed, was reachable, and retired an identifier
# permanently on signatures nobody could verify. Every one of them is a chain
# that got further into the verifier before this edit than it does after it.
#
# The device-state outcomes these once asserted -- retirement, `revoked_at`,
# the burned identifier -- are held by
# `test_a_holder_authority_revocation_still_retires_the_identifier` on the
# `root` branch, which is where charter v1.5 leaves them. The
# `policy_in_force` predicate itself is unchanged and is exercised by the
# `rebind` tests below, which are now its only caller.


def test_a_guardian_authority_revocation_needs_a_published_policy():
    """Converted. N1's chain: one self-minted keypair and no policy anywhere.

    Once accepted outright, then refused for its missing policy, and now
    refused one step earlier -- before any state handler runs -- for naming an
    authority the event no longer has.
    """
    built, device = _one_device_chain()
    built.device_revoked_by_guardians(
        device.fingerprint, [SigningKey.generate()], forged=True
    )
    with pytest.raises(ChainError) as excinfo:
        verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert excinfo.value.index == 2
    _names_the_deleted_authority(excinfo.value)


def test_a_guardian_authority_revocation_meets_the_published_threshold():
    """Converted. One approval against a published `threshold: 3`.

    Ruling 3 refused this for the quorum. There is no quorum rule on this event
    any more, and there must not be a *weaker* one: the refusal has to name the
    authority, so a reader can tell the branch is closed rather than merely
    hard to satisfy.
    """
    built, device, _policy = _guarded_chain(threshold=3, n=5)
    built.device_revoked_by_guardians(
        device.fingerprint, [SigningKey.generate()], forged=True
    )
    with pytest.raises(ChainError) as excinfo:
        verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert excinfo.value.index == 3
    assert excinfo.value.rule != "k-of-n quorum"
    _names_the_deleted_authority(excinfo.value)


def test_a_guardian_authority_revocation_with_a_full_quorum_no_longer_retires():
    """Converted, and it is the one that changes meaning rather than message.

    Three approvals against a published `threshold: 3` was the accepted chain
    under Ruling 3 -- it retired the identifier and reported all three
    approvals in `unverified`, which is to say it took the identity on
    signatures that verified zero times. Under charter v1.5 it is refused, and
    the device it named is still active on the chain that refused it.
    """
    built, device, _policy = _guarded_chain(threshold=3, n=5)
    guardians = [SigningKey.generate() for _ in range(3)]
    built.device_revoked_by_guardians(device.fingerprint, guardians, forged=True)
    with pytest.raises(ChainError) as excinfo:
        verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    _names_the_deleted_authority(excinfo.value)
    before = verify_chain(built.blocks[:-1], key_set=built.key_set, subject=AIN)
    assert before.active_devices == (device.fingerprint,)


def test_a_policy_not_yet_effective_is_not_in_force():
    """Converted. The pending-policy chain is refused for the authority now.

    `policy_in_force`'s no-skew boundary is charter v1.5 section 9 and is still
    enforced -- on `rebind`, which is its only caller. See
    `test_a_rebind_against_a_policy_not_yet_effective_is_refused`.
    """
    built, device = _one_device_chain()
    later = _shift(built.clock, 7 * 24 * 3600)
    built.guardian_policy(1, threshold=1, n=1, effective_at=later)
    built.device_revoked_by_guardians(
        device.fingerprint, [SigningKey.generate()], forged=True
    )
    with pytest.raises(ChainError) as excinfo:
        verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    _names_the_deleted_authority(excinfo.value)


def test_a_policy_effective_at_the_instant_is_in_force():
    """Converted. The instant-boundary chain, which used to be accepted.

    The predicate it exercised -- inclusive at `effective_at == ts` -- is
    asserted directly against `_ChainState.policy_in_force` here, because no
    `device_revoked` block reaches it any more and a rule with no test is a
    rule the next round deletes.
    """
    built, device = _one_device_chain()
    at = built.tick()
    built.guardian_policy(1, at, threshold=1, n=1, effective_at=at)
    built.device_revoked_by_guardians(
        device.fingerprint, [SigningKey.generate()], ts=at, forged=True
    )
    with pytest.raises(ChainError) as excinfo:
        verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    _names_the_deleted_authority(excinfo.value)

    state = ledger_mod._ChainState()
    state.policies.append(
        ledger_mod.GuardianPolicy(
            policy_seq=1,
            policy_hash=hashlib.sha256(b"policy 1").hexdigest(),
            threshold=1,
            n=1,
            effective_at=at,
            recovery_id="policy-1",
            index=2,
        )
    )
    assert state.policy_in_force(at) is not None
    assert state.policy_in_force(_shift(at, -1)) is None


def test_the_policy_in_force_is_the_highest_sequence_that_has_taken_effect():
    """Converted. Two policies, the higher one pending, and no `device_revoked`.

    The chain keeps both `guardian_policy` blocks and drops the revocation that
    used to demonstrate which one governed. What it now asserts is the verdict:
    `policy_seq` reports the highest published sequence and
    `guardian_policy` reports the one actually in force at the tip, and they
    disagree -- which is the distinction `ChainVerdict` carries two members to
    make, and which survives Ruling 5 untouched.
    """
    built, _device = _one_device_chain()
    built.guardian_policy(1, threshold=1, n=1)
    pending_from = _shift(built.clock, 7 * 24 * 3600)
    built.guardian_policy(2, threshold=5, n=5, effective_at=pending_from)
    verdict = verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert verdict.policy_seq == 2
    assert verdict.guardian_policy is not None
    assert verdict.guardian_policy.policy_seq == 1


# -- A-2: a rebind proves its quorum against the policy in force ------------


def test_a_rebind_names_the_policy_the_chain_published():
    """N2: a `policy_hash` no block on this chain ever published."""
    built, _device, _policy = _guarded_chain(threshold=3, n=5)
    request = built.rebind_requested("recovery-n2")
    built.rebind(
        "recovery-n2",
        [SigningKey.generate()],
        request=request,
        policy_hash=hashlib.sha256(b"a commitment nobody published").hexdigest(),
        threshold=1,
    )
    with pytest.raises(ChainError) as excinfo:
        verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert "policy_hash" in excinfo.value.message


def test_a_rebind_with_a_matching_hash_and_a_lowered_threshold_is_refused():
    """The block's own `threshold` is not evidence for the quorum it needs."""
    built, _device, policy = _guarded_chain(threshold=3, n=5)
    request = built.rebind_requested("recovery-low")
    built.rebind(
        "recovery-low",
        [SigningKey.generate()],
        request=request,
        policy_hash=policy["detail"]["policy_hash"],
        threshold=1,
    )
    with pytest.raises(ChainError) as excinfo:
        verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert "threshold" in excinfo.value.message


def test_a_rebind_meets_the_published_threshold():
    """Two approvals against a published `threshold: 3`.

    This one is refused before any chain state exists: `_check_rebind`'s
    self-consistency count sees `2 < 3` at construction, which is the cheap
    rejection Ruling 4 deliberately keeps. It therefore passes against the
    unrepaired tree too, and it is recorded as a pin rather than claimed as a
    regression. The quorum rule that needs the chain is the one the test above
    exercises, where the block's own numbers agree with each other and
    disagree with the policy the chain published.
    """
    built, _device, policy = _guarded_chain(threshold=3, n=5)
    request = built.rebind_requested("recovery-two")
    with pytest.raises(ChainError) as excinfo:
        built.rebind(
            "recovery-two",
            [SigningKey.generate(), SigningKey.generate()],
            request=request,
            policy_hash=policy["detail"]["policy_hash"],
            threshold=3,
        )
    assert excinfo.value.rule == "k-of-n quorum"


def test_a_rebind_on_a_chain_with_no_policy_is_refused():
    """Absence of the deciding input is a refusal, never the permissive answer."""
    built, _device = _one_device_chain()
    request = built.rebind_requested("recovery-none")
    built.rebind(
        "recovery-none",
        [SigningKey.generate()],
        request=request,
        policy_hash=hashlib.sha256(b"whatever").hexdigest(),
        threshold=1,
    )
    with pytest.raises(ChainError) as excinfo:
        verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert "no guardian policy in force" in excinfo.value.message


def test_a_rebind_against_a_policy_not_yet_effective_is_refused():
    """Charter v1.5 section 9: `effective_at <= ts`, inclusive, with NO skew.

    The policy is published a week ahead of the block that would exercise it.
    `rebind` is the only caller of `policy_in_force` left after Ruling 5, so
    the no-skew boundary the charter rules on is exercised here or nowhere.
    """
    built, _device = _one_device_chain()
    pending_from = _shift(built.clock, 7 * 24 * 3600)
    policy = built.guardian_policy(
        1, threshold=1, n=1, effective_at=pending_from
    )
    request = built.rebind_requested("recovery-pending")
    built.rebind(
        "recovery-pending",
        [SigningKey.generate()],
        request=request,
        policy_hash=policy["detail"]["policy_hash"],
        threshold=1,
    )
    with pytest.raises(ChainError) as excinfo:
        verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert "no guardian policy in force" in excinfo.value.message


def test_a_rebind_against_the_policy_in_force_is_accepted():
    """Guards the new code path: everything matching, a full quorum."""
    built, device, policy = _guarded_chain(threshold=3, n=5)
    request = built.rebind_requested("recovery-ok")
    new_root = built.rebind(
        "recovery-ok",
        [SigningKey.generate() for _ in range(3)],
        request=request,
        policy_hash=policy["detail"]["policy_hash"],
        threshold=3,
    )
    verdict = verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert verdict.generation == 2
    assert verdict.root_key == new_root.public_key
    assert verdict.devices == {}
    assert verdict.open_recoveries == ()


def test_a_rebind_may_carry_its_own_recovery_timeline_effective_at():
    """`rebind.effective_at` is `quorum_at + 72 h`, not the policy's instant.

    Charter section 10.5.2 fixes `effective_at = quorum_at + 259200`, and the
    published chain's `rebind` carries an `effective_at` two months after its
    policy's. The two members share a name and nothing else, so the policy
    check MUST NOT compare them -- see the note in `_state_rebind`.
    """
    built, _device, policy = _guarded_chain(threshold=2, n=3)
    request = built.rebind_requested("recovery-timeline")
    quorum_at = built.tick()
    executed_at = _shift(quorum_at, 72 * 3600)
    built.clock = executed_at
    built.rebind(
        "recovery-timeline",
        [SigningKey.generate() for _ in range(2)],
        request=request,
        policy_hash=policy["detail"]["policy_hash"],
        threshold=2,
        ts=executed_at,
    )
    tail = built.blocks[-1]["detail"]
    assert tail["effective_at"] != policy["detail"]["effective_at"]
    verdict = verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert verdict.generation == 2


def test_a_rebind_restates_the_requested_at_the_chain_published():
    """The sweep's own find: `requested_at` was restated and never compared.

    `_close_recovery` has always returned the `requested_at` the
    `rebind_requested` block published and `_state_rebind` discarded it, so the
    executing block could name a different instant than the one the chain
    opened -- the same shape as the threshold, one member over. Charter section
    9.5's reason applies verbatim: a value the issuer would restate is a value
    the issuer could restate differently.
    """
    built, _device, policy = _guarded_chain(threshold=2, n=3)
    request = built.rebind_requested("recovery-drift")
    moved = dict(request["detail"])
    moved["requested_at"] = _shift(moved["requested_at"], -3600)
    built.rebind(
        "recovery-drift",
        [SigningKey.generate() for _ in range(2)],
        request={"detail": moved},
        policy_hash=policy["detail"]["policy_hash"],
        threshold=2,
    )
    with pytest.raises(ChainError) as excinfo:
        verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert "requested_at" in excinfo.value.message


# -- A-3: a login may not name a device the chain has revoked ---------------


def test_a_login_block_may_not_name_a_revoked_device():
    """N4: a record the chain contradicts, which `verify_chain` rejects."""
    built, device = _one_device_chain()
    built.device_revoked(
        device.fingerprint, built.root_key, built.root_key.fingerprint
    )
    built.login(device.fingerprint)
    with pytest.raises(ChainError) as excinfo:
        verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert excinfo.value.index == 3
    assert "after it was revoked" in excinfo.value.message
    assert excinfo.value.rule == "a revoked device key authorizes nothing"


def test_a_login_naming_a_device_the_chain_never_introduced_says_so():
    """The two messages stay distinct: an operator needs to know which chain."""
    built, _device = _one_device_chain()
    built.login(SigningKey.generate().fingerprint)
    with pytest.raises(ChainError) as excinfo:
        verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert "without an attestation" in excinfo.value.message


def test_a_login_by_a_device_carrying_only_an_advisory_is_still_accepted():
    """An issuer advisory retires nothing, so it cannot bar a login either."""
    built, device = _one_device_chain()
    built.advisory_revoked(device.fingerprint)
    built.login(device.fingerprint)
    verdict = verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert verdict.active_devices == (device.fingerprint,)


# --------------------------------------------------------------------------
# FIX-ORDERS-3 Cluster B
# --------------------------------------------------------------------------


# -- B-7: `rebind.detail.method` is a controlled vocabulary (Ruling 12) -----


@pytest.mark.parametrize(
    "method",
    ["guardians", "channel_recovery", "enrollment", "ANYTHING AT ALL"],
)
def test_a_rebind_method_outside_the_vocabulary_is_refused(method):
    """Charter section 10.4: v1 defines exactly one value, `guardian_recovery`.

    Section 10.6's disjoint-evidence argument leans on it in terms -- *`method`
    has no value a channel could ever write* -- and an uncontrolled controlled
    vocabulary is a record the chain cannot contradict.
    """
    built = Built()
    built.binding()
    device, dh = _device(1)
    built.device_added(device, dh)
    policy = built.guardian_policy(1, threshold=2, n=3)
    request = built.rebind_requested("recovery-method")
    guardians = [SigningKey.generate(), SigningKey.generate()]
    with pytest.raises(ChainError):
        built.rebind(
            "recovery-method",
            guardians,
            request=request,
            policy_hash=policy["detail"]["policy_hash"],
            threshold=2,
            method=method,
        )


def _method_writers() -> dict[Path, set[str]]:
    """Every rebind `method` literal written in the package and in this suite.

    Read out of the sources rather than restated, so the pin below cannot be
    satisfied by editing its own line.
    """
    package = Path(ledger_mod.__file__).parent
    suite = Path(__file__).parent
    found: dict[Path, set[str]] = {}
    for root in (package, suite):
        for path in sorted(root.glob("*.py")):
            written = set(
                re.findall(
                    r'"method":\s*"([^"]*)"', path.read_text(encoding="utf-8")
                )
            )
            if written:
                found[path] = written
    return found


def test_the_demo_chain_and_the_test_chain_agree_on_method():
    """A structural pin: the package's worked example and this suite agree.

    `demo.py` wrote `guardians` and this suite writes `guardian_recovery`, and
    both chains verified, so nothing in the tree could say which was
    conforming. The value is read out of the sources rather than restated, so
    the pin cannot be satisfied by editing this line.

    **It scans every `.py` under `aida_id/` and `tests_v1/`, not `demo.py`
    alone.** As first written it globbed `demo.py`, passed green, and left
    `test_end_to_end.py`'s third writer erroring out twenty-nine tests: a pin
    that covers one of three writers is decoration, which is the sentence this
    project already applies to `TagRow.signers` and to a wall-clock ratio.
    """
    writers = _method_writers()
    assert writers, "nothing in the tree writes a rebind method"
    allowed = set(EVENTS["rebind"].enums["method"])
    offenders = {
        path.name: sorted(values - allowed)
        for path, values in writers.items()
        if values - allowed
    }
    assert offenders == {}
    assert set().union(*writers.values()) == allowed


# -- B-11: `granted_by` accepts a value charter section 8.5 forbids ---------


@pytest.mark.parametrize(
    "granted_by",
    [
        "AIDA-2C4T-8HJ1-KP60-5",
        "NGT5X-TR2GF-8D629-NGYRM-HDE66",
        "moderator#1234",
        "@moderator",
        "a moderator",
    ],
)
def test_granted_by_refuses_an_ain_a_fingerprint_and_a_handle(granted_by):
    """Charter section 8.5 (v1.6): `"automatic"` or a keyed 128-bit actor tag.

    Sorting an issuer's chains by `granted_by` otherwise yields every decision
    a moderator ever made, permanently, publicly, with timestamps -- a profile
    of a person who is not the subject of the record.
    """
    built = Built()
    built.binding()
    with pytest.raises(ChainError) as excinfo:
        built.trust_event(granted_by=granted_by)
    assert "granted_by" in excinfo.value.message


def test_granted_by_accepts_the_reserved_literal_and_a_keyed_actor_tag():
    """The guard against over-correcting into "no actor may be recorded"."""
    import base64

    tag = base64.urlsafe_b64encode(bytes(range(16))).decode().rstrip("=")
    built = Built()
    built.binding()
    built.trust_event(granted_by="automatic")
    built.trust_event(granted_by=tag)
    verify_chain(built.blocks, key_set=built.key_set, subject=AIN)


# -- B-10: `reconstruct_preimages` answers neutrally where the row refuses --


def test_reconstruct_preimages_refuses_a_block_the_row_forbids():
    """Ruling 15(a): a public export MUST NOT answer *nothing to verify*.

    The block is the one Ruling 5 deleted -- `device_revoked` carrying
    `authority: "guardians"` and a `guardian_sigs` array -- assembled past the
    writer. `verify_chain` and `detail_conforms` both refuse it; this function
    returned `()`, which a third-party auditor holding only the block reads as
    *this block names no holder signature*.
    """
    built = Built()
    built.binding()
    device, dh = _device(1)
    built.device_added(device, dh)
    guardians = [SigningKey.generate(), SigningKey.generate()]
    forged = built.device_revoked_by_guardians(
        device.fingerprint, guardians, forged=True
    )
    with pytest.raises(ChainError):
        reconstruct_preimages(forged)


def test_reconstruct_preimages_still_answers_nothing_for_an_advisory_block():
    """The empty tuple keeps exactly one meaning: the row names no signature."""
    built = Built()
    built.binding()
    device, dh = _device(1)
    built.device_added(device, dh)
    advisory = built.advisory_revoked(device.fingerprint)
    assert reconstruct_preimages(advisory) == ()


# --------------------------------------------------------------------------
# B-5 (Ruling 11): the third site of the unverifiable-quorum class
#
# `_state_rebind_cancelled`'s `guardian` branch returned before every check
# the `device` branch runs, so ONE self-minted keypair cancelled a recovery --
# on a chain that had published no guardian policy at all. The checkable half
# is the policy-in-force rule Rulings 3 and 4 established and the other two
# sites already enforce; the unclosable half (whether the entry came from the
# committed set) is charter section 10 P6d part 4 and stays in
# `PENDING-FIXES.md`.
# --------------------------------------------------------------------------

_POLICY_IN_FORCE_RULE = (
    "a guardian quorum is measured against the policy the chain published"
)
_ONE_RECOVERY_RULE = "a recovery_id is opened once and resolved once"
_POLICY_MONOTONIC_RULE = "policy_seq only ever increases"
_MONTH = 30 * 24 * 3600


def _stalled_recovery(
    *, policy_effective_in: int | None = None, threshold: int = 3, n: int = 5
) -> tuple[Built, SigningKey, str]:
    """binding, one device, an OPTIONAL policy, and one open recovery.

    `policy_effective_in` is seconds after the policy block's own `ts`; `None`
    publishes no policy at all, which is the chain the reviewer measured a
    self-minted guardian veto being ACCEPTED on.
    """
    built = Built()
    built.binding()
    device, dh = _device(1)
    built.device_added(device, dh)
    if policy_effective_in is not None:
        at = built.tick()
        built.guardian_policy(
            1,
            at,
            threshold=threshold,
            n=n,
            effective_at=_shift(at, policy_effective_in),
        )
    built.rebind_requested("recovery-veto")
    return built, device, "recovery-veto"


def test_a_guardian_veto_needs_a_policy_in_force():
    """The reviewer's chain: a genuine threshold-3-of-5 policy, not yet
    effective, and a guardian veto whose `ts` precedes its `effective_at`.

    One self-minted keypair, one veto, ACCEPTED before this ruling -- against
    a policy the chain published and had not yet brought into force, so the
    approval was asserted by a set that provably did not yet exist.
    """
    built, _device_key, recovery_id = _stalled_recovery(policy_effective_in=_MONTH)
    built.rebind_cancelled(recovery_id, SigningKey.generate(), "guardian")
    with pytest.raises(ChainError) as excinfo:
        verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert excinfo.value.rule == _POLICY_IN_FORCE_RULE


def test_a_guardian_veto_on_a_chain_with_no_policy_is_refused():
    """N1's own argument, unanswered on this branch until now: a
    guardians-authority act on a chain with no published guardian set asserts
    approval by a set that provably does not exist.
    """
    built, _device_key, recovery_id = _stalled_recovery(policy_effective_in=None)
    built.rebind_cancelled(recovery_id, SigningKey.generate(), "guardian")
    with pytest.raises(ChainError) as excinfo:
        verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert excinfo.value.rule == _POLICY_IN_FORCE_RULE


def test_a_fabricated_veto_does_not_silence_unresolved_recoveries():
    """The consequence, asserted directly.

    `unresolved_recoveries` is documented as *the whole of what a third party
    reading the chain can see about a stalled recovery*, and charter section
    12.3 R13 leans on it. A fabricated guardian veto made a stalled recovery
    read as resolved, so the function returned `()` -- the compensating control
    surviving as prose while the machine-readable predicate the charter defines
    for it did not.
    """
    built, _device_key, recovery_id = _stalled_recovery(policy_effective_in=None)
    lawful = list(built.blocks)
    much_later = _shift(built.clock, _MONTH)
    built.rebind_cancelled(recovery_id, SigningKey.generate(), "guardian")

    # This is exactly what the fabricated veto buys, and it is why the refusal
    # below is the control: the predicate reads the chain, and a chain nobody
    # will accept cannot silence it.
    assert unresolved_recoveries(built.blocks, now=much_later) == ()
    with pytest.raises(ChainError):
        verify_chain(built.blocks, key_set=built.key_set, subject=AIN)

    verify_chain(lawful, key_set=built.key_set, subject=AIN)
    assert unresolved_recoveries(lawful, now=much_later) == (recovery_id,)


def test_a_guardian_veto_against_a_policy_in_force_still_cancels():
    """The guard against over-correcting into "a guardian can never veto".

    Charter section 10 gives a guardian the veto and an implementation may not
    delete an authority the charter grants. The signature still lands in
    `ChainVerdict.unverified`, because v1 publishes no guardian public keys and
    this ruling does not pretend otherwise.
    """
    built, _device_key, recovery_id = _stalled_recovery(policy_effective_in=0)
    built.rebind_cancelled(recovery_id, SigningKey.generate(), "guardian")
    verdict = verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert verdict.open_recoveries == ()
    assert any("cancel_sig" in member for member in verdict.unverified)


# --------------------------------------------------------------------------
# B-6 (Ruling 14): `guardian_policy.recovery_id` governs nothing
#
# The member is REQUIRED, is stored on `GuardianPolicy`, and was read by
# nothing: `state.open_recoveries` was populated by `_state_rebind_requested`
# alone, so BOTH forms of the veto charter v1.2 amended the schema to make
# constructible were refused with *"never opened by a rebind_requested
# block"*. A vetoed policy came into force anyway.
# --------------------------------------------------------------------------


def _pending_policy(
    *, incumbent: bool, seq: int = 1, pending_in: int = _MONTH
) -> tuple[Built, SigningKey, dict, str]:
    """binding, one device, an OPTIONAL policy in force, and one PENDING policy.

    `incumbent` publishes a policy that is already effective, which is what a
    *guardian* veto needs: charter section 10.3.2 gives the veto to "any
    existing guardian", and on a chain publishing its first policy there is no
    existing guardian set for a veto to come from.
    """
    built = Built()
    built.binding()
    device, dh = _device(1)
    built.device_added(device, dh)
    published = seq
    if incumbent:
        built.guardian_policy(seq, threshold=1, n=1)
        published = seq + 1
    at = built.tick()
    pending = built.guardian_policy(
        published,
        at,
        threshold=5,
        n=5,
        effective_at=_shift(at, pending_in),
    )
    return built, device, pending, pending["detail"]["recovery_id"]


def test_a_device_may_veto_a_pending_guardian_policy():
    """Charter section 10.3.2's one bullet against "steal the phrase, quietly
    swap in your own guardians" -- which had no conforming artifact behind it.

    The veto verifies, and the vetoed policy never comes into force: the chain
    is walked past the pending policy's own `effective_at` and the policy in
    force at the tip is still the incumbent.
    """
    built, device, pending, recovery_id = _pending_policy(incumbent=True)
    built.rebind_cancelled(recovery_id, device, "device")
    built.trust_event(ts=_shift(pending["detail"]["effective_at"], 3600))
    verdict = verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert verdict.guardian_policy is not None
    assert verdict.guardian_policy.policy_seq == 1
    assert verdict.policy_seq == 2
    assert verdict.open_recoveries == ()


def test_a_guardian_may_veto_a_pending_guardian_policy():
    """Section 10.3.2 gives the veto to an existing guardian as well."""
    built, _device_key, pending, recovery_id = _pending_policy(incumbent=True)
    built.rebind_cancelled(recovery_id, SigningKey.generate(), "guardian")
    built.trust_event(ts=_shift(pending["detail"]["effective_at"], 3600))
    verdict = verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert verdict.guardian_policy is not None
    assert verdict.guardian_policy.policy_seq == 1
    assert any("cancel_sig" in member for member in verdict.unverified)


def test_a_pending_policy_nobody_vetoes_still_comes_into_force():
    """The guard against the ruling swallowing the ordinary case."""
    built, _device_key, pending, _recovery_id = _pending_policy(incumbent=True)
    built.trust_event(ts=_shift(pending["detail"]["effective_at"], 3600))
    verdict = verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert verdict.guardian_policy is not None
    assert verdict.guardian_policy.policy_seq == 2


def test_a_veto_of_an_already_effective_policy_is_refused():
    """A veto lands only while the policy is pending.

    An already-effective policy is not a pending publication, and section
    10.3.2's mechanism is for a pending one. Letting it land would give any one
    device a retroactive cancel of a policy the chain has been operating under.
    """
    built = Built()
    built.binding()
    device, dh = _device(1)
    built.device_added(device, dh)
    policy = built.guardian_policy(1, threshold=1, n=1)
    built.rebind_cancelled(policy["detail"]["recovery_id"], device, "device")
    with pytest.raises(ChainError) as excinfo:
        verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert "effective" in excinfo.value.message


def test_a_rebind_may_not_close_a_policy_opener():
    """A `rebind` naming a policy's `recovery_id` would close a policy opener
    and rotate the root key on the strength of it."""
    built = Built()
    built.binding()
    device, dh = _device(1)
    built.device_added(device, dh)
    policy = built.guardian_policy(1, threshold=1, n=1)
    request = built.rebind_requested("recovery-real")
    built.rebind(
        policy["detail"]["recovery_id"],
        [SigningKey.generate()],
        request=request,
        policy_hash=policy["detail"]["policy_hash"],
        threshold=1,
    )
    with pytest.raises(ChainError) as excinfo:
        verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert excinfo.value.rule == _ONE_RECOVERY_RULE
    assert "policy opener" in excinfo.value.message


def test_a_cancelled_policy_does_not_release_its_policy_seq():
    """The phrase-thief race: `policy_seq` does not roll back on a cancel.

    A cancelled policy still consumed its sequence number and the holder
    republishes higher. A rollback would let the thief re-take the number the
    veto just spent, which is the race charter section 10 says supersession
    loses.
    """
    built, device, pending, recovery_id = _pending_policy(incumbent=False)
    built.rebind_cancelled(recovery_id, device, "device")
    seq = pending["detail"]["policy_seq"]

    rolled_back = Built()
    rolled_back.issuer_key = built.issuer_key
    rolled_back.root_key = built.root_key
    rolled_back.blocks = list(built.blocks)
    rolled_back.clock = built.clock
    rolled_back.guardian_policy(seq, threshold=1, n=1)
    with pytest.raises(ChainError) as excinfo:
        verify_chain(rolled_back.blocks, key_set=built.key_set, subject=AIN)
    assert excinfo.value.rule == _POLICY_MONOTONIC_RULE

    built.guardian_policy(seq + 1, threshold=1, n=1)
    verdict = verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert verdict.policy_seq == seq + 1
    assert verdict.guardian_policy is not None
    assert verdict.guardian_policy.policy_seq == seq + 1


def test_the_two_recovery_id_namespaces_cannot_collide():
    """`_state_rebind_requested`'s duplicate-id refusal covers both openers.

    A `rebind_requested` re-using a published policy's `recovery_id` would
    otherwise put two openers under one name and let one closer resolve the
    wrong one.
    """
    built = Built()
    built.binding()
    device, dh = _device(1)
    built.device_added(device, dh)
    policy = built.guardian_policy(1, threshold=1, n=1)
    built.rebind_requested(policy["detail"]["recovery_id"])
    with pytest.raises(ChainError) as excinfo:
        verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert excinfo.value.rule == _ONE_RECOVERY_RULE


def test_a_policy_opener_never_appears_in_unresolved_recoveries():
    """`unresolved_recoveries` continues to read `rebind_requested` alone.

    A published policy is not a stalled recovery, and reporting one as matured
    would train an operator to ignore the one signal charter section 12.3 R13
    says a third party has.
    """
    built = Built()
    built.binding()
    device, dh = _device(1)
    built.device_added(device, dh)
    built.guardian_policy(1, threshold=1, n=1)
    verdict = verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
    assert verdict.open_recoveries == ()
    assert unresolved_recoveries(built.blocks, now=_shift(built.clock, _MONTH)) == ()


# --------------------------------------------------------------------------
# B-9 (Ruling 13 item 2): the keyed guardian fingerprint
#
# Charter v1.6 section 4.11. Section 4.11's fingerprint was an unsalted,
# unkeyed SHA-256 and section 9.4 publishes every identity's `root_key` in the
# clear in its own genesis block, so `FPR(root_key)` over an issuer's chains
# was one table and every guardian fingerprint resolved to an AIN by lookup.
# Exactly two members move to the keyed construction:
# `rebind.detail.guardian_sigs[].fpr` and a guardian-class
# `rebind_cancelled.detail.actor_fpr`.
# --------------------------------------------------------------------------


def _published_fingerprints(blocks) -> tuple[set[str], set[str]]:
    """(keyed, unkeyed) fingerprints named by a chain, read out of the blocks.

    The split is charter section 3.2's, applied member by member rather than
    restated: `aida-id.v1.gfpr` takes `guardian_sigs[].fpr` and a
    guardian-class `actor_fpr`; `aida-id.v1.fpr` keeps `issuer_key_id`,
    `device_id`, `revoked_by`, `old_root_fpr` and a device-class `actor_fpr`.
    """
    keyed: set[str] = set()
    unkeyed: set[str] = set()
    for block in blocks:
        detail = block["detail"]
        unkeyed.add(block["issuer_key_id"])
        if block["event"] == "device_added":
            unkeyed.add(detail["device_id"])
        elif block["event"] == "device_revoked" and "revoked_by" in detail:
            unkeyed.add(detail["revoked_by"])
        elif block["event"] == "rebind":
            unkeyed.add(detail["old_root_fpr"])
            keyed.update(entry["fpr"] for entry in detail["guardian_sigs"])
        elif block["event"] == "rebind_cancelled":
            target = keyed if detail["actor_class"] == "guardian" else unkeyed
            target.add(detail["actor_fpr"])
    return keyed, unkeyed


def test_a_guardian_fingerprint_is_not_reproducible_from_a_published_root_key(
    published_chain, vector_set, published_gfpr_key
):
    """The paper's assertion [A17], run as a library test.

    It builds the dictionary the attack uses -- `FPR(K)` over every public key
    the vector set publishes, which is the same table an observer builds by
    fetching an issuer's chains -- and shows that it resolves **none** of the
    on-chain guardian fingerprints. The second half is what stops that being a
    property of a dictionary that resolves nothing: the same table still
    resolves the fingerprints that are *supposed* to resolve.
    """
    from aida_id.keys import fingerprint as unkeyed_fingerprint
    from aida_id.keys import guardian_fingerprint

    published = [row["public_key"] for row in vector_set.key_material]
    dictionary = {unkeyed_fingerprint(key) for key in published}
    keyed_index = {guardian_fingerprint(published_gfpr_key, key) for key in published}

    keyed, unkeyed = _published_fingerprints(published_chain)
    assert keyed, "the published chain names no guardian fingerprint"

    # The attack, run for real.
    assert keyed & dictionary == set()
    # ... and the same table is not simply useless.
    assert unkeyed <= dictionary
    # ... while the party holding the withheld membership object still resolves
    # every guardian entry, which is the property the construction keeps.
    assert keyed <= keyed_index


def test_a_missing_gfpr_key_does_not_fall_back_to_the_unkeyed_fingerprint(
    published_chain, published_key_set, vector_set
):
    """The absence of the key is not a downgrade to the unkeyed construction.

    That fallback would rebuild the dictionary attack charter v1.6 exists to
    close, on every chain, for every guardian, silently -- and it would do it
    while the suite stayed green, because the signature would verify. Without a
    `gfpr_key` a guardian fingerprint resolves to nothing and the signature
    lands in `unverified`, which is exactly what a third party has always seen.
    """
    guardians = {
        row["fingerprint"]: row["public_key"] for row in vector_set.key_material
    }
    verdict = verify_chain(
        published_chain, key_set=published_key_set, guardian_keys=guardians
    )
    assert verdict.unverified
    assert all("guardian_sigs" in member for member in verdict.unverified)

    # A caller that demands resolution gets a refusal, never a silent unkeyed
    # resolve: fail closed by outcome, not by exception.
    with pytest.raises(ChainError) as excinfo:
        verify_chain(
            published_chain,
            key_set=published_key_set,
            guardian_keys=guardians,
            require_guardian_keys=True,
        )
    assert "does not resolve" in excinfo.value.message

    # And the primitive itself refuses rather than computing an unkeyed value.
    with pytest.raises(ChainError):
        ledger_mod.HolderKeys().learn_guardian(next(iter(guardians.values())))


def test_the_unkeyed_index_never_answers_a_guardian_lookup():
    """The two indexes are separate maps, and `resolve` picks by role.

    A single map with two writers would let a guardian entry be found by an
    unkeyed lookup, which is the fallback the ruling refuses by name. This pins
    the separation directly rather than through a chain that happens to
    exercise it.
    """
    from aida_id.keys import fingerprint as unkeyed_fingerprint
    from aida_id.keys import guardian_fingerprint

    guardian = SigningKey.generate()
    gfpr_key = bytes(range(32))
    holder = ledger_mod.HolderKeys(gfpr_key=gfpr_key)
    holder.learn(guardian.public_key)

    unkeyed = unkeyed_fingerprint(guardian.public_key)
    keyed = guardian_fingerprint(gfpr_key, guardian.public_key)
    assert unkeyed != keyed

    def named(key_id: str, role: str) -> ledger_mod.NamedSignature:
        return ledger_mod.NamedSignature(
            member="guardian_sigs[0]",
            tag=TAG_REBIND,
            obj={},
            signature="",
            role=role,
            key_id=key_id,
            signers=(Signer.GUARDIAN_ROOT_KEY,),
        )

    assert holder.resolve(named(unkeyed, "guardian")) is None
    assert holder.learn_guardian(guardian.public_key) == keyed
    assert holder.resolve(named(keyed, "guardian")) == guardian.public_key
    assert holder.resolve(named(unkeyed, "guardian")) is None


# --------------------------------------------------------------------------
# B-8: charter v1.6 section 9.13's withdrawal notice, and its pin rule
#
# Sections 9.9 and 9.10 exist so that a chain which suddenly gets shorter or
# vanishes looks like an attack, and erasing a chain makes it suddenly get
# shorter or vanish. A verifier built on this library read a lawful erasure as
# issuer misbehaviour and fired a fork alarm -- precisely the defect section
# 9.13 was added to fix -- and `grep -rn "withdraw" aida_id/` returned one
# unrelated test fetcher. A normative MUST with no code behind it is the one
# category section 0.5 exists to catch.
# --------------------------------------------------------------------------

from aida_id.ledger import (  # noqa: E402
    WITHDRAWAL_MEMBERS,
    PinStore,
    WithdrawalNotice,
    is_withdrawal,
    sign_withdrawal,
    verify_withdrawal,
    withdrawal_statement,
)
from aida_id.tags import TAG_WITHDRAWAL  # noqa: E402


def _withdrawal_ain() -> str:
    """An AIN for a withdrawal, minted here rather than taken from a vector.

    A withdrawn AIN whose chain is still served is the exact non-conformance
    section 9.13 forbids, so the notices built in this suite name an AIN no
    chain here ever carries.
    """
    return _ain("W1THDRAWN0AN")


def _notice(built: Built, ain: str, withdrawn_at: str | None = None) -> dict:
    withdrawn_at = withdrawn_at or _shift(built.clock, 3600)
    statement = withdrawal_statement(
        ain=ain,
        issuer=ISSUER,
        issuer_key_id=built.issuer_key.fingerprint,
        withdrawn_at=withdrawn_at,
    )
    return {**statement, "sig": sign_withdrawal(built.issuer_key, statement)}


def test_a_withdrawal_notice_verifies_under_the_published_vector(vector):
    """V27, read through the harness. No literal reaches this test."""
    published = vector("V27")
    document = published.object
    if document is None:
        pytest.skip("V27 publishes no object")
    assert published.get("tag") == TAG_WITHDRAWAL
    assert is_withdrawal(document)

    verifying_key = published.verifying_key
    key = IssuerKey(
        key_id=document["issuer_key_id"],
        public_key=verifying_key,
        not_before=None,
    )
    # Evaluated at the vector's own instant. `now` defaults to this reader's
    # wall clock so the future-dating refusal runs on every call, and V27 is
    # generated on the paper's clock rather than on this machine's -- so a test
    # that did not say when it was reading would be asserting a property of the
    # day it ran on. Same idiom as V22's `now=statement["proved_at"]`.
    notice = verify_withdrawal(
        document, key_set=KeySet([key]), now=document["withdrawn_at"]
    )
    assert notice.ain == document["ain"]
    assert notice.withdrawn_at == document["withdrawn_at"]

    body = {name: document[name] for name in WITHDRAWAL_MEMBERS}
    assert signing_bytes(TAG_WITHDRAWAL, body) == published.signing_bytes


def test_the_withdrawal_notice_names_no_chain_derived_member():
    """Section 9.13: no `tip_hash`, no `index`, no block hash.

    A block hash is an unsalted commitment to the very data being erased, so a
    notice preserving one would preserve a confirmable commitment to it. This
    is a pin against adding one for convenience.
    """
    assert set(WITHDRAWAL_MEMBERS) == {
        "ain",
        "issuer",
        "issuer_key_id",
        "withdrawn_at",
    }
    assert not {"tip_hash", "index", "hash", "prev_hash"} & set(WITHDRAWAL_MEMBERS)


def test_a_withdrawal_notice_is_not_a_checkpoint():
    """Told apart by member set in both directions, and neither is rejected.

    The notice is published at the checkpoint path *in place of* the
    checkpoint, so a reader has to decide from the object alone. Section 2's
    closure rule makes it decidable: the two share only `ain` and
    `issuer_key_id`.
    """
    built = Built()
    built.binding()
    ain = _withdrawal_ain()
    notice = _notice(built, ain)
    checkpoint = checkpoint_for(
        built.blocks, key=built.issuer_key, issuer_key_id=built.issuer_key.fingerprint,
        issuer=ISSUER,
    )

    assert is_withdrawal(notice)
    assert not is_withdrawal(checkpoint)

    with pytest.raises(ChainError):
        verify_withdrawal(checkpoint, key_set=built.key_set)
    with pytest.raises(ChainError):
        verify_checkpoint(notice, key_set=built.key_set)

    neither = {"ain": ain, "issuer_key_id": built.issuer_key.fingerprint, "sig": "x"}
    with pytest.raises(ChainError):
        verify_withdrawal(neither, key_set=built.key_set)
    with pytest.raises(ChainError):
        verify_checkpoint(neither, key_set=built.key_set)


def test_a_withdrawal_signed_by_a_revoked_issuer_key_is_refused():
    """Section 9.3's status rule: a revoked key verifies nothing, ever.

    The notice instructs a verifier to *forget*, so a forged one would drop a
    pin and let an issuer equivocate unwatched. It meets a checkpoint's
    standard for exactly that reason.
    """
    built = Built()
    built.binding()
    document = _notice(built, _withdrawal_ain())
    revoked = KeySet(
        [
            IssuerKey(
                key_id=built.issuer_key.fingerprint,
                public_key=built.issuer_key.public_key,
                not_before=KEY_START,
                status="revoked",
                revoked_at=BASE_TS,
            )
        ]
    )
    with pytest.raises(ChainError) as excinfo:
        verify_withdrawal(document, key_set=revoked)
    assert "revoked" in excinfo.value.message


def test_a_withdrawal_outside_the_signing_key_window_is_refused():
    """Section 8.2.1.1's window rule, with the same +/-5 min skew."""
    built = Built()
    built.binding()
    document = _notice(built, _withdrawal_ain())
    narrowed = KeySet(
        [
            IssuerKey(
                key_id=built.issuer_key.fingerprint,
                public_key=built.issuer_key.public_key,
                not_before=_shift(document["withdrawn_at"], 24 * 3600),
            )
        ]
    )
    with pytest.raises(ChainError) as excinfo:
        verify_withdrawal(document, key_set=narrowed)
    assert "window" in excinfo.value.rule


def test_a_tampered_withdrawal_does_not_verify():
    built = Built()
    built.binding()
    document = _notice(built, _withdrawal_ain())
    forged = dict(document, withdrawn_at=_shift(document["withdrawn_at"], 60))
    with pytest.raises(ChainError) as excinfo:
        verify_withdrawal(forged, key_set=built.key_set)
    assert "does not verify" in excinfo.value.message


def test_a_withdrawn_ain_does_not_read_as_a_fork(store_root: Path):
    """The defect, closed: pin a checkpoint, present a notice, present nothing.

    Before this, the verifier held a pin, saw the chain vanish, and returned
    ALARM_ROLLBACK -- a "transferable proof of issuer misbehaviour" against an
    issuer that honoured an erasure request.
    """
    built = Built()
    built.binding()
    device, dh = _device(1)
    built.device_added(device, dh)
    checkpoint = checkpoint_for(
        built.blocks, key=built.issuer_key,
        issuer_key_id=built.issuer_key.fingerprint, issuer=ISSUER,
    )
    pins = PinStore()
    pin = pins.put(Pin.from_checkpoint(checkpoint, issuer=ISSUER))
    assert pins.get(ISSUER, AIN) == pin

    # Without the notice this is exactly the false alarm section 9.13 names.
    alarm = pins.observe(ISSUER, AIN, blocks=built.blocks[:1])
    assert alarm is not None and alarm.verdict is Consistency.ALARM_ROLLBACK

    document = _notice(built, AIN)
    notice = verify_withdrawal(document, key_set=built.key_set, subject=AIN)
    pins.withdraw(ISSUER, AIN, notice)

    assert pins.is_withdrawn(ISSUER, AIN)
    assert pins.get(ISSUER, AIN) is None
    assert pins.observe(ISSUER, AIN) is None
    assert pins.withdrawal(ISSUER, AIN) == notice


def test_a_later_chain_for_a_withdrawn_ain_is_an_alarm(store_root: Path):
    """Retired, not released.

    Without this a withdrawn AIN could be handed to somebody else and an old
    history misattributed to them -- and re-pinning on the new chain would make
    the verifier a witness for it.
    """
    built = Built()
    built.binding()
    pins = PinStore()
    document = _notice(built, AIN)
    pins.withdraw(
        ISSUER, AIN, verify_withdrawal(document, key_set=built.key_set, subject=AIN)
    )

    with pytest.raises(ChainError) as excinfo:
        pins.observe(ISSUER, AIN, blocks=built.blocks)
    assert excinfo.value.rule == "a withdrawn AIN is retired, not released"

    checkpoint = checkpoint_for(
        built.blocks, key=built.issuer_key,
        issuer_key_id=built.issuer_key.fingerprint, issuer=ISSUER,
    )
    with pytest.raises(ChainError):
        pins.observe(ISSUER, AIN, checkpoint=checkpoint)
    with pytest.raises(ChainError):
        pins.put(Pin.from_checkpoint(checkpoint, issuer=ISSUER))


def test_a_withdrawal_for_another_pair_is_not_honoured(store_root: Path):
    """A notice a verifier cannot attribute is not evidence."""
    built = Built()
    built.binding()
    pins = PinStore()
    notice = verify_withdrawal(
        _notice(built, _withdrawal_ain()), key_set=built.key_set
    )
    with pytest.raises(ChainError):
        pins.withdraw(ISSUER, AIN, notice)
    assert not pins.is_withdrawn(ISSUER, AIN)


def test_a_withdrawal_is_final_and_its_record_is_not_rewritten(store_root: Path):
    """No un-withdrawal, and a second notice does not move `withdrawn_at`.

    An issuer willing to publish a bogus withdrawal is willing to withhold its
    reversal, so a reversal buys no detection -- and a second notice silently
    overwriting the first would let the issuer move the instant it names.
    """
    built = Built()
    built.binding()
    pins = PinStore()
    first = verify_withdrawal(_notice(built, AIN), key_set=built.key_set, subject=AIN)
    pins.withdraw(ISSUER, AIN, first)
    later = verify_withdrawal(
        _notice(built, AIN, withdrawn_at=_shift(built.clock, 7200)),
        key_set=built.key_set,
        subject=AIN,
    )
    assert later.withdrawn_at != first.withdrawn_at
    pins.withdraw(ISSUER, AIN, later)
    assert pins.withdrawal(ISSUER, AIN) == first
    assert not hasattr(PinStore, "unwithdraw")


def test_the_withdrawal_adds_no_twelfth_ledger_event():
    """Section 9.13: a withdrawal is not a tombstone block.

    Appending a twelfth event erases nothing and adds a permanent public record
    that this person asked to be forgotten, which is worse than doing nothing.
    """
    assert len(EVENTS) == 13
    assert "withdrawal" not in EVENTS
    assert not any("withdraw" in event for event in EVENTS)


# --------------------------------------------------------------------------
# charter v1.6 section 9.5: `login` blocks and a chain's serving mode
# --------------------------------------------------------------------------


def _login_detail(chain: Chain) -> dict:
    return {
        "audience": "https://members.example.test",
        "device_id": chain.device_id,
    }


def test_the_login_row_carries_the_prohibition_and_not_the_recommendation():
    """Charter v1.6 raised section 9.5's `login` rule from SHOULD NOT to MUST NOT.

    The row's `note` is what a reader of the vocabulary learns the rule from,
    so a superseded sentence there teaches the superseded rule. Pinning the
    words rather than the presence, because "a note is a claim" is the whole
    reason this row was wrong for a round: nothing read it.
    """
    note = EVENTS["login"].note
    assert "MUST NOT" in note
    assert "unauthenticated readers" in note
    assert "SHOULD NOT" not in note


def test_the_serving_declaration_is_a_closed_vocabulary(store_root: Path):
    """Two values, and nothing else -- including nothing that reads as one."""
    assert ledger_mod.SERVING_MODES == frozenset({"public", "authenticated"})
    for bad in ("private", "PUBLIC", "", True, 1, ("authenticated",)):
        with pytest.raises(AidaIdError):
            LedgerStore(serving=bad)


def test_a_login_block_is_refused_on_a_chain_whose_serving_mode_is_undeclared(
    chain: Chain, store_root: Path
):
    """Absence fails closed. Charter section 9.5 forbids a `login` block on a
    chain served to unauthenticated readers, and a store that has not said
    which kind of chain it keeps cannot say it is not that kind.

    This is the class the round was told to sweep: a check whose input is
    missing must refuse, never quietly not run. The other ten events are
    untouched, because the prohibition is about this one event.
    """
    store = LedgerStore()
    store.append(AIN, "binding", _binding_detail(chain.root_key), key=chain.issuer_key, ts=T0)
    with pytest.raises(AidaIdError) as caught:
        store.append(AIN, "login", _login_detail(chain), key=chain.issuer_key, ts=T1)
    assert "serving" in caught.value.message
    assert len(store.read(AIN)) == 1


def test_a_login_block_is_refused_on_a_publicly_served_chain(
    chain: Chain, store_root: Path
):
    """The prohibition itself: a declared-public chain records no logins."""
    store = LedgerStore(serving="public")
    store.append(AIN, "binding", _binding_detail(chain.root_key), key=chain.issuer_key, ts=T0)
    with pytest.raises(AidaIdError) as caught:
        store.append(AIN, "login", _login_detail(chain), key=chain.issuer_key, ts=T1)
    assert "unauthenticated readers" in caught.value.message
    assert len(store.read(AIN)) == 1


def test_a_login_block_is_recorded_on_a_chain_that_is_not_publicly_served(
    chain: Chain, store_root: Path
):
    """The guard against over-correcting. The event survives; section 9.5 says
    so in terms, and the published example chain carries one at index 3 and
    answers with a declaration rather than an exemption."""
    store = LedgerStore(serving="authenticated")
    store.append(AIN, "binding", _binding_detail(chain.root_key), key=chain.issuer_key, ts=T0)
    store.append(
        AIN,
        "device_added",
        _device_detail(chain.root_key, chain.device_key, chain.dh_key),
        key=chain.issuer_key,
        ts=T1,
    )
    block = store.append(AIN, "login", _login_detail(chain), key=chain.issuer_key, ts=T2)
    assert block["event"] == "login"
    assert store.verify(AIN, key_set=chain.key_set).tip_index == 2


def test_a_prebuilt_login_block_obeys_the_same_prohibition(
    chain: Chain, store_root: Path
):
    """`append_block` is the other writer, and a rule one writer enforces is
    a rule the other can walk around."""
    undeclared = LedgerStore(store_root / "undeclared")
    undeclared.append_block(chain.blocks[0])
    undeclared.append_block(chain.blocks[1])
    with pytest.raises(AidaIdError):
        undeclared.append_block(chain.blocks[2])

    declared = LedgerStore(store_root / "declared", serving="authenticated")
    declared.append_block(chain.blocks[0])
    declared.append_block(chain.blocks[1])
    assert declared.append_block(chain.blocks[2])["event"] == "login"


def test_a_publisher_can_check_a_whole_chain_before_serving_it(chain: Chain):
    """The rule is about serving, so a mirror that did not write the chain has
    to be able to ask the question too -- and the serving mode is a positional
    argument, so there is no way to ask it and skip the check."""
    with pytest.raises(AidaIdError) as caught:
        ledger_mod.refuse_public_login_blocks(chain.blocks, "public")
    assert "block 2" in caught.value.message
    assert ledger_mod.refuse_public_login_blocks(chain.blocks, "authenticated") is None
    with pytest.raises(TypeError):
        ledger_mod.refuse_public_login_blocks(chain.blocks)


# --------------------------------------------------------------------------
# F5-01: section 10.5.2's `effective_at = quorum_at + 259 200 s`
# --------------------------------------------------------------------------


def _matured_rebind(**overrides) -> tuple[Built, dict]:
    """A conforming guarded chain with one executed `rebind`, and its block."""
    built, _device, policy = _guarded_chain(threshold=2, n=3)
    request = built.rebind_requested("recovery-delay")
    built.rebind(
        "recovery-delay",
        [SigningKey.generate() for _ in range(2)],
        request=request,
        policy_hash=policy["detail"]["policy_hash"],
        threshold=2,
        **overrides,
    )
    return built, built.blocks[-1]


def test_a_rebind_whose_effective_at_is_not_its_quorum_plus_the_delay_is_refused():
    """F5-01. The one piece of section 10.5.2's delay a third party can check.

    Charter section 10.5.2 fixes `effective_at` as `quorum_at + 259 200 s`.
    It is a relation between two members of *one signed block*, so it needs no
    chain state, no clock and no skew -- and nothing checked it, which left
    `quorum_at` with no reader beyond its type and let a chain declare quorum
    and maturity at the same instant. A rebind that declares its quorum and its
    effect together is a chain recording a procedure it did not follow, which
    is the class this verifier already rejects for `device_added`,
    `device_revoked`, `rebind_cancelled`, `login`, `method` and `policy_hash`.

    Measured on the unrepaired tree: `quorum_at == effective_at`, delta 0.0 s,
    `verify_chain` -> generation 2, ACCEPTED.
    """
    built, block = _matured_rebind()
    detail = block["detail"]
    assert (
        ledger_mod.duration_seconds(detail["quorum_at"], detail["effective_at"])
        == ledger_mod.REBIND_DELAY_SECONDS
    ), "the fixture itself was writing a non-conforming rebind"
    assert verify_chain(built.blocks, key_set=built.key_set, subject=AIN).generation == 2

    for delta in (0, 60, -60, ledger_mod.REBIND_DELAY_SECONDS * 2):
        built, block = _matured_rebind()
        forged = dict(
            block["detail"],
            effective_at=_shift(block["detail"]["quorum_at"], delta),
        )
        built.blocks.pop()
        built.seal_unchecked("rebind", forged, block["ts"])
        with pytest.raises(ChainError) as excinfo:
            verify_chain(built.blocks, key_set=built.key_set, subject=AIN)
        assert "effective_at" in excinfo.value.message
        assert str(ledger_mod.REBIND_DELAY_SECONDS) in excinfo.value.message


def test_the_writer_refuses_a_rebind_that_does_not_carry_the_delay():
    """The same rule at the writer, so a conforming block is the only one built."""
    built, _device, policy = _guarded_chain(threshold=2, n=3)
    request = built.rebind_requested("recovery-delay")
    with pytest.raises(ChainError):
        built.rebind(
            "recovery-delay",
            [SigningKey.generate() for _ in range(2)],
            request=request,
            policy_hash=policy["detail"]["policy_hash"],
            threshold=2,
            effective_at_delay=0,
        )


def test_the_published_rebind_carries_the_delay_between_its_own_two_members(
    published_chain
):
    """The positive, pinned to `VECTORS.md` through the harness.

    V15's rebind publishes `quorum_at` and `effective_at` 259 200 seconds
    apart, so the check rejects nothing the paper publishes. No literal from
    the vector file is written down here: the relation is read off the block.
    """
    rebinds = [block for block in published_chain if block["event"] == "rebind"]
    if not rebinds:
        pytest.skip("the published chain carries no rebind")
    for block in rebinds:
        detail = block["detail"]
        assert (
            ledger_mod.duration_seconds(detail["quorum_at"], detail["effective_at"])
            == ledger_mod.REBIND_DELAY_SECONDS
        )


# --------------------------------------------------------------------------
# F5-02: what the two veto classes actually differ in
# --------------------------------------------------------------------------


def test_a_device_veto_and_a_guardian_veto_close_a_recovery_identically():
    """The asymmetry between the two actor classes is in **authorization**.

    `_state_rebind_cancelled` used to claim the charter's *suspends* versus
    *cancels* asymmetry as implemented -- a guardian veto cancelling and a
    device veto suspending. Neither half is modelled anywhere in this package:
    both branches close the `recovery_id`, because section 9.11's own
    predicate for an unresolved recovery does not distinguish actor classes.
    The docstring now says that, and this is the sentence it says, run.
    """
    from aida_id.keys import guardian_fingerprint

    gfpr_key = bytes(range(32, 64))
    outcomes = []
    for actor_class in ("device", "guardian"):
        built, device, _policy = _guarded_chain(threshold=2, n=3)
        built.rebind_requested("R1")
        actor = device if actor_class == "device" else SigningKey.generate()
        built.rebind_cancelled(
            "R1",
            actor,
            actor_class,
            fpr=(
                None
                if actor_class == "device"
                else guardian_fingerprint(gfpr_key, actor.public_key)
            ),
        )
        verdict = verify_chain(
            built.blocks,
            key_set=built.key_set,
            subject=AIN,
            gfpr_key={1: gfpr_key} if actor_class == "guardian" else None,
        )
        outcomes.append(
            (
                verdict.open_recoveries,
                unresolved_recoveries(built.blocks, now=_shift(built.clock, 10**7)),
            )
        )
    assert outcomes[0] == outcomes[1] == ((), ())


# --------------------------------------------------------------------------
# F5-03: `gfpr_key` is fresh on every `policy_seq`
# --------------------------------------------------------------------------


def _two_policy_chain(first: bytes, second: bytes) -> tuple[Built, dict[str, str]]:
    """One chain, two published policies, one guardian veto under each key."""
    from aida_id.keys import guardian_fingerprint

    built, _device, _policy = _guarded_chain(threshold=2, n=3)
    guardians: dict[str, str] = {}
    for policy_seq, gfpr_key in ((1, first), (2, second)):
        if policy_seq != 1:
            built.guardian_policy(policy_seq, threshold=2, n=3)
        recovery = "R" + str(policy_seq)
        built.rebind_requested(recovery)
        guardian = SigningKey.generate()
        guardians[guardian.fingerprint] = guardian.public_key
        built.rebind_cancelled(
            recovery,
            guardian,
            "guardian",
            fpr=guardian_fingerprint(gfpr_key, guardian.public_key),
        )
    return built, guardians


def test_a_chain_with_two_policies_resolves_each_veto_under_its_own_gfpr_key():
    """F5-03. Charter section 4.11: `gfpr_key` is **fresh on every
    `policy_seq`** and MUST NOT be reused across policies.

    `verify_chain` took one key and `HolderKeys` held one, so a chain that had
    republished its guardian policy -- which the `policy_seq` machinery next
    door exists to allow -- could not be verified whole by the one party the
    charter says can resolve the roster at all. Measured on the unrepaired
    tree, with both guardian keys supplied: policy 1's key left
    `('7.cancel_sig',)` unverified, policy 2's left `('4.cancel_sig',)`, and
    neither call resolved both.
    """
    first, second = bytes(range(32)), bytes(range(32, 64))
    built, guardians = _two_policy_chain(first, second)

    whole = verify_chain(
        built.blocks,
        key_set=built.key_set,
        subject=AIN,
        guardian_keys=guardians,
        gfpr_key={1: first, 2: second},
        require_guardian_keys=True,
    )
    assert whole.unverified == (), (
        "a holder or an executing issuer holding both membership objects still"
        " could not verify its own chain whole: " + repr(whole.unverified)
    )
    assert whole.policy_seq == 2

    # The shape the repair replaced, run here rather than described: one
    # `HolderKeys` keyed once, which is what `verify_chain` used to build.
    # Whichever key it holds, half the chain's guardian entries do not resolve
    # -- and a partial verdict is indistinguishable from a forgery to the
    # caller, which is why one key on this chain is now a refusal.
    for only in (first, second):
        keyed_once = ledger_mod.HolderKeys(gfpr_key=only)
        for public_key in guardians.values():
            keyed_once.learn(public_key)
            keyed_once.learn_guardian(public_key)
        keyed_once.root_key = built.root_key.public_key
        stranded = [
            f"{position}.{member}"
            for position, block in enumerate(built.blocks)
            if block["event"] == "rebind_cancelled"
            for member in detail_conforms(block, keys=keyed_once)
        ]
        assert len(stranded) == 1, (
            "one key resolved a different number of entries than the finding"
            f" measured: {stranded}"
        )


def test_one_gfpr_key_is_refused_on_a_chain_that_published_two_policies():
    """The MUST, made structural rather than documented.

    One key covering two policies is precisely the reuse section 4.11 forbids,
    so the caller is refused rather than handed a silently partial verdict.
    """
    first, second = bytes(range(32)), bytes(range(32, 64))
    built, guardians = _two_policy_chain(first, second)

    with pytest.raises(AidaIdError) as excinfo:
        verify_chain(
            built.blocks,
            key_set=built.key_set,
            subject=AIN,
            guardian_keys=guardians,
            gfpr_key=first,
        )
    assert "policy_seq" in excinfo.value.message

    # ... and the same refusal for a mapping that reuses one key across two.
    with pytest.raises(AidaIdError) as reused:
        verify_chain(
            built.blocks,
            key_set=built.key_set,
            subject=AIN,
            guardian_keys=guardians,
            gfpr_key={1: first, 2: first},
        )
    assert "reused" in reused.value.message


def test_a_third_party_still_reads_a_two_policy_chain_exactly_as_before():
    """The guard against over-correcting: no key at all is still no forgery.

    Every guardian entry lands in `unverified`, which is the answer a third
    party has always had, and the chain still verifies.
    """
    first, second = bytes(range(32)), bytes(range(32, 64))
    built, guardians = _two_policy_chain(first, second)
    verdict = verify_chain(
        built.blocks, key_set=built.key_set, subject=AIN, guardian_keys=guardians
    )
    assert len(verdict.unverified) == 2
    assert all(member.endswith(".cancel_sig") for member in verdict.unverified)


def test_a_single_policy_chain_still_takes_one_key():
    """One policy, one key: the shape every caller in this tree already uses."""
    from aida_id.keys import guardian_fingerprint

    gfpr_key = bytes(range(64, 96))
    built, device, _policy = _guarded_chain(threshold=2, n=3)
    built.rebind_requested("R1")
    guardian = SigningKey.generate()
    built.rebind_cancelled(
        "R1",
        guardian,
        "guardian",
        fpr=guardian_fingerprint(gfpr_key, guardian.public_key),
    )
    verdict = verify_chain(
        built.blocks,
        key_set=built.key_set,
        subject=AIN,
        guardian_keys={guardian.fingerprint: guardian.public_key},
        gfpr_key=gfpr_key,
        require_guardian_keys=True,
    )
    assert verdict.unverified == ()


# --------------------------------------------------------------------------
# U-04: section 9.13's pin rule has two writers, and both enforce it
# --------------------------------------------------------------------------


def test_the_low_level_pin_writer_refuses_a_withdrawn_ain(store_root: Path):
    """`PinStore.put` refused a re-pin; `LedgerStore.write_pin` did not.

    A rule one writer enforces and the other does not is a rule with a door
    beside it -- this class already says so about section 9.5's `login`
    prohibition, and enforces that one on both of its writers. The withdrawal
    register lives beside the pin, so the lower writer can ask the same
    question with no new state and no new argument.
    """
    built = Built()
    built.binding()
    pins = PinStore()
    notice = verify_withdrawal(
        _notice(built, AIN), key_set=built.key_set, subject=AIN
    )
    pins.withdraw(ISSUER, AIN, notice)

    checkpoint = checkpoint_for(
        built.blocks,
        key=built.issuer_key,
        issuer_key_id=built.issuer_key.fingerprint,
        issuer=ISSUER,
    )
    pin = Pin.from_checkpoint(checkpoint, issuer=ISSUER)
    with pytest.raises(ChainError) as excinfo:
        pins.store.write_pin(pin)
    assert excinfo.value.rule == "a withdrawn AIN is retired, not released"
    assert pins.get(ISSUER, AIN) is None
