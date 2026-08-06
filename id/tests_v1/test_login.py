"""Conformance tests for login and receipts.

Two halves. The first drives the protocol from freshly generated keys: the
challenge, the ordered verification and every rejection the specification
names, including the relay this exchange exists to stop. The second drives the
same code from the published vectors, loaded at run time through the harness;
a vector the paper has not published yet produces a loud skip, never a pass.
No value from `VECTORS.md` is written down here.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from datetime import timedelta

import pytest

from aida_id import keys
from aida_id import login as login_mod
from aida_id.card import (
    STEPS as CARD_STEPS,
    CardVerification,
    Check,
    IssuerKey,
    IssuerKeySet,
    IssuerPolicy,
    CheckStatus,
    Outcome,
    binding_statement,
    device_attestation,
    device_entry,
    mint,
    require_issuer,
    sign_binding,
    sign_device_attestation,
)
from aida_id.errors import (
    CanonicalizationError,
    EncodingError,
    ExpiryError,
    MemberSetError,
    PolicyError,
    SignatureError,
)
from aida_id import receipts as receipts_mod
from aida_id import store as store_mod
from aida_id.jcs import canonicalize
from aida_id.login import (
    CHALLENGE_MEMBERS,
    CHALLENGE_TTL_SECONDS,
    LOGIN_STEPS,
    NONCE_BITS,
    PURPOSE_LOGIN,
    FileNonceStore,
    Freshness,
    LoginResult,
    MemoryNonceStore,
    challenge,
    freshness_from_chain,
    login_object,
    mint_receipt,
    no_withdrawal_notices,
    receipt_for,
    receipt_signing_bytes,
    require_nonce,
    respond,
    sign_login,
    verify_login_signature,
    verify_receipt,
    verify_response,
)
from aida_id.receipts import (
    MAX_JSON_DEPTH,
    MAX_RECEIPT_BYTES,
    MAX_RECEIPT_TTL_SECONDS,
    RECEIPT_CLAIMS,
    RECEIPT_PREFIX,
    FileDenyList,
    MemoryDenyList,
    decode_receipt,
    encode_receipt,
    rank_for_trust,
    receipt_claims,
    token_digest,
)
from aida_id.store import QUARANTINE_SUFFIX, SWEEP_BUDGET
from aida_id.tags import REGISTRY, TAG_LOGIN, TAG_RECEIPT, Signer, signing_bytes
from aida_id.timefmt import (
    SKEW_SECONDS,
    duration_seconds,
    format_ts,
    now_ts,
    parse_ts,
)

ISSUER = "https://id.example.org"
AUDIENCE = "https://members.example.org"
RELAY = "https://evil.example"
def _at(offset_seconds: int) -> str:
    """A fixture instant `offset_seconds` from this module's `NOW`."""
    return format_ts(parse_ts(NOW) + timedelta(seconds=offset_seconds))


NOW = now_ts()
"""The suite's clock, read once at import and *live*.

It used to be a constant two days in the past. Three of this round's defects
hid in the gap between a frozen fixture clock and the wall clock the stores
read -- a key set resolved in the future walked past the age ceiling (D-4), and
a nonce could be stamped ten years out because nothing bounded `issued_at`
against now (R-08). A fixture clock that is not the store's clock cannot see
either. Everything below is an offset from this instant, so the scenario still
orders itself and no test depends on the difference between two clocks."""

BOUND_AT = _at(-24)
ADDED_AT = _at(-23)
REVOKED_AT = _at(-21)
ISSUED_AT = _at(-22)
LATER = _at(600)
LONG_AGO = _at(-3 * 86400)


# ---------------------------------------------------------------------------
# a holder, an issuer, a verifier and a card, all from freshly generated keys
# ---------------------------------------------------------------------------


@pytest.fixture
def issuer_key() -> keys.SigningKey:
    return keys.SigningKey.generate()


@pytest.fixture
def verifier_key() -> keys.SigningKey:
    """The minting verifier's own issuer-form key, which is not the issuer's."""
    return keys.SigningKey.generate()


@pytest.fixture
def root_key() -> keys.SigningKey:
    return keys.SigningKey.generate()


@pytest.fixture
def device_key() -> keys.SigningKey:
    return keys.SigningKey.generate()


@pytest.fixture
def ain() -> str:
    from aida_id import ain as ain_module

    return ain_module.generate()


@pytest.fixture
def statement(ain, root_key) -> dict:
    return binding_statement(
        ain=ain, issuer=ISSUER, root_key=root_key.public_key, generation=1, bound_at=BOUND_AT
    )


def _entry(ain, root_key, device_key, *, revoked_at: str = "") -> dict:
    attestation = device_attestation(
        ain=ain,
        issuer=ISSUER,
        sign_key=device_key.public_key,
        dh_key=keys.AgreementKey.generate().public_key,
        added_at=ADDED_AT,
    )
    return device_entry(
        attestation,
        sign_device_attestation(root_key, attestation),
        revoked_at=revoked_at,
    )


def _card(issuer_key, root_key, statement, entry) -> dict:
    return mint(
        issuer_key=issuer_key,
        issuer=ISSUER,
        ain=statement["ain"],
        root_key=statement["root_key"],
        bound_at=statement["bound_at"],
        binding_sig=sign_binding(root_key, statement),
        devices=[entry],
        issued_at=ISSUED_AT,
    )


@pytest.fixture
def card(issuer_key, root_key, statement, ain, device_key) -> dict:
    return _card(issuer_key, root_key, statement, _entry(ain, root_key, device_key))


@pytest.fixture
def revoked_card(issuer_key, root_key, statement, ain, device_key) -> dict:
    return _card(
        issuer_key,
        root_key,
        statement,
        _entry(ain, root_key, device_key, revoked_at=REVOKED_AT),
    )


@pytest.fixture
def key_set(issuer_key) -> IssuerKeySet:
    return IssuerKeySet(
        issuer=ISSUER,
        keys=(IssuerKey.from_public_key(issuer_key.public_key),),
        resolved_at=ISSUED_AT,
    )


@pytest.fixture
def trust_store() -> dict:
    return {ISSUER: IssuerPolicy(honor="full", min_stage="verified")}


@pytest.fixture
def store() -> MemoryNonceStore:
    """The scenario's nonce store, on the scenario's clock.

    `NonceStore._record` bounds a caller-stamped `issued_at` against the
    *store's* own clock (B-3/R-08), and every test below stamps `NOW`, which is
    read once at collection. A store left on the wall clock therefore makes
    those two different clocks whose gap is the elapsed runtime of the suite,
    and gives this file an undeclared deadline of `SKEW_SECONDS` from
    collection. `clock` is a construction argument for exactly this -- a
    simulated timeline a caller cannot move -- so the fixture uses it. See
    `test_a_challenge_stamped_on_the_suite_clock_outlives_a_slow_suite`, which
    also holds the wall-clock default to R-08's bound so this pin cannot
    quietly retire it.
    """
    return MemoryNonceStore(clock=lambda: NOW)


@pytest.fixture
def fresh(ain) -> Freshness:
    return Freshness(
        issuer=ISSUER, ain=ain, generation=1, observed_at=ISSUED_AT, source="checkpoint"
    )


@pytest.fixture
def verify(store, key_set, trust_store, fresh):
    """Run the ordered verification with this verifier's own configuration."""

    def _verify(envelope, **overrides):
        options = {
            "audience": AUDIENCE,
            "nonce_store": store,
            "issuer_keys": key_set,
            "trust_store": trust_store,
            "freshness": fresh,
            "now": NOW,
            # §9.13's index is a REQUIRED deciding input, so this fixture states
            # the configured answer for a verifier that holds no notices rather
            # than omitting it. Omitting it is a deployment error and is pinned
            # by `test_a_login_verifier_must_state_whether_it_holds_notices`.
            "withdrawn": lambda _issuer, _ain: False,
        }
        options.update(overrides)
        return verify_response(envelope, **options)

    return _verify


# ---------------------------------------------------------------------------
# the challenge
# ---------------------------------------------------------------------------


def test_a_challenge_carries_the_five_members_and_a_128_bit_nonce(store):
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    message = issued.to_json()
    assert tuple(message) == CHALLENGE_MEMBERS
    assert message["purpose"] == PURPOSE_LOGIN
    assert message["audience"] == AUDIENCE
    assert len(keys.b64u_decode(message["nonce"], expect=NONCE_BITS // 8)) * 8 >= NONCE_BITS
    assert len(store) == 1


def test_a_challenge_lifetime_is_bounded(store):
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    assert 0 < duration_seconds(issued.issued_at, issued.expires_at) <= CHALLENGE_TTL_SECONDS
    with pytest.raises(ExpiryError):
        challenge(audience=AUDIENCE, store=store, issued_at=NOW, ttl_seconds=3600)


def test_the_audience_of_a_challenge_is_normalized_once_at_the_boundary(store):
    issued = challenge(audience="HTTPS://Members.Example.ORG:443/", store=store, issued_at=NOW)
    assert issued.audience == AUDIENCE


def test_two_challenges_never_share_a_nonce(store):
    minted = {challenge(audience=AUDIENCE, store=store, issued_at=NOW).nonce for _ in range(64)}
    assert len(minted) == 64


def test_a_burned_nonce_is_gone_and_burning_is_the_only_read(store):
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    record = store.burn(issued.nonce)
    assert record is not None and record.audience == AUDIENCE
    assert store.burn(issued.nonce) is None


def test_a_file_nonce_store_lives_under_its_configured_root(tmp_path):
    store = FileNonceStore(tmp_path / "nonces", clock=lambda: NOW)
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    assert store.path_for(issued.nonce).exists()
    assert store.burn(issued.nonce) is not None
    assert store.burn(issued.nonce) is None
    assert not store.path_for(issued.nonce).exists()


def test_a_file_nonce_store_defaults_to_the_environment_root(store_root):
    store = FileNonceStore()
    assert str(store.root).startswith(str(store_root))


def test_expired_challenges_are_purged(store):
    # Back-dated inside the skew tolerance and given a one-second life, because
    # `_record` refuses an `issued_at` further from the store's clock than
    # SKEW_SECONDS (R-08): an expired challenge is one whose TTL ran out, not
    # one whose caller claimed an impossible instant. The store's clock is this
    # module's clock, so the tolerance this spends is 200s of the 300s and not
    # 200s plus however long the suite has been running -- see
    # `test_a_challenge_stamped_on_the_suite_clock_outlives_a_slow_suite`.
    challenge(audience=AUDIENCE, store=store, issued_at=_at(-200), ttl_seconds=1)
    assert store.purge(NOW) == 1
    assert len(store) == 0


def test_a_challenge_stamped_on_the_suite_clock_outlives_a_slow_suite(store):
    """The fixture timeline and the fixture store MUST be one clock.

    `NOW` is read once at collection and almost every test in this file stamps
    `issued_at=NOW`, while `NonceStore._record` refuses an instant further than
    `SKEW_SECONDS` from the *store's* clock (B-3/R-08). While that clock was the
    wall clock those were two clocks, and the gap between them is the elapsed
    runtime of the suite: this file carried an undeclared deadline of
    `SKEW_SECONDS` from collection and began failing as the suite grew.
    Measured, not predicted -- at 173 s of suite runtime
    `test_expired_challenges_are_purged` failed with
    `issued_at 2026-08-06T07:32:39Z is -329s from this verifier's clock`, having
    passed at the 85 s runtime the orders recorded as green.

    The repair is one clock, not a wider tolerance: the stores these fixtures
    build run on the fixtures' clock. The wall-clock bound itself is untouched
    and is asserted below against a store that has the wall clock, so pinning
    the fixture cannot quietly retire the check R-08 bought.
    """
    # The gap between the two clocks is elapsed runtime, so a test that only
    # ran fast enough would prove nothing. Wait for the wall clock to leave the
    # second `NOW` was read in -- a full suite is minutes past it by here, and
    # this test run must not be the one exception.
    while now_ts() == NOW:
        time.sleep(0.05)

    assert store.clock() == NOW, "the fixture store is not on the fixture clock"
    # Spends 299 of the 300 seconds of tolerance, so once the wall clock has
    # moved at all this is refused by a wall-clocked store and accepted forever
    # by a store that shares this module's clock.
    challenge(audience=AUDIENCE, store=store, issued_at=_at(-SKEW_SECONDS + 1))

    wall = MemoryNonceStore()  # no `clock`: the default is the wall clock
    with pytest.raises(PolicyError):
        challenge(
            audience=AUDIENCE,
            store=wall,
            issued_at=format_ts(
                parse_ts(now_ts()) - timedelta(seconds=SKEW_SECONDS + 60)
            ),
        )


# ---------------------------------------------------------------------------
# the happy path
# ---------------------------------------------------------------------------


def test_the_happy_path_verifies_every_step_in_order(card, device_key, store, verify):
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW)
    result = verify(envelope)
    assert result.ok, result.summary()
    assert [c.status for c in result.checks] == [CheckStatus.PASSED] * len(LOGIN_STEPS)
    assert result.subject == (ISSUER, card["payload"]["ain"])
    assert result.device_id == device_key.fingerprint
    assert result.stage == "verified"
    assert result.card is not None and result.card.claims_current_state


def test_the_signed_response_is_the_closed_six_member_login_object(card, device_key, store):
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW)
    assert set(envelope["response"]) == set(REGISTRY[TAG_LOGIN].members)
    assert "purpose" not in envelope["response"]
    assert verify_login_signature(
        envelope["response"], envelope["signature"], device_key.public_key
    )


def test_the_envelope_may_be_bytes_and_gets_the_same_parse(card, device_key, store, verify):
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW)
    result = verify(canonicalize(envelope))
    assert result.ok, result.summary()


def test_a_login_signature_cannot_be_replayed_under_another_tag(card, device_key, store):
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW)
    with pytest.raises(MemberSetError):
        keys.verify(
            device_key.public_key, envelope["signature"], TAG_RECEIPT, envelope["response"],
            signer=Signer.VERIFIER_ISSUER_KEY,
        )


# ---------------------------------------------------------------------------
# the rejections
# ---------------------------------------------------------------------------


def test_a_replayed_nonce_is_refused_because_the_first_use_burned_it(
    card, device_key, store, verify
):
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW)
    assert verify(envelope).ok
    replayed = verify(envelope)
    assert not replayed.ok
    assert replayed.failure.name == "nonce"
    assert replayed.wire_error == "rejected"


def test_a_failed_login_burns_the_nonce_anyway(card, device_key, store, verify):
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(device_key, card=card, nonce=issued.nonce, audience=RELAY, signed_at=NOW)
    assert not verify(envelope).ok
    assert len(store) == 0


def test_an_expired_challenge_is_refused(card, device_key, store, verify):
    # The challenge is minted on the verifier's own clock and the verifier
    # comes back ten minutes later. It used to be back-dated twenty minutes
    # instead, which `_record` now refuses outright (R-08): a caller may not
    # stamp an instant the wall clock disagrees with, so an expired challenge
    # has to be made by letting the window pass rather than by claiming it did.
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW, ttl_seconds=1)
    envelope = respond(
        device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=LATER
    )
    result = verify(envelope, now=LATER)
    assert not result.ok
    assert result.failure.name == "nonce"
    assert "expired" in result.failure.detail


def test_a_nonce_minted_for_another_purpose_does_not_satisfy_a_login(
    card, device_key, store, verify
):
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW, purpose="device_revoke")
    envelope = respond(device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW)
    result = verify(envelope)
    assert not result.ok
    assert result.failure.name == "nonce"


def test_a_relayed_response_fails_at_the_audience_step(card, device_key, store, verify):
    """The mafia fraud: a page at `evil.example` forwards a genuine challenge.

    The wallet signs the party it is actually connected to, so the signature
    the relay carries to `members.example.org` names `evil.example` and is
    refused there. An echoed audience would have made the check circular.
    """
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(device_key, card=card, nonce=issued.nonce, audience=RELAY, signed_at=NOW)
    result = verify(envelope)
    assert not result.ok
    assert result.failure.name == "audience"
    assert result.check("device_signature").status is CheckStatus.SKIPPED


def test_a_response_minted_for_one_verifier_is_useless_at_another(
    card, device_key, store, verify
):
    other = MemoryNonceStore(clock=lambda: NOW)  # the scenario clock, as `store` has
    issued = challenge(audience=RELAY, store=other, issued_at=NOW)
    other.burn(issued.nonce)
    store.mint(audience=AUDIENCE, issued_at=NOW, nonce=issued.nonce)
    envelope = respond(device_key, card=card, nonce=issued.nonce, audience=RELAY, signed_at=NOW)
    result = verify(envelope)
    assert not result.ok
    assert result.failure.name == "audience"


def test_a_nonce_minted_for_another_audience_is_refused(card, device_key, store, verify):
    record = store.mint(audience=RELAY, issued_at=NOW)
    envelope = respond(device_key, card=card, nonce=record.nonce, audience=AUDIENCE, signed_at=NOW)
    result = verify(envelope)
    assert not result.ok
    assert result.failure.name == "audience"


def test_skew_beyond_the_tolerance_is_refused(card, device_key, store, verify):
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=LATER)
    result = verify(envelope)
    assert not result.ok
    assert result.failure.name == "skew"


def test_a_response_naming_another_card_is_refused(card, device_key, store, verify, issuer_key, root_key):
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW)
    envelope["response"]["issuer"] = "https://other.example.org"
    result = verify(envelope)
    assert not result.ok
    assert result.failure.name == "subject"


def test_a_revoked_device_cannot_log_in(revoked_card, device_key, store, verify):
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    statement = login_object(
        nonce=issued.nonce,
        audience=AUDIENCE,
        issuer=ISSUER,
        ain=revoked_card["payload"]["ain"],
        device_id=device_key.fingerprint,
        signed_at=NOW,
    )
    envelope = {
        "response": statement,
        "signature": sign_login(device_key, statement),
        "card": revoked_card,
    }
    result = verify(envelope)
    assert not result.ok
    assert result.failure.name == "device_signature"
    assert "revoked" in result.failure.detail


def test_a_wallet_refuses_to_sign_with_a_revoked_device(revoked_card, device_key, store):
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    with pytest.raises(PolicyError):
        respond(device_key, card=revoked_card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW)


def test_a_device_the_card_does_not_carry_is_refused(card, store, verify):
    stranger = keys.SigningKey.generate()
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    statement = login_object(
        nonce=issued.nonce,
        audience=AUDIENCE,
        issuer=ISSUER,
        ain=card["payload"]["ain"],
        device_id=stranger.fingerprint,
        signed_at=NOW,
    )
    envelope = {
        "response": statement,
        "signature": sign_login(stranger, statement),
        "card": card,
    }
    result = verify(envelope)
    assert not result.ok
    assert result.failure.name == "device_signature"


def test_a_forged_device_signature_is_refused(card, device_key, store, verify):
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW)
    envelope["signature"] = keys.SigningKey.generate().sign(TAG_LOGIN, envelope["response"], signer=Signer.DEVICE_KEY)
    result = verify(envelope)
    assert not result.ok
    assert result.failure.name == "device_signature"


def test_an_unhonored_issuer_is_terminal_and_distinguishable(card, device_key, store, verify):
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW)
    result = verify(envelope, trust_store={})
    assert not result.ok
    assert result.outcome is Outcome.UNHONORED
    assert result.failure.name == "card"
    assert result.card.check("policy").status is CheckStatus.FAILED


def test_a_tampered_card_fails_the_envelope_signature(card, device_key, store, verify):
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW)
    envelope["card"]["payload"]["stage"] = "real"
    result = verify(envelope)
    assert not result.ok
    assert result.failure.name == "card"
    assert result.card.check("envelope_signature").status is CheckStatus.FAILED


def test_an_envelope_carrying_an_unregistered_member_is_refused(card, device_key, store, verify):
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW)
    envelope["trust"] = 10
    result = verify(envelope)
    assert not result.ok
    assert result.failure.name == "nonce"


# ---------------------------------------------------------------------------
# freshness: a pre-rebind card must stop working
# ---------------------------------------------------------------------------


def test_a_card_a_generation_behind_the_chain_fails_the_freshness_step(
    card, device_key, store, verify, ain
):
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW)
    rebound = Freshness(
        issuer=ISSUER, ain=ain, generation=2, observed_at=ISSUED_AT, source="checkpoint"
    )
    result = verify(envelope, freshness=rebound)
    assert not result.ok
    assert result.failure.name == "card"
    assert result.card.check("freshness").status is CheckStatus.FAILED
    assert result.card.check("devices").status is CheckStatus.PASSED


def test_login_without_a_freshness_source_is_a_deployment_error(card, device_key, store, verify):
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW)
    with pytest.raises(PolicyError):
        verify(envelope, freshness=None)


def test_a_stale_observation_is_not_evidence(card, device_key, store, verify, ain):
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW)
    stale = Freshness(
        issuer=ISSUER, ain=ain, generation=1, observed_at=LONG_AGO
    )
    result = verify(envelope, freshness=stale)
    assert not result.ok
    assert result.failure.name == "freshness_source"


def test_an_observation_about_another_subject_is_refused(card, device_key, store, verify):
    from aida_id import ain as ain_module

    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW)
    elsewhere = Freshness(
        issuer=ISSUER, ain=ain_module.generate(), generation=1, observed_at=ISSUED_AT
    )
    result = verify(envelope, freshness=elsewhere)
    assert not result.ok
    assert result.failure.name == "freshness_source"


def test_a_freshness_source_may_be_a_callable(card, device_key, store, verify, fresh):
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW)
    result = verify(envelope, freshness=lambda issuer, ain: fresh)
    assert result.ok, result.summary()


def test_freshness_comes_from_a_verified_chain_and_its_checkpoint(
    card, device_key, store, verify, issuer_key, root_key, statement, ain
):
    from aida_id import ledger

    key_set = ledger.KeySet(
        [ledger.IssuerKey(key_id=issuer_key.fingerprint, public_key=issuer_key.public_key)]
    )
    genesis = ledger.seal_block(
        ledger.make_block(
            index=0,
            subject=ain,
            issuer_key_id=issuer_key.fingerprint,
            event="binding",
            detail={
                "issuer": ISSUER,
                "root_key": statement["root_key"],
                "generation": 1,
                "bound_at": BOUND_AT,
                "binding_sig": sign_binding(root_key, statement),
            },
            ts=ISSUED_AT,
            prev_hash=ledger.ZERO_HASH,
        ),
        issuer_key,
    )
    checkpoint = ledger.checkpoint_for(
        [genesis], key=issuer_key, issuer_key_id=issuer_key.fingerprint, issuer=ISSUER, ts=ISSUED_AT
    )
    observed = freshness_from_chain(
        [genesis], key_set=key_set, issuer=ISSUER, checkpoint=checkpoint
    )
    assert observed.generation == 1
    assert observed.source == "checkpoint"
    assert observed.observed_at == ISSUED_AT

    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW)
    assert verify(envelope, freshness=observed).ok


def test_a_checkpoint_over_another_chain_is_not_evidence(
    issuer_key, root_key, statement, ain
):
    from aida_id import ledger

    key_set = ledger.KeySet(
        [ledger.IssuerKey(key_id=issuer_key.fingerprint, public_key=issuer_key.public_key)]
    )
    genesis = ledger.seal_block(
        ledger.make_block(
            index=0,
            subject=ain,
            issuer_key_id=issuer_key.fingerprint,
            event="binding",
            detail={
                "issuer": ISSUER,
                "root_key": statement["root_key"],
                "generation": 1,
                "bound_at": BOUND_AT,
                "binding_sig": sign_binding(root_key, statement),
            },
            ts=ISSUED_AT,
            prev_hash=ledger.ZERO_HASH,
        ),
        issuer_key,
    )
    forged = ledger.seal_checkpoint(
        ledger.make_checkpoint(
            subject=ain,
            index=0,
            tip_hash="0" * 64,
            ts=ISSUED_AT,
            issuer_key_id=issuer_key.fingerprint,
            issuer=ISSUER,
        ),
        issuer_key,
    )
    with pytest.raises(PolicyError):
        freshness_from_chain([genesis], key_set=key_set, issuer=ISSUER, checkpoint=forged)


# ---------------------------------------------------------------------------
# receipts
# ---------------------------------------------------------------------------


def test_a_receipt_round_trips(card, device_key, store, verify, verifier_key):
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW)
    result = verify(envelope)
    token = receipt_for(result, verifier_key, issued_at=NOW)
    checked = verify_receipt(
        token,
        key=verifier_key.public_key,
        expected_audience=AUDIENCE,
        accepted_issuers=(ISSUER,),
        withdrawn=no_withdrawal_notices,
        now=NOW,
        deny_list=login_mod.no_replay_protection,
    )
    assert set(checked.claims) == set(RECEIPT_CLAIMS)
    assert checked.subject == (ISSUER, card["payload"]["ain"])
    assert checked.claims["device_id"] == device_key.fingerprint
    assert checked.claims["stage"] == card["payload"]["stage"]
    assert (checked.trust, checked.rank) == (0, "crew")


def test_the_signer_is_the_verifier_and_the_issuer_claim_names_the_card_issuer(
    verifier_key, issuer_key, ain
):
    token = mint_receipt(
        verifier_key,
        ain=ain,
        issuer=ISSUER,
        audience=AUDIENCE,
        device_id=keys.SigningKey.generate().fingerprint,
        stage="verified",
        issued_at=NOW,
    )
    decoded = decode_receipt(token)
    assert decoded.claims["issuer"] == ISSUER
    assert verifier_key.public_key != issuer_key.public_key
    assert keys.verify(verifier_key.public_key, decoded.signature, TAG_RECEIPT, dict(decoded.claims), signer=Signer.VERIFIER_ISSUER_KEY)
    assert not keys.verify(
        issuer_key.public_key, decoded.signature, TAG_RECEIPT, dict(decoded.claims),
        signer=Signer.VERIFIER_ISSUER_KEY,
    )
    assert issuer_key.fingerprint not in token


def test_all_nine_claims_are_required_and_the_set_is_closed(verifier_key, ain):
    token = mint_receipt(
        verifier_key,
        ain=ain,
        issuer=ISSUER,
        audience=AUDIENCE,
        device_id=keys.SigningKey.generate().fingerprint,
        stage="verified",
        issued_at=NOW,
    )
    claims = dict(decode_receipt(token).claims)
    assert set(claims) == set(REGISTRY[TAG_RECEIPT].members)
    for missing in list(claims):
        short = {k: v for k, v in claims.items() if k != missing}
        with pytest.raises(MemberSetError):
            encode_receipt(short, decode_receipt(token).signature)
    with pytest.raises(MemberSetError):
        encode_receipt({**claims, "jti": "x"}, decode_receipt(token).signature)


def test_rank_is_the_band_its_trust_falls_in(verifier_key, ain):
    for trust, rank in ((0, "crew"), (3, "pathfinder"), (6, "captain"), (9, "admiral")):
        assert rank_for_trust(trust) == rank
        token = mint_receipt(
            verifier_key,
            ain=ain,
            issuer=ISSUER,
            audience=AUDIENCE,
            device_id=keys.SigningKey.generate().fingerprint,
            stage="verified",
            trust=trust,
            issued_at=NOW,
        )
        assert decode_receipt(token).claims["rank"] == rank
    with pytest.raises(PolicyError):
        receipt_claims(
            ain=ain,
            issuer=ISSUER,
            audience=AUDIENCE,
            device_id=keys.SigningKey.generate().fingerprint,
            stage="verified",
            trust=0,
            rank="user",
            issued_at=NOW,
        )


def test_the_receipt_ttl_is_capped(verifier_key, ain):
    with pytest.raises(ExpiryError):
        mint_receipt(
            verifier_key,
            ain=ain,
            issuer=ISSUER,
            audience=AUDIENCE,
            device_id=keys.SigningKey.generate().fingerprint,
            stage="verified",
            issued_at=NOW,
            ttl_seconds=MAX_RECEIPT_TTL_SECONDS + 1,
        )


def test_an_expired_receipt_is_refused(verifier_key, ain):
    token = mint_receipt(
        verifier_key,
        ain=ain,
        issuer=ISSUER,
        audience=AUDIENCE,
        device_id=keys.SigningKey.generate().fingerprint,
        stage="verified",
        issued_at=_at(-3600),
        ttl_seconds=60,
    )
    with pytest.raises(ExpiryError):
        verify_receipt(
            token,
            key=verifier_key.public_key,
            expected_audience=AUDIENCE,
            accepted_issuers=(ISSUER,),
            withdrawn=no_withdrawal_notices,
            now=NOW,
            deny_list=login_mod.no_replay_protection,
        )


def test_a_receipt_scoped_to_another_audience_is_refused(verifier_key, ain):
    token = mint_receipt(
        verifier_key,
        ain=ain,
        issuer=ISSUER,
        audience=RELAY,
        device_id=keys.SigningKey.generate().fingerprint,
        stage="verified",
        issued_at=NOW,
    )
    with pytest.raises(PolicyError):
        verify_receipt(
            token,
            key=verifier_key.public_key,
            expected_audience=AUDIENCE,
            accepted_issuers=(ISSUER,),
            withdrawn=no_withdrawal_notices,
            now=NOW,
            deny_list=login_mod.no_replay_protection,
        )


def test_an_unaccepted_card_issuer_is_refused_per_audience(verifier_key, ain):
    token = mint_receipt(
        verifier_key,
        ain=ain,
        issuer=ISSUER,
        audience=AUDIENCE,
        device_id=keys.SigningKey.generate().fingerprint,
        stage="verified",
        issued_at=NOW,
    )
    with pytest.raises(PolicyError):
        verify_receipt(
            token,
            key=verifier_key.public_key,
            expected_audience=AUDIENCE,
            accepted_issuers=("https://other.example.org",),
            withdrawn=no_withdrawal_notices,
            now=NOW,
            deny_list=login_mod.no_replay_protection,
        )


@pytest.fixture
def token(verifier_key, ain) -> str:
    return mint_receipt(
        verifier_key,
        ain=ain,
        issuer=ISSUER,
        audience=AUDIENCE,
        device_id=keys.SigningKey.generate().fingerprint,
        stage="verified",
        issued_at=NOW,
    )


def test_the_prefix_segment_is_a_parse_time_gate(token, verifier_key):
    tampered = token.replace("aida-receipt.v1.", "aida-receipt.v2.", 1)
    with pytest.raises(EncodingError):
        verify_receipt(
            tampered,
            key=verifier_key.public_key,
            expected_audience=AUDIENCE,
            accepted_issuers=(ISSUER,),
            withdrawn=no_withdrawal_notices,
            now=NOW,
            deny_list=login_mod.no_replay_protection,
        )


def test_a_tampered_payload_segment_is_refused(token, verifier_key):
    prefix, _, signature = token.rsplit(".", 2)
    claims = dict(decode_receipt(token).claims)
    claims["trust"] = 9
    claims["rank"] = "admiral"
    forged = f"{prefix}.{keys.b64u_encode(canonicalize(claims))}.{signature}"
    with pytest.raises(SignatureError):
        verify_receipt(
            forged,
            key=verifier_key.public_key,
            expected_audience=AUDIENCE,
            accepted_issuers=(ISSUER,),
            withdrawn=no_withdrawal_notices,
            now=NOW,
            deny_list=login_mod.no_replay_protection,
        )


def test_a_tampered_signature_segment_is_refused(token, verifier_key):
    prefix, payload, _ = token.rsplit(".", 2)
    other = keys.SigningKey.generate().sign(TAG_RECEIPT, dict(decode_receipt(token).claims), signer=Signer.VERIFIER_ISSUER_KEY)
    with pytest.raises(SignatureError):
        verify_receipt(
            f"{prefix}.{payload}.{other}",
            key=verifier_key.public_key,
            expected_audience=AUDIENCE,
            accepted_issuers=(ISSUER,),
            withdrawn=no_withdrawal_notices,
            now=NOW,
            deny_list=login_mod.no_replay_protection,
        )


def test_a_receipt_verified_under_the_wrong_key_is_refused(token):
    with pytest.raises(SignatureError):
        verify_receipt(
            token,
            key=keys.SigningKey.generate().public_key,
            expected_audience=AUDIENCE,
            accepted_issuers=(ISSUER,),
            withdrawn=no_withdrawal_notices,
            now=NOW,
            deny_list=login_mod.no_replay_protection,
        )


def test_a_token_has_exactly_one_spelling(token, verifier_key):
    prefix, payload, signature = token.rsplit(".", 2)
    claims = decode_receipt(token).claims
    spaced = json.dumps(claims, sort_keys=True, separators=(", ", ": ")).encode("utf-8")
    with pytest.raises(CanonicalizationError):
        decode_receipt(f"{prefix}.{keys.b64u_encode(spaced)}.{signature}")
    padded = f"{prefix}.{payload}=.{signature}"
    with pytest.raises(EncodingError):
        decode_receipt(padded)
    with pytest.raises(EncodingError):
        decode_receipt(f"{prefix}.{payload}.{signature}.extra")


def test_a_receipt_replay_is_caught_by_the_deny_list(token, verifier_key):
    deny_list = MemoryDenyList()
    first = verify_receipt(
        token,
        key=verifier_key.public_key,
        expected_audience=AUDIENCE,
        accepted_issuers=(ISSUER,),
        withdrawn=no_withdrawal_notices,
        deny_list=deny_list,
        single_use=True,
        now=NOW,
    )
    assert first.digest == token_digest(token)
    with pytest.raises(PolicyError):
        verify_receipt(
            token,
            key=verifier_key.public_key,
            expected_audience=AUDIENCE,
            accepted_issuers=(ISSUER,),
            withdrawn=no_withdrawal_notices,
            deny_list=deny_list,
            single_use=True,
            now=NOW,
        )


def test_a_discarded_receipt_can_be_denied_explicitly(token, verifier_key):
    deny_list = MemoryDenyList()
    claims = decode_receipt(token).claims
    assert verify_receipt(
        token,
        key=verifier_key.public_key,
        expected_audience=AUDIENCE,
        accepted_issuers=(ISSUER,),
        withdrawn=no_withdrawal_notices,
        deny_list=deny_list,
        now=NOW,
    )
    deny_list.deny(token, claims["expires_at"])
    with pytest.raises(PolicyError):
        verify_receipt(
            token,
            key=verifier_key.public_key,
            expected_audience=AUDIENCE,
            accepted_issuers=(ISSUER,),
            withdrawn=no_withdrawal_notices,
            deny_list=deny_list,
            now=NOW,
        )
    assert deny_list.purge(_at(86400)) == 1


def test_a_file_deny_list_lives_under_its_configured_root(tmp_path, token, verifier_key):
    deny_list = FileDenyList(tmp_path / "receipts")
    assert deny_list.claim_once(token, _at(900))
    assert not deny_list.claim_once(token, _at(900))
    assert deny_list.path_for(token).exists()
    with pytest.raises(PolicyError):
        verify_receipt(
            token,
            key=verifier_key.public_key,
            expected_audience=AUDIENCE,
            accepted_issuers=(ISSUER,),
            withdrawn=no_withdrawal_notices,
            deny_list=deny_list,
            now=NOW,
        )


def test_the_deny_list_key_is_the_digest_of_the_whole_token(token):
    assert token_digest(token) == hashlib.sha256(token.encode("utf-8")).hexdigest()


def test_receipt_signing_bytes_go_through_the_registry(token):
    claims = dict(decode_receipt(token).claims)
    assert receipt_signing_bytes(claims) == signing_bytes(TAG_RECEIPT, claims)
    assert receipt_signing_bytes(claims).startswith(TAG_RECEIPT.encode("ascii") + b"\x00")


def test_a_receipt_is_minted_only_for_a_login_that_verified(card, device_key, store, verify, verifier_key):
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(device_key, card=card, nonce=issued.nonce, audience=RELAY, signed_at=NOW)
    result = verify(envelope)
    with pytest.raises(PolicyError):
        receipt_for(result, verifier_key, issued_at=NOW)


# ---------------------------------------------------------------------------
# the round-one security findings this module owns (D-1 .. D-4)
# ---------------------------------------------------------------------------


def test_a_receipt_is_not_verified_without_an_accepted_issuer_set(token, verifier_key):
    """D-1. Charter 7: a consumer MUST bind the accepted issuer values per audience.

    Omitting the argument used to skip the check entirely, so a receipt naming
    any card issuer on earth was accepted at this audience. An omitted argument
    MUST NOT silently remove a check.
    """
    with pytest.raises(PolicyError) as refused:
        verify_receipt(
            token, key=verifier_key.public_key, expected_audience=AUDIENCE, now=NOW,
            deny_list=login_mod.no_replay_protection,
            withdrawn=no_withdrawal_notices,
        )
    assert "pass the configured sequence" in str(refused.value)


def test_an_empty_accepted_issuer_set_denies_every_issuer(token, verifier_key):
    """D-1. `()` is a configured answer -- deny all -- and stays distinct from absent."""
    with pytest.raises(PolicyError) as refused:
        verify_receipt(
            token,
            key=verifier_key.public_key,
            expected_audience=AUDIENCE,
            accepted_issuers=(),
            withdrawn=no_withdrawal_notices,
            now=NOW,
            deny_list=login_mod.no_replay_protection,
        )
    assert ISSUER in str(refused.value)
    assert "pass the configured sequence" not in str(refused.value)


def test_single_use_without_a_deny_list_is_refused(token, verifier_key):
    """The integration sweep for the omitted-argument class.

    `single_use=True` asks for the strictest handling a receipt has. With no
    deny_list there is nowhere to record the presentation, and the flag used to
    be ignored in silence -- so the caller who asked for one presentation got
    an unbounded number of them. Same shape as D-1: an omitted argument removed
    the check the caller had just requested.

    Since `deny_list` itself became REQUIRED (U-02's neighbour), "no store" is
    spelled `no_replay_protection` and this test says it in those terms; the
    pairing it pins is unchanged, and it is now the *only* way to reach it.
    """
    with pytest.raises(PolicyError) as refused:
        verify_receipt(
            token,
            key=verifier_key.public_key,
            expected_audience=AUDIENCE,
            accepted_issuers=(ISSUER,),
            withdrawn=no_withdrawal_notices,
            single_use=True,
            now=NOW,
            deny_list=login_mod.no_replay_protection,
        )
    assert "requires a deny_list" in str(refused.value)


def test_single_use_with_a_deny_list_admits_exactly_one_presentation(
    token, verifier_key
):
    """The other half: supplied, the flag does what it says, so the refusal
    above is a missing input and not single use being unimplementable."""
    deny = MemoryDenyList()
    first = verify_receipt(
        token,
        key=verifier_key.public_key,
        expected_audience=AUDIENCE,
        accepted_issuers=(ISSUER,),
        withdrawn=no_withdrawal_notices,
        deny_list=deny,
        single_use=True,
        now=NOW,
    )
    assert first.subject == (ISSUER, first.claims["ain"])
    with pytest.raises(PolicyError):
        verify_receipt(
            token,
            key=verifier_key.public_key,
            expected_audience=AUDIENCE,
            accepted_issuers=(ISSUER,),
            withdrawn=no_withdrawal_notices,
            deny_list=deny,
            single_use=True,
            now=NOW,
        )


def _verification(policy_status: CheckStatus, ain: str) -> CardVerification:
    """A hand-built card verdict whose policy step took `policy_status`."""
    return CardVerification(
        outcome=Outcome.VALID,
        checks=tuple(
            Check(step, name, policy_status if name == "policy" else CheckStatus.PASSED)
            for step, name in CARD_STEPS
        ),
        issuer=ISSUER,
        ain=ain,
    )


def _login_result(card: CardVerification | None, ain: str, device_key) -> LoginResult:
    return LoginResult(
        outcome=Outcome.VALID,
        checks=tuple(
            Check(step, name, CheckStatus.PASSED) for step, name in LOGIN_STEPS
        ),
        card=card,
        issuer=ISSUER,
        ain=ain,
        device_id=device_key.fingerprint,
        stage="verified",
        audience=AUDIENCE,
    )


def test_receipt_for_refuses_a_result_whose_policy_step_was_skipped(
    verifier_key, ain, device_key
):
    """D-2. `result.ok` alone is not enough; the receipt is the artifact that travels."""
    skipped = _login_result(_verification(CheckStatus.SKIPPED, ain), ain, device_key)
    assert skipped.ok
    with pytest.raises(PolicyError):
        receipt_for(skipped, verifier_key, issued_at=NOW)
    passed = _login_result(_verification(CheckStatus.PASSED, ain), ain, device_key)
    assert receipt_for(passed, verifier_key, issued_at=NOW)


def test_receipt_for_refuses_a_result_that_carries_no_card_verdict(
    verifier_key, ain, device_key
):
    """D-2. No card verdict at all is the same absent deciding input."""
    with pytest.raises(PolicyError):
        receipt_for(_login_result(None, ain, device_key), verifier_key, issued_at=NOW)


def test_an_unevaluated_login_raises_a_missing_input_error(ain, device_key):
    """D-2. UNEVALUATED is a misconfiguration and must not read as a bad signature."""
    # Named directly: a `getattr` default here would let a rename turn this
    # pin into a skip, which is exactly the shape B-4 removed from `login`.
    result = LoginResult(
        outcome=Outcome.UNEVALUATED,
        checks=(Check(7, "card", CheckStatus.FAILED, "no issuer trust store"),),
        issuer=ISSUER,
        ain=ain,
    )
    assert not result.ok
    with pytest.raises(PolicyError) as refused:
        result.raise_for_status()
    assert refused.value.rule == "a verdict requires the deciding inputs"


def test_the_nonce_store_sweeps_expired_records_on_mint(tmp_path):
    """D-3. A store with a TTL enforces it without an operator's help.

    Rewritten for B-3/R-08. The five records are expired against **this
    machine's clock**, because that is now the only clock the sweep reads. The
    old shape made them expired by minting the sixth record an hour in the
    future, which is the defect R-08 measured rather than a test of the TTL:
    the caller's `issued_at` decided what got deleted, so one request stamped
    ahead cancelled every other outstanding challenge. Nothing about the
    property under test changes -- one sweep still has to drop all five.

    **Rewritten again for the bucket layout (Ruling 10(a)), and the `glob`
    becomes an `rglob` because a record now lives at `root/<bucket>/`.** A
    root-level `glob` would find nothing and report a clean store, which is a
    test passing for the wrong reason -- the failure mode this project calls
    decoration. The store's own clock is advanced past the records' bucket
    rather than their expiry being nudged by thirty seconds, because the write
    path drops **wholly-past buckets** and reads no record: an entry that
    expired inside the current window is dropped when its window closes. That
    is the ruling's own consequence and the reason it is asserted here rather
    than worked around; the residual it leaves is disk, not liveness, since a
    stale record is still refused at `burn` against the caller's clock.
    """
    ticking = {"now": now_ts()}
    store = FileNonceStore(
        tmp_path / "nonces", purge_every=6, clock=lambda: ticking["now"]
    )
    for _ in range(5):
        store.mint(audience=ISSUER, ttl_seconds=1)
    assert len(list((tmp_path / "nonces").rglob("*.json"))) == 5
    ticking["now"] = format_ts(parse_ts(ticking["now"]) + timedelta(hours=2))
    store.mint(audience=ISSUER, ttl_seconds=1)
    remaining = list((tmp_path / "nonces").rglob("*.json"))
    assert len(remaining) == 1, f"{len(remaining)} expired nonce records are still on disk"


def _leftover(store: FileNonceStore, nonce: str, age_seconds: float):
    """A `<digest>.json.<hex>.burned` file of a given age, written by hand."""
    import os
    import time

    path = store.path_for(nonce)
    leftover = path.with_name(f"{path.name}.deadbeefdeadbeef.burned")
    leftover.parent.mkdir(parents=True, exist_ok=True)
    leftover.write_bytes(b"{}")
    stamp = time.time() - age_seconds
    os.utime(leftover, (stamp, stamp))
    return leftover


def test_an_abandoned_burned_nonce_leftover_is_swept(tmp_path):
    """D-3. `burn` renames to `<digest>.json.<hex>.burned`; a failed unlink leaked forever.

    `purge` used to glob `*.json` and never see the leftovers at all, so a
    single failed unlink -- routine on Windows with a concurrent reader --
    left a file nothing would ever remove.

    **Both passes that remove one are asserted, because the bucket layout moved
    which pass gets there first.** The mint-path sweep drops a leftover when its
    bucket's window has wholly passed -- `.burned` is deliberately not in
    `store._NOT_A_RECORD_SUFFIXES`, so it goes with the bucket -- and the
    operator's `purge` collects one on its own sixty-second grace wherever it
    is. Neither is "eventually somebody notices": the first is automatic and
    bounded by one bucket window, and asserting only it would leave the second
    unexercised, which is how a guarantee stops being one.
    """
    ticking = {"now": now_ts()}
    store = FileNonceStore(tmp_path / "nonces", clock=lambda: ticking["now"])
    minted = store.mint(audience=ISSUER, ttl_seconds=1)
    stale = _leftover(store, minted.nonce, age_seconds=3600)
    assert stale.exists()

    ticking["now"] = format_ts(parse_ts(ticking["now"]) + timedelta(hours=2))
    store.mint(audience=ISSUER, ttl_seconds=1)
    assert not stale.exists(), "an abandoned nonce leftover survived the next mint"

    # And the operator's pass reaches one whose bucket is still live.
    fresh = store.mint(audience=ISSUER, ttl_seconds=1)
    lingering = _leftover(store, fresh.nonce, age_seconds=3600)
    assert lingering.exists()
    store.purge()
    assert not lingering.exists(), "purge did not collect an abandoned leftover"


def test_a_leftover_from_a_burn_in_flight_is_not_swept(tmp_path):
    """D-3. Between `burn`'s rename and its read, the leftover *is* the burn.

    Sweeping it there would make the burning caller lose the record it just
    won, turning a valid login into "that nonce is not outstanding".
    """
    store = FileNonceStore(tmp_path / "nonces")
    minted = store.mint(audience=ISSUER, issued_at=now_ts(), ttl_seconds=1)
    in_flight = _leftover(store, minted.nonce, age_seconds=0)
    store.mint(audience=ISSUER, issued_at=now_ts(), ttl_seconds=1)
    assert in_flight.exists()


def test_a_concurrent_mint_never_steals_a_nonce_from_a_burn(tmp_path):
    """D-3. The sweep is on the mint path, so it races every live consumption."""
    import threading

    store = FileNonceStore(tmp_path / "nonces")
    minted = [
        store.mint(audience=ISSUER, issued_at=now_ts(), ttl_seconds=120).nonce
        for _ in range(24)
    ]
    burned: list = []
    start = threading.Barrier(2)

    def _burn() -> None:
        start.wait()
        burned.extend(store.burn(nonce) for nonce in minted)

    def _mint() -> None:
        start.wait()
        for _ in range(24):
            store.mint(audience=ISSUER, issued_at=now_ts(), ttl_seconds=120)

    threads = [threading.Thread(target=_burn), threading.Thread(target=_mint)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert all(record is not None for record in burned), "a sweep stole a live burn"


def test_an_expired_deny_entry_stops_denying(tmp_path, token):
    """D-3. `is_denied` reads `expires_at`, which otherwise has no reader but purge.

    **The boundary is the acceptance boundary, not `expires_at`** (F4-01/T-01).
    `verify_receipt` accepts a token until `expires_at + SKEW_SECONDS`, so an
    entry dropped at `expires_at` is forgotten while its token is still being
    accepted. The entry stops denying one second after the last instant any
    reader will admit the receipt, and not before.
    """
    deny_list = FileDenyList(tmp_path / "receipts")
    claims = decode_receipt(token).claims
    expires = parse_ts(claims["expires_at"])
    assert deny_list.claim_once(token, claims["expires_at"])
    assert deny_list.is_denied(token, now=NOW)
    still_accepted = format_ts(expires + timedelta(seconds=SKEW_SECONDS))
    assert deny_list.is_denied(token, now=still_accepted), (
        "the entry was forgotten while verify_receipt still accepts the token"
    )
    lapsed = format_ts(expires + timedelta(seconds=SKEW_SECONDS + 1))
    assert not deny_list.is_denied(token, now=lapsed)
    assert not deny_list.path_for(token).exists()


def test_an_oversized_receipt_is_rejected_before_it_is_decoded(verifier_key):
    """D-4. Every other entry point in the package has a size cap; this one had none."""
    import time

    oversized = f"{RECEIPT_PREFIX}{'A' * (4 * 1024 * 1024)}.{'A' * 86}"
    started = time.monotonic()
    with pytest.raises(EncodingError):
        verify_receipt(
            oversized,
            key=verifier_key.public_key,
            expected_audience=AUDIENCE,
            accepted_issuers=(ISSUER,),
            withdrawn=no_withdrawal_notices,
            now=NOW,
            deny_list=login_mod.no_replay_protection,
        )
    elapsed = time.monotonic() - started
    assert elapsed < 0.05, f"rejecting a 4 MB token took {elapsed:.3f}s"


def test_a_deeply_nested_receipt_payload_is_rejected_under_the_size_cap():
    """D-4. The depth guard is the primary defence and must not need the size cap."""
    nesting = MAX_JSON_DEPTH + 1
    payload = b"[" * nesting + b"]" * nesting
    token = f"{RECEIPT_PREFIX}{keys.b64u_encode(payload)}.{'A' * 86}"
    assert len(token) < MAX_RECEIPT_BYTES
    with pytest.raises(CanonicalizationError):
        decode_receipt(token)


def test_a_receipt_payload_at_the_depth_ceiling_still_reaches_the_claim_check(token):
    """D-4. The ceiling is generous: a real nine-claim set is flat and unaffected."""
    assert decode_receipt(token).claims
    payload = b"[" * MAX_JSON_DEPTH + b"]" * MAX_JSON_DEPTH
    deep = f"{RECEIPT_PREFIX}{keys.b64u_encode(payload)}.{'A' * 86}"
    with pytest.raises(MemberSetError):
        decode_receipt(deep)


# ---------------------------------------------------------------------------
# the published vectors
# ---------------------------------------------------------------------------


def test_the_published_challenge_carries_the_five_members(vector):
    published = vector("V7", requires=("object",))
    message = published.object
    assert set(message) == set(CHALLENGE_MEMBERS)
    assert message["purpose"] == PURPOSE_LOGIN
    assert require_issuer(message["audience"], "audience") == message["audience"]
    assert require_nonce(message["nonce"]) == message["nonce"]
    lifetime = duration_seconds(message["issued_at"], message["expires_at"])
    assert 0 < lifetime <= CHALLENGE_TTL_SECONDS


def test_the_published_login_response_verifies(vector):
    published = vector("V7b", requires=("object", "signature", "verifying_key"))
    statement = published.object
    assert set(statement) == set(REGISTRY[TAG_LOGIN].members)
    assert verify_login_signature(statement, published.signature, published.verifying_key)
    rebuilt = login_object(**{name: statement[name] for name in statement})
    assert rebuilt == statement


def test_the_published_login_signing_bytes_reproduce(vector):
    published = vector("V7b", requires=("object", "signing_bytes"))
    assert signing_bytes(TAG_LOGIN, published.object) == published.signing_bytes
    if published.digest:
        assert hashlib.sha256(published.signing_bytes).hexdigest() == published.digest


def test_the_published_response_answers_the_published_challenge(vector):
    request = vector("V7", requires=("object",))
    answer = vector("V7b", requires=("object",))
    assert answer.object["nonce"] == request.object["nonce"]
    assert answer.object["audience"] == request.object["audience"]


def test_the_published_receipt_claim_set_verifies(vector):
    published = vector("V8", requires=("object", "signature", "verifying_key"))
    claims = published.object
    assert set(claims) == set(RECEIPT_CLAIMS)
    assert keys.verify(published.verifying_key, published.signature, TAG_RECEIPT, dict(claims), signer=Signer.VERIFIER_ISSUER_KEY)
    assert receipt_signing_bytes(claims) == published.signing_bytes
    if published.digest:
        assert hashlib.sha256(published.signing_bytes).hexdigest() == published.digest


def test_the_published_receipt_token_round_trips(vector):
    published = vector("V8", requires=("object", "signature", "verifying_key"))
    token = published.get("token")
    if token is None:
        pytest.skip("the published receipt vector does not print its compact token")
    assert encode_receipt(published.object, published.signature) == token
    decoded = decode_receipt(token)
    assert decoded.claims == published.object
    assert decoded.signature == published.signature
    assert verify_receipt(
        token,
        key=published.verifying_key,
        expected_audience=published.object["audience"],
        accepted_issuers=(published.object["issuer"],),
        withdrawn=no_withdrawal_notices,
        now=published.object["issued_at"],
        deny_list=login_mod.no_replay_protection,
    ).claims == published.object


def test_the_published_receipt_is_not_signed_by_the_card_issuer(vector):
    published = vector("V8", requires=("object",))
    signer = published.get("signer_key_id")
    card_issuer = published.get("card_issuer_key_id")
    if signer is None or card_issuer is None:
        pytest.skip("the published receipt vector does not name both key ids")
    assert signer != card_issuer
    assert signer not in json.dumps(published.object)


def test_the_published_receipt_answers_the_published_login(vector):
    answer = vector("V7b", requires=("object",))
    receipt = vector("V8", requires=("object",))
    assert receipt.object["ain"] == answer.object["ain"]
    assert receipt.object["issuer"] == answer.object["issuer"]
    assert receipt.object["audience"] == answer.object["audience"]
    assert receipt.object["device_id"] == answer.object["device_id"]
    assert receipt.object["rank"] == rank_for_trust(receipt.object["trust"])


# ---------------------------------------------------------------------------
# round two: the sweeps, the housekeeping clock and the deny list
#
# R-02/R-03 (B-1), R-04 (B-2), R-08 (B-3) and the getattr scaffolding (B-4).
# Every test in this section was watched failing against the unrepaired tree.
# ---------------------------------------------------------------------------


def _deny_token(verifier_key, ain) -> str:
    """A distinct, well-formed receipt token, so each deny entry has its own digest."""
    return mint_receipt(
        verifier_key,
        ain=ain,
        issuer=ISSUER,
        audience=AUDIENCE,
        device_id=keys.SigningKey.generate().fingerprint,
        stage="verified",
        issued_at=NOW,
        ttl_seconds=MAX_RECEIPT_TTL_SECONDS,
    )


def _an_hour_out() -> str:
    return format_ts(parse_ts(now_ts()) + timedelta(hours=1))


def test_an_unreadable_deny_entry_is_not_deleted_by_the_next_write(
    tmp_path, verifier_key, ain
):
    """B-1/R-02. `is_denied` says an entry it cannot read stays denied; the sweep
    that runs at the top of every write deleted exactly that entry, and the
    spent receipt was then granted a second presentation.
    """
    deny = FileDenyList(tmp_path / "deny")
    spent = _deny_token(verifier_key, ain)
    other = _deny_token(verifier_key, ain)
    expires = _an_hour_out()

    assert deny.claim_once(spent, expires) is True
    entry = deny.path_for(spent)
    entry.write_bytes(b"")  # an interrupted claim_once, or a truncated restore
    assert deny.is_denied(spent) is True, "an unreadable entry must stay denied"

    deny.claim_once(other, expires)  # any other write sweeps

    assert entry.exists(), "the sweep deleted a deny entry it could not read"
    assert deny.claim_once(spent, expires) is False, (
        "a spent receipt was granted a second presentation"
    )


def test_a_quarantined_deny_entry_still_refuses_the_receipt(
    tmp_path, verifier_key, ain
):
    """B-1/R-02, the half quarantining leaves open. An unreadable entry outside
    the grace is renamed rather than removed -- which frees its digest name, so
    the exclusive create that enforces single use would succeed again. A
    quarantined presentation is still a presentation.

    **Converted for the bucket layout (Ruling 10(a)), not weakened.** The
    write-path sweep no longer reads a record at all -- that is the whole point
    of putting the expiry in the path -- so it is no longer the pass that can
    find an entry unreadable, and the set-aside rule moved to the pass that does
    read: the operator's `purge`, over the live buckets. Every outcome this test
    was written to pin is asserted unchanged, and the write-path sweep is
    additionally asserted **not** to delete the entry it cannot read, which is
    the property that used to depend on quarantining happening there.
    """
    import os as _os
    import time as _time

    deny = FileDenyList(tmp_path / "deny")
    spent = _deny_token(verifier_key, ain)
    other = _deny_token(verifier_key, ain)
    expires = _an_hour_out()

    assert deny.claim_once(spent, expires) is True
    entry = deny.path_for(spent)
    entry.write_bytes(b"")
    old = _time.time() - 3600
    _os.utime(entry, (old, old))

    deny.claim_once(other, expires)  # the write-path sweep: reads nothing
    assert entry.exists(), "the write-path sweep removed an entry it never read"

    deny.purge()  # the pass that reads, and therefore the pass that sets aside

    assert not entry.exists(), "an unreadable entry outside the grace is set aside"
    assert entry.with_name(entry.name + QUARANTINE_SUFFIX).exists(), (
        "the entry was deleted rather than quarantined"
    )
    assert deny.is_denied(spent) is True, "a quarantined presentation still denies"
    assert deny.claim_once(spent, expires) is False, (
        "quarantining freed the digest name and un-spent the receipt"
    )


def test_a_malformed_deny_entry_does_not_stop_every_later_receipt(
    tmp_path, verifier_key, ain
):
    """B-1/R-03. `duration_seconds` raises `EncodingError`, which the sweep's
    four-member `except` tuple did not name, so one entry whose `expires_at` is
    not a real instant made every later claim_once, deny and purge raise.
    """
    root = tmp_path / "deny"
    deny = FileDenyList(root)
    root.mkdir(parents=True, exist_ok=True)
    (root / f"{'f' * 64}.json").write_text(
        json.dumps({"digest": "f" * 64, "expires_at": "2026-13-45T99:99:99Z"}),
        encoding="utf-8",
    )
    assert deny.claim_once(_deny_token(verifier_key, ain), _an_hour_out()) is True
    deny.deny(_deny_token(verifier_key, ain), _an_hour_out())
    deny.purge()


def test_a_deny_list_write_does_not_read_every_outstanding_entry(
    tmp_path, verifier_key, ain, monkeypatch
):
    """B-2, the twin. `FileDenyList._write` swept the whole directory on every
    write, so the cost of presenting one receipt grew with every other receipt
    presented at that audience. The sweep is budgeted and amortized.
    """
    from pathlib import Path as _Path

    root = tmp_path / "deny"
    root.mkdir(parents=True, exist_ok=True)
    expires = _an_hour_out()
    for index in range(200):
        (root / f"{index:064x}.json").write_text(
            json.dumps({"digest": f"{index:064x}", "expires_at": expires}),
            encoding="utf-8",
        )
    deny = FileDenyList(root)

    reads = 0
    original = _Path.read_text

    def counted(self, *args, **kwargs):
        nonlocal reads
        if self.parent == root:
            reads += 1
        return original(self, *args, **kwargs)

    monkeypatch.setattr(_Path, "read_text", counted)
    deny.claim_once(_deny_token(verifier_key, ain), expires)
    assert reads <= SWEEP_BUDGET, (
        f"one deny-list write read {reads} stored entries; the cost of presenting"
        " one receipt grows with every other receipt in flight"
    )


def test_a_challenge_does_not_read_every_outstanding_nonce(tmp_path, monkeypatch):
    """B-2/R-04. `challenge()` is the unauthenticated front of the login
    protocol; the F-14 repair put a full directory walk on it. A sweep must
    decide expiry from the directory entry alone and read no record at all.
    """
    store = FileNonceStore(tmp_path / "nonces")
    stamp = now_ts()
    for _ in range(40):
        store.mint(audience=ISSUER, issued_at=stamp, ttl_seconds=60)

    reads = 0
    original = login_mod.NonceRecord.from_json

    def counted(raw):
        nonlocal reads
        reads += 1
        return original(raw)

    monkeypatch.setattr(login_mod.NonceRecord, "from_json", staticmethod(counted))
    store.mint(audience=ISSUER, issued_at=stamp, ttl_seconds=60)
    assert reads <= 4, (
        f"one mint read {reads} stored records; the cost of a challenge grows"
        " with every other challenge in flight"
    )


def test_one_future_dated_challenge_does_not_cancel_every_other(tmp_path):
    """B-3/R-08. `_sweep(record.issued_at)` took its reference from the record
    being minted, and `issued_at` is a public parameter of `mint` and
    `challenge` with no bound against now. One request stamped ahead of the
    others expired all of them, silently and totally.
    """
    store = FileNonceStore(tmp_path / "nonces")
    outstanding = [challenge(audience=ISSUER, store=store) for _ in range(5)]
    ahead = format_ts(parse_ts(now_ts()) + timedelta(days=3650))
    # Both halves of the repair, one assertion each. The stamp is refused at
    # the door -- `_record` bounds `issued_at` against the wall clock -- and
    # even if it were not, the sweep no longer takes its reference from the
    # record being minted, so no caller's timestamp can expire another's.
    with pytest.raises(PolicyError):
        challenge(audience=ISSUER, store=store, issued_at=ahead)
    challenge(audience=ISSUER, store=store)
    redeemable = sum(1 for one in outstanding if store.burn(one.nonce) is not None)
    assert redeemable == 5, (
        f"{5 - redeemable} outstanding challenges were cancelled by another"
        " caller's timestamp"
    )


def test_a_burned_nonce_record_that_is_not_an_object_is_not_outstanding(tmp_path):
    """B-1's sweep, at `burn`. The stored record was read under
    `(OSError, ValueError)`, so a record that is valid JSON but not an object
    raised `TypeError` out of the login path instead of reporting that the
    nonce is not outstanding.
    """
    store = FileNonceStore(tmp_path / "nonces")
    minted = store.mint(audience=ISSUER, ttl_seconds=60)
    store.path_for(minted.nonce).write_text("[]", encoding="utf-8")
    assert store.burn(minted.nonce) is None


def test_an_unevaluated_login_raises_a_policy_error(ain):
    """B-4. `Outcome.UNEVALUATED` is referenced directly, so a rename is an
    `ImportError` rather than a login that quietly reclassifies "a deciding
    input was missing" as "the signature was bad".
    """
    result = LoginResult(
        outcome=Outcome.UNEVALUATED,
        checks=(Check(7, "card", CheckStatus.FAILED, "no issuer trust store"),),
        issuer=ISSUER,
        ain=ain,
    )
    with pytest.raises(PolicyError) as refused:
        result.raise_for_status()
    assert refused.value.rule == "a verdict requires the deciding inputs"
    assert not isinstance(refused.value, SignatureError)
    assert not hasattr(login_mod, "_UNEVALUATED"), (
        "the module still resolves the outcome by name with a silent default"
    )


# --------------------------------------------------------------------------
# D-11 -- a quarantined leftover is still reachable (S-07, with A-11)
# --------------------------------------------------------------------------


def test_a_quarantined_burned_nonce_is_reachable(tmp_path):
    """S-07's class, one directory over from the deny list's.

    `burn` consumes by renaming a record to `<digest>.json.<hex>.burned` and
    unlinking that; a failed unlink -- routine on Windows with a concurrent
    reader -- leaves the leftover behind, and `purge` exists to collect it.

    But `.burned` is not in `store._NOT_A_RECORD_SUFFIXES`, so the mint-path
    sweep examines a leftover like any other entry, and a leftover it cannot
    date is *quarantined*: it becomes `<digest>.json.<hex>.burned.quarantine`.
    `purge` globbed `*.burned` and the shared sweep skips `.quarantine`, so
    from that moment **no pass in the package could ever see it again** -- a
    file that accumulates forever on an unauthenticated path, which is the
    same root cause A-11 found in the deny list and is folded here rather than
    counted twice.

    Watched failing before the glob moved: the entry survived `purge()`.
    """
    store = FileNonceStore(tmp_path / "nonces")
    store.root.mkdir(parents=True, exist_ok=True)

    live = store.root / f"{'a' * 64}.json.deadbeef.burned"
    live.write_text("{}", encoding="utf-8")
    set_aside = store.root / f"{'b' * 64}.json.deadbeef.burned{QUARANTINE_SUFFIX}"
    set_aside.write_text("{}", encoding="utf-8")

    # Both are well outside the leftover grace, so neither is a burn in flight.
    old = time.time() - login_mod.LEFTOVER_GRACE_SECONDS * 10
    for path in (live, set_aside):
        os.utime(path, (old, old))

    gone = store.purge()

    assert not live.exists(), "purge left an ordinary leftover behind"
    assert not set_aside.exists(), (
        "a leftover the sweep set aside is invisible to every pass in the"
        " package: purge globs *.burned and the shared sweep skips .quarantine"
    )
    assert gone >= 2


# --------------------------------------------------------------------------
# D-12 -- the login half of section 9.13's pin rule (with B-8)
# --------------------------------------------------------------------------


def test_a_login_for_a_withdrawn_ain_is_refused(card, device_key, store, verify):
    """Charter v1.6 §9.13: a verifier holding a valid withdrawal notice for
    `(issuer, ain)` **MUST NOT complete a login for that pair thereafter**.

    A per-AIN chain has one writer, one signer and one host, so an erasure is
    trivially possible and v1 simply never said it was permitted -- with the
    consequence that a lawful erasure and a truncation attack are the same
    event on the wire. §9.13's notice is what tells the two apart, and a
    verifier that keeps authenticating the erased subject has read the notice
    and done nothing with it.

    The refusal is **distinguishable**: not `INVALID` -- the card is exactly
    what it claims and every signature on it verifies -- and not a signature
    failure. It is `UNHONORED`, which is this package's outcome for *a store
    was consulted and said no*, and `raise_for_status` names §9.13 rather than
    the trust store. §9.13's own note applies: refusing grants an issuer no
    denial power it lacks, because an issuer that will not serve a chain
    already fails the generation-freshness check.

    Watched failing before `withdrawn` existed: `verify_response` took no such
    argument, so the test could not be written at all.
    """
    subject = card["payload"]["ain"]
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(
        device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW
    )

    seen: list[tuple[str, str]] = []

    def withdrawn(issuer: str, ain: str) -> bool:
        seen.append((issuer, ain))
        return (issuer, ain) == (ISSUER, subject)

    result = verify(envelope, withdrawn=withdrawn)

    assert not result.ok
    assert result.outcome is Outcome.UNHONORED
    assert result.outcome is not Outcome.INVALID
    assert result.withdrawn is True
    assert seen == [(ISSUER, subject)]
    assert result.wire_error == "rejected"
    with pytest.raises(PolicyError) as refused:
        result.raise_for_status()
    assert "9.13" in refused.value.rule
    assert not isinstance(refused.value, SignatureError)

    # A notice for a *different* pair does not touch this one, and a verifier
    # that holds none is unchanged.
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(
        device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW
    )
    assert verify(envelope, withdrawn=lambda _issuer, _ain: False).ok


def test_a_withdrawal_index_that_is_not_callable_is_a_deployment_error(
    card, device_key, store, verify
):
    """Standing rule 1: an omitted or malformed argument weakens no check.

    A `withdrawn` that is not callable would otherwise be silently ignored,
    and the check it silently removes is a normative MUST.
    """
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(
        device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW
    )
    with pytest.raises(PolicyError):
        verify(envelope, withdrawn={"withdrawn": True})


def test_purge_clears_a_deny_entry_the_write_path_set_aside(tmp_path, verifier_key, ain):
    """S-07 / D-11, the deny-list half, in the file this cluster owns.

    The write-path sweep sets an unreadable entry aside under
    `<digest>.json.quarantine` rather than deleting it, because a deny-list
    entry is a *presented receipt* and deleting it un-spends a single-use
    token. `.quarantine` is then excluded from every sweep in the package --
    correctly, since quarantining a quarantine file would rename it forever --
    and until now nothing else reached it either. The store could not heal
    itself and the only recovery was a human with a shell, which is the exact
    sentence R-03 used about the defect that produced the quarantine rule.

    `store.purge_quarantined` is the reader, and `purge()` is where an operator
    already asks for the accurate answer. The horizon is stated by the caller
    and is `MAX_RECEIPT_TTL_SECONDS`: past it no receipt the entry could name
    is still valid, so removing it un-spends nothing.

    Watched failing before `purge` called it: the entry survived every purge.
    """
    root = tmp_path / "deny"
    deny = FileDenyList(root)
    token = _deny_token(verifier_key, ain)
    assert deny.claim_once(token, _an_hour_out()) is True

    set_aside = deny.quarantine_path_for(token)
    deny.path_for(token).rename(set_aside)
    # Past the *acceptance* horizon, not merely past the TTL: a quarantined
    # entry is a presented receipt, and a receipt is admitted until
    # `expires_at + SKEW_SECONDS`, so the horizon this pass may reclaim on is
    # the retention horizon and not the shorter one (F4-01's class, applied to
    # the one sweep that removes evidence rather than expiry).
    old = time.time() - (MAX_RECEIPT_TTL_SECONDS + 2 * SKEW_SECONDS + 600)
    os.utime(set_aside, (old, old))

    gone = deny.purge()

    assert not set_aside.exists(), (
        "a deny entry the write-path sweep set aside is reachable by no pass in"
        " the package; the store cannot heal itself"
    )
    assert gone >= 1


# ---------------------------------------------------------------------------
# round four: one acceptance window, and every deny-list decision derived
# from it (T-01 / F4-01, T-05, T-04 / F4-02)
#
# `verify_receipt` admits a receipt until `expires_at + SKEW_SECONDS`. Every
# test below states that boundary in those terms rather than in terms of a
# constant the implementation happens to name, so the two cannot drift apart
# again by one module being edited and the other not. Each was watched failing
# against the tree that reported 1062 passed.
# ---------------------------------------------------------------------------


def _hour_start():
    """The top of the current wall-clock hour, as a datetime.

    The bucket layout truncates to `BUCKET_WINDOW_SECONDS` (one hour), so a
    test about a bucket boundary has to know where the boundary is. Pinning it
    is what stops the assertion flipping on the hour, which is the standard
    FIX-ORDERS-3 rule 0 applies to a clock-dependent gate.
    """
    return parse_ts(now_ts()).replace(minute=0, second=0, microsecond=0)


def _receipt_at(verifier_key, ain, issued_at: str, ttl_seconds: int = 900) -> str:
    return mint_receipt(
        verifier_key,
        ain=ain,
        issuer=ISSUER,
        audience=AUDIENCE,
        device_id=keys.SigningKey.generate().fingerprint,
        stage="verified",
        issued_at=issued_at,
        ttl_seconds=ttl_seconds,
    )


def test_a_spent_receipt_does_not_replay_across_a_bucket_boundary(
    tmp_path, verifier_key, ain, monkeypatch
):
    """T-01 / F4-01, the critical. A single-use receipt is presentable twice.

    Two horizons that have to agree did not. `verify_receipt` accepts a token
    until `expires_at + SKEW_SECONDS`; the deny list bucketed its entry by
    `expires_at` alone, and `store.live_buckets` starts at the bucket
    containing `now` and never looks back. So the moment the wall clock crosses
    into the next bucket window the store cannot find the entry it wrote, and
    the write-path sweep -- which one ordinary later presentation runs --
    deletes it outright.

    Measured against the unrepaired tree, end to end through `verify_receipt`
    with `single_use=True`: presentation 1 at :59:10 ok, one unrelated login at
    :00:01, presentation 2 of the **same** token at :00:01 also ok.
    """
    base = _hour_start()

    def at(seconds: int) -> str:
        return format_ts(base + timedelta(seconds=seconds))

    token = _receipt_at(verifier_key, ain, at(3599 - 900))  # expires at :59:59
    deny = FileDenyList(tmp_path / "deny")
    options = dict(
        withdrawn=no_withdrawal_notices,
        key=verifier_key.public_key,
        expected_audience=AUDIENCE,
        accepted_issuers=(ISSUER,),
        deny_list=deny,
        single_use=True,
    )

    monkeypatch.setattr(receipts_mod, "now_ts", lambda: at(3550))
    assert verify_receipt(token, now=at(3550), **options).ok

    # The clock crosses the hour. The receipt is two seconds past its own
    # expiry, which `verify_receipt` accepts because the tolerance is 300 s --
    # so this is a live presentation of an already-spent token.
    monkeypatch.setattr(receipts_mod, "now_ts", lambda: at(3601))
    verify_receipt(_receipt_at(verifier_key, ain, at(3601)), now=at(3601), **options)
    with pytest.raises(PolicyError) as replayed:
        verify_receipt(token, now=at(3601), **options)
    assert "already been presented" in str(replayed.value)


def test_an_explicit_revocation_does_not_lapse_at_a_bucket_boundary(
    tmp_path, verifier_key, ain, monkeypatch
):
    """T-01's second form, which needs no sweep, no other traffic and no race.

    An operator revokes a still-valid receipt with `deny`. The entry refuses
    correctly until the hour turns, and then `is_denied` simply cannot see the
    bucket any more -- so the revocation lapses while the token is still inside
    the window every reader admits it in.
    """
    base = _hour_start()

    def at(seconds: int) -> str:
        return format_ts(base + timedelta(seconds=seconds))

    token = _receipt_at(verifier_key, ain, at(3599 - 900))
    deny = FileDenyList(tmp_path / "deny")
    options = dict(
        withdrawn=no_withdrawal_notices,
        key=verifier_key.public_key,
        expected_audience=AUDIENCE,
        accepted_issuers=(ISSUER,),
        deny_list=deny,
    )

    monkeypatch.setattr(receipts_mod, "now_ts", lambda: at(3550))
    assert verify_receipt(token, now=at(3550), **options).ok
    deny.deny(token, at(3599))
    with pytest.raises(PolicyError):
        verify_receipt(token, now=at(3555), **options)

    monkeypatch.setattr(receipts_mod, "now_ts", lambda: at(3601))
    with pytest.raises(PolicyError) as refused:
        verify_receipt(token, now=at(3601), **options)
    assert "deny-list" in str(refused.value)


def test_a_memory_deny_list_keeps_a_spent_entry_for_the_whole_window(
    token, verifier_key
):
    """F4-01 sites 4 and 5. `MemoryDenyList` is what the suite and a
    single-node deployment use, and both its `is_denied` and its `purge` took
    the strict `expires_at` boundary while the only reader took a 300-second
    one.

    Measured against the unrepaired tree: `purge` at `expires_at + 10` removed
    the claimed entry and the receipt was accepted again at `expires_at + 299`.
    """
    deny = MemoryDenyList()
    expires = parse_ts(decode_receipt(token).claims["expires_at"])
    options = dict(
        withdrawn=no_withdrawal_notices,
        key=verifier_key.public_key,
        expected_audience=AUDIENCE,
        accepted_issuers=(ISSUER,),
        deny_list=deny,
        single_use=True,
    )
    assert verify_receipt(token, now=NOW, **options).ok

    inside = format_ts(expires + timedelta(seconds=SKEW_SECONDS - 1))
    assert deny.purge(inside) == 0, (
        "a purge inside the acceptance window un-spent a single-use receipt"
    )
    with pytest.raises(PolicyError):
        verify_receipt(token, now=inside, **options)

    # Past the acceptance boundary the entry has no reader left and goes.
    beyond = format_ts(expires + timedelta(seconds=SKEW_SECONDS + 1))
    assert deny.purge(beyond) == 1


def test_a_deny_entry_survives_an_operator_purge_inside_the_window(tmp_path, token):
    """F4-01 site 2. `store.purge_live_buckets` decides on the record's own
    `expires_at` with no tolerance, so an operator's `purge` -- the pass that
    reads each record -- drops an entry whose token is still admitted. It needs
    no bucket boundary at all.
    """
    deny = FileDenyList(tmp_path / "deny")
    claims = decode_receipt(token).claims
    expires = parse_ts(claims["expires_at"])
    assert deny.claim_once(token, claims["expires_at"]) is True

    inside = format_ts(expires + timedelta(seconds=SKEW_SECONDS - 1))
    assert deny.purge(inside) == 0, "an operator purge un-spent a live receipt"
    assert deny.is_denied(token, inside) is True
    assert deny.claim_once(token, claims["expires_at"]) is False

    beyond = format_ts(expires + timedelta(seconds=SKEW_SECONDS + 1))
    assert deny.is_denied(token, beyond) is False


def test_the_deny_list_retention_window_is_the_acceptance_window(
    tmp_path, verifier_key, ain, monkeypatch
):
    """The rule, stated once as a property rather than at each of five sites.

    The last instant `verify_receipt` admits a receipt and the last instant the
    deny list is obliged to remember it are the same instant. The defect was
    two correct-looking boundaries, written down in two modules, 300 seconds
    apart; this fails if either side moves without the other.

    Pinned to the hour so the whole 300 s window is crossed at a bucket
    boundary, which is where the two boundaries actually disagreed. Against the
    unrepaired tree the last-accepted presentation was admitted a second time.
    """
    base = _hour_start()

    def at(seconds: int) -> str:
        return format_ts(base + timedelta(seconds=seconds))

    token = _receipt_at(verifier_key, ain, at(3599 - 900))  # expires at :59:59
    deny = FileDenyList(tmp_path / "deny")
    options = dict(
        withdrawn=no_withdrawal_notices,
        key=verifier_key.public_key,
        expected_audience=AUDIENCE,
        accepted_issuers=(ISSUER,),
        deny_list=deny,
        single_use=True,
    )
    monkeypatch.setattr(receipts_mod, "now_ts", lambda: at(3000))
    assert verify_receipt(token, now=at(3000), **options).ok

    # 3599 + 300 is the last instant any reader admits this receipt, and it is
    # one bucket window on from where the entry was written. The store's own
    # obligation is asserted directly, because the exclusive create masks the
    # question whenever the file happens to survive: `is_denied` is the reader
    # that has to answer it from the record.
    monkeypatch.setattr(receipts_mod, "now_ts", lambda: at(3899))
    assert deny.is_denied(token, at(3899)) is True, (
        "the deny list forgot a presentation while its only reader still"
        " accepts the token"
    )

    monkeypatch.setattr(receipts_mod, "now_ts", lambda: at(3900))
    assert deny.is_denied(token, at(3900)) is False
    with pytest.raises(ExpiryError):
        verify_receipt(token, now=at(3900), **options)


def test_an_acceptance_tolerance_wider_than_the_store_keeps_is_refused(
    token, verifier_key
):
    """The same rule from the caller's side. A `skew_seconds` wider than the
    deny list retains would reopen the gap by configuration -- the acceptance
    window would again outlive the record of the presentation, silently.
    """
    with pytest.raises(PolicyError) as refused:
        verify_receipt(
            token,
            key=verifier_key.public_key,
            expected_audience=AUDIENCE,
            accepted_issuers=(ISSUER,),
            withdrawn=no_withdrawal_notices,
            now=NOW,
            skew_seconds=SKEW_SECONDS + 1,
            deny_list=login_mod.no_replay_protection,
        )
    assert "tolerance" in str(refused.value)


def test_a_deny_entry_is_never_written_where_no_reader_looks(
    tmp_path, token, verifier_key, ain, monkeypatch
):
    """T-05. The same disagreement at the far edge.

    An entry whose bucket is past the last bucket a reader consults satisfies
    none of the three passes: `is_denied` reports not-denied -- the revocation
    is a silent no-op -- and neither the write-path sweep nor `purge()` can
    ever reclaim its directory.

    Two halves. An expiry a conforming receipt can actually reach (issued at
    the maximum forward skew with a full TTL) MUST be readable; one beyond that
    MUST be refused rather than written where nothing looks.
    """
    base = _hour_start()
    # :56:40, so that `now + 24 h` and `now + 300 s + 24 h` fall in different
    # bucket windows. Nothing here is out of range for a conforming receipt.
    pinned = format_ts(base + timedelta(seconds=3400))
    monkeypatch.setattr(receipts_mod, "now_ts", lambda: pinned)

    deny = FileDenyList(tmp_path / "deny")
    reachable = format_ts(
        base + timedelta(seconds=3400 + SKEW_SECONDS + MAX_RECEIPT_TTL_SECONDS)
    )
    deny.deny(token, reachable)
    assert deny.is_denied(token, pinned) is True, (
        "an entry this store just wrote is invisible to its own reader, so the"
        " token it names is not denied at all"
    )

    beyond = format_ts(
        base + timedelta(seconds=3401 + SKEW_SECONDS + MAX_RECEIPT_TTL_SECONDS)
    )
    other = _receipt_at(verifier_key, ain, pinned)
    with pytest.raises(ExpiryError):
        deny.deny(other, beyond)
    with pytest.raises(ExpiryError):
        deny.claim_once(other, beyond)


def test_a_login_verifier_must_state_whether_it_holds_notices(
    card, device_key, store, key_set, trust_store, fresh
):
    """T-04 / F4-02. Charter section 9.13's login MUST was behind an argument
    that defaulted to off, so a deployment that records withdrawal notices and
    forgets one keyword completes logins for an erased subject with no error.

    This is the shape the package has closed three times -- `freshness`,
    `accepted_issuers`, `trust_store` -- and the remedy is the one written out
    in full a hundred lines away: keep the `None` default so the omission is
    reported as the deployment error it is, and make `None` raise, with an
    explicit "this verifier holds none" the caller passes instead.
    """
    subject = card["payload"]["ain"]
    options = dict(
        audience=AUDIENCE,
        nonce_store=store,
        issuer_keys=key_set,
        trust_store=trust_store,
        freshness=fresh,
        now=NOW,
    )

    def envelope() -> dict:
        issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
        return respond(
            device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW
        )

    with pytest.raises(PolicyError) as refused:
        verify_response(envelope(), **options)
    assert "9.13" in refused.value.rule
    assert "no_withdrawal_notices" in str(refused.value)
    assert "is_withdrawn" in str(refused.value)

    # The two configured answers both work, and stay distinguishable.
    assert verify_response(
        envelope(), withdrawn=login_mod.no_withdrawal_notices, **options
    ).ok
    refused_login = verify_response(
        envelope(),
        withdrawn=lambda issuer, ain: (issuer, ain) == (ISSUER, subject),
        **options,
    )
    assert refused_login.outcome is Outcome.UNHONORED
    assert refused_login.withdrawn is True


# ---------------------------------------------------------------------------
# the sweep for the class: a check that disappears rather than fails when its
# input is missing. Three more sites in this cluster's own two files.
# ---------------------------------------------------------------------------


def test_a_login_skew_tolerance_with_no_ceiling_is_refused(card, device_key, store, verify):
    """`skew_seconds` decides step 1's challenge expiry, step 3's signing
    instant and every timestamp comparison the card procedure makes at step 7.
    With no ceiling on the keyword a caller removes all of them at once and
    nothing says so -- T-07's shape (`stale_after` got a public knob and no
    floor) on the login path.
    """
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(
        device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW
    )
    with pytest.raises(PolicyError) as refused:
        verify(envelope, skew_seconds=10**9)
    assert "tolerance" in str(refused.value)


def test_a_card_resolving_verifier_with_no_trust_store_is_refused(
    card, device_key, store, key_set, fresh
):
    """The single-issuer rule for a response that carries no card is counted
    over the trust store, so with no trust store there was nothing to count and
    the rule silently did not run at all. An omitted input MUST make the check
    fail, not vanish.
    """
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(
        device_key,
        card=card,
        nonce=issued.nonce,
        audience=AUDIENCE,
        signed_at=NOW,
        include_card=False,
    )
    result = verify_response(
        envelope,
        audience=AUDIENCE,
        nonce_store=store,
        issuer_keys=key_set,
        trust_store=None,
        freshness=fresh,
        withdrawn=login_mod.no_withdrawal_notices,
        card_resolver=lambda _issuer, _ain: card,
        now=NOW,
    )
    assert not result.ok
    assert result.failure.step == 4
    assert "trust store" in result.failure.detail


def test_a_device_entry_with_no_revoked_at_member_is_refused(
    card, device_key, store, verify
):
    """F4-06's shape, one module over: the revocation check read
    `entry.get("revoked_at")`, so an entry carrying **no such member** was
    falsy and passed the check that member exists to decide. An ownership or
    status proof MUST NOT be satisfied by the absence of the thing it proves.
    """
    stripped = json.loads(json.dumps(card))
    del stripped["payload"]["devices"][0]["revoked_at"]
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(
        device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW
    )
    envelope["card"] = stripped

    result = verify(envelope)

    assert not result.ok
    assert result.failure.step == 5
    assert "revoked_at" in result.failure.detail


# ---------------------------------------------------------------------------
# round five: one clock per operation, and a public bound that cannot be
# widened into nothing (U-01, U-02, and the two sites the last round reported
# and could not reach across a module boundary)
# ---------------------------------------------------------------------------


def test_the_deny_list_sweeps_against_the_clock_its_writer_used(
    tmp_path, verifier_key, ain
):
    """U-01, the critical. `deny`, `claim_once`, `is_denied` and `purge` all
    decide against the `now` they are handed; `_sweep` -- the pass that
    **deletes** -- called `now_ts()` itself. So whenever a caller's instant lags
    this host's far enough that the entry's own bucket is wholly past on the
    host's reading, the next unrelated write drops the record unread and the
    reader still inside the acceptance window cannot find it.

    Measured against the unrepaired tree with the caller lagging the host by two
    hours: a spent single-use token was accepted a second time, and an explicit
    revocation lapsed after one unrelated `deny`.
    """
    host = now_ts()
    caller = format_ts(parse_ts(host) - timedelta(seconds=7200))
    deny = FileDenyList(tmp_path / "deny")
    options = dict(
        withdrawn=no_withdrawal_notices,
        key=verifier_key.public_key,
        expected_audience=AUDIENCE,
        accepted_issuers=(ISSUER,),
        deny_list=deny,
        single_use=True,
    )

    spent = _receipt_at(verifier_key, ain, caller)
    assert verify_receipt(spent, now=caller, **options).ok

    # One ordinary later presentation of a *different* token. This is the only
    # other traffic the defect needs: it drives the write-path sweep.
    other = _receipt_at(verifier_key, ain, format_ts(parse_ts(caller) + timedelta(seconds=1)))
    assert verify_receipt(other, now=caller, **options).ok

    with pytest.raises(PolicyError) as replayed:
        verify_receipt(spent, now=caller, **options)
    assert "already been presented" in str(replayed.value)

    # The explicit-revocation form, which needs no receipt reader at all.
    revoked = _receipt_at(verifier_key, ain, caller, ttl_seconds=600)
    claims = decode_receipt(revoked).claims
    deny.deny(revoked, claims["expires_at"], now=caller)
    assert deny.is_denied(revoked, caller) is True
    unrelated = _receipt_at(verifier_key, ain, caller, ttl_seconds=601)
    deny.deny(unrelated, decode_receipt(unrelated).claims["expires_at"], now=caller)
    assert deny.is_denied(revoked, caller) is True, (
        "one unrelated write swept a live revocation away on a clock its writer"
        " never used"
    )


def test_the_deny_lists_reporting_helpers_answer_on_the_callers_clock(
    tmp_path, verifier_key, ain
):
    """U-01's tail. `path_for` and `quarantine_path_for` fell back to
    `live_buckets(now_ts(), 0)[0]`, so an operator asking where a record is got
    an answer computed on a clock the writer never used. They decide nothing,
    which is why this is the tail and not the head, but they are the same root
    and move in the same edit.
    """
    host = now_ts()
    caller = format_ts(parse_ts(host) - timedelta(seconds=7200))
    deny = FileDenyList(tmp_path / "deny")
    token = _receipt_at(verifier_key, ain, caller)

    reported = deny.path_for(token, now=caller)
    assert reported.parent.name == store_mod.live_buckets(caller, 0)[0]
    quarantined = deny.quarantine_path_for(token, now=caller)
    assert quarantined.parent.name == store_mod.live_buckets(caller, 0)[0]


def test_a_verifier_cannot_widen_a_staleness_check_into_nothing(
    card, device_key, store, verify
):
    """U-02, the critical. `verify_response`'s `skew_seconds` got a ceiling last
    round with the reasoning written out; `freshness_max_age_seconds`, declared
    on the **next line**, did not. Widened it removes generation-awareness --
    the check the same function's docstring calls REQUIRED, because a verifier
    with no recent chain observation cannot tell a live card from one superseded
    by a rebind.

    Measured against the unrepaired tree: a ten-year-old freshness observation
    was `INVALID` at the default and `VALID` at `freshness_max_age_seconds=10**9`.
    """
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(
        device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW
    )
    with pytest.raises(PolicyError) as refused:
        verify(envelope, freshness_max_age_seconds=10**9)
    assert "freshness_max_age_seconds" in str(refused.value)
    assert str(login_mod.FRESHNESS_MAX_AGE_SECONDS) in str(refused.value)

    # The ceiling itself is a configured answer and still verifies.
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(
        device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW
    )
    assert verify(
        envelope, freshness_max_age_seconds=login_mod.FRESHNESS_MAX_AGE_SECONDS
    ).ok


def test_a_login_size_cap_cannot_be_widened_past_the_conformance_cap(
    card, device_key, store, verify
):
    """The same sweep, on the two byte caps `verify_response` forwards. A card
    over `MAX_CARD_BYTES` is non-conforming, so a keyword that raises the cap
    buys a verifier nothing but the parse cost F-11 bounded.
    """
    issued = challenge(audience=AUDIENCE, store=store, issued_at=NOW)
    envelope = respond(
        device_key, card=card, nonce=issued.nonce, audience=AUDIENCE, signed_at=NOW
    )
    with pytest.raises(PolicyError):
        verify(envelope, max_bytes=10**9)
    with pytest.raises(PolicyError):
        verify(envelope, max_envelope_bytes=10**9)


def test_a_receipt_consumer_states_that_it_keeps_no_replay_record(
    token, verifier_key, tmp_path
):
    """U-02's neighbour, and the site the last round reported and could not
    change. `verify_receipt(deny_list=None, single_use=False)` ran **no replay
    check at all** and nothing said so: the most permissive handling arrived by
    omitting a keyword, which is exactly the shape `withdrawn` and
    `accepted_issuers` are refused in on the same two functions.
    """
    options = dict(
        withdrawn=no_withdrawal_notices,
        key=verifier_key.public_key,
        expected_audience=AUDIENCE,
        accepted_issuers=(ISSUER,),
        now=NOW,
    )
    with pytest.raises(PolicyError) as refused:
        verify_receipt(token, **options)
    assert "no_replay_protection" in str(refused.value)

    # The explicit statement is a configured answer and stays distinguishable
    # from having configured nothing.
    assert verify_receipt(
        token, deny_list=login_mod.no_replay_protection, **options
    ).ok
    assert verify_receipt(
        token, deny_list=login_mod.no_replay_protection, **options
    ).ok

    # And it cannot be combined with the flag that needs a store.
    with pytest.raises(PolicyError):
        verify_receipt(
            token,
            deny_list=login_mod.no_replay_protection,
            single_use=True,
            **options,
        )
    assert verify_receipt(
        token, deny_list=FileDenyList(tmp_path / "deny"), single_use=True, **options
    ).ok
