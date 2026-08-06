"""
Tests for AIDA-ID v1 enrollment -- the two-phase claim.

Three halves, and the middle one is the point.

The **code** tests establish the format: 45 characters, a version token
inside the checked run, 140 bits of body, and a normalization that fails on a
character outside the alphabet rather than filtering it. They also pin the one
thing that made two conforming issuers unable to find each other's records --
`normalize_code` returns the 45-character canonical form, not the 31-symbol
key form, and `code_id` is computed over that string.

The **protocol** tests run the exchange end to end and then attack it: a
replayed code, an expired one, a stolen one signed with the wrong key, a
concurrent redemption, a phase 2 that never arrives, and a re-claim against a
live binding. The concurrency test is the one worth reading. The predecessor's
single-use guarantee was a `path.unlink()` performed *after* the card had been
issued, so two simultaneous redemptions both minted a card; the test here
launches a thundering herd at one code and asserts exactly one offer comes
back, which is a test that fails against the old design and passes against
this one.

The **vector** tests run the same code against the paper's published claim
code, claim message and binding offer, loaded at runtime through the harness.
No value from `VECTORS.md` is written down here, and a vector the paper has
not published yet produces a skip rather than a pass.
"""
from __future__ import annotations

import hashlib
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

import pytest

from aida_id import ain as ain_mod
from aida_id import card as card_mod
from aida_id import claim as claim_mod
from aida_id.store import SWEEP_BUDGET
from aida_id.claim import (
    CODE_BODY_LENGTH,
    CODE_ENTROPY_BITS,
    CODE_KEY_FORM_LENGTH,
    CODE_LENGTH,
    CODE_PREFIX,
    CODE_TTL_SECONDS,
    CODE_VERSION_TOKEN,
    EXPIRED,
    MIN_CODE_ENTROPY_BITS,
    RESERVED,
    RETIRED,
    UNIFORM_REFUSAL,
    BindingOffer,
    ChannelAssertion,
    ChannelProof,
    ClaimError,
    ClaimStore,
    ClaimStoreError,
    InMemoryChannel,
    Issuer,
    accept_offer,
    account_ref,
    claim_message,
    code_check_char,
    code_from_body,
    code_id,
    code_key_form,
    generate_code,
    normalize_code,
    offer_statement,
    require_canonical_code,
    sign_offer,
    validate_code,
    verify_claim,
    verify_offer,
)
from aida_id.crockford import ALPHABET
from aida_id.errors import AidaIdError, EncodingError, ExpiryError, PolicyError, SignatureError
from aida_id.keys import AgreementKey, SigningKey, fingerprint
from aida_id.ledger import ZERO_HASH
from aida_id.tags import (
    LABEL_CLAIM_CODE,
    TAG_CLAIM,
    TAG_OFFER,
    Signer,
    label_preimage,
    signing_bytes,
)
from aida_id.timefmt import format_ts, parse_ts

ISSUER = "https://id.example.test"
OTHER_ISSUER = "https://evil.example.test"
ACCOUNT = "216543909182734337"
HANDLE = "pirateben"
T0 = "2026-08-04T12:19:48Z"


def _ain(body: str) -> str:
    """A canonical AIN over a chosen body, with the check character computed.

    Nothing here is transcribed from the published vector set: the twelve body
    symbols are arbitrary and the thirteenth is recomputed, so a regenerated
    vector file cannot change what these tests mean.
    """
    return ain_mod.normalize("AIDA" + body + ain_mod.check_char(body))


SOME_AIN = _ain("TESTCHARM001")


# --------------------------------------------------------------------------
# a controllable issuer, so expiry is a fact and not a wait
# --------------------------------------------------------------------------


class Clock:
    """A settable canonical clock; nothing here sleeps."""

    def __init__(self, start: str = T0) -> None:
        self.instant = start

    def __call__(self) -> str:
        return self.instant

    def advance(self, seconds: int) -> str:
        self.instant = format_ts(parse_ts(self.instant) + timedelta(seconds=seconds))
        return self.instant


@dataclass
class Wallet:
    """One holder's key material and the two signatures it produces."""

    root_key: SigningKey
    device_key: SigningKey
    dh_key: str

    @classmethod
    def create(cls) -> "Wallet":
        return cls(
            root_key=SigningKey.generate(),
            device_key=SigningKey.generate(),
            dh_key=AgreementKey.generate().public_key,
        )

    def claim(self, code: str, *, issuer: str = ISSUER, requested_at: str) -> dict:
        return claim_message(
            self.root_key, claim_code=code, issuer=issuer, requested_at=requested_at
        )

    def accept(self, offer: dict, *, issuer: str, issuer_public_key: str, now: str) -> dict:
        return accept_offer(
            offer,
            root_key=self.root_key,
            issuer=issuer,
            issuer_public_key=issuer_public_key,
            device_key=self.device_key,
            device_dh_key=self.dh_key,
            added_at=now,
            now=now,
        )


@dataclass
class Deployment:
    """One issuer, one channel, one store root and a clock they share."""

    issuer: Issuer
    channel: InMemoryChannel
    clock: Clock
    root: Path

    @property
    def issuer_key(self) -> SigningKey:
        return self.issuer.issuer_key

    def assertion(self, account_id: str = ACCOUNT, handle: str = HANDLE) -> ChannelAssertion:
        if account_id not in self.channel.accounts:
            return self.channel.register(account_id, handle)
        return self.channel.assert_control(account_id)

    def enroll(self, wallet: Wallet | None = None, *, account_id: str = ACCOUNT):
        """Mint, claim, offer, bind -- the whole ceremony, happy path."""
        holder = wallet or Wallet.create()
        assertion = self.assertion(account_id)
        minted = self.issuer.mint_code(assertion)
        offer = self.issuer.phase_one(
            holder.claim(minted.code, requested_at=self.clock.instant)
        )
        request = holder.accept(
            offer,
            issuer=self.issuer.issuer,
            issuer_public_key=self.issuer_key.public_key,
            now=self.clock.instant,
        )
        return holder, minted, offer, self.issuer.phase_two(request)


@pytest.fixture
def deployment(tmp_path: Path) -> Deployment:
    root = tmp_path / "issuer"
    clock = Clock()
    channel = InMemoryChannel(kind="discord")
    issuer = Issuer(
        issuer=ISSUER,
        issuer_key=SigningKey.generate(),
        store=root,
        ledger=root,
        channel=channel,
        clock=clock,
    )
    return Deployment(issuer=issuer, channel=channel, clock=clock, root=root)


# --------------------------------------------------------------------------
# the claim code
# --------------------------------------------------------------------------


def test_a_minted_code_has_the_charters_exact_shape():
    code = generate_code()
    assert len(code) == CODE_LENGTH
    assert code.startswith(f"{CODE_PREFIX}-{CODE_VERSION_TOKEN}-")
    groups = code.split("-")
    assert groups[0] == CODE_PREFIX
    assert groups[1] == CODE_VERSION_TOKEN
    assert [len(group) for group in groups[2:-1]] == [4] * 7
    assert len(groups[-1]) == 1
    assert len(code_key_form(code)) == CODE_KEY_FORM_LENGTH
    assert validate_code(code)


def test_the_body_carries_more_than_the_required_entropy():
    assert CODE_ENTROPY_BITS == CODE_BODY_LENGTH * 5 == 140
    assert CODE_ENTROPY_BITS >= MIN_CODE_ENTROPY_BITS
    drawn = {generate_code() for _ in range(64)}
    assert len(drawn) == 64


def test_the_check_character_is_over_the_version_token_and_the_body():
    body = "0" * CODE_BODY_LENGTH
    assert code_check_char(body) == code_from_body(body)[-1]
    other = "1" + "0" * (CODE_BODY_LENGTH - 1)
    assert code_check_char(other) != code_check_char(body)


def test_every_single_symbol_substitution_moves_the_check_character():
    code = generate_code()
    body = code_key_form(code)[len(CODE_VERSION_TOKEN):-1]
    check = code_check_char(body)
    for position in range(CODE_BODY_LENGTH):
        for symbol in ALPHABET:
            if symbol == body[position]:
                continue
            mutated = body[:position] + symbol + body[position + 1:]
            assert code_check_char(mutated) != check


def test_every_transposition_moves_the_check_character():
    body = "".join(ALPHABET[(index * 7) % 32] for index in range(CODE_BODY_LENGTH))
    check = code_check_char(body)
    for left in range(CODE_BODY_LENGTH):
        for right in range(left + 1, CODE_BODY_LENGTH):
            if body[left] == body[right]:
                continue
            symbols = list(body)
            symbols[left], symbols[right] = symbols[right], symbols[left]
            assert code_check_char("".join(symbols)) != check


def test_normalize_code_returns_the_45_character_canonical_form():
    code = generate_code()
    body = code_key_form(code)[len(CODE_VERSION_TOKEN):-1]
    check = code[-1]
    sloppy = (
        code.lower(),
        code.replace("-", ""),
        code.replace("-", " "),
        code.replace("-", "_"),
        f"  {code}  ",
        f"\t{code.lower()}\n".replace("-", ""),
        code_key_form(code),
        code_key_form(code).lower(),
    )
    for form in sloppy:
        normalized = normalize_code(form)
        assert normalized == code, form
        assert len(normalized) == CODE_LENGTH
        assert normalized.startswith(f"{CODE_PREFIX}-{CODE_VERSION_TOKEN}-")
        assert normalized.endswith(f"-{check}")
        assert normalized.replace(f"{CODE_PREFIX}-{CODE_VERSION_TOKEN}-", "").replace(
            "-", ""
        )[:CODE_BODY_LENGTH] == body


def test_normalize_code_folds_the_crockford_confusables():
    body = "1" * 4 + "0" * 4 + ALPHABET[10:30]
    code = code_from_body(body)
    spoken = code.replace("1", "I", 1).replace("0", "O", 1)
    assert spoken != code
    assert normalize_code(spoken) == code


def test_code_id_is_stable_across_every_sloppy_form():
    code = generate_code()
    identifier = code_id(code)
    for form in (code.lower(), code.replace("-", " "), code_key_form(code)):
        assert code_id(form) == identifier
    assert len(identifier) == 43
    expected = hashlib.sha256(label_preimage(LABEL_CLAIM_CODE, code)).digest()
    assert identifier == claim_mod.keys.b64u_encode(expected)


def test_code_id_over_the_key_form_is_the_reading_that_was_rejected():
    code = generate_code()
    rejected = hashlib.sha256(
        label_preimage(LABEL_CLAIM_CODE, code_key_form(code))
    ).digest()
    assert code_id(code) != claim_mod.keys.b64u_encode(rejected)


def test_normalization_fails_on_an_alien_character_and_never_filters():
    code = generate_code()
    for bad in ("U", "%", "é"):
        broken = code[:20] + bad + code[21:]
        with pytest.raises(EncodingError) as caught:
            normalize_code(broken)
        assert "never filters" in caught.value.rule or "significant symbols" in caught.value.rule
        assert validate_code(broken) is False


def test_a_short_or_long_code_is_refused_by_length():
    code = generate_code()
    for broken in (code[:-1], code + "Z"):
        with pytest.raises(EncodingError):
            normalize_code(broken)


def test_an_oversized_code_is_refused_before_it_is_processed():
    """`require_canonical_code` runs before any signature check.

    `_parse_claim_message` calls it on the raw `claim_code` member, so the cost
    of rejecting a five-megabyte string is paid by an anonymous caller's
    request. The raw length is therefore checked immediately after the
    `isinstance` check and before `ascii_upper`, `strip_separators`,
    `fold_confusables` or `symbol_values` touch the value.
    """
    import time

    oversized = "A" * 5_000_000
    started = time.monotonic()
    with pytest.raises(EncodingError) as caught:
        normalize_code(oversized)
    elapsed = time.monotonic() - started
    assert elapsed < 0.02, f"rejecting one oversized code took {elapsed:.3f}s"
    assert caught.value.rule == claim_mod._CODE_LENGTH
    assert validate_code(oversized) is False


def test_the_code_length_ceiling_leaves_every_sloppy_form_room():
    assert claim_mod.MAX_CODE_INPUT_LENGTH > CODE_LENGTH
    code = generate_code()
    padded = f"  {code.lower().replace('-', ' - ')}  "
    assert len(padded) <= claim_mod.MAX_CODE_INPUT_LENGTH
    assert normalize_code(padded) == code


def test_a_future_version_token_fails_locally_rather_than_mis_parsing():
    code = generate_code()
    future = code.replace(f"-{CODE_VERSION_TOKEN}-", "-C2-", 1)
    with pytest.raises(EncodingError) as caught:
        normalize_code(future)
    assert CODE_VERSION_TOKEN in caught.value.message
    assert validate_code(future) is False


def test_a_value_inside_a_signed_object_is_never_normalized_into_validity():
    code = generate_code()
    assert require_canonical_code(code) == code
    with pytest.raises(EncodingError) as caught:
        require_canonical_code(code.lower())
    assert caught.value.rule == "canonical-in, normalize-out"


def test_a_code_that_fails_its_check_character_is_refused():
    code = generate_code()
    wrong = ALPHABET[(ALPHABET.index(code[-1]) + 1) % 32]
    broken = code[:-1] + wrong
    assert validate_code(broken) is False
    with pytest.raises(EncodingError):
        require_canonical_code(broken)


# --------------------------------------------------------------------------
# the channel-proof interface
# --------------------------------------------------------------------------


def test_the_in_memory_channel_is_a_channel_proof():
    channel = InMemoryChannel(kind="discord")
    assert isinstance(channel, ChannelProof)
    assertion = channel.register(ACCOUNT, HANDLE)
    assert assertion.kind == "discord"
    assert assertion.handle == HANDLE
    assert assertion.to_json()["account_id"] == ACCOUNT
    with pytest.raises(PolicyError):
        channel.assert_control("someone-else")


def test_a_code_is_delivered_privately_to_exactly_one_account(deployment: Deployment):
    assertion = deployment.assertion()
    deployment.channel.register("other-account", "someone-else")
    minted = deployment.issuer.mint_code(assertion)
    assert deployment.channel.codes_for(ACCOUNT) == (minted.code,)
    assert deployment.channel.codes_for("other-account") == ()


def test_the_account_reference_is_keyed_and_not_a_confirmable_pseudonym():
    left = account_ref(b"\x01" * 32, "discord", ACCOUNT)
    right = account_ref(b"\x02" * 32, "discord", ACCOUNT)
    assert left != right
    assert left == account_ref(b"\x01" * 32, "discord", ACCOUNT)
    assert ACCOUNT not in left
    with pytest.raises(ClaimStoreError):
        account_ref(b"short", "discord", ACCOUNT)


def test_no_channel_account_identifier_reaches_the_card_or_the_chain(deployment: Deployment):
    _, _, _, enrollment = deployment.enroll()
    blob = claim_mod.canonicalize(enrollment.card).decode()
    blob += claim_mod.canonicalize(enrollment.genesis).decode()
    blob += claim_mod.canonicalize(enrollment.device_block).decode()
    assert ACCOUNT not in blob
    assert HANDLE in blob
    assert enrollment.card["payload"]["channels"] == [
        {"kind": "discord", "handle": HANDLE}
    ]


# --------------------------------------------------------------------------
# the happy path
# --------------------------------------------------------------------------


def test_the_whole_ceremony_produces_a_card_a_genesis_block_and_a_confirmation(
    deployment: Deployment,
):
    wallet, minted, offer, enrollment = deployment.enroll()
    card = enrollment.card

    assert card["issuer"] == ISSUER
    assert card["issuer_key_id"] == deployment.issuer_key.fingerprint
    payload = card["payload"]
    assert payload["ain"] == offer["statement"]["ain"]
    assert payload["generation"] == 1
    assert payload["stage"] == "verified"
    assert payload["root_key"] == wallet.root_key.public_key
    assert payload["bound_at"] == offer["statement"]["bound_at"]
    assert card_mod.verify_binding(card_mod.binding_of(card), payload["binding_sig"])
    assert [entry["id"] for entry in payload["devices"]] == [
        fingerprint(wallet.device_key.public_key)
    ]

    key_set = card_mod.IssuerKeySet(
        issuer=ISSUER,
        keys=(card_mod.IssuerKey.from_public_key(deployment.issuer_key.public_key),),
        resolved_at=deployment.clock.instant,
    )
    result = card_mod.verify_card(
        card,
        issuer_keys=key_set,
        trust_store={ISSUER: card_mod.IssuerPolicy(honor="full")},
        now=deployment.clock.instant,
    )
    assert result.ok, result.summary()

    assert enrollment.genesis["index"] == 0
    assert enrollment.genesis["event"] == "binding"
    assert enrollment.genesis["prev_hash"] == ZERO_HASH
    assert enrollment.genesis["detail"]["binding_sig"] == payload["binding_sig"]
    assert enrollment.device_block["index"] == 1
    assert enrollment.device_block["event"] == "device_added"

    verdict = deployment.issuer.ledger.verify(
        payload["ain"], key_set=deployment.issuer.key_set
    )
    assert verdict.generation == 1
    assert verdict.root_key == wallet.root_key.public_key

    notices = deployment.channel.notices_for(ACCOUNT)
    assert len(notices) == 1
    assert notices[0]["ain"] == payload["ain"]
    assert notices[0]["root_key_fingerprint"] == fingerprint(wallet.root_key.public_key)
    assert minted.code not in claim_mod.canonicalize(notices[0]).decode()


def test_enrollment_creates_no_trust_and_no_rank(deployment: Deployment):
    _, _, _, enrollment = deployment.enroll()
    blob = claim_mod.canonicalize(enrollment.card).decode()
    assert '"trust"' not in blob
    assert '"rank"' not in blob


def test_no_card_and_no_genesis_block_exist_until_phase_two(deployment: Deployment):
    wallet = Wallet.create()
    minted = deployment.issuer.mint_code(deployment.assertion())
    offer = deployment.issuer.phase_one(
        wallet.claim(minted.code, requested_at=deployment.clock.instant)
    )
    ain = offer["statement"]["ain"]
    assert deployment.issuer.ledger.chain_path(ain).exists() is False
    assert deployment.issuer.live_binding(ain) is None
    assert deployment.issuer.store.ain_record(ain)["state"] == RESERVED


def test_the_store_holds_the_code_id_and_never_the_code(deployment: Deployment):
    minted = deployment.issuer.mint_code(deployment.assertion())
    record = deployment.issuer.store.pending(minted.code_id)
    assert record["code_id"] == minted.code_id
    assert minted.code not in claim_mod.canonicalize(record).decode()
    for path in sorted(deployment.root.rglob("*")):
        if path.is_file():
            assert minted.code not in path.read_bytes().decode("utf-8", "replace")


# --------------------------------------------------------------------------
# the wallet's own checks
# --------------------------------------------------------------------------


def test_the_wallet_verifies_the_offer_signature_before_it_signs(deployment: Deployment):
    wallet = Wallet.create()
    minted = deployment.issuer.mint_code(deployment.assertion())
    offer = deployment.issuer.phase_one(
        wallet.claim(minted.code, requested_at=deployment.clock.instant)
    )
    impostor = SigningKey.generate()
    with pytest.raises(SignatureError):
        accept_offer(
            offer,
            root_key=wallet.root_key,
            issuer=ISSUER,
            issuer_public_key=impostor.public_key,
            device_key=wallet.device_key,
            device_dh_key=wallet.dh_key,
            now=deployment.clock.instant,
        )


def test_a_forged_offer_signature_is_refused(deployment: Deployment):
    wallet = Wallet.create()
    minted = deployment.issuer.mint_code(deployment.assertion())
    offer = deployment.issuer.phase_one(
        wallet.claim(minted.code, requested_at=deployment.clock.instant)
    )
    forger = SigningKey.generate()
    forged = dict(offer)
    forged["offer_sig"] = sign_offer(
        forger, BindingOffer.from_document(offer).signed_object()
    )
    with pytest.raises(SignatureError):
        wallet.accept(
            forged,
            issuer=ISSUER,
            issuer_public_key=deployment.issuer_key.public_key,
            now=deployment.clock.instant,
        )


def test_the_wallet_refuses_an_offer_above_generation_one(deployment: Deployment):
    wallet = Wallet.create()
    issuer_key = deployment.issuer_key
    statement = offer_statement(
        ain=SOME_AIN,
        issuer=ISSUER,
        root_key=wallet.root_key.public_key,
        generation=2,
        bound_at=T0,
        expires_at=format_ts(parse_ts(T0) + timedelta(seconds=600)),
        code_id=code_id(generate_code()),
    )
    document = BindingOffer(
        statement={name: statement[name] for name in claim_mod.BINDING_MEMBERS},
        issuer_key_id=issuer_key.fingerprint,
        code_id=statement["code_id"],
        expires_at=statement["expires_at"],
        offer_sig=sign_offer(issuer_key, statement),
    ).to_document()
    with pytest.raises(PolicyError) as caught:
        wallet.accept(
            document,
            issuer=ISSUER,
            issuer_public_key=issuer_key.public_key,
            now=T0,
        )
    assert "recovery" in caught.value.rule


def test_the_wallet_refuses_an_offer_naming_another_issuer(deployment: Deployment):
    wallet = Wallet.create()
    minted = deployment.issuer.mint_code(deployment.assertion())
    offer = deployment.issuer.phase_one(
        wallet.claim(minted.code, requested_at=deployment.clock.instant)
    )
    with pytest.raises(PolicyError):
        wallet.accept(
            offer,
            issuer=OTHER_ISSUER,
            issuer_public_key=deployment.issuer_key.public_key,
            now=deployment.clock.instant,
        )


def test_an_expired_offer_is_refused_by_the_wallet(deployment: Deployment):
    wallet = Wallet.create()
    minted = deployment.issuer.mint_code(deployment.assertion())
    offer = deployment.issuer.phase_one(
        wallet.claim(minted.code, requested_at=deployment.clock.instant)
    )
    late = deployment.clock.advance(CODE_TTL_SECONDS + 600)
    with pytest.raises(ExpiryError):
        wallet.accept(
            offer,
            issuer=ISSUER,
            issuer_public_key=deployment.issuer_key.public_key,
            now=late,
        )


# --------------------------------------------------------------------------
# refusals on the claim path
# --------------------------------------------------------------------------


def test_a_claim_naming_another_issuer_is_refused(deployment: Deployment):
    wallet = Wallet.create()
    minted = deployment.issuer.mint_code(deployment.assertion())
    message = wallet.claim(
        minted.code, issuer=OTHER_ISSUER, requested_at=deployment.clock.instant
    )
    with pytest.raises(ClaimError) as caught:
        deployment.issuer.phase_one(message)
    assert caught.value.reason == "issuer_mismatch"
    assert str(caught.value).startswith(UNIFORM_REFUSAL)
    assert deployment.issuer.store.pending(minted.code_id) is not None


def test_a_claim_outside_the_skew_window_is_refused(deployment: Deployment):
    wallet = Wallet.create()
    minted = deployment.issuer.mint_code(deployment.assertion())
    stale = format_ts(parse_ts(deployment.clock.instant) - timedelta(seconds=3600))
    with pytest.raises(ClaimError) as caught:
        deployment.issuer.phase_one(wallet.claim(minted.code, requested_at=stale))
    assert caught.value.reason == "requested_at_skew"


def test_an_unknown_code_is_refused(deployment: Deployment):
    wallet = Wallet.create()
    deployment.issuer.mint_code(deployment.assertion())
    with pytest.raises(ClaimError) as caught:
        deployment.issuer.phase_one(
            wallet.claim(generate_code(), requested_at=deployment.clock.instant)
        )
    assert caught.value.reason == "unknown_code"


def test_a_stolen_code_signed_with_the_wrong_key_is_refused(deployment: Deployment):
    victim = Wallet.create()
    thief = Wallet.create()
    minted = deployment.issuer.mint_code(deployment.assertion())

    message = victim.claim(minted.code, requested_at=deployment.clock.instant)
    message["signature"] = claim_mod.sign_claim(
        thief.root_key,
        claim_mod.claim_statement(
            claim_code=minted.code,
            issuer=ISSUER,
            root_key=thief.root_key.public_key,
            requested_at=deployment.clock.instant,
        ),
    )
    assert verify_claim(message["payload"], message["signature"]) is False
    with pytest.raises(ClaimError) as caught:
        deployment.issuer.phase_one(message)
    assert caught.value.reason == "claim_signature"

    assert deployment.issuer.store.pending(minted.code_id) is not None
    assert deployment.issuer.store.consumed(minted.code_id) is None
    offer = deployment.issuer.phase_one(
        victim.claim(minted.code, requested_at=deployment.clock.instant)
    )
    assert offer["statement"]["root_key"] == victim.root_key.public_key


def test_a_claim_signature_over_another_issuers_claim_does_not_carry(
    deployment: Deployment,
):
    wallet = Wallet.create()
    minted = deployment.issuer.mint_code(deployment.assertion())
    elsewhere = wallet.claim(
        minted.code, issuer=OTHER_ISSUER, requested_at=deployment.clock.instant
    )
    relayed = wallet.claim(minted.code, requested_at=deployment.clock.instant)
    relayed["signature"] = elsewhere["signature"]
    with pytest.raises(ClaimError) as caught:
        deployment.issuer.phase_one(relayed)
    assert caught.value.reason == "claim_signature"


def test_a_replayed_code_is_refused_after_the_binding_is_live(deployment: Deployment):
    wallet, minted, _, _ = deployment.enroll()

    with pytest.raises(ClaimError) as caught:
        deployment.issuer.phase_one(
            wallet.claim(minted.code, requested_at=deployment.clock.instant)
        )
    assert caught.value.reason == "enrollment_closed"

    second = Wallet.create()
    with pytest.raises(ClaimError) as caught:
        deployment.issuer.phase_one(
            second.claim(minted.code, requested_at=deployment.clock.instant)
        )
    assert caught.value.reason == "code_bound_to_another_key"


def test_a_repeat_with_the_same_root_key_serves_the_same_offer(deployment: Deployment):
    wallet = Wallet.create()
    minted = deployment.issuer.mint_code(deployment.assertion())
    first = deployment.issuer.phase_one(
        wallet.claim(minted.code, requested_at=deployment.clock.instant)
    )
    deployment.clock.advance(2)
    second = deployment.issuer.phase_one(
        wallet.claim(minted.code, requested_at=deployment.clock.instant)
    )
    assert claim_mod.canonicalize(first) == claim_mod.canonicalize(second)


def test_a_repeat_with_a_different_root_key_never_serves_the_first_offer(
    deployment: Deployment,
):
    wallet = Wallet.create()
    minted = deployment.issuer.mint_code(deployment.assertion())
    first = deployment.issuer.phase_one(
        wallet.claim(minted.code, requested_at=deployment.clock.instant)
    )
    attacker = Wallet.create()
    with pytest.raises(ClaimError) as caught:
        deployment.issuer.phase_one(
            attacker.claim(minted.code, requested_at=deployment.clock.instant)
        )
    assert caught.value.reason == "code_bound_to_another_key"
    assert first["statement"]["ain"] not in str(caught.value)
    assert wallet.root_key.public_key not in str(caught.value)


def test_an_expired_code_is_consumed_and_cleaned_up(deployment: Deployment):
    wallet = Wallet.create()
    minted = deployment.issuer.mint_code(deployment.assertion())
    reference = minted.account_ref
    assert deployment.issuer.store.pending(minted.code_id) is not None

    deployment.clock.advance(CODE_TTL_SECONDS + 600)
    with pytest.raises(ClaimError) as caught:
        deployment.issuer.phase_one(
            wallet.claim(minted.code, requested_at=deployment.clock.instant)
        )
    assert caught.value.reason == "code_expired"

    assert deployment.issuer.store.pending(minted.code_id) is None
    assert deployment.issuer.store.consumed(minted.code_id)["state"] == EXPIRED
    assert deployment.issuer.store.account(reference) is None

    with pytest.raises(ClaimError) as caught:
        deployment.issuer.phase_one(
            wallet.claim(minted.code, requested_at=deployment.clock.instant)
        )
    assert caught.value.reason == "code_expired"


def test_only_one_enrollment_is_outstanding_per_channel_account(deployment: Deployment):
    assertion = deployment.assertion()
    deployment.issuer.mint_code(assertion)
    with pytest.raises(ClaimError) as caught:
        deployment.issuer.mint_code(assertion)
    assert caught.value.reason == "outstanding_reservation"


def test_a_stale_slot_is_swept_and_the_account_may_start_again(deployment: Deployment):
    assertion = deployment.assertion()
    first = deployment.issuer.mint_code(assertion)
    deployment.clock.advance(CODE_TTL_SECONDS + 600)
    second = deployment.issuer.mint_code(assertion)
    assert second.code_id != first.code_id
    assert deployment.issuer.store.pending(first.code_id) is None


# --------------------------------------------------------------------------
# atomic consumption
# --------------------------------------------------------------------------


def test_consumption_is_a_single_exclusive_operation(tmp_path: Path):
    store = ClaimStore(tmp_path)
    channel = InMemoryChannel(kind="discord")
    assertion = channel.register(ACCOUNT, HANDLE)
    code = generate_code()
    identifier = code_id(code)
    store.mint(
        assertion,
        code=code,
        minted_at=T0,
        expires_at=format_ts(parse_ts(T0) + timedelta(seconds=CODE_TTL_SECONDS)),
    )

    workers = 24
    barrier = threading.Barrier(workers)
    outcomes: list[bool] = []
    lock = threading.Lock()

    def attempt(index: int) -> None:
        barrier.wait()
        try:
            store.consume(identifier, f"ed25519:{index}", T0)
            won = True
        except AidaIdError:
            won = False
        with lock:
            outcomes.append(won)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(attempt, range(workers)))

    assert outcomes.count(True) == 1
    assert store.consumed(identifier)["state"] == claim_mod.CONSUMED
    with pytest.raises(AidaIdError):
        store.consume(identifier, "ed25519:late", T0)


def test_a_thundering_herd_on_one_code_yields_exactly_one_offer(deployment: Deployment):
    minted = deployment.issuer.mint_code(deployment.assertion())
    workers = 16
    wallets = [Wallet.create() for _ in range(workers)]
    barrier = threading.Barrier(workers)
    offers: list[dict] = []
    failures: list[BaseException] = []
    lock = threading.Lock()

    def redeem(wallet: Wallet) -> None:
        message = wallet.claim(minted.code, requested_at=deployment.clock.instant)
        barrier.wait()
        try:
            offer = deployment.issuer.phase_one(message)
        except BaseException as exc:  # noqa: BLE001 - the test classifies them
            with lock:
                failures.append(exc)
            return
        with lock:
            offers.append(offer)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(redeem, wallets))

    assert len(offers) == 1, [type(failure).__name__ for failure in failures]
    assert len(failures) == workers - 1
    assert all(isinstance(failure, AidaIdError) for failure in failures)

    winner = next(
        wallet
        for wallet in wallets
        if wallet.root_key.public_key == offers[0]["statement"]["root_key"]
    )
    request = winner.accept(
        offers[0],
        issuer=ISSUER,
        issuer_public_key=deployment.issuer_key.public_key,
        now=deployment.clock.instant,
    )
    enrollment = deployment.issuer.phase_two(request)
    assert enrollment.genesis["index"] == 0
    assert len(deployment.issuer.ledger.read(enrollment.ain)) == 2


# --------------------------------------------------------------------------
# phase 2
# --------------------------------------------------------------------------


def test_a_statement_the_issuer_did_not_offer_is_refused(deployment: Deployment):
    wallet = Wallet.create()
    minted = deployment.issuer.mint_code(deployment.assertion())
    offer = deployment.issuer.phase_one(
        wallet.claim(minted.code, requested_at=deployment.clock.instant)
    )
    request = wallet.accept(
        offer,
        issuer=ISSUER,
        issuer_public_key=deployment.issuer_key.public_key,
        now=deployment.clock.instant,
    )
    tampered = dict(request)
    statement = dict(request["statement"])
    statement["bound_at"] = format_ts(
        parse_ts(statement["bound_at"]) + timedelta(seconds=1)
    )
    tampered["statement"] = statement
    tampered["binding_sig"] = card_mod.sign_binding(wallet.root_key, statement)
    with pytest.raises(ClaimError) as caught:
        deployment.issuer.phase_two(tampered)
    assert caught.value.reason == "statement_not_offered"


def test_a_binding_signature_that_does_not_verify_writes_nothing(deployment: Deployment):
    wallet = Wallet.create()
    minted = deployment.issuer.mint_code(deployment.assertion())
    offer = deployment.issuer.phase_one(
        wallet.claim(minted.code, requested_at=deployment.clock.instant)
    )
    request = wallet.accept(
        offer,
        issuer=ISSUER,
        issuer_public_key=deployment.issuer_key.public_key,
        now=deployment.clock.instant,
    )
    impostor = SigningKey.generate()
    broken = {
        **request,
        "binding_sig": impostor.sign(claim_mod.TAG_BINDING, request["statement"], signer=Signer.ROOT_KEY),
    }
    with pytest.raises(ClaimError) as caught:
        deployment.issuer.phase_two(broken)
    assert caught.value.reason == "binding_signature"

    ain = offer["statement"]["ain"]
    assert deployment.issuer.ledger.chain_path(ain).exists() is False
    assert deployment.issuer.store.ain_record(ain)["state"] == RESERVED

    enrollment = deployment.issuer.phase_two(request)
    assert enrollment.ain == ain


def test_a_device_whose_id_is_not_its_fingerprint_is_refused(deployment: Deployment):
    wallet = Wallet.create()
    minted = deployment.issuer.mint_code(deployment.assertion())
    offer = deployment.issuer.phase_one(
        wallet.claim(minted.code, requested_at=deployment.clock.instant)
    )
    request = wallet.accept(
        offer,
        issuer=ISSUER,
        issuer_public_key=deployment.issuer_key.public_key,
        now=deployment.clock.instant,
    )
    device = dict(request["device"])
    device["id"] = fingerprint(SigningKey.generate().public_key)
    with pytest.raises(ClaimError) as caught:
        deployment.issuer.phase_two({**request, "device": device})
    assert caught.value.reason == "device_id_not_fingerprint"


def test_a_device_not_signed_by_the_root_key_is_refused(deployment: Deployment):
    wallet = Wallet.create()
    minted = deployment.issuer.mint_code(deployment.assertion())
    offer = deployment.issuer.phase_one(
        wallet.claim(minted.code, requested_at=deployment.clock.instant)
    )
    request = wallet.accept(
        offer,
        issuer=ISSUER,
        issuer_public_key=deployment.issuer_key.public_key,
        now=deployment.clock.instant,
    )
    device = dict(request["device"])
    attestation = card_mod.attestation_of(
        device, ain=request["statement"]["ain"], issuer=ISSUER
    )
    device["root_sig"] = card_mod.sign_device_attestation(
        SigningKey.generate(), attestation
    )
    with pytest.raises(ClaimError) as caught:
        deployment.issuer.phase_two({**request, "device": device})
    assert caught.value.reason == "device_signature"


def test_phase_two_against_no_reservation_is_refused(deployment: Deployment):
    wallet = Wallet.create()
    minted = deployment.issuer.mint_code(deployment.assertion())
    offer = deployment.issuer.phase_one(
        wallet.claim(minted.code, requested_at=deployment.clock.instant)
    )
    request = wallet.accept(
        offer,
        issuer=ISSUER,
        issuer_public_key=deployment.issuer_key.public_key,
        now=deployment.clock.instant,
    )
    deployment.issuer.phase_two(request)
    with pytest.raises(ClaimError) as caught:
        deployment.issuer.phase_two(request)
    assert caught.value.reason == "no_reservation"


# --------------------------------------------------------------------------
# reservations, retirement and the anti-rebind rule
# --------------------------------------------------------------------------


def test_a_phase_two_that_never_arrives_retires_the_ain(deployment: Deployment):
    wallet = Wallet.create()
    minted = deployment.issuer.mint_code(deployment.assertion())
    offer = deployment.issuer.phase_one(
        wallet.claim(minted.code, requested_at=deployment.clock.instant)
    )
    ain = offer["statement"]["ain"]
    request = wallet.accept(
        offer,
        issuer=ISSUER,
        issuer_public_key=deployment.issuer_key.public_key,
        now=deployment.clock.instant,
    )

    deployment.clock.advance(CODE_TTL_SECONDS + 600)
    assert deployment.issuer.sweep() == (ain,)

    assert deployment.issuer.store.ain_record(ain)["state"] == RETIRED
    assert deployment.issuer.store.consumed(minted.code_id)["state"] == EXPIRED
    assert deployment.issuer.store.account(minted.account_ref) is None
    assert deployment.issuer.ledger.chain_path(ain).exists() is False

    with pytest.raises(ClaimError) as caught:
        deployment.issuer.phase_two(request)
    assert caught.value.reason == "no_reservation"

    assert deployment.issuer._ain_taken(ain) is True
    second = deployment.enroll()[3]
    assert second.ain != ain


# --------------------------------------------------------------------------
# the refusal surface is uniform in type as well as in string
# --------------------------------------------------------------------------


def test_no_claim_endpoint_leaks_a_store_path(deployment: Deployment):
    """A store fault on an endpoint names neither the store nor the subject.

    `ClaimStoreError` stays a distinct type -- a deployment must be able to
    answer 500 rather than 4xx -- but the three enrollment endpoints are the
    unauthenticated edge, and `_read`'s natural message is
    `"<root>/ains/<AIN>.json is not JSON"`. That hands an anonymous caller the
    issuer's filesystem layout and confirms the AIN exists, which is the same
    oracle `UNIFORM_REFUSAL` exists to close, arriving under a different type.
    """
    wallet = Wallet.create()
    minted = deployment.issuer.mint_code(deployment.assertion())
    offer = deployment.issuer.phase_one(
        wallet.claim(minted.code, requested_at=deployment.clock.instant)
    )
    request = wallet.accept(
        offer,
        issuer=ISSUER,
        issuer_public_key=deployment.issuer_key.public_key,
        now=deployment.clock.instant,
    )
    ain = offer["statement"]["ain"]
    root = os.fspath(deployment.issuer.store.root)

    deployment.issuer.store.ain_path(ain).write_text("{ not json", encoding="utf-8")

    with pytest.raises(AidaIdError) as caught:
        deployment.issuer.phase_two(request)
    rendered = str(caught.value)
    assert root not in rendered, rendered
    assert ain not in rendered, rendered
    assert ain_mod.key_form(ain) not in rendered, rendered
    assert minted.code_id not in rendered, rendered


def test_a_store_fault_on_an_endpoint_keeps_its_detail_for_the_log(
    deployment: Deployment,
):
    """Redacted on the wire, complete in the issuer's own log."""
    wallet = Wallet.create()
    minted = deployment.issuer.mint_code(deployment.assertion())
    offer = deployment.issuer.phase_one(
        wallet.claim(minted.code, requested_at=deployment.clock.instant)
    )
    request = wallet.accept(
        offer,
        issuer=ISSUER,
        issuer_public_key=deployment.issuer_key.public_key,
        now=deployment.clock.instant,
    )
    deployment.issuer.store.ain_path(offer["statement"]["ain"]).write_text(
        "{ not json", encoding="utf-8"
    )
    with pytest.raises(ClaimStoreError) as caught:
        deployment.issuer.phase_two(request)
    assert os.fspath(deployment.issuer.store.root) in caught.value.detail


def test_the_wire_error_is_the_uniform_refusal_whatever_failed():
    """One call for a server to make, mirroring `LoginResult.wire_error`."""
    for exc in (
        ClaimError("unknown_code", rule=claim_mod._SINGLE_USE),
        ClaimStoreError("anything at all", rule=claim_mod._FAIL_CLOSED),
        EncodingError("a value", rule="some rule"),
    ):
        assert Issuer.wire_error(exc) == UNIFORM_REFUSAL


# --------------------------------------------------------------------------
# phase 2 has a linearization point of its own
# --------------------------------------------------------------------------


def test_a_phase_two_request_is_admitted_once_and_the_marker_is_kept(
    deployment: Deployment,
):
    """The RESERVED -> BOUND transition is a single exclusive create.

    A phase-2 request is a plain bearer document, so a replay is free. Against
    the old ordering -- every check a read, the `BOUND` write last -- a second
    submission of one request appended a second `binding` block at index 1 and
    the chain never verified again.
    """
    wallet = Wallet.create()
    minted = deployment.issuer.mint_code(deployment.assertion())
    offer = deployment.issuer.phase_one(
        wallet.claim(minted.code, requested_at=deployment.clock.instant)
    )
    request = wallet.accept(
        offer,
        issuer=ISSUER,
        issuer_public_key=deployment.issuer_key.public_key,
        now=deployment.clock.instant,
    )
    ain = offer["statement"]["ain"]
    store = deployment.issuer.store

    assert store.binding_path(ain).exists() is False
    deployment.issuer.phase_two(request)
    assert store.binding_path(ain).exists() is True
    assert store.claim_binding(ain, identifier=minted.code_id, at=T0) is False

    with pytest.raises(AidaIdError):
        deployment.issuer.phase_two(request)

    blocks = deployment.issuer.ledger.read(ain)
    assert [block["event"] for block in blocks] == ["binding", "device_added"]
    assert deployment.issuer.live_binding(ain) is not None


def test_the_binding_marker_is_not_the_ain_index_it_could_not_linearize(
    deployment: Deployment,
):
    """`ain_path` already exists when phase 2 runs, so it linearizes nothing."""
    wallet = Wallet.create()
    minted = deployment.issuer.mint_code(deployment.assertion())
    offer = deployment.issuer.phase_one(
        wallet.claim(minted.code, requested_at=deployment.clock.instant)
    )
    ain = offer["statement"]["ain"]
    store = deployment.issuer.store
    assert store.ain_path(ain).exists() is True
    assert store.binding_path(ain).exists() is False
    assert store.binding_path(ain) != store.ain_path(ain)
    assert store.claim_binding(ain, identifier=minted.code_id, at=T0) is True
    assert store.claim_binding(ain, identifier=minted.code_id, at=T0) is False


def test_a_mint_failure_leaves_no_binding_block_on_the_chain(tmp_path: Path):
    """The card is minted before the appends, so a mint failure costs nothing.

    With the appends first, an out-of-range `card_lifetime_days` left a live
    binding on the chain with the reservation still RESERVED, and the AIN was
    permanently unenrollable: `live_binding` said "bound", `phase_two` said
    "no reservation", and nothing could ever move it.
    """
    clock = Clock()
    channel = InMemoryChannel(kind="discord")
    issuer = Issuer(
        issuer=ISSUER,
        issuer_key=SigningKey.generate(),
        store=tmp_path / "issuer",
        ledger=tmp_path / "issuer",
        channel=channel,
        clock=clock,
        card_lifetime_days=10_000,
    )
    wallet = Wallet.create()
    assertion = channel.register(ACCOUNT, HANDLE)
    minted = issuer.mint_code(assertion)
    offer = issuer.phase_one(wallet.claim(minted.code, requested_at=clock.instant))
    request = wallet.accept(
        offer,
        issuer=ISSUER,
        issuer_public_key=issuer.issuer_key.public_key,
        now=clock.instant,
    )
    ain = offer["statement"]["ain"]

    with pytest.raises(AidaIdError):
        issuer.phase_two(request)

    assert issuer.ledger.chain_path(ain).exists() is False


def test_a_live_binding_refuses_a_second_code_for_the_same_account(
    deployment: Deployment,
):
    _, _, _, enrollment = deployment.enroll()
    with pytest.raises(ClaimError) as caught:
        deployment.issuer.mint_code(deployment.assertion())
    assert caught.value.reason == "live_binding"
    assert deployment.issuer.live_binding(enrollment.ain)["generation"] == 1


def test_deleting_the_account_record_cannot_rebind_a_live_ain(deployment: Deployment):
    first_wallet, minted, _, enrollment = deployment.enroll()
    bound_ain = enrollment.ain

    os.remove(deployment.issuer.store.account_path(minted.account_ref))
    assert deployment.issuer.store.account(minted.account_ref) is None

    second_wallet = Wallet.create()
    _, _, _, second = deployment.enroll(second_wallet)
    assert second.ain != bound_ain

    verdict = deployment.issuer.ledger.verify(
        bound_ain, key_set=deployment.issuer.key_set
    )
    assert verdict.root_key == first_wallet.root_key.public_key
    assert verdict.generation == 1
    assert verdict.events == ("binding", "device_added")


def test_a_chain_that_does_not_verify_refuses_issuance_rather_than_defaulting(
    deployment: Deployment,
):
    _, _, _, enrollment = deployment.enroll()
    path = deployment.issuer.ledger.chain_path(enrollment.ain)
    path.write_text("{ not json\n", encoding="utf-8")
    with pytest.raises(ClaimStoreError):
        deployment.issuer.live_binding(enrollment.ain)


def test_an_empty_chain_file_is_fatal_and_never_no_binding_found(
    deployment: Deployment,
):
    ain = SOME_AIN
    path = deployment.issuer.ledger.chain_path(ain)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"")
    with pytest.raises(ClaimStoreError):
        deployment.issuer.live_binding(ain)


# --------------------------------------------------------------------------
# store configuration
# --------------------------------------------------------------------------


def test_the_store_root_is_configurable_and_compiles_in_no_absolute_path(
    tmp_path: Path, store_root: Path
):
    explicit = ClaimStore(tmp_path / "elsewhere")
    assert explicit.root == tmp_path / "elsewhere" / "claims"

    defaulted = ClaimStore()
    assert store_root in defaulted.root.parents or defaulted.root.parent == store_root

    source = Path(claim_mod.__file__).read_text(encoding="utf-8")
    for forbidden in ('"/var', "'/var", '"/run', "'/run", '"/etc', "'/etc"):
        assert forbidden not in source


def test_the_account_secret_survives_a_restart(tmp_path: Path, monkeypatch):
    monkeypatch.delenv(claim_mod.ACCOUNT_SECRET_ENV_VAR, raising=False)
    first = ClaimStore(tmp_path).account_secret()
    second = ClaimStore(tmp_path).account_secret()
    assert first == second
    assert len(first) >= claim_mod.ACCOUNT_SECRET_BYTES


def test_an_environment_secret_wins_over_the_stored_one(tmp_path: Path, monkeypatch):
    monkeypatch.setenv(claim_mod.ACCOUNT_SECRET_ENV_VAR, "s" * 48)
    assert ClaimStore(tmp_path).account_secret() == b"s" * 48
    monkeypatch.setenv(claim_mod.ACCOUNT_SECRET_ENV_VAR, "tooshort")
    with pytest.raises(ClaimStoreError):
        ClaimStore(tmp_path).account_secret()


def test_an_issuer_refuses_anything_that_is_not_a_real_signing_key(tmp_path: Path):
    with pytest.raises(SignatureError) as caught:
        Issuer(issuer=ISSUER, issuer_key=b"\x00" * 32, store=tmp_path, ledger=tmp_path)
    assert "downgrade" in caught.value.rule


# --------------------------------------------------------------------------
# the published vectors
# --------------------------------------------------------------------------


def test_the_published_claim_code_reproduces(vector):
    published = vector("V5", requires=("fields",))
    code = published.get("claim_code")
    if code is None:
        pytest.skip("V5 does not publish a claim code")
    assert len(code) == CODE_LENGTH
    assert normalize_code(code) == code
    assert validate_code(code)
    assert published.get("normalized_code") == normalize_code(code)
    assert published.get("code_id") == code_id(code)
    body = published.get("body")
    if body is not None:
        assert code_from_body(body) == code
        assert published.get("check") == code_check_char(body)
    if published.get("key_form_31") is not None:
        assert published.get("key_form_31") == code_key_form(code)


def test_the_published_rejected_reading_yields_a_different_code_id(vector):
    published = vector("V5", requires=("fields",))
    rejected = published.get("code_id_under_rejected_reading")
    if rejected is None:
        pytest.skip("V5 does not publish the rejected reading")
    key_form = published.get("key_form_31") or code_key_form(published.get("claim_code"))
    computed = claim_mod.keys.b64u_encode(
        hashlib.sha256(label_preimage(LABEL_CLAIM_CODE, key_form)).digest()
    )
    assert computed == rejected != published.get("code_id")


def test_the_published_negative_claim_code_is_rejected_and_never_filtered(vector):
    published = vector("V5-neg", requires=("fields",))
    code = published.get("claim_code")
    if code is None:
        pytest.skip("V5-neg does not publish a claim code")
    with pytest.raises(EncodingError):
        normalize_code(code)
    assert validate_code(code) is False


def test_the_published_claim_message_verifies(vector):
    published = vector("V5b", requires=("object", "signature"))
    statement = published.object
    assert verify_claim(statement, published.signature)
    assert require_canonical_code(statement["claim_code"]) == statement["claim_code"]


def test_the_published_claim_signing_bytes_reproduce(vector):
    published = vector("V5b", requires=("object", "signing_bytes"))
    assert signing_bytes(TAG_CLAIM, published.object) == published.signing_bytes
    if published.jcs_bytes is not None:
        assert claim_mod.canonicalize(published.object) == published.jcs_bytes
    if published.digest:
        assert hashlib.sha256(published.signing_bytes).hexdigest() == published.digest


def test_the_published_binding_offer_verifies(vector):
    published = vector("V6", requires=("object", "signature", "verifying_key"))
    assert verify_offer(published.object, published.signature, published.verifying_key)


def test_the_published_offer_signing_bytes_reproduce(vector):
    published = vector("V6", requires=("object", "signing_bytes"))
    assert signing_bytes(TAG_OFFER, published.object) == published.signing_bytes
    if published.digest:
        assert hashlib.sha256(published.signing_bytes).hexdigest() == published.digest


def test_the_published_phase_one_response_parses_to_its_signed_object(vector):
    published = vector("V6", requires=("object", "companion", "signature"))
    offer = BindingOffer.from_document(published.companion)
    assert offer.signed_object() == published.object
    assert offer.offer_sig == published.signature
    assert offer.to_document() == published.companion
    assert offer.issuer_key_id == fingerprint(published.verifying_key)


def test_the_published_offer_ties_the_code_to_the_binding(vector):
    offer_vector = vector("V6", requires=("object",))
    code_vector = vector("V5", requires=("fields",))
    published_code = code_vector.get("claim_code")
    if published_code is None:
        pytest.skip("V5 does not publish a claim code")
    assert offer_vector.object["code_id"] == code_id(published_code)
    assert offer_vector.object["generation"] == 1


# --------------------------------------------------------------------------
# D-10 -- the third automatic directory sweep (F-06, Ruling 15(b))
# --------------------------------------------------------------------------


def _count_directory_entries(monkeypatch) -> dict[str, int]:
    """Count the directory entries every enumeration in this process yields.

    The *mechanism*, not a wall clock. FIX-ORDERS-3 Part 0(2) rejected A-9's
    original timing assertion because a ratio of elapsed times flips on cache
    warmth, and a gate that reports a defect closed when the machine is warm is
    not a gate. What is being asserted here is the thing that was measured:
    how many directory entries one budgeted call makes the filesystem yield.
    """
    counter = {"entries": 0}
    original = os.scandir

    class Counted:
        """`os.scandir`'s iterator, counting what it hands out.

        It has to be the whole protocol -- iterator, context manager and
        `close` -- because `pathlib.Path.glob` opens the result in a `with`
        block, and a wrapper that only counted would have quietly measured
        nothing on that path.
        """

        def __init__(self, inner) -> None:
            self._inner = inner

        def __iter__(self):
            return self

        def __next__(self):
            entry = next(self._inner)
            counter["entries"] += 1
            return entry

        def __enter__(self):
            return self

        def __exit__(self, *exc_info):
            return self._inner.__exit__(*exc_info)

        def close(self):
            self._inner.close()

    monkeypatch.setattr(os, "scandir", lambda *a, **k: Counted(original(*a, **k)))
    return counter


def test_mint_code_does_not_read_every_outstanding_enrolment(tmp_path, monkeypatch):
    """S-03's third site: `ClaimStore.sweep` re-listed the whole `accounts`
    directory on **every** budgeted call.

    `FIX-ORDERS-2` Part II Cluster B's census said there were two automatic
    directory sweeps and that "no third sweep exists". There are **three** --
    `login.FileNonceStore`, `receipts.FileDenyList` and this one -- and this
    one runs inside `_refuse_if_slot_taken`, inside `mint_code`, which is an
    entry point B-2 itself named.

    B-2's twin test already bounds the *records read* at two budgets. Nothing
    bounded the *enumeration*: `sorted(directory.glob("*.json"))` yielded and
    sorted every entry in the store before the budget was applied, so the work
    one caller paid grew with how many other enrolments were outstanding, which
    is the property B-2's acceptance was stated as and did not deliver.

    Measured here on the mechanism -- directory entries yielded, never elapsed
    time, because a ratio of wall clocks flips on cache warmth and a gate that
    reports a defect closed when the machine is warm is not a gate. Five
    consecutive budgeted retries used to cost five full passes over the store;
    they now cost one harvest plus a budget each.
    """
    outstanding = 400
    retries = 5
    clock = Clock()
    channel = InMemoryChannel(kind="discord")
    node = Issuer(
        issuer=ISSUER,
        issuer_key=SigningKey.generate(),
        store=tmp_path / "issuer",
        ledger=tmp_path / "issuer",
        channel=channel,
        clock=clock,
    )
    targets = [channel.register(str(index), f"user{index}") for index in range(outstanding)]
    for assertion in targets:
        node.mint_code(assertion)

    # One account is retried over and over. Its own slot lapses each round, so
    # every retry reaches the sweep instead of being refused by the
    # outstanding-reservation rule above it, and a retry that succeeds mints a
    # fresh slot for the next round.
    counter = _count_directory_entries(monkeypatch)
    for _ in range(retries):
        clock.advance(CODE_TTL_SECONDS * 4)
        node.mint_code(targets[0])
    enumerated = counter["entries"]

    ceiling = outstanding + retries * SWEEP_BUDGET
    assert enumerated <= ceiling, (
        f"{retries} mint_code retries enumerated {enumerated} directory entries"
        f" with {outstanding} enrolments outstanding; a sweep's cost is its"
        f" budget ({SWEEP_BUDGET}) over a harvest, not a fresh pass over the"
        " whole directory on every call"
    )
