"""Conformance tests for the card.

Two halves. The first builds cards from freshly generated keys and exercises
mint, the canonical verification procedure, and every rejection the
specification names -- nothing in it depends on the paper being present. The
second drives the same code from the published vectors, loaded at run time
through the harness; a vector the paper has not published yet produces a loud
skip, never a pass. No value from `VECTORS.md` is written down here.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json

import pytest

from aida_id import card as card_mod
from aida_id import keys
from aida_id.card import (
    ALG_ED25519,
    CARD_VERSION,
    CHANNEL_MEMBERS,
    DEVICE_MEMBERS,
    ENVELOPE_MEMBERS,
    MAX_LIFETIME_DAYS,
    PAYLOAD_MEMBERS,
    STAGES,
    STEPS,
    Card,
    CardPayload,
    CheckStatus,
    DeviceEntry,
    IssuerKey,
    IssuerKeySet,
    IssuerPolicy,
    Outcome,
    attestation_of,
    binding_of,
    binding_statement,
    card_signing_bytes,
    device_attestation,
    device_entry,
    is_onion_issuer,
    mint,
    normalize_issuer,
    onion_key_set,
    onion_public_key,
    require_issuer,
    sign_binding,
    sign_device_attestation,
    signed_region,
    stage_at_least,
    verify_binding,
    verify_card,
    verify_device_attestation,
)
from aida_id.errors import (
    AidaIdError,
    CanonicalizationError,
    EncodingError,
    ExpiryError,
    MemberSetError,
    PolicyError,
    SignatureError,
)
from aida_id.tags import (
    REGISTRY,
    TAG_BINDING,
    TAG_CARD,
    TAG_DEVICE,
    TAG_LEDGER,
    Signer,
    signing_bytes,
)

ISSUER = "https://id.example.org"
BOUND_AT = "2026-08-04T12:19:50Z"
ADDED_AT = "2026-08-04T12:19:51Z"
ISSUED_AT = "2026-08-04T12:19:52Z"
NOW = "2026-08-10T00:00:00Z"


# ---------------------------------------------------------------------------
# a holder, an issuer and a card, all from freshly generated keys
# ---------------------------------------------------------------------------


@pytest.fixture
def issuer_key() -> keys.SigningKey:
    return keys.SigningKey.generate()


@pytest.fixture
def root_key() -> keys.SigningKey:
    return keys.SigningKey.generate()


@pytest.fixture
def device_key() -> keys.SigningKey:
    return keys.SigningKey.generate()


@pytest.fixture
def dh_key() -> str:
    return keys.AgreementKey.generate().public_key


@pytest.fixture
def ain() -> str:
    from aida_id import ain as ain_module

    return ain_module.generate()


@pytest.fixture
def attestation(ain, device_key, dh_key) -> dict:
    return device_attestation(
        ain=ain,
        issuer=ISSUER,
        sign_key=device_key.public_key,
        dh_key=dh_key,
        added_at=ADDED_AT,
    )


@pytest.fixture
def entry(attestation, root_key) -> dict:
    return device_entry(attestation, sign_device_attestation(root_key, attestation))


@pytest.fixture
def statement(ain, root_key) -> dict:
    return binding_statement(
        ain=ain, issuer=ISSUER, root_key=root_key.public_key, generation=1, bound_at=BOUND_AT
    )


@pytest.fixture
def card(issuer_key, root_key, statement, entry) -> dict:
    return mint(
        issuer_key=issuer_key,
        issuer=ISSUER,
        ain=statement["ain"],
        root_key=root_key.public_key,
        bound_at=BOUND_AT,
        binding_sig=sign_binding(root_key, statement),
        devices=[entry],
        channels=[{"kind": "discord", "handle": "pirateben"}],
        issued_at=ISSUED_AT,
    )


@pytest.fixture
def key_set(issuer_key) -> IssuerKeySet:
    return IssuerKeySet(
        issuer=ISSUER,
        keys=(IssuerKey.from_public_key(issuer_key.public_key),),
        resolved_at=NOW,
    )


HONORED_STORE = {ISSUER: IssuerPolicy(honor="full", min_stage="verified")}
"""The trust store a test uses when it is not the trust store under test.

Step 13 decides the verdict, so a run with no store at all reaches no verdict
(`Outcome.UNEVALUATED`) and asserting `result.ok` would be asserting that an
omitted argument removed a check. A test exercising steps 1 to 12 therefore
states a policy explicitly; the tests that are about the store pass their own.
"""


def verified(document, key_set, **overrides):
    """Run the procedure with the fixture clock and policy unless a test says otherwise."""
    overrides.setdefault("now", NOW)
    overrides.setdefault("trust_store", HONORED_STORE)
    return verify_card(document, issuer_keys=key_set, **overrides)


def drop_unknown_members(document):
    """What a verifier that re-dumps a member-dropping typed model would see."""
    payload = {k: v for k, v in document["payload"].items() if k in PAYLOAD_MEMBERS}
    payload["devices"] = [
        {k: v for k, v in entry.items() if k in DEVICE_MEMBERS}
        for entry in document["payload"]["devices"]
    ]
    payload["channels"] = [
        {k: v for k, v in entry.items() if k in CHANNEL_MEMBERS}
        for entry in document["payload"]["channels"]
    ]
    dropped = {k: v for k, v in document.items() if k in ENVELOPE_MEMBERS}
    dropped["payload"] = payload
    return dropped


def canonical_of(document):
    """The canonical bytes of a card's signed region."""
    from aida_id.jcs import canonicalize

    return canonicalize(signed_region(document))


# ---------------------------------------------------------------------------
# the binding statement
# ---------------------------------------------------------------------------


def test_the_binding_statement_is_exactly_five_members(statement):
    assert set(statement) == set(REGISTRY[TAG_BINDING].members)


def test_a_binding_signature_round_trips(statement, root_key):
    signature = sign_binding(root_key, statement)
    assert verify_binding(statement, signature)


def test_a_binding_statement_with_an_extra_member_is_refused(statement, root_key):
    extended = {**statement, "note": "hello"}
    with pytest.raises(MemberSetError):
        sign_binding(root_key, extended)
    with pytest.raises(MemberSetError):
        verify_binding(extended, "A" * 86)


def test_a_binding_may_only_be_signed_by_the_key_it_names(statement):
    stranger = keys.SigningKey.generate()
    with pytest.raises(SignatureError):
        sign_binding(stranger, statement)


def test_a_tampered_binding_statement_does_not_verify(statement, root_key):
    signature = sign_binding(root_key, statement)
    assert not verify_binding({**statement, "generation": 2}, signature)


# ---------------------------------------------------------------------------
# the device attestation
# ---------------------------------------------------------------------------


def test_the_device_attestation_is_exactly_six_members(attestation):
    assert set(attestation) == set(REGISTRY[TAG_DEVICE].members)


def test_the_attestation_carries_the_issuer(attestation):
    assert attestation["issuer"] == ISSUER


def test_the_device_id_is_derived_from_its_own_sign_key(attestation, device_key):
    assert attestation["id"] == keys.fingerprint(device_key.public_key)


def test_a_supplied_device_id_is_checked_not_trusted(ain, device_key, dh_key):
    other = keys.SigningKey.generate()
    with pytest.raises(EncodingError):
        device_attestation(
            ain=ain,
            issuer=ISSUER,
            sign_key=device_key.public_key,
            dh_key=dh_key,
            added_at=ADDED_AT,
            device_id=keys.fingerprint(other.public_key),
        )


def test_a_device_attestation_round_trips(attestation, root_key):
    signature = sign_device_attestation(root_key, attestation)
    assert verify_device_attestation(attestation, signature, root_key.public_key)


def test_an_attestation_is_not_replayable_at_another_issuer(attestation, root_key, ain):
    signature = sign_device_attestation(root_key, attestation)
    elsewhere = {**attestation, "issuer": "https://evil.example"}
    assert not verify_device_attestation(elsewhere, signature, root_key.public_key)


def test_the_entry_reconstructs_its_own_preimage(entry, attestation, ain):
    assert attestation_of(entry, ain=ain, issuer=ISSUER) == attestation


def test_the_entry_carries_the_two_members_outside_the_preimage(entry):
    assert set(entry) == set(DEVICE_MEMBERS)
    assert set(entry) - set(REGISTRY[TAG_DEVICE].members) == {"revoked_at", "root_sig"}


# ---------------------------------------------------------------------------
# mint and the round trip
# ---------------------------------------------------------------------------


def test_a_minted_card_verifies(card, key_set):
    result = verified(card, key_set)
    assert result.ok, result.summary()
    assert result.outcome is Outcome.VALID


def test_a_minted_card_carries_the_defined_members(card):
    assert set(card) == set(ENVELOPE_MEMBERS)
    assert set(card["payload"]) == set(PAYLOAD_MEMBERS)
    assert set(card["payload"]["channels"][0]) == set(CHANNEL_MEMBERS)
    assert card["card"] == CARD_VERSION
    assert card["alg"] == ALG_ED25519


def test_the_issuer_key_id_is_the_fingerprint_of_the_signing_key(card, issuer_key):
    assert card["issuer_key_id"] == issuer_key.fingerprint


def test_the_signing_bytes_are_the_tag_a_nul_and_the_canonical_json(card):
    body = card_signing_bytes(card)
    assert body.startswith(TAG_CARD.encode("utf-8") + b"\x00")
    assert body == signing_bytes(TAG_CARD, signed_region(card))


def test_only_the_signature_is_outside_the_signed_region(card):
    assert set(card) - set(signed_region(card)) == {"signature"}


def test_the_card_carries_its_own_binding_statement(card, statement):
    assert binding_of(card) == statement
    assert verify_binding(binding_of(card), card["payload"]["binding_sig"])


def test_mint_refuses_a_binding_it_cannot_verify(issuer_key, root_key, statement, entry):
    stranger = keys.SigningKey.generate()
    forged = binding_statement(
        ain=statement["ain"],
        issuer=ISSUER,
        root_key=stranger.public_key,
        generation=1,
        bound_at=BOUND_AT,
    )
    with pytest.raises(SignatureError):
        mint(
            issuer_key=issuer_key,
            issuer=ISSUER,
            ain=statement["ain"],
            root_key=root_key.public_key,
            bound_at=BOUND_AT,
            binding_sig=sign_binding(stranger, forged),
            devices=[entry],
            issued_at=ISSUED_AT,
        )


def test_mint_refuses_a_device_whose_attestation_does_not_verify(
    issuer_key, root_key, statement, attestation
):
    stranger = keys.SigningKey.generate()
    bad = device_entry(attestation, sign_device_attestation(stranger, attestation))
    with pytest.raises(SignatureError):
        mint(
            issuer_key=issuer_key,
            issuer=ISSUER,
            ain=statement["ain"],
            root_key=root_key.public_key,
            bound_at=BOUND_AT,
            binding_sig=sign_binding(root_key, statement),
            devices=[bad],
            issued_at=ISSUED_AT,
        )


def test_mint_defaults_to_the_recommended_lifetime(issuer_key, root_key, statement):
    document = mint(
        issuer_key=issuer_key,
        issuer=ISSUER,
        ain=statement["ain"],
        root_key=root_key.public_key,
        bound_at=BOUND_AT,
        binding_sig=sign_binding(root_key, statement),
        issued_at=ISSUED_AT,
    )
    payload = document["payload"]
    assert payload["devices"] == []
    assert payload["channels"] == []
    from aida_id.timefmt import duration_seconds

    assert duration_seconds(payload["issued_at"], payload["expires_at"]) == 30 * 86400


# ---------------------------------------------------------------------------
# the ordered procedure and what it reports
# ---------------------------------------------------------------------------


def test_the_result_accounts_for_every_step(card, key_set):
    result = verified(card, key_set)
    assert [c.step for c in result.checks] == [step for step, _ in STEPS]
    assert set(result.performed) | set(result.skipped) == {name for _, name in STEPS}


def test_an_offline_verifier_records_that_it_skipped_freshness(card, key_set):
    result = verified(card, key_set)
    assert "freshness" in result.skipped
    assert result.claims_current_state is False
    assert "revocation" in result.check("freshness").detail


def test_freshness_runs_when_a_generation_source_is_supplied(card, key_set):
    result = verified(card, key_set, generation_source=lambda issuer, ain: 1)
    assert result.ok
    assert result.claims_current_state is True
    assert "freshness" in result.performed


def test_a_superseded_generation_is_rejected(card, key_set):
    result = verified(card, key_set, generation_source=lambda issuer, ain: 2)
    assert not result.ok
    assert result.failure.step == 12


def test_issuer_key_resolution_precedes_signature_verification(card, key_set):
    steps = {name: step for step, name in STEPS}
    assert steps["issuer_key"] < steps["envelope_signature"]
    unknown = IssuerKeySet(
        issuer=ISSUER,
        keys=(IssuerKey.from_public_key(keys.SigningKey.generate().public_key),),
        resolved_at=NOW,
    )
    result = verified(card, unknown)
    assert result.failure.step == 8
    assert result.check("envelope_signature").status is CheckStatus.SKIPPED


def test_an_unresolvable_issuer_fails_closed(card):
    result = verify_card(card, now=NOW)
    assert not result.ok
    assert result.failure.step == 8


def test_a_revoked_issuer_key_verifies_nothing(card, issuer_key):
    revoked = IssuerKeySet(
        issuer=ISSUER,
        keys=(IssuerKey.from_public_key(issuer_key.public_key, status="revoked"),),
        resolved_at=NOW,
    )
    result = verified(card, revoked)
    assert result.failure.step == 8
    assert "revoked" in result.failure.detail


def test_a_key_set_older_than_a_day_must_be_re_resolved(card, issuer_key):
    stale = IssuerKeySet(
        issuer=ISSUER,
        keys=(IssuerKey.from_public_key(issuer_key.public_key),),
        resolved_at="2026-08-04T00:00:00Z",
    )
    result = verify_card(card, issuer_keys=stale, now=NOW)
    assert result.failure.step == 8


def test_every_card_signature_names_a_role_its_registry_row_attributes():
    """D-2 pin: this module's three signature paths each assert their role.

    It passes today -- each path has exactly one role, fixed in code -- and
    that is the point: the registry column was written for every row and read
    by one function, so nothing here would have failed if a second role
    appeared on one of these rows. The red tests for `check_signer` itself are
    in `test_tags.py`.
    """
    from aida_id.tags import Signer, check_signer

    pairs = (
        (TAG_BINDING, card_mod.BINDING_SIGNER),
        (TAG_DEVICE, card_mod.DEVICE_SIGNER),
        (TAG_CARD, card_mod.CARD_SIGNER),
    )
    for tag, role in pairs:
        assert isinstance(role, Signer)
        assert role in REGISTRY[tag].signers
        check_signer(tag, role)
    assert card_mod.CARD_SIGNER is Signer.ISSUER_KEY
    assert card_mod.BINDING_SIGNER is Signer.ROOT_KEY
    assert card_mod.DEVICE_SIGNER is Signer.ROOT_KEY
    with pytest.raises(PolicyError):
        check_signer(TAG_CARD, card_mod.BINDING_SIGNER)


def test_a_key_set_resolved_in_the_future_is_refused(card, issuer_key):
    """D-4: the age ceiling is one-sided where the card's own window is not.

    `age_seconds` is `duration_seconds(resolved_at, now)`, which is negative
    for a set resolved in the future, and `age > ceiling` then passes -- so a
    resolver stamping a future instant buys unbounded exemption from the
    revocation window. Step 7 checks `issued_at` on both sides; step 8 is the
    outlier.
    """
    from aida_id.timefmt import SKEW_SECONDS

    ahead = IssuerKeySet(
        issuer=ISSUER,
        keys=(IssuerKey.from_public_key(issuer_key.public_key),),
        resolved_at="2026-09-10T00:00:00Z",
    )
    result = verified(card, ahead)
    assert not result.ok
    assert result.failure.step == 8
    assert "future" in result.failure.detail
    assert str(SKEW_SECONDS) in result.failure.detail


def test_a_key_set_resolved_within_the_skew_is_still_accepted(card, issuer_key):
    """The guard against over-correcting: a resolver a minute ahead of the
    verifier's clock is a clock difference, not a stamped-forward key set."""
    inside = IssuerKeySet(
        issuer=ISSUER,
        keys=(IssuerKey.from_public_key(issuer_key.public_key),),
        resolved_at="2026-08-10T00:01:00Z",
    )
    result = verified(card, inside)
    assert result.ok, result.failure


def test_a_card_issued_outside_the_key_window_is_rejected(card, issuer_key):
    narrow = IssuerKeySet(
        issuer=ISSUER,
        keys=(
            IssuerKey.from_public_key(
                issuer_key.public_key, not_before="2026-08-05T00:00:00Z"
            ),
        ),
        resolved_at=NOW,
    )
    result = verified(card, narrow)
    assert result.failure.step == 8


def test_the_trust_store_is_the_terminal_step(card, key_set):
    result = verified(card, key_set, trust_store={})
    assert result.outcome is Outcome.UNHONORED
    assert result.failure.step == STEPS[-1][0]
    assert "envelope_signature" in result.performed


def test_a_policy_rejection_is_distinguishable_from_a_cryptographic_one(card, key_set):
    denied = verified(card, key_set, trust_store={ISSUER: IssuerPolicy(honor="none")})
    tampered = copy.deepcopy(card)
    tampered["payload"]["stage"] = "real"
    broken = verified(tampered, key_set, trust_store={ISSUER: IssuerPolicy(honor="full")})
    assert denied.outcome is Outcome.UNHONORED
    assert broken.outcome is Outcome.INVALID


def test_a_stage_below_the_door_minimum_is_unhonored(card, key_set):
    store = {ISSUER: IssuerPolicy(honor="full", min_stage="real")}
    result = verified(card, key_set, trust_store=store)
    assert result.outcome is Outcome.UNHONORED


def test_an_honored_issuer_at_the_floor_is_valid(card, key_set):
    store = {ISSUER: IssuerPolicy(honor="provisional", min_stage="verified")}
    assert verified(card, key_set, trust_store=store).ok


def test_an_unrecognised_min_stage_is_a_configuration_error(card, key_set):
    with pytest.raises(PolicyError):
        IssuerPolicy(honor="full", min_stage="guest")


def test_another_version_is_reported_distinguishably(card, key_set):
    other = {**card, "card": "aida-id/v2"}
    result = verified(other, key_set)
    assert result.outcome is Outcome.UNSUPPORTED_VERSION
    assert result.failure.step == 3


def test_verification_accepts_the_wire_bytes(card, key_set):
    raw = json.dumps(card).encode("utf-8")
    result = verified(raw, key_set)
    assert result.ok
    assert "size" in result.performed
    assert "parse" in result.performed


def test_an_oversized_card_is_refused_before_parsing(card, key_set):
    raw = json.dumps(card).encode("utf-8")
    result = verified(raw, key_set, max_bytes=len(raw) - 1)
    assert result.failure.step == 1
    assert result.check("parse").status is CheckStatus.SKIPPED


def test_duplicate_member_names_are_rejected(card, key_set):
    body = json.dumps(card)
    doubled = body.replace('"alg":', '"alg": "ed25519", "alg":', 1)
    result = verified(doubled.encode("utf-8"), key_set)
    assert result.failure.step == 2


def test_a_fractional_number_is_rejected(card, key_set):
    body = json.dumps(card).replace('"generation": 1', '"generation": 1.5')
    result = verified(body.encode("utf-8"), key_set)
    assert result.failure.step == 2


def test_a_parsed_document_records_that_size_and_parse_were_the_callers(card, key_set):
    result = verified(card, key_set)
    assert "size" in result.skipped
    assert "parse" in result.skipped
    assert result.ok


def test_the_result_names_what_it_saw(card, key_set, entry):
    result = verified(card, key_set)
    assert result.issuer == ISSUER
    assert result.ain == card["payload"]["ain"]
    assert result.active_devices == (entry["id"],)
    assert result.revoked_devices == ()
    assert ISSUER in result.summary()


# ---------------------------------------------------------------------------
# rejections
# ---------------------------------------------------------------------------


def test_a_bad_check_character_in_the_ain_is_rejected(card, key_set):
    broken = copy.deepcopy(card)
    good = broken["payload"]["ain"]
    wrong = "0" if good[-1] != "0" else "1"
    broken["payload"]["ain"] = good[:-1] + wrong
    result = verified(broken, key_set)
    assert result.failure.step == 5
    assert "check character" in result.failure.detail


def test_a_non_canonical_ain_is_never_normalized_into_validity(card, key_set):
    broken = copy.deepcopy(card)
    broken["payload"]["ain"] = card["payload"]["ain"].replace("-", "")
    result = verified(broken, key_set)
    assert result.failure.step == 5


def test_a_wrong_device_id_is_rejected_even_though_the_card_signature_verifies(
    issuer_key, root_key, statement, attestation, key_set
):
    other = keys.SigningKey.generate()
    entry = device_entry(attestation, sign_device_attestation(root_key, attestation))
    entry["id"] = keys.fingerprint(other.public_key)
    document = mint(
        issuer_key=issuer_key,
        issuer=ISSUER,
        ain=statement["ain"],
        root_key=root_key.public_key,
        bound_at=BOUND_AT,
        binding_sig=sign_binding(root_key, statement),
        devices=[],
        issued_at=ISSUED_AT,
    )
    document["payload"]["devices"] = [entry]
    document["signature"] = issuer_key.sign(TAG_CARD, signed_region(document), signer=Signer.ISSUER_KEY)
    result = verified(document, key_set)
    assert keys.verify(
        issuer_key.public_key, document["signature"], TAG_CARD, signed_region(document),
        signer=Signer.ISSUER_KEY,
    )
    assert result.failure.step == 11
    assert "fingerprint" in result.failure.detail


def test_a_non_canonical_key_encoding_is_rejected(card, key_set):
    broken = copy.deepcopy(card)
    body = card["payload"]["root_key"][len(keys.ED25519_PREFIX) :]
    tail = next(c for c in keys.B64URL_ALPHABET if c not in keys.KEY_TAIL)
    broken["payload"]["root_key"] = keys.ED25519_PREFIX + body[:-1] + tail
    result = verified(broken, key_set)
    assert result.failure.step == 5
    assert "spare bits" in result.failure.detail


def test_a_padded_key_encoding_is_rejected(card, key_set):
    broken = copy.deepcopy(card)
    broken["payload"]["root_key"] = card["payload"]["root_key"] + "="
    assert verified(broken, key_set).failure.step == 5


def test_bound_at_after_issued_at_is_rejected(issuer_key, root_key, ain, key_set):
    late = "2026-08-04T12:19:53Z"
    statement = binding_statement(
        ain=ain, issuer=ISSUER, root_key=root_key.public_key, generation=1, bound_at=late
    )
    with pytest.raises(ExpiryError):
        mint(
            issuer_key=issuer_key,
            issuer=ISSUER,
            ain=ain,
            root_key=root_key.public_key,
            bound_at=late,
            binding_sig=sign_binding(root_key, statement),
            issued_at=ISSUED_AT,
        )


def test_an_over_long_lifetime_is_rejected(issuer_key, root_key, statement):
    with pytest.raises(ExpiryError):
        mint(
            issuer_key=issuer_key,
            issuer=ISSUER,
            ain=statement["ain"],
            root_key=root_key.public_key,
            bound_at=BOUND_AT,
            binding_sig=sign_binding(root_key, statement),
            issued_at=ISSUED_AT,
            lifetime_days=MAX_LIFETIME_DAYS + 1,
        )


def test_an_over_long_lifetime_is_rejected_by_the_verifier(card, key_set):
    broken = copy.deepcopy(card)
    broken["payload"]["expires_at"] = "2026-12-01T12:19:52Z"
    result = verified(broken, key_set)
    assert result.failure.step == 7
    assert "ceiling" in result.failure.detail


def test_a_lifetime_over_the_recommendation_is_a_warning_not_a_rejection(
    issuer_key, root_key, statement, key_set
):
    document = mint(
        issuer_key=issuer_key,
        issuer=ISSUER,
        ain=statement["ain"],
        root_key=root_key.public_key,
        bound_at=BOUND_AT,
        binding_sig=sign_binding(root_key, statement),
        issued_at=ISSUED_AT,
        lifetime_days=MAX_LIFETIME_DAYS,
    )
    result = verified(document, key_set)
    assert result.ok
    assert any("RECOMMENDED" in w for w in result.warnings)


def test_an_expired_card_is_rejected(card, key_set):
    result = verified(card, key_set, now="2026-12-01T00:00:00Z")
    assert result.failure.step == 7


def test_a_path_in_the_issuer_is_rejected():
    for bad in (
        "https://id.example.org/",
        "https://id.example.org/issuer",
        "https://id.example.org/.well-known/aida-id",
        "https://id.example.org?x=1",
        "https://id.example.org#f",
        "https://user@id.example.org",
        "https://ID.example.org",
        "http://id.example.org",
        "https://id.example.org:443",
        "id.example.org",
    ):
        with pytest.raises(EncodingError):
            require_issuer(bad)


def test_a_path_bearing_issuer_fails_the_card(card, key_set):
    broken = copy.deepcopy(card)
    broken["issuer"] = ISSUER + "/x"
    assert verified(broken, key_set).failure.step == 5


def test_an_issuer_from_user_input_is_normalized_then_compared():
    assert normalize_issuer("  HTTPS://ID.Example.ORG/  ") == ISSUER
    assert normalize_issuer("https://id.example.org:443") == ISSUER


def test_a_tampered_payload_breaks_the_envelope_signature(card, key_set):
    for member, value in (("stage", "real"), ("kind", "agent"), ("generation", 2)):
        broken = copy.deepcopy(card)
        broken["payload"][member] = value
        result = verified(broken, key_set)
        assert result.failure.step == 9, member


def test_every_envelope_member_except_the_signature_is_covered(card, key_set):
    added = {**card, "version": 99}
    assert verified(added, key_set).failure.step == 9
    removed = {k: v for k, v in card.items() if k != "issuer_key_id"}
    assert verified(removed, key_set).failure.step == 5


def test_a_forged_binding_signature_is_caught_after_the_envelope(
    issuer_key, root_key, statement, key_set
):
    elsewhere = binding_statement(
        ain=statement["ain"],
        issuer="https://other.example",
        root_key=root_key.public_key,
        generation=1,
        bound_at=BOUND_AT,
    )
    document = mint(
        issuer_key=issuer_key,
        issuer=ISSUER,
        ain=statement["ain"],
        root_key=root_key.public_key,
        bound_at=BOUND_AT,
        binding_sig=sign_binding(root_key, statement),
        issued_at=ISSUED_AT,
    )
    document["payload"]["binding_sig"] = sign_binding(root_key, elsewhere)
    document["signature"] = issuer_key.sign(TAG_CARD, signed_region(document), signer=Signer.ISSUER_KEY)
    result = verified(document, key_set)
    assert result.failure.step == 10
    assert "envelope_signature" in result.performed


def test_a_revoked_device_cannot_be_relied_upon(
    issuer_key, root_key, statement, attestation, key_set
):
    dead = device_entry(
        attestation,
        sign_device_attestation(root_key, attestation),
        revoked_at="2026-08-05T00:00:00Z",
    )
    document = mint(
        issuer_key=issuer_key,
        issuer=ISSUER,
        ain=statement["ain"],
        root_key=root_key.public_key,
        bound_at=BOUND_AT,
        binding_sig=sign_binding(root_key, statement),
        devices=[dead],
        issued_at=ISSUED_AT,
    )
    whole = verified(document, key_set)
    assert whole.ok
    assert whole.active_devices == ()
    assert whole.revoked_devices == (dead["id"],)
    relied = verified(document, key_set, device_ids=[dead["id"]])
    assert relied.failure.step == 11


def test_a_card_must_not_carry_a_trust_score_or_a_label(card, key_set):
    for member in ("trust", "rank", "display_name", "username", "machine_id"):
        broken = copy.deepcopy(card)
        broken["payload"][member] = "anything"
        result = verified(broken, key_set)
        assert result.failure.step == 5, member
        with pytest.raises(ValueError):
            Card.model_validate(broken)


# ---------------------------------------------------------------------------
# tags
# ---------------------------------------------------------------------------


def test_no_two_closed_rows_share_a_member_set():
    seen: dict[frozenset[str], str] = {}
    for tag, row in REGISTRY.items():
        if not row.closed:
            continue
        clash = seen.get(row.member_set)
        assert clash is None, f"{tag} and {clash} share a member set"
        seen[row.member_set] = tag


def test_a_signature_cannot_be_replayed_under_another_tag(statement, root_key, card, key_set):
    signature = sign_binding(root_key, statement)
    assert verify_binding(statement, signature)
    for tag, entry in REGISTRY.items():
        if tag == TAG_BINDING:
            continue
        # The role passed is one the row itself names, so `check_signer` cannot
        # be what rejects this: the refusal has to come from the member set,
        # which is the property under test.
        role = entry.signers[0]
        with pytest.raises(MemberSetError):
            root_key.sign(tag, dict(statement), signer=role)
        with pytest.raises(MemberSetError):
            keys.verify(
                root_key.public_key, signature, tag, dict(statement), signer=role
            )


def test_the_card_signature_is_refused_under_another_tag(card, issuer_key):
    region = signed_region(card)
    assert keys.verify(issuer_key.public_key, card["signature"], TAG_CARD, region, signer=Signer.ISSUER_KEY)
    with pytest.raises(MemberSetError):
        keys.verify(issuer_key.public_key, card["signature"], TAG_LEDGER, region, signer=Signer.ISSUER_KEY)


def test_the_tag_is_in_the_preimage_and_cannot_be_confused_with_the_json(card):
    body = card_signing_bytes(card)
    assert body[: len(TAG_CARD)] == TAG_CARD.encode("utf-8")
    assert body[len(TAG_CARD)] == 0
    assert 0 not in body[len(TAG_CARD) + 1 :]


# ---------------------------------------------------------------------------
# extension semantics
# ---------------------------------------------------------------------------


def test_unknown_members_are_covered_by_the_signature(issuer_key, root_key, statement, key_set, entry):
    document = mint(
        issuer_key=issuer_key,
        issuer=ISSUER,
        ain=statement["ain"],
        root_key=root_key.public_key,
        bound_at=BOUND_AT,
        binding_sig=sign_binding(root_key, statement),
        devices=[entry],
        issued_at=ISSUED_AT,
        extensions={"ext_registry": "https://ext.example.net/v1"},
        payload_extensions={"ext_locale": "en-GB"},
    )
    assert document["ext_registry"] == "https://ext.example.net/v1"
    assert document["payload"]["ext_locale"] == "en-GB"
    assert verified(document, key_set).ok
    edited = copy.deepcopy(document)
    edited["ext_locale_changed"] = "yes"
    assert verified(edited, key_set).failure.step == 9


def test_a_member_dropping_round_trip_cannot_produce_a_valid_signature(
    issuer_key, root_key, statement, key_set, entry
):
    document = mint(
        issuer_key=issuer_key,
        issuer=ISSUER,
        ain=statement["ain"],
        root_key=root_key.public_key,
        bound_at=BOUND_AT,
        binding_sig=sign_binding(root_key, statement),
        devices=[entry],
        issued_at=ISSUED_AT,
        extensions={"ext_registry": "https://ext.example.net/v1"},
        payload_extensions={"ext_locale": "en-GB"},
    )
    dropped = drop_unknown_members(document)
    assert dropped != document
    assert card_signing_bytes(dropped) != card_signing_bytes(document)
    assert not keys.verify(
        issuer_key.public_key, document["signature"], TAG_CARD, signed_region(dropped),
        signer=Signer.ISSUER_KEY,
    )
    assert verified(dropped, key_set).failure.step == 9


def test_a_typed_model_is_refused_as_a_signing_input(card):
    model = Card.model_validate(card)
    with pytest.raises(PolicyError):
        card_signing_bytes(model)
    with pytest.raises(PolicyError):
        signed_region(model)


def test_the_typed_models_preserve_what_they_do_not_know(card):
    extended = copy.deepcopy(card)
    extended["ext_registry"] = "https://ext.example.net/v1"
    extended["payload"]["ext_locale"] = "en-GB"
    model = Card.model_validate(extended)
    assert model.model_extra["ext_registry"] == "https://ext.example.net/v1"
    assert model.payload.model_extra["ext_locale"] == "en-GB"


def test_the_models_reject_what_the_procedure_rejects(card):
    broken = copy.deepcopy(card)
    broken["payload"]["devices"][0]["id"] = keys.fingerprint(
        keys.SigningKey.generate().public_key
    )
    with pytest.raises(ValueError):
        Card.model_validate(broken)
    with pytest.raises(ValueError):
        DeviceEntry.model_validate(broken["payload"]["devices"][0])


def test_the_payload_model_orders_the_stages():
    assert stage_at_least("real", "verified")
    assert not stage_at_least("verified", "real")
    assert list(STAGES) == ["verified", "real"]


# ---------------------------------------------------------------------------
# the onion issuer, which is its own key
# ---------------------------------------------------------------------------


def test_an_onion_locator_is_recognised_and_bounded():
    assert not is_onion_issuer(ISSUER)
    with pytest.raises(EncodingError):
        require_issuer("a" * 55 + ".onion")
    with pytest.raises(EncodingError):
        require_issuer("A" * 56 + ".onion")


def test_an_onion_issuer_needs_no_fetch(vector):
    published = vector("V19", requires=("fields",))
    address = published.get("onion_address")
    encoding = published.get("issuer_key_card_encoding")
    if not address or not encoding:
        pytest.skip("V19 does not publish the onion address and its key encoding")
    assert is_onion_issuer(address)
    assert onion_public_key(address) == encoding
    resolved = onion_key_set(address)
    assert resolved.keys[0].public_key == encoding
    assert resolved.keys[0].key_id == keys.fingerprint(encoding)


def test_a_corrupted_onion_checksum_is_rejected(vector):
    published = vector("V19", requires=("fields",))
    address = published.get("onion_address")
    if not address:
        pytest.skip("V19 does not publish an onion address")
    body = address[: -len(".onion")]
    swap = "b" if body[-2] != "b" else "c"
    with pytest.raises(EncodingError):
        onion_public_key(body[:-2] + swap + body[-1] + ".onion")


# ---------------------------------------------------------------------------
# the published vectors
# ---------------------------------------------------------------------------


def _issuer_key_set(published, issuer, *, resolved_at):
    key = published.get("verifying_key")
    fingerprint = published.get("signer_fpr")
    if not key:
        pytest.skip(f"{published.id} does not publish its verifying key")
    entry = (
        IssuerKey(key_id=fingerprint, public_key=key)
        if fingerprint
        else IssuerKey.from_public_key(key)
    )
    return IssuerKeySet(issuer=issuer, keys=(entry,), resolved_at=resolved_at)


def test_the_published_binding_statement_verifies(vector):
    published = vector("V1", requires=("object", "signature"))
    statement = published.object
    assert set(statement) == set(REGISTRY[TAG_BINDING].members)
    assert verify_binding(statement, published.signature)
    rebuilt = binding_statement(**{k: statement[k] for k in statement})
    assert rebuilt == statement


def test_the_published_binding_signing_bytes_reproduce(vector):
    published = vector("V1", requires=("object", "signing_bytes"))
    assert signing_bytes(TAG_BINDING, published.object) == published.signing_bytes
    if published.digest:
        assert hashlib.sha256(published.signing_bytes).hexdigest() == published.digest


def test_the_published_device_attestation_verifies(vector):
    published = vector("V2", requires=("object", "signature", "verifying_key"))
    statement = published.object
    assert set(statement) == set(REGISTRY[TAG_DEVICE].members)
    assert statement["id"] == keys.fingerprint(statement["sign_key"])
    assert verify_device_attestation(statement, published.signature, published.verifying_key)
    rebuilt = device_attestation(
        ain=statement["ain"],
        issuer=statement["issuer"],
        sign_key=statement["sign_key"],
        dh_key=statement["dh_key"],
        added_at=statement["added_at"],
        device_id=statement["id"],
    )
    assert rebuilt == statement
    assert signing_bytes(TAG_DEVICE, statement) == published.signing_bytes


def test_the_published_negative_device_entry_is_rejected(vector):
    published = vector("V2-neg", requires=("object", "signature", "verifying_key"))
    statement = published.object
    assert verify_device_attestation(statement, published.signature, published.verifying_key)
    assert statement["id"] != keys.fingerprint(statement["sign_key"])
    with pytest.raises(EncodingError):
        device_attestation(
            ain=statement["ain"],
            issuer=statement["issuer"],
            sign_key=statement["sign_key"],
            dh_key=statement["dh_key"],
            added_at=statement["added_at"],
            device_id=statement["id"],
        )


def test_the_published_card_entry_renders_its_attestation(vector):
    entry_vector = vector("V2b", requires=("object",))
    preimage = vector("V2", requires=("object",))
    entry = entry_vector.object
    assert set(entry) == set(DEVICE_MEMBERS)
    assert (
        attestation_of(entry, ain=preimage.object["ain"], issuer=preimage.object["issuer"])
        == preimage.object
    )


def test_the_published_card_verifies(vector):
    published = vector("V3", requires=("object", "signature"))
    document = published.object
    key_set = _issuer_key_set(
        published, document["issuer"], resolved_at=document["payload"]["issued_at"]
    )
    result = verify_card(
        document,
        issuer_keys=key_set,
        now=document["payload"]["issued_at"],
        trust_store={document["issuer"]: IssuerPolicy(honor="full")},
    )
    assert result.ok, result.summary()
    assert result.check("binding").status is CheckStatus.PASSED
    assert result.check("devices").status is CheckStatus.PASSED
    assert result.claims_current_state is False


def test_the_published_card_signing_bytes_reproduce(vector):
    published = vector("V3", requires=("object", "signing_bytes"))
    assert card_signing_bytes(published.object) == published.signing_bytes
    if published.jcs_bytes is not None:
        assert canonical_of(published.object) == published.jcs_bytes
    if published.digest:
        assert hashlib.sha256(published.signing_bytes).hexdigest() == published.digest


def test_the_published_card_carries_the_defined_members(vector):
    published = vector("V3", requires=("object",))
    document = published.object
    assert set(document) == set(ENVELOPE_MEMBERS)
    assert set(document["payload"]) == set(PAYLOAD_MEMBERS)
    model = Card.model_validate(document)
    assert isinstance(model.payload, CardPayload)
    assert model.payload.ain == document["payload"]["ain"]


def test_the_published_extension_card_verifies_with_its_unknown_members(vector):
    published = vector("V4", requires=("object", "signature", "signing_bytes"))
    document = published.object
    assert set(document) - set(ENVELOPE_MEMBERS)
    assert set(document["payload"]) - set(PAYLOAD_MEMBERS)
    assert card_signing_bytes(document) == published.signing_bytes
    key_set = _issuer_key_set(
        published, document["issuer"], resolved_at=document["payload"]["issued_at"]
    )
    result = verify_card(
        document,
        issuer_keys=key_set,
        now=document["payload"]["issued_at"],
        trust_store={document["issuer"]: IssuerPolicy(honor="full")},
    )
    assert result.ok, result.summary()


def test_a_member_dropping_verifier_computes_the_wrong_published_digest(vector):
    published = vector("V4", requires=("object", "signature"))
    document = published.object
    expected = published.get("member_dropping_verifier_sha256")
    dropped = drop_unknown_members(document)
    digest = hashlib.sha256(card_signing_bytes(dropped)).hexdigest()
    assert digest != hashlib.sha256(card_signing_bytes(document)).hexdigest()
    key_set = _issuer_key_set(
        published, document["issuer"], resolved_at=document["payload"]["issued_at"]
    )
    result = verify_card(
        dropped, issuer_keys=key_set, now=document["payload"]["issued_at"]
    )
    assert result.failure.step == 9
    if expected is None:
        pytest.skip("V4 does not publish the member-dropping digest")
    assert digest == expected


def test_the_published_second_device_attestation_verifies(vector):
    published = vector("V21", requires=("object", "signature", "verifying_key"))
    statement = published.object
    assert set(statement) == set(REGISTRY[TAG_DEVICE].members)
    assert statement["id"] == keys.fingerprint(statement["sign_key"])
    assert verify_device_attestation(statement, published.signature, published.verifying_key)


def test_every_published_ain_and_issuer_is_canonical(vector_set):
    if not vector_set.identities:
        pytest.skip("the vector set publishes no identity table")
    from aida_id.card import require_ain

    for row in vector_set.identities:
        assert require_ain(row["ain"]) == row["ain"]
        assert require_issuer(row["issuer"]) == row["issuer"]


# ---------------------------------------------------------------------------
# repair round 1 -- Cluster C regressions
#
# Every test below fails against the behaviour its finding describes. Nothing
# here is written down from a published vector: every key, every onion address
# and every nesting depth is derived at run time from module constants.
# ---------------------------------------------------------------------------


def _honored(issuer=ISSUER):
    """The smallest trust store that honours one issuer."""
    return {issuer: IssuerPolicy(honor="full")}


def _onion_address(signing_key):
    """The v3 onion locator that encodes `signing_key` -- the address IS the key."""
    raw = signing_key.public_bytes
    version = bytes([card_mod.ONION_VERSION])
    checksum = hashlib.sha3_256(
        card_mod._ONION_CHECKSUM_LABEL + raw + version
    ).digest()[:2]
    body = base64.b32encode(raw + checksum + version).decode("ascii").lower()
    return body + card_mod.ONION_SUFFIX


def _nest(levels):
    """A JSON value whose own bracket nesting is exactly `levels` deep."""
    value = []
    for _ in range(levels - 1):
        value = [value]
    return value


@pytest.fixture
def onion_issuer_key():
    return keys.SigningKey.generate()


@pytest.fixture
def onion_card(ain, root_key, onion_issuer_key):
    """A card issued by an onion issuer, whose key its own address encodes."""
    address = _onion_address(onion_issuer_key)
    statement = binding_statement(
        ain=ain,
        issuer=address,
        root_key=root_key.public_key,
        generation=1,
        bound_at=BOUND_AT,
    )
    document = mint(
        issuer_key=onion_issuer_key,
        issuer=address,
        ain=ain,
        root_key=root_key.public_key,
        bound_at=BOUND_AT,
        binding_sig=sign_binding(root_key, statement),
        issued_at=ISSUED_AT,
    )
    return document, address


# --- C-1: an absent trust store is a missing input, never a pass -----------


def test_a_card_from_an_unknown_issuer_is_not_valid_without_a_trust_store(card, key_set):
    """Default deny has to survive the caller forgetting to pass the store."""
    result = verify_card(card, issuer_keys=key_set, now=NOW)
    assert not result.ok, (
        f"a card verified {result.outcome.value} with the policy step"
        f" {result.check('policy').status.value}"
    )
    assert result.outcome is card_mod.Outcome.UNEVALUATED
    assert result.check("policy").status is CheckStatus.FAILED
    assert result.failure.step == STEPS[-1][0]


def test_an_unevaluated_card_raises_a_policy_error_not_a_signature_error(card, key_set):
    """A missing deciding input is a misconfiguration, not an attack."""
    result = verify_card(card, issuer_keys=key_set, now=NOW)
    with pytest.raises(PolicyError):
        result.raise_for_status()


def test_an_empty_trust_store_denies_rather_than_failing_to_evaluate(card, key_set):
    """`{}` is a legal store meaning deny; it stays distinguishable from absence."""
    supplied = verify_card(card, issuer_keys=key_set, now=NOW, trust_store={})
    absent = verify_card(card, issuer_keys=key_set, now=NOW)
    assert supplied.outcome is Outcome.UNHONORED
    assert absent.outcome is card_mod.Outcome.UNEVALUATED
    assert supplied.outcome is not absent.outcome


# --- C-2: a key set that does not say when it was resolved -----------------


def test_a_key_set_that_does_not_state_its_age_is_refused(card, issuer_key):
    """The prose is 'MUST NOT be honoured'; a warning nobody reads is not that."""
    undated = IssuerKeySet(
        issuer=ISSUER, keys=(IssuerKey.from_public_key(issuer_key.public_key),)
    )
    result = verify_card(card, issuer_keys=undated, now=NOW, trust_store=_honored())
    assert not result.ok, f"an undated key set verified: {result.warnings}"
    assert result.outcome is Outcome.INVALID
    assert result.failure.step == 8


def test_an_onion_key_set_needs_no_resolution_age(onion_card):
    """The address is the key, so nothing was resolved and nothing can go stale."""
    document, address = onion_card
    undated = IssuerKeySet(
        issuer=address, keys=(IssuerKey.from_public_key(onion_public_key(address)),)
    )
    assert undated.resolved_at is None
    result = verify_card(
        document, issuer_keys=undated, now=NOW, trust_store=_honored(address)
    )
    assert result.ok, result.summary()
    assert result.check("issuer_key").status is CheckStatus.PASSED


def test_an_onion_key_set_stamps_the_moment_it_was_built(onion_issuer_key):
    """Belt and braces: the exemption is not the only thing standing between."""
    address = _onion_address(onion_issuer_key)
    assert onion_key_set(address).resolved_at is not None
    assert onion_key_set(address, resolved_at=NOW).resolved_at == NOW


# --- C-3: mint signs only what it verified ---------------------------------


def _mint_with(issuer_key, root_key, statement, **extra):
    return mint(
        issuer_key=issuer_key,
        issuer=ISSUER,
        ain=statement["ain"],
        root_key=statement["root_key"],
        bound_at=BOUND_AT,
        binding_sig=sign_binding(root_key, statement),
        issued_at=ISSUED_AT,
        **extra,
    )


def test_mint_extensions_cannot_overwrite_a_verified_member(
    issuer_key, root_key, statement
):
    """'The issuer verifies before it signs' has to be true of what it signs."""
    substitute = keys.SigningKey.generate()
    with pytest.raises(PolicyError):
        _mint_with(
            issuer_key,
            root_key,
            statement,
            payload_extensions={"root_key": substitute.public_key},
        )
    with pytest.raises(PolicyError):
        _mint_with(issuer_key, root_key, statement, payload_extensions={"devices": []})
    with pytest.raises(PolicyError):
        _mint_with(
            issuer_key,
            root_key,
            statement,
            extensions={"issuer": "https://other.example.org"},
        )
    with pytest.raises(PolicyError):
        _mint_with(issuer_key, root_key, statement, extensions={"signature": ""})


def test_a_colliding_extension_names_the_member_it_would_have_replaced(
    issuer_key, root_key, statement
):
    with pytest.raises(PolicyError) as raised:
        _mint_with(
            issuer_key,
            root_key,
            statement,
            payload_extensions={"root_key": statement["root_key"], "stage": "real"},
        )
    assert "root_key" in raised.value.message
    assert "stage" in raised.value.message


def test_mint_still_carries_an_unregistered_extension_into_the_signature(
    issuer_key, root_key, statement, key_set
):
    """Guards against over-correcting into a closed card."""
    document = _mint_with(
        issuer_key,
        root_key,
        statement,
        payload_extensions={"x-experiment": "1"},
        extensions={"x-envelope": {"note": "kept"}},
    )
    result = verify_card(document, issuer_keys=key_set, now=NOW, trust_store=_honored())
    assert result.ok, result.summary()
    assert result.document["payload"]["x-experiment"] == "1"
    assert result.document["x-envelope"] == {"note": "kept"}


# --- C-4: deep nesting is a typed rejection, not a crash -------------------


def test_a_deeply_nested_card_is_rejected_not_a_crash():
    """Every rejection in this package is supposed to be a typed AidaIdError."""
    depth = 20_000
    raw = b'{"card":' + b"[" * depth + b"]" * depth + b"}"
    assert len(raw) < card_mod.MAX_CARD_BYTES
    result = verify_card(raw)
    assert result.outcome is Outcome.INVALID
    assert result.failure.step == 2


def test_the_json_depth_ceiling_is_exact():
    at_ceiling = _nest(card_mod.MAX_JSON_DEPTH - 1)
    over_ceiling = _nest(card_mod.MAX_JSON_DEPTH)
    assert card_mod.parse_document(json.dumps({"x": at_ceiling})) == {"x": at_ceiling}
    with pytest.raises(CanonicalizationError):
        card_mod.parse_document(json.dumps({"x": over_ceiling}))


def test_a_bracket_inside_a_string_does_not_count_towards_the_depth():
    tricky = {"x": "[" * (card_mod.MAX_JSON_DEPTH * 4) + '\\"' + "[" * 8}
    assert card_mod.parse_document(json.dumps(tricky)) == tricky


def test_a_card_at_the_depth_ceiling_still_parses(
    issuer_key, root_key, statement, key_set
):
    """A card nests five levels, so the ceiling refuses nothing legitimate."""
    document = _mint_with(
        issuer_key,
        root_key,
        statement,
        extensions={"x-deep": _nest(card_mod.MAX_JSON_DEPTH - 1)},
    )
    raw = json.dumps(document).encode("utf-8")
    assert card_mod.parse_document(raw) == document
    result = verify_card(raw, issuer_keys=key_set, now=NOW, trust_store=_honored())
    assert result.ok, result.summary()


# --------------------------------------------------------------------------
# C-7 / Ruling 10(b) item 1: a bound in bytes does not bound work per element
# --------------------------------------------------------------------------


def _wide_devices(ain, root_key, count):
    """`count` structurally valid device entries, each with its own real keys.

    Real Ed25519 and X25519 keys, real attestations: steps 5 and 6 are encoding
    checks and a cheap forgery would not exercise them. This is what an
    attacker's document costs the verifier per entry.
    """
    entries = []
    for index in range(count):
        device_key = keys.SigningKey.generate()
        attestation = device_attestation(
            ain=ain,
            issuer=ISSUER,
            sign_key=device_key.public_key,
            dh_key=keys.AgreementKey.generate().public_key,
            added_at=ADDED_AT,
        )
        entries.append(
            device_entry(attestation, sign_device_attestation(root_key, attestation))
        )
    return entries


def _spliced(document, *, devices=None, channels=None):
    """A hostile document: entries the issuer never signed, spliced in.

    An attacker does not mint through `mint`, so the count bound has to hold on
    the verifier and not only on the writer. The envelope signature no longer
    covers this payload, which is the point -- step 9 is the cheap rejection
    and steps 5 and 6 are what a caller should not have been able to buy.
    """
    forged = copy.deepcopy(document)
    if devices is not None:
        forged["payload"]["devices"] = devices
    if channels is not None:
        forged["payload"]["channels"] = channels
    forged["signature"] = "A" * len(document["signature"])
    return forged


def test_a_card_that_fails_its_signature_is_refused_before_the_expensive_work(
    issuer_key, root_key, statement, key_set, monkeypatch
):
    """S-05. The cheap rejection is step 9; the expensive work is steps 5 and 6.

    Steps 5 and 6 walk every member and run the canonical-encoding and
    low-order-point rules over every key in `payload.devices`, and nothing
    bounded how many there were. `MAX_CARD_BYTES` is a transport bound, and it
    is skipped entirely when the document arrives already parsed.

    Measured on this tree, a 48 010-byte card carrying 150 devices whose
    envelope signature is a run of 'A' characters -- an anonymous caller with no
    valid material at all:

    | path | before | after |
    |---|---|---|
    | already parsed | 30.4 ms | **0.98 ms** |
    | raw bytes | 46.4 ms | 45.8 ms |

    **The raw-bytes row does not move and this test says so out loud.** The
    count bound closed the per-device work exactly as ordered; what is left is
    `jcs.nesting_depth`, the pre-parse I-JSON depth scan, a per-*character*
    Python loop costing ~0.6 us/byte -- 0.66 ms on a minimal 622-byte card and
    38.4 ms on one at the 65 536-byte cap. That is C-7's own class ("a bound
    expressed in bytes where the work is per element") one module over, in
    `jcs.py`, which this cluster does not own. It is reported, not hidden behind
    a wall-clock ceiling chosen to pass.

    So the ceiling is asserted where C-7 is the whole cost, and the raw path is
    pinned by **mechanism**: the per-element work must not run at all. A clock
    can be satisfied by a fast machine; a call counter cannot.
    """
    import time

    document = _mint_with(issuer_key, root_key, statement)
    forged = _spliced(
        document, devices=_wide_devices(statement["ain"], root_key, 150)
    )
    raw = json.dumps(forged, separators=(",", ":")).encode("utf-8")

    points = 0
    real = card_mod.require_ed25519

    def counted(value, member):
        nonlocal points
        points += 1
        return real(value, member)

    monkeypatch.setattr(card_mod, "require_ed25519", counted)

    parsed = card_mod.parse_document(raw)
    started = time.perf_counter()
    for _ in range(5):
        verdict = verify_card(
            parsed, issuer_keys=key_set, now=NOW, trust_store=_honored()
        )
    each = (time.perf_counter() - started) / 5

    assert verdict.outcome is Outcome.INVALID
    assert verdict.failure.step == 5
    assert each < 0.020, (
        f"rejecting one {len(raw)}-byte card with a forged signature cost"
        f" {each * 1000:.1f} ms; nothing an anonymous caller sends should buy"
        " that much verifier time before the signature is even considered"
    )

    from_bytes = verify_card(raw, issuer_keys=key_set, now=NOW, trust_store=_honored())
    assert from_bytes.failure.step == 5, from_bytes.summary()
    assert points == 0, (
        f"step 6 decoded {points} public key point(s) for a document already"
        " over the count bound; the cheapest refusal has to come first"
    )


def test_a_device_count_over_the_cap_is_refused_at_step_five(
    issuer_key, root_key, statement, key_set
):
    """The mechanism the timing test cannot be.

    The count is checked first inside step 5, before `validate_structure` walks
    anything, and the refusal names the cap. A wall-clock assertion can be
    satisfied by a fast machine; this one cannot.
    """
    document = _mint_with(issuer_key, root_key, statement)
    over = _spliced(
        document,
        devices=_wide_devices(statement["ain"], root_key, card_mod.MAX_DEVICES + 1),
    )
    result = verify_card(over, issuer_keys=key_set, now=NOW, trust_store=_honored())
    assert result.outcome is Outcome.INVALID
    assert result.failure.step == 5, result.summary()
    assert str(card_mod.MAX_DEVICES) in result.failure.detail
    assert "devices" in result.failure.detail


def test_a_channel_count_over_the_cap_is_refused_at_step_five(
    issuer_key, root_key, statement, key_set
):
    """`channels` is the same shape as `devices` and gets the same bound."""
    document = _mint_with(issuer_key, root_key, statement)
    over = _spliced(
        document,
        channels=[
            {"kind": "discord", "handle": f"handle-{index}"}
            for index in range(card_mod.MAX_CHANNELS + 1)
        ],
    )
    result = verify_card(over, issuer_keys=key_set, now=NOW, trust_store=_honored())
    assert result.outcome is Outcome.INVALID
    assert result.failure.step == 5, result.summary()
    assert str(card_mod.MAX_CHANNELS) in result.failure.detail


def test_the_count_bound_holds_for_a_document_that_arrives_already_parsed(
    issuer_key, root_key, statement, key_set
):
    """Step 1 is SKIPPED for a mapping, so the byte cap bounds nothing there.

    That is exactly the hole the count bound exists to close: the same document
    handed over as a mapping must be refused for the same reason, at the same
    step.
    """
    document = _mint_with(issuer_key, root_key, statement)
    over = _spliced(
        document,
        devices=_wide_devices(statement["ain"], root_key, card_mod.MAX_DEVICES + 1),
    )
    result = verify_card(over, issuer_keys=key_set, now=NOW, trust_store=_honored())
    assert result.check("size").status is CheckStatus.SKIPPED
    assert result.failure.step == 5


def test_the_caps_are_keyword_overridable_and_are_not_charter_values(
    issuer_key, root_key, statement, key_set
):
    """These are implementation limits, and a deployment may say so.

    The specification fixes a byte cap and no count cap. A caller that raises
    the ceiling gets past step 5 -- and the document is still refused, at step
    9, by its forged signature. Lowering it refuses at step 5.
    """
    document = _mint_with(issuer_key, root_key, statement)
    forged = _spliced(document, devices=_wide_devices(statement["ain"], root_key, 3))

    raised = verify_card(
        forged, issuer_keys=key_set, now=NOW, trust_store=_honored(), max_devices=8
    )
    assert raised.failure.step == 9, raised.summary()

    lowered = verify_card(
        forged, issuer_keys=key_set, now=NOW, trust_store=_honored(), max_devices=2
    )
    assert lowered.failure.step == 5, lowered.summary()


def test_a_card_within_the_caps_is_untouched(issuer_key, root_key, statement, key_set):
    """The guard against over-correcting: an ordinary card still verifies."""
    document = _mint_with(issuer_key, root_key, statement)
    result = verify_card(document, issuer_keys=key_set, now=NOW, trust_store=_honored())
    assert result.ok, result.summary()


# --------------------------------------------------------------------------
# C-8 / F-02's class: a writer that cannot produce an unverifiable artifact
# --------------------------------------------------------------------------


def test_mint_does_not_build_a_card_its_own_verifier_rejects(
    issuer_key, root_key, statement, key_set
):
    """S-06. F-02's rule, one module over.

    Measured before the repair on this tree: 400 entries produced a
    **127 010-byte** card against a 65 536-byte cap, and the freshly signed
    artifact verified to `Outcome.INVALID` as bytes and `Outcome.UNHONORED` as a
    mapping -- so whether what an issuer just signed is verifiable depended on
    which argument type the verifier was handed.
    """
    entries = _wide_devices(statement["ain"], root_key, 1)
    with pytest.raises(AidaIdError):
        _mint_with(issuer_key, root_key, statement, devices=entries * 400)


def test_mint_refuses_a_repeated_device_identifier(issuer_key, root_key, statement):
    """`login.device_entry_of` refuses two entries under one identifier by name.

    "Two entries under one identifier make 'which key signed this' a question
    the document cannot answer." `mint` accepted 300 of them and `verify_card`
    step 11 appended the identifier three hundred times.
    """
    entries = _wide_devices(statement["ain"], root_key, 1)
    with pytest.raises(AidaIdError) as caught:
        _mint_with(issuer_key, root_key, statement, devices=entries * 2)
    assert entries[0]["id"] in caught.value.message


def test_mint_refuses_a_device_list_over_the_cap(issuer_key, root_key, statement):
    """Distinct entries, over the count bound: the writer enforces what the verifier does."""
    entries = _wide_devices(statement["ain"], root_key, card_mod.MAX_DEVICES + 1)
    with pytest.raises(AidaIdError) as caught:
        _mint_with(issuer_key, root_key, statement, devices=entries)
    assert str(card_mod.MAX_DEVICES) in caught.value.message


def test_mint_refuses_a_channel_list_over_the_cap(issuer_key, root_key, statement):
    channels = [
        {"kind": "discord", "handle": f"handle-{index}"}
        for index in range(card_mod.MAX_CHANNELS + 1)
    ]
    with pytest.raises(AidaIdError) as caught:
        _mint_with(issuer_key, root_key, statement, channels=channels)
    assert str(card_mod.MAX_CHANNELS) in caught.value.message


def test_mint_refuses_a_document_over_the_byte_cap(issuer_key, root_key, statement):
    """The cap the verifier already had, applied by the writer that can measure it.

    An extension is the extension mechanism and is not narrowed -- but a
    document `verify_card` refuses at step 1 is one no issuer should have
    signed, and `mint` canonicalizes what it is about to sign anyway.
    """
    with pytest.raises(AidaIdError) as caught:
        _mint_with(
            issuer_key,
            root_key,
            statement,
            payload_extensions={"x-bulk": "x" * (card_mod.MAX_CARD_BYTES + 1)},
        )
    assert str(card_mod.MAX_CARD_BYTES) in caught.value.message


def test_what_mint_signs_still_verifies_at_the_ceiling(
    issuer_key, root_key, statement, key_set
):
    """The guard: the caps refuse nothing a conforming issuer would build.

    A card at exactly `MAX_DEVICES` is minted and verifies, so the bound is a
    ceiling and not an off-by-one that quietly refuses a legitimate holder.
    """
    entries = _wide_devices(statement["ain"], root_key, card_mod.MAX_DEVICES)
    document = _mint_with(issuer_key, root_key, statement, devices=entries)
    raw = json.dumps(document, separators=(",", ":")).encode("utf-8")
    assert len(raw) <= card_mod.MAX_CARD_BYTES
    result = verify_card(raw, issuer_keys=key_set, now=NOW, trust_store=_honored())
    assert result.ok, result.summary()


# ---------------------------------------------------------------------------
# U-02: a public knob that widens a check has a ceiling, in this file too
# ---------------------------------------------------------------------------


def test_a_verifier_cannot_widen_a_staleness_check_into_nothing(
    card, key_set, issuer_key
):
    """U-02, the half declared in this module.

    `login.verify_response` got a ceiling on its `skew_seconds` with the
    reasoning written out -- *a public knob with no ceiling is a check that a
    caller can widen into nothing* -- and the two knobs it **delegates to** did
    not get one. Each removes a check an earlier finding put there, and each is
    one keyword:

    * `skew_seconds` is step 7's entire validity window, and the card lifetime
      is the only expiry an offline door has (residual R12);
    * `key_set_max_age_seconds` is F-06's ceiling, whose whole purpose is that
      a key whose status has become `revoked` takes effect. Widened, an
      issuer's revocation never propagates.

    Measured on the unrepaired tree: a card one month past `expires_at` was
    `INVALID` at the default and `VALID` at `skew_seconds=60 days`; a key set
    resolved ten years ago was `INVALID` at the default and `VALID` at
    `key_set_max_age_seconds=10**9`.
    """
    from aida_id.timefmt import SKEW_SECONDS

    month_late = "2026-12-01T00:00:00Z"
    stale = IssuerKeySet(
        issuer=ISSUER,
        keys=(IssuerKey.from_public_key(issuer_key.public_key),),
        resolved_at="2016-08-10T00:00:00Z",
    )

    # The defaults refuse, which is the behaviour the ceilings protect.
    assert verified(card, key_set, now=month_late).failure.step == 7
    assert verified(card, stale).failure.step == 8

    for widened, member, ceiling in (
        ({"skew_seconds": 60 * 24 * 3600}, "skew_seconds", SKEW_SECONDS),
        (
            {"key_set_max_age_seconds": 10**9},
            "key_set_max_age_seconds",
            card_mod.KEY_SET_MAX_AGE_SECONDS,
        ),
    ):
        with pytest.raises(PolicyError) as refused:
            verified(card, key_set, now=month_late, **widened)
        assert member in refused.value.message
        assert str(ceiling) in refused.value.message

    # A bool is not an integer here, for the reason it is not one anywhere else.
    with pytest.raises(EncodingError):
        verified(card, key_set, skew_seconds=True)

    # The ceiling itself is a configured answer and still verifies.
    assert verified(
        card,
        key_set,
        skew_seconds=SKEW_SECONDS,
        key_set_max_age_seconds=card_mod.KEY_SET_MAX_AGE_SECONDS,
    ).ok


def test_a_door_cannot_widen_the_same_two_checks_through_verify_options(
    card, key_set
):
    """`Door.check` and `Door.admit` forward `**verify_options` unfiltered, so
    both knobs reach `verify_card` from the place an operator is least likely
    to be reading its signature. The refusal is at the callee rather than at
    each caller, which is why it is there too."""
    import federation as fx
    from aida_id.door import Door, IssuerFloor, PlaceRequirement
    from aida_id.trust import TrustStore

    store = TrustStore()
    store.set_honor(ISSUER, "full", decided_by=fx.operator_ain())
    door = Door(
        PlaceRequirement(
            place_id="pim",
            accepted_issuers={ISSUER: IssuerFloor()},
            allow_card_only=True,
        ),
        store,
    )
    for widened in ({"skew_seconds": 60 * 24 * 3600}, {"key_set_max_age_seconds": 10**9}):
        with pytest.raises(PolicyError):
            door.check(
                card,
                now="2026-12-01T00:00:00Z",
                issuer_keys=key_set,
                generation_source=lambda _issuer, _ain: 1,
                **widened,
            )


def test_the_two_copies_of_the_ceiling_rule_answer_identically():
    """One rule, two modules, because `login` imports `card` and not the reverse.

    Two implementations of one rule is the asymmetric-sibling shape this
    package keeps finding -- `MemoryDenyList` refusing what `FileDenyList`
    refuses, `append_block` enforcing what `append` enforces. The import
    direction makes a shared home impossible without moving the primitive, so
    the guard is this: both are run against the same inputs, and a divergence
    is a failure here rather than a finding next round.
    """
    from aida_id import login as login_mod

    cases = (0, 1, 5, 300, 301, -1, 10**9, True, False, "300", 3.0, None)
    for value in cases:
        answers = []
        for rule in (card_mod.require_bounded, login_mod.require_bounded):
            try:
                answers.append(("ok", rule(value, "member", 300, why="because")))
            except AidaIdError as exc:
                answers.append((type(exc).__name__, "member" in exc.message))
        assert answers[0] == answers[1], f"the two ceilings disagree on {value!r}"
