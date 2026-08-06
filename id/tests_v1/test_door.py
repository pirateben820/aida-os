"""
The door: `PlaceRequirement`, admission to-do lists, and mute-not-eject.

Two things are being checked here that the predecessor could not express. The
first is `accepted_issuers`: a room can now say which issuers it takes a card
from at all, and an empty map denies everyone rather than admitting them. The
second is the shape of the answer -- a decision a federated door can act on,
alongside a list of plain sentences a person can act on. The predecessor's
missing-steps list was good and is kept; what it lacked was the machine-readable
half beside it.

`test_the_worked_example_of_one_room_two_issuers_two_floors` is the section's
own table, run. Its last row is the thesis: the same holder, with a rank earned
somewhere else, arrives here as a stranger.
"""
from __future__ import annotations

import json

import pytest

import federation as fx
from aida_id import card as card_mod
from aida_id import door as door_mod
from aida_id import trust
from aida_id.door import (
    Admission,
    Door,
    IssuerFloor,
    MembershipState,
    PlaceRequirement,
    WILDCARD,
    check_admission,
)
from aida_id.card import CardVerification, Outcome
from aida_id.errors import EncodingError, PolicyError
from aida_id.login import LoginResult, mint_receipt, verify_receipt
from aida_id.trust import TrustStore

AUDIENCE = "https://pim.example.test"
"""This door's own receipt audience, so a receipt proof has something to bind to."""


@pytest.fixture
def moderator():
    return fx.operator_ain()


@pytest.fixture
def store(store_root, moderator):
    trust_store = TrustStore(store_root)
    trust_store.set_honor(fx.ISSUER_A, "full", decided_by=moderator)
    return trust_store


@pytest.fixture
def issuer_key():
    return fx.new_key()


@pytest.fixture
def keyset(issuer_key):
    return fx.key_set(fx.ISSUER_A, issuer_key)


@pytest.fixture
def holder(issuer_key):
    return fx.make_holder(issuer_key=issuer_key, issuer=fx.ISSUER_A)


def open_door(min_trust: int = 0, **fields) -> PlaceRequirement:
    fields.setdefault("accepted_issuers", {fx.ISSUER_A: IssuerFloor()})
    return PlaceRequirement(
        place_id="pim", label="the PIM room", min_trust=min_trust, **fields
    )


def logged_in(store: TrustStore, holder, *, at: str = fx.NOW):
    """The first login, which is the only thing that ever creates a trust row."""
    return store.open_row(holder.issuer, holder.ain, now=at)


def possession(holder, *, issuer: str | None = None, ain: str | None = None):
    """The proof a presenter brings: a login that verified for this subject.

    A card is public and portable, so a door needs evidence that the party at
    it holds a key the card names. These suites are about the door's policy
    rather than about the login protocol, so the login result is built here
    directly; `test_login.py` is where the protocol itself is exercised.
    """
    return LoginResult(
        outcome=Outcome.VALID,
        checks=(),
        issuer=issuer or holder.issuer,
        ain=ain or holder.ain,
        device_id=holder.device_id,
        stage=holder.stage,
        audience=AUDIENCE,
    )


def receipt(holder, *, audience: str = AUDIENCE, at: str = fx.NOW):
    """A real receipt, minted by a verifier key and verified back into a proof."""
    key = fx.new_key()
    token = mint_receipt(
        key,
        ain=holder.ain,
        issuer=holder.issuer,
        audience=audience,
        device_id=holder.device_id,
        stage=holder.stage,
        issued_at=at,
    )
    return verify_receipt(
        token,
        key=key.public_key,
        expected_audience=audience,
        accepted_issuers=(holder.issuer,),
        now=at,
    )


# --------------------------------------------------------------------------
# default deny
# --------------------------------------------------------------------------


def test_an_empty_accepted_issuers_denies_everyone(store, holder, keyset):
    place = PlaceRequirement(place_id="pim", label="the PIM room")
    result = check_admission(
        holder.card,
        place,
        store,
        proof=possession(holder),
        issuer_keys=keyset,
        now=fx.NOW,
    )
    assert result.decision is Admission.DENIED
    assert not result.ok
    assert any("accepts no issuers yet" in item for item in result.todo)


def test_an_unhonored_issuer_is_denied_and_the_todo_names_the_operator(
    store_root, holder, keyset
):
    place = open_door()
    result = check_admission(
        holder.card,
        place,
        TrustStore(store_root),
        proof=possession(holder),
        issuer_keys=keyset,
        now=fx.NOW,
    )
    assert result.decision is Admission.DENIED
    assert result.honor == "none"
    assert any("honor the issuer" in item for item in result.todo)


def test_an_honored_issuer_the_door_does_not_list_is_still_denied(
    store, moderator, holder, keyset
):
    place = PlaceRequirement(
        place_id="pim", accepted_issuers={fx.ISSUER_B: IssuerFloor()}
    )
    result = check_admission(
        holder.card,
        place,
        store,
        proof=possession(holder),
        issuer_keys=keyset,
        now=fx.NOW,
    )
    assert result.decision is Admission.DENIED
    assert any("an issuer" in item and "accepts" in item for item in result.todo)


def test_the_wildcard_matches_only_issuers_honored_full(
    store, moderator, issuer_key, keyset
):
    place = PlaceRequirement(place_id="pim", accepted_issuers={WILDCARD: IssuerFloor()})
    holder = fx.make_holder(issuer_key=issuer_key, issuer=fx.ISSUER_A)
    logged_in(store, holder)
    assert check_admission(
        holder.card, place, store, proof=possession(holder), issuer_keys=keyset,
        now=fx.NOW,
    ).ok

    store.set_honor(fx.ISSUER_A, "provisional", decided_by=moderator)
    result = check_admission(
        holder.card, place, store, proof=possession(holder), issuer_keys=keyset,
        now=fx.NOW,
    )
    assert result.decision is Admission.DENIED


def test_no_card_at_all_gets_the_first_step_of_the_funnel(store):
    result = check_admission(None, open_door(), store, now=fx.NOW)
    assert result.decision is Admission.DENIED
    assert result.todo[0].startswith("get a card")


# --------------------------------------------------------------------------
# invalid is not denied
# --------------------------------------------------------------------------


def test_a_card_that_does_not_verify_is_invalid_not_denied(store, holder, keyset):
    tampered = {
        **holder.card,
        "payload": {**holder.card["payload"], "stage": "real"},
    }
    result = check_admission(
        tampered,
        open_door(),
        store,
        proof=possession(holder),
        issuer_keys=keyset,
        now=fx.NOW,
    )
    assert result.decision is Admission.INVALID
    assert "signature" in result.detail


def test_an_unresolvable_issuer_is_invalid_not_denied(store, holder):
    result = check_admission(
        holder.card,
        open_door(),
        store,
        proof=possession(holder),
        issuer_keys=None,
        now=fx.NOW,
    )
    assert result.decision is Admission.INVALID
    assert "unresolvable" in result.detail


def test_a_valid_card_from_an_unhonored_issuer_reports_denied(store_root, holder, keyset):
    result = check_admission(
        holder.card,
        open_door(),
        TrustStore(store_root),
        proof=possession(holder),
        issuer_keys=keyset,
        now=fx.NOW,
    )
    assert result.decision is Admission.DENIED


# --------------------------------------------------------------------------
# the to-do list
# --------------------------------------------------------------------------


def test_the_trust_floor_names_the_number_and_the_current_score(
    store, moderator, holder, keyset
):
    logged_in(store, holder)
    store.apply(
        fx.ISSUER_A,
        holder.ain,
        event="grant",
        to=1,
        granted_by=moderator,
        now=fx.NOW,
    )
    result = check_admission(
        holder.card,
        open_door(min_trust=3),
        store,
        proof=possession(holder),
        issuer_keys=keyset,
        now=fx.NOW,
    )
    assert result.todo == ("raise trust to 3 (currently 1)",)
    assert (result.trust, result.rank) == (1, "crew")


def test_a_stranger_is_told_to_log_in_and_the_door_creates_no_row(
    store, holder, keyset
):
    place = open_door(min_trust=3)
    result = check_admission(
        holder.card, place, store, proof=possession(holder), issuer_keys=keyset,
        now=fx.NOW,
    )
    assert result.decision is Admission.DENIED
    assert any("log in" in item for item in result.todo)
    assert store.row(fx.ISSUER_A, holder.ain) is None


def test_a_missing_stage_becomes_the_step_the_holder_has_to_go_and_do(
    store, moderator, issuer_key, keyset
):
    holder = fx.make_holder(issuer_key=issuer_key, issuer=fx.ISSUER_A, stage="verified")
    logged_in(store, holder)
    place = open_door(
        min_stage="verified", accepted_issuers={fx.ISSUER_A: IssuerFloor(min_stage="real")}
    )
    result = check_admission(
        holder.card, place, store, proof=possession(holder), issuer_keys=keyset,
        now=fx.NOW,
    )
    assert result.todo == (door_mod.STAGE_STEPS["real"],)


def test_an_unsigned_agreement_is_named_by_its_identifier(store, holder, keyset):
    logged_in(store, holder)
    place = open_door(required_agreements=("pim-terms-v1", "conduct-v2"))
    result = check_admission(
        holder.card,
        place,
        store,
        proof=possession(holder),
        issuer_keys=keyset,
        signed_agreements=("pim-terms-v1",),
        now=fx.NOW,
    )
    assert result.todo == ("sign agreement 'conduct-v2'",)


def test_the_result_keeps_the_audited_ok_and_missing_shape(store, holder, keyset):
    logged_in(store, holder)
    ok, missing = check_admission(
        holder.card,
        open_door(min_trust=5),
        store,
        proof=possession(holder),
        issuer_keys=keyset,
        now=fx.NOW,
    ).as_tuple()
    assert ok is False
    assert missing == ["raise trust to 5 (currently 0)"]


def test_the_summary_reads_as_a_to_do_list(store, holder, keyset):
    result = check_admission(
        holder.card,
        open_door(min_trust=3),
        store,
        proof=possession(holder),
        issuer_keys=keyset,
        now=fx.NOW,
    )
    text = result.summary()
    assert holder.ain in text
    assert text.count("\n  - ") == len(result.todo)


# --------------------------------------------------------------------------
# floors
# --------------------------------------------------------------------------


def test_a_per_issuer_floor_may_be_stricter_than_the_store(store, moderator):
    honor = store.honor(fx.ISSUER_A)
    place = open_door(accepted_issuers={fx.ISSUER_A: IssuerFloor(min_stage="real")})
    floor = place.floor_for(fx.ISSUER_A, honor)
    assert floor.min_stage == "real"


def test_a_per_issuer_floor_below_the_store_is_a_configuration_error(store, moderator):
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator, min_stage="real")
    place = PlaceRequirement(
        place_id="pim", accepted_issuers={fx.ISSUER_A: IssuerFloor(min_stage="verified")}
    )
    with pytest.raises(PolicyError) as caught:
        place.floor_for(fx.ISSUER_A, store.honor(fx.ISSUER_A))
    assert "below the trust store" in caught.value.message


def test_a_per_issuer_floor_below_the_door_s_own_is_a_configuration_error(store):
    place = PlaceRequirement(
        place_id="pim",
        min_stage="real",
        accepted_issuers={fx.ISSUER_A: IssuerFloor(min_stage="verified")},
    )
    with pytest.raises(PolicyError) as caught:
        place.floor_for(fx.ISSUER_A, store.honor(fx.ISSUER_A))
    assert "below its own" in caught.value.message


def test_an_omitted_floor_value_inherits_the_door_s(store):
    place = open_door(min_trust=4, accepted_issuers={fx.ISSUER_A: IssuerFloor()})
    floor = place.floor_for(fx.ISSUER_A, store.honor(fx.ISSUER_A))
    assert (floor.min_trust, floor.min_stage) == (4, "verified")


def test_the_creation_ceiling_is_the_lower_of_the_door_and_the_store(
    store, moderator
):
    """A door's per-issuer `initial_trust` above the store's ceiling is refused.

    This test used to assert the clamp. C-5 rules that a per-issuer knob which
    quietly does nothing is a trap facing either way: `min_stage` and
    `min_trust` below the door's own already raise, and a configured
    `initial_trust` the ceiling would silently eat is the same configuration
    error. The clamped value that survives is the *store's* own head start,
    which is a different party's decision -- see the test below.
    """
    store.set_honor(fx.ISSUER_A, "provisional", decided_by=moderator, initial_trust=2)
    place = open_door(accepted_issuers={fx.ISSUER_A: IssuerFloor(initial_trust=5)})
    with pytest.raises(PolicyError) as caught:
        place.floor_for(fx.ISSUER_A, store.honor(fx.ISSUER_A))
    assert caught.value.rule == door_mod._NOT_LAXER

    within = open_door(
        accepted_issuers={fx.ISSUER_A: IssuerFloor(initial_trust=trust.PROVISIONAL_CEILING)}
    )
    floor = within.floor_for(fx.ISSUER_A, store.honor(fx.ISSUER_A))
    assert floor.initial_trust == trust.PROVISIONAL_CEILING


def test_an_unrecognised_min_stage_on_a_door_is_refused():
    with pytest.raises(PolicyError):
        PlaceRequirement(place_id="pim", min_stage="local")


# --------------------------------------------------------------------------
# the worked example
# --------------------------------------------------------------------------


def test_the_worked_example_of_one_room_two_issuers_two_floors(store_root, moderator):
    """§8.6.1's table, run: one room, two issuers, two floors, four candidates."""
    key_a = fx.new_key()
    address, key_b = fx.onion_issuer()

    store = TrustStore(store_root)
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator, min_stage="verified")
    store.set_honor(address, "provisional", decided_by=moderator, min_stage="real")

    place = PlaceRequirement(
        place_id="pim",
        label="the PIM room",
        accepted_issuers={
            fx.ISSUER_A: IssuerFloor(min_stage="verified", min_trust=3),
            address: IssuerFloor(min_stage="real", min_trust=0),
        },
    )
    resolver = fx.directory((fx.ISSUER_A, fx.well_known(fx.ISSUER_A, key_a)))

    trusted = fx.make_holder(issuer_key=key_a, issuer=fx.ISSUER_A)
    store.open_row(fx.ISSUER_A, trusted.ain, now=fx.NOW)
    store.apply(
        fx.ISSUER_A, trusted.ain, event="grant", to=4, granted_by=moderator, now=fx.NOW
    )
    admitted = check_admission(
        trusted.card,
        place,
        store,
        proof=possession(trusted),
        issuer_keys=resolver,
        now=fx.NOW,
    )
    assert admitted.decision is Admission.ADMITTED
    assert admitted.rank == "pathfinder"

    stranger = fx.make_holder(issuer_key=key_a, issuer=fx.ISSUER_A)
    store.open_row(fx.ISSUER_A, stranger.ain, now=fx.NOW)
    denied = check_admission(
        stranger.card,
        place,
        store,
        proof=possession(stranger),
        issuer_keys=resolver,
        now=fx.NOW,
    )
    assert denied.decision is Admission.DENIED
    assert denied.todo == ("raise trust to 3 (currently 0)",)

    anchored = fx.make_holder(issuer_key=key_b, issuer=address, stage="real")
    store.open_row(address, anchored.ain, now=fx.NOW)
    anchor_result = check_admission(
        anchored.card,
        place,
        store,
        proof=possession(anchored),
        issuer_keys=resolver,
        now=fx.NOW,
    )
    assert anchor_result.decision is Admission.ADMITTED
    assert (anchor_result.trust, anchor_result.rank) == (0, "crew")

    elsewhere = TrustStore(store_root / "elsewhere")
    elsewhere.set_honor(address, "full", decided_by=moderator, min_stage="verified")
    laundering = fx.make_holder(issuer_key=key_b, issuer=address, stage="verified")
    elsewhere.open_row(address, laundering.ain, now=fx.NOW)
    elsewhere.apply(
        address, laundering.ain, event="grant", to=9, granted_by=moderator, now=fx.NOW
    )
    assert elsewhere.rank(address, laundering.ain) == "admiral"

    arrives_a_stranger = check_admission(
        laundering.card,
        place,
        store,
        proof=possession(laundering),
        issuer_keys=resolver,
        now=fx.NOW,
    )
    assert arrives_a_stranger.decision is Admission.DENIED
    assert arrives_a_stranger.trust is None
    assert any(item == door_mod.STAGE_STEPS["real"] for item in arrives_a_stranger.todo)
    assert any("log in" in item for item in arrives_a_stranger.todo)


# --------------------------------------------------------------------------
# membership: mute, not eject
# --------------------------------------------------------------------------


def test_admission_records_a_membership(store, holder, keyset, store_root):
    logged_in(store, holder)
    place = open_door()
    room = Door(place, store)
    result = room.admit(
        holder.card, proof=possession(holder), issuer_keys=keyset, now=fx.NOW
    )
    assert result.ok
    member = room.membership(fx.ISSUER_A, holder.ain)
    assert member is not None
    assert member.state is MembershipState.ACTIVE
    assert store_root in room.membership_path(fx.ISSUER_A, holder.ain).parents


def test_an_honor_downgrade_mutes_and_never_ejects(store, moderator, holder, keyset):
    logged_in(store, holder)
    room = Door(open_door(), store)
    room.admit(
        holder.card, proof=possession(holder), issuer_keys=keyset, now=fx.NOW
    )

    store.set_honor(fx.ISSUER_A, "none", decided_by=moderator, reason="under review")
    member = room.review(fx.ISSUER_A, holder.ain, now=fx.NOW)

    assert member.state is MembershipState.MUTED
    assert "no longer honored" in member.reason
    assert room.roster() == (member,)
    assert store.row(fx.ISSUER_A, holder.ain) is not None
    assert store.events(fx.ISSUER_A, holder.ain)


def test_a_trust_drop_below_the_floor_mutes_rather_than_ejects(
    store, moderator, holder, keyset
):
    logged_in(store, holder)
    store.apply(
        fx.ISSUER_A, holder.ain, event="grant", to=5, granted_by=moderator, now=fx.NOW
    )
    room = Door(open_door(min_trust=3), store)
    assert room.admit(
        holder.card, proof=possession(holder), issuer_keys=keyset, now=fx.NOW
    ).ok

    store.apply(
        fx.ISSUER_A,
        holder.ain,
        event="capability_violation",
        to=1,
        granted_by=moderator,
        now=fx.NOW,
    )
    member = room.review(fx.ISSUER_A, holder.ain, now=fx.NOW)
    assert member.state is MembershipState.MUTED
    assert "below this door" in member.reason
    assert room.membership(fx.ISSUER_A, holder.ain).joined_at == fx.NOW


def test_a_muted_member_checking_in_again_gets_muted_not_denied(
    store, moderator, holder, keyset
):
    logged_in(store, holder)
    store.apply(
        fx.ISSUER_A, holder.ain, event="grant", to=5, granted_by=moderator, now=fx.NOW
    )
    room = Door(open_door(min_trust=3), store)
    room.admit(
        holder.card, proof=possession(holder), issuer_keys=keyset, now=fx.NOW
    )
    store.apply(
        fx.ISSUER_A, holder.ain, event="drop", to=0, granted_by=moderator, now=fx.NOW
    )
    result = room.check(
        holder.card, proof=possession(holder), issuer_keys=keyset, now=fx.NOW
    )
    assert result.decision is Admission.MUTED
    assert result.todo == ("raise trust to 3 (currently 0)",)


def test_a_non_member_failing_the_same_check_is_denied(store, holder, keyset):
    logged_in(store, holder)
    room = Door(open_door(min_trust=3), store)
    result = room.check(
        holder.card, proof=possession(holder), issuer_keys=keyset, now=fx.NOW
    )
    assert result.decision is Admission.DENIED


def test_restoring_the_policy_unmutes_and_keeps_the_original_join_date(
    store, moderator, holder, keyset
):
    logged_in(store, holder)
    room = Door(open_door(), store)
    room.admit(
        holder.card, proof=possession(holder), issuer_keys=keyset, now=fx.NOW
    )
    store.set_honor(fx.ISSUER_A, "none", decided_by=moderator)
    room.review(fx.ISSUER_A, holder.ain, now=fx.NOW)

    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator)
    restored = room.review(fx.ISSUER_A, holder.ain, now="2026-08-05T09:00:00Z")
    assert restored.state is MembershipState.ACTIVE
    assert restored.joined_at == fx.NOW
    assert restored.changed_at == "2026-08-05T09:00:00Z"


def test_reviewing_a_non_member_does_nothing(store):
    room = Door(open_door(), store)
    assert room.review(fx.ISSUER_A, fx.new_ain(), now=fx.NOW) is None


def test_the_door_journals_what_it_decided(store, holder, keyset):
    logged_in(store, holder)
    room = Door(open_door(min_trust=9), store)
    room.admit(
        holder.card, proof=possession(holder), issuer_keys=keyset, now=fx.NOW
    )
    entry = room.admissions()[-1]
    assert entry["decision"] == "denied"
    assert entry["ain"] == holder.ain
    assert entry["todo"]


def test_a_card_verified_once_is_not_verified_twice(store, holder, keyset):
    logged_in(store, holder)
    verification = card_mod.verify_card(
        holder.card,
        issuer_keys=keyset,
        trust_store=store.policies(),
        now=fx.NOW,
    )
    result = check_admission(
        verification, open_door(), store, proof=possession(holder), now=fx.NOW
    )
    assert result.ok
    assert result.ain == holder.ain


def test_the_place_serialises_to_the_shape_operators_write(store):
    place = open_door(
        min_trust=3,
        required_agreements=("pim-terms-v1",),
        accepted_issuers={fx.ISSUER_A: IssuerFloor(min_stage="real", min_trust=3)},
    )
    rendered = place.to_json()
    assert rendered["accepted_issuers"][fx.ISSUER_A] == {
        "min_stage": "real",
        "min_trust": 3,
    }
    assert rendered["required_agreements"] == ["pim-terms-v1"]


# --------------------------------------------------------------------------
# proof of key possession (E-2 / F-12)
# --------------------------------------------------------------------------


def test_a_door_does_not_admit_on_a_card_alone(store, holder, keyset):
    """A card is portable and served by lookup; possession proves nothing."""
    logged_in(store, holder)
    room = Door(open_door(), store)
    stolen = json.loads(json.dumps(holder.card))
    result = room.admit(stolen, issuer_keys=keyset, now=fx.NOW)
    assert result.decision is Admission.DENIED
    assert result.detail == "no proof of key possession was presented"
    assert result.todo == (door_mod.NEEDS_PROOF,)
    assert room.membership(fx.ISSUER_A, holder.ain) is None


def test_a_door_admits_on_a_receipt_for_its_own_audience(store, holder, keyset):
    logged_in(store, holder)
    place = open_door(audience=AUDIENCE)
    result = check_admission(
        holder.card,
        place,
        store,
        proof=receipt(holder),
        issuer_keys=keyset,
        now=fx.NOW,
    )
    assert result.decision is Admission.ADMITTED


def test_a_receipt_for_another_audience_does_not_open_this_door(
    store, holder, keyset
):
    logged_in(store, holder)
    place = open_door(audience=AUDIENCE)
    result = check_admission(
        holder.card,
        place,
        store,
        proof=receipt(holder, audience="https://elsewhere.example.test"),
        issuer_keys=keyset,
        now=fx.NOW,
    )
    assert result.decision is Admission.INVALID
    assert "minted for" in result.detail


def test_a_door_that_names_no_audience_may_not_accept_a_receipt(
    store, holder, keyset
):
    """An unset audience accepting any receipt is the unbound-issuer defect again."""
    logged_in(store, holder)
    with pytest.raises(PolicyError) as caught:
        check_admission(
            holder.card,
            open_door(),
            store,
            proof=receipt(holder),
            issuer_keys=keyset,
            now=fx.NOW,
        )
    assert "names no audience" in caught.value.message


def test_a_proof_for_another_subject_does_not_open_this_door(
    store, issuer_key, keyset
):
    holder = fx.make_holder(issuer_key=issuer_key, issuer=fx.ISSUER_A)
    someone_else = fx.make_holder(issuer_key=issuer_key, issuer=fx.ISSUER_A)
    logged_in(store, holder)
    result = check_admission(
        holder.card,
        open_door(),
        store,
        proof=possession(someone_else),
        issuer_keys=keyset,
        now=fx.NOW,
    )
    assert result.decision is Admission.INVALID
    assert "names" in result.detail


def test_a_login_that_did_not_verify_is_not_a_proof(store, holder, keyset):
    logged_in(store, holder)
    refused = LoginResult(
        outcome=Outcome.INVALID,
        checks=(),
        issuer=holder.issuer,
        ain=holder.ain,
    )
    result = check_admission(
        holder.card, open_door(), store, proof=refused, issuer_keys=keyset, now=fx.NOW
    )
    assert result.decision is Admission.INVALID
    assert "did not verify" in result.detail


def test_an_offline_door_refuses_a_card_whose_freshness_was_not_established(
    store, holder, keyset
):
    """An offline door is deliberate; one that cannot see a rebind is not."""
    logged_in(store, holder)
    place = open_door(allow_card_only=True)
    result = check_admission(
        holder.card, place, store, issuer_keys=keyset, now=fx.NOW
    )
    assert result.decision is Admission.DENIED
    assert result.todo == (door_mod.NEEDS_CURRENT_STATE,)


def test_an_offline_door_is_the_only_way_a_card_alone_is_considered(
    store, holder, keyset
):
    """Guard against over-correcting: the opt-in still has to reach the policy."""
    logged_in(store, holder)
    place = open_door(allow_card_only=True)
    result = check_admission(
        holder.card, place, store, issuer_keys=keyset, now=fx.NOW
    )
    assert result.detail.startswith("this door admits on a card alone")


def test_the_place_carries_its_audience_and_its_offline_flag_through_json():
    place = open_door(audience=AUDIENCE, allow_card_only=True)
    rendered = place.to_json()
    assert rendered["audience"] == AUDIENCE
    assert rendered["allow_card_only"] is True
    assert PlaceRequirement.from_json(rendered) == place


def test_a_stored_place_that_predates_the_member_is_not_an_offline_door():
    rendered = open_door().to_json()
    del rendered["allow_card_only"]
    assert PlaceRequirement.from_json(rendered).allow_card_only is False


# --------------------------------------------------------------------------
# a signed AIN is refused, never repaired (E-3)
# --------------------------------------------------------------------------


def test_the_door_refuses_a_non_canonical_ain_from_a_prebuilt_verification(
    store, holder
):
    """A member of a signed object is rejected, never normalized into validity."""
    lowered = holder.ain.lower()
    assert lowered != holder.ain
    prebuilt = CardVerification(
        outcome=Outcome.VALID,
        checks=(),
        document=holder.card,
        issuer=fx.ISSUER_A,
        ain=lowered,
    )
    with pytest.raises(EncodingError):
        check_admission(
            prebuilt, open_door(), store, proof=possession(holder), now=fx.NOW
        )


def test_a_membership_path_still_normalizes_operator_input(store, holder):
    """A path component is not a signed value; that side of the rule stays."""
    room = Door(open_door(), store)
    assert room.membership_path(
        fx.ISSUER_A, holder.ain.lower()
    ) == room.membership_path(fx.ISSUER_A, holder.ain)


# --------------------------------------------------------------------------
# a per-issuer trust floor (E-4 / F-09)
# --------------------------------------------------------------------------


def test_a_per_issuer_trust_floor_may_not_be_laxer_than_the_door(store):
    """The class docstring calls a floor that quietly does nothing a trap."""
    place = PlaceRequirement(
        place_id="room",
        min_stage="verified",
        min_trust=8,
        accepted_issuers={fx.ISSUER_A: IssuerFloor(min_trust=0)},
    )
    with pytest.raises(PolicyError) as caught:
        place.floor_for(fx.ISSUER_A, store.honor(fx.ISSUER_A))
    assert "below its own" in caught.value.message


def test_a_per_issuer_trust_floor_may_be_stricter(store):
    place = PlaceRequirement(
        place_id="room",
        min_trust=3,
        accepted_issuers={fx.ISSUER_A: IssuerFloor(min_trust=7)},
    )
    floor = place.floor_for(fx.ISSUER_A, store.honor(fx.ISSUER_A))
    assert floor.min_trust == 7


def test_a_stricter_trust_floor_is_the_one_actually_applied(
    store, moderator, holder, keyset
):
    logged_in(store, holder)
    store.apply(
        fx.ISSUER_A, holder.ain, event="grant", to=5, granted_by=moderator, now=fx.NOW
    )
    place = open_door(
        min_trust=3, accepted_issuers={fx.ISSUER_A: IssuerFloor(min_trust=7)}
    )
    result = check_admission(
        holder.card,
        place,
        store,
        proof=possession(holder),
        issuer_keys=keyset,
        now=fx.NOW,
    )
    assert result.todo == ("raise trust to 7 (currently 5)",)


def test_a_card_with_no_verdict_reached_is_invalid_at_the_door(store, holder, keyset):
    """`unevaluated` is not a yes: a deciding input was missing, so the door shuts."""
    # Named directly, and the skip is gone. This was the round-one
    # scaffolding for a member that had not landed; `card` declares it now, and
    # a `getattr` default in a *test* is C-2's defect one layer out -- rename
    # the member and this test quietly skips instead of failing.
    prebuilt = CardVerification(
        outcome=Outcome.UNEVALUATED,
        checks=(),
        document=holder.card,
        issuer=fx.ISSUER_A,
        ain=holder.ain,
    )
    result = check_admission(
        prebuilt, open_door(), store, proof=possession(holder), now=fx.NOW
    )
    assert result.decision is Admission.INVALID


# --------------------------------------------------------------------------
# repair round 2, Cluster C -- regression tests
# --------------------------------------------------------------------------


def test_a_stored_policy_saying_false_is_refused_rather_than_coerced():
    """C-1/R-01. `from_json` must not coerce past the type guard.

    `__post_init__` refuses a non-boolean `allow_card_only` because the member
    switches off proof of possession. A `bool()` in `from_json` turned every
    configuration layer that renders a boolean as text -- hand-edited JSON, a
    quoted YAML scalar, an environment variable, a form post -- into an offline
    door, because `bool("false")` is True.
    """
    with pytest.raises(PolicyError) as caught:
        PlaceRequirement.from_json(
            {
                "place_id": "room",
                "accepted_issuers": {fx.ISSUER_A: {}},
                "allow_card_only": "false",
            }
        )
    assert "allow_card_only" in caught.value.message


def test_a_stored_policy_saying_true_is_also_refused_rather_than_coerced():
    """The refusal is about the type, not about the truthiness of the string."""
    with pytest.raises(PolicyError):
        PlaceRequirement.from_json(
            {
                "place_id": "room",
                "accepted_issuers": {fx.ISSUER_A: {}},
                "allow_card_only": "true",
            }
        )


def test_a_stored_policy_with_a_real_boolean_still_round_trips():
    """The guard must not break the shape `to_json` actually writes."""
    place = PlaceRequirement(
        place_id="room",
        accepted_issuers={fx.ISSUER_A: IssuerFloor()},
        audience=AUDIENCE,
        allow_card_only=True,
    )
    assert PlaceRequirement.from_json(place.to_json()) == place


def test_a_stored_required_agreements_string_is_refused():
    """C-1 sweep. `tuple("terms-v1")` is seven single-character agreement ids."""
    with pytest.raises(PolicyError) as caught:
        PlaceRequirement.from_json(
            {
                "place_id": "room",
                "accepted_issuers": {fx.ISSUER_A: {}},
                "required_agreements": "terms-v1",
            }
        )
    assert "required_agreements" in caught.value.message


def test_a_required_agreement_that_is_not_a_string_is_refused():
    """The element check the repeated `tuple(...)` never made."""
    with pytest.raises(PolicyError):
        PlaceRequirement(
            place_id="room",
            accepted_issuers={fx.ISSUER_A: IssuerFloor()},
            required_agreements=("terms-v1", 7),
        )


def test_a_stored_accepted_issuers_list_is_refused():
    """C-1 sweep. `dict([...])` quietly reads a list of pairs as a mapping."""
    with pytest.raises(PolicyError) as caught:
        PlaceRequirement.from_json(
            {
                "place_id": "room",
                "accepted_issuers": [[fx.ISSUER_A, {}]],
            }
        )
    assert "accepted_issuers" in caught.value.message


def test_a_corrupt_membership_state_is_a_typed_refusal():
    """C-1 sweep. Every other rejection in this package is an `AidaIdError`."""
    with pytest.raises(PolicyError):
        door_mod.Membership.from_json(
            {
                "place_id": "pim",
                "issuer": fx.ISSUER_A,
                "ain": fx.new_ain(),
                "joined_at": fx.NOW,
                "state": "banished",
            }
        )


def test_the_door_deny_list_contains_every_non_verdict_outcome():
    """C-2/N3. The deny list is a literal, so a rename is an `ImportError`.

    This passes before the repair as well as after: the `getattr` resolved
    while `card.Outcome.UNEVALUATED` existed. It is the pin that makes the
    direct reference matter, not a red test.
    """
    assert Outcome.UNEVALUATED in door_mod._NOT_A_VERDICT
    verdicts = {Outcome.VALID, Outcome.UNHONORED}
    assert len(door_mod._NOT_A_VERDICT) == len(
        [one for one in Outcome if one not in verdicts]
    )


def test_a_per_issuer_initial_trust_above_the_ceiling_is_refused(store, moderator):
    """C-5. A floor that quietly does nothing is a trap facing either way."""
    store.set_honor(fx.ISSUER_B, "provisional", decided_by=moderator)
    honor = store.honor(fx.ISSUER_B)
    place = PlaceRequirement(
        place_id="pim",
        accepted_issuers={fx.ISSUER_B: IssuerFloor(initial_trust=9)},
    )
    with pytest.raises(PolicyError) as caught:
        place.floor_for(fx.ISSUER_B, honor)
    assert "initial_trust" in caught.value.message
    assert str(honor.ceiling) in caught.value.message


def test_a_per_issuer_initial_trust_below_the_ceiling_is_applied(store, moderator):
    """The guard against over-correcting into 'a floor may never be set'."""
    store.set_honor(fx.ISSUER_B, "full", decided_by=moderator, initial_trust=1)
    honor = store.honor(fx.ISSUER_B)
    place = PlaceRequirement(
        place_id="pim",
        accepted_issuers={fx.ISSUER_B: IssuerFloor(initial_trust=4)},
    )
    assert place.floor_for(fx.ISSUER_B, honor).initial_trust == 4


def test_a_store_side_head_start_above_the_ceiling_is_still_clamped(store, moderator):
    """`IssuerHonor.deliberate_head_start` is the operator's own decision.

    C-5 refuses a *door's* per-issuer floor above the ceiling. The trust
    store's own row is a different party's deliberate choice and keeps the
    clamp, so the two paths must not be collapsed.
    """
    store.set_honor(fx.ISSUER_B, "provisional", decided_by=moderator, initial_trust=9)
    honor = store.honor(fx.ISSUER_B)
    place = PlaceRequirement(
        place_id="pim", accepted_issuers={fx.ISSUER_B: IssuerFloor()}
    )
    assert place.floor_for(fx.ISSUER_B, honor).initial_trust == honor.ceiling


def test_concurrent_admissions_do_not_lose_a_membership(store, holder, keyset):
    """C-3 sweep. The door's membership read-modify-write had no lock on it.

    `admit` reads a `Membership`, unmutes or creates it and writes it back, and
    `review` does the same around `mute`. That is the shape E-5 locked `apply`,
    `open_row` and `set_label` against, and without the lock two writers hold
    one record at once. The observation is R-07's: with mutual exclusion the
    log reads `in, out, in, out`, and without it the writers interleave.
    """
    import threading
    import time as _time

    logged_in(store, holder)
    door = Door(open_door(audience=AUDIENCE), store)

    log: list[str] = []
    guard = threading.Lock()
    real_write = door_mod.write_store_file

    def slow_write(path, obj):
        with guard:
            log.append("in")
        _time.sleep(0.05)
        result = real_write(path, obj)
        with guard:
            log.append("out")
        return result

    door_mod.write_store_file = slow_write
    try:
        barrier = threading.Barrier(2)

        def arrive() -> None:
            barrier.wait()
            door.admit(
                holder.card,
                proof=possession(holder),
                now=fx.NOW,
                issuer_keys=keyset,
            )

        threads = [threading.Thread(target=arrive) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    finally:
        door_mod.write_store_file = real_write

    assert log == ["in", "out", "in", "out"], (
        f"two writers held one membership record at once: {log}"
    )
    member = door.membership(holder.issuer, holder.ain)
    assert member is not None and not member.muted


def test_a_stored_per_issuer_floor_that_is_not_a_mapping_is_a_typed_refusal():
    """C-1 sweep, the nested half.

    `_require_issuer_map` guards the *outer* `accepted_issuers` object and
    `IssuerFloor.from_json` then reads each *value* with `raw.get`, so a stored
    policy whose floor lost its object shape raised a bare `AttributeError`.
    That is not an `AidaIdError`, so it walks straight through every
    `except AidaIdError` a caller wrote -- the same defect C-1 named at
    `door.py:420` for `MembershipState`, one nesting level down. The order
    fixed the container; the class includes what the container holds.
    """
    with pytest.raises(EncodingError) as caught:
        PlaceRequirement.from_json(
            {
                "place_id": "room",
                "accepted_issuers": {fx.ISSUER_A: "full"},
            }
        )
    assert "floor" in caught.value.message


def test_a_stored_per_issuer_floor_that_is_a_list_is_a_typed_refusal():
    """`tuple`/`list` reaches the same `raw.get` and must refuse the same way."""
    with pytest.raises(EncodingError):
        PlaceRequirement.from_json(
            {
                "place_id": "room",
                "accepted_issuers": {fx.ISSUER_A: [["min_trust", 9]]},
            }
        )


def test_a_stored_policy_that_is_not_an_object_is_a_typed_refusal():
    """`raw["place_id"]` on a non-object raised `TypeError`, not `AidaIdError`."""
    with pytest.raises(EncodingError):
        PlaceRequirement.from_json("room")


def test_a_stored_policy_missing_its_place_id_is_a_typed_refusal():
    """`raw["place_id"]` raised a bare `KeyError` on a truncated record.

    Every other parser in the package routes its required members through
    `store.require_member` for exactly this reason; `PlaceRequirement` is the
    one that never adopted it.
    """
    with pytest.raises(EncodingError) as caught:
        PlaceRequirement.from_json({"accepted_issuers": {fx.ISSUER_A: {}}})
    assert "place_id" in caught.value.message


def test_a_well_formed_stored_policy_still_round_trips_after_the_guards():
    """The guard against over-correcting into refusing what `to_json` writes."""
    place = PlaceRequirement(
        place_id="room",
        accepted_issuers={fx.ISSUER_A: IssuerFloor(min_trust=4)},
        audience=AUDIENCE,
        required_agreements=("terms-v1",),
    )
    assert PlaceRequirement.from_json(place.to_json()) == place
