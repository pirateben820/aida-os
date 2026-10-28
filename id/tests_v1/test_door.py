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
from aida_id import anchors as anchors_mod
from aida_id import card as card_mod
from aida_id import door as door_mod
from aida_id import ledger as ledger_mod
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
from aida_id.login import (
    LoginResult,
    mint_receipt,
    no_replay_protection,
    no_withdrawal_notices,
    verify_receipt,
)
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
    fields.setdefault("place_id", "pim")
    fields.setdefault("label", "the PIM room")
    return PlaceRequirement(min_trust=min_trust, **fields)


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
        withdrawn=no_withdrawal_notices,
        now=at,
        deny_list=no_replay_protection,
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
    # Charter v1.7: the `real` step is a header and the anchors follow it. This
    # card predates the anchor rule, so it starts from zero points and every
    # kind is open to it.
    assert result.todo == (door_mod.STAGE_STEPS["real"], *anchors_mod.todo(None))
    assert result.todo[1].startswith("earn REAL trust from anchors: you have 0 of 100")
    assert len(result.todo) == 2 + len(anchors_mod.KINDS)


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

    **It is instrumented at the lock rather than at the write, and that is
    U-03's repair showing through.** `admit` now writes only on a state change,
    so the loser of this race re-reads the record it is holding the lock for,
    finds an unmuted member and writes nothing -- which is the *stronger*
    outcome, and would have made a write-counting instrument read as a lost
    update. The property under test was always mutual exclusion over the
    read-modify-write, so the log is taken where that exclusion is.
    """
    import threading
    import time as _time

    logged_in(store, holder)
    door = Door(open_door(audience=AUDIENCE), store)

    log: list[str] = []
    guard = threading.Lock()
    real_lock = door_mod.store_lock

    from contextlib import contextmanager

    @contextmanager
    def slow_lock(path, **kwargs):
        with real_lock(path, **kwargs):
            with guard:
                log.append("in")
            _time.sleep(0.05)
            try:
                yield
            finally:
                with guard:
                    log.append("out")

    door_mod.store_lock = slow_lock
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
        door_mod.store_lock = real_lock

    assert log == ["in", "out", "in", "out"], (
        f"two writers held one membership record at once: {log}"
    )
    member = door.membership(holder.issuer, holder.ain)
    assert member is not None and not member.muted
    assert len(door.roster()) == 1, "one member, whichever thread wrote it"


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


# --------------------------------------------------------------------------
# C-6 / Rulings 9, 10(b), 10(c): a refusal that reached no policy step
# --------------------------------------------------------------------------


def test_a_refusal_for_want_of_proof_discloses_nothing_about_the_subject(
    store, holder, keyset
):
    """S-04. The refusal that says "you proved nothing" is the one that answers.

    A card is public, served by lookup and byte-for-byte copyable -- that is
    the premise of the `NEEDS_PROOF` step. `check_admission` used to reach that
    step having already read `trust_store.honor(issuer)` and
    `trust_store.row(issuer, ain)`, and the shared `refuse()` closure put both
    on the `AdmissionResult` it handed back. Measured before the repair, on a
    byte-for-byte copy of a public card at a door that had never seen the
    presenter: `trust=9 rank='admiral' honor='full' stage='verified'`.
    """
    logged_in(store, holder)
    store.apply(
        holder.issuer,
        holder.ain,
        event="vouched_by_admiral",
        granted_by="automatic",
        to=9,
        now=fx.NOW,
    )
    assert store.row(holder.issuer, holder.ain).trust == 9
    stolen = json.loads(json.dumps(holder.card))
    result = Door(open_door(), store).check(stolen, now=fx.NOW, issuer_keys=keyset)

    assert not result.ok
    assert result.todo == (door_mod.NEEDS_PROOF,)
    assert result.trust is None and result.rank is None and result.stage is None, (
        "a presenter who proved nothing was told the door's private trust row:"
        f" trust={result.trust} rank={result.rank} honor={result.honor}"
        f" stage={result.stage}"
    )
    assert result.honor == "none"
    assert "admiral" not in result.summary()


def test_an_anonymous_presentation_does_not_reach_card_verification(
    store, holder, keyset, monkeypatch
):
    """C-6 / Ruling 10(b). The mechanism test S-05's timing test cannot be.

    `Door.check` ran `verify_for` -- the whole thirteen-step procedure -- and a
    membership lookup before it asked whether the presenter had proved anything
    at all. Steps 5 and 6 walk every key in `payload.devices`, so an anonymous
    caller bought verifier CPU per kilobyte it sent. A counter, not a clock:
    the procedure must run **zero** times for a no-proof presentation at a door
    that does not set `allow_card_only`.
    """
    calls = 0
    real = card_mod.verify_card

    def counted(*args, **kwargs):
        nonlocal calls
        calls += 1
        return real(*args, **kwargs)

    monkeypatch.setattr(card_mod, "verify_card", counted)
    result = Door(open_door(), store).check(
        json.loads(json.dumps(holder.card)), now=fx.NOW, issuer_keys=keyset
    )
    assert not result.ok
    assert calls == 0, (
        f"a presentation carrying no proof ran the card procedure {calls} time(s);"
        " the cheapest refusal has to come first or the entry point is a"
        " CPU faucet for anyone who can open a connection"
    )


def test_an_anonymous_presentation_reads_no_trust_row_and_no_membership(
    store, holder, keyset, monkeypatch
):
    """The other half of the same ordering: no store read either.

    Ruling 9 rejects filtering the four members out of the refusal, because a
    filter leaves the reads -- and their two `exclusive_lock` acquisitions --
    on the anonymous path. The reads move below the gate, so this counts them.
    """
    reads: list[str] = []
    monkeypatch.setattr(
        trust.TrustStore, "row", lambda self, issuer, ain: reads.append("row")
    )
    monkeypatch.setattr(
        trust.TrustStore, "honor", lambda self, issuer: reads.append("honor")
    )
    monkeypatch.setattr(
        Door, "membership", lambda self, issuer, ain: reads.append("membership")
    )
    result = Door(open_door(), store).check(
        json.loads(json.dumps(holder.card)), now=fx.NOW, issuer_keys=keyset
    )
    assert not result.ok
    assert reads == [], f"an anonymous presentation drove {reads}"


def test_a_door_that_admits_on_a_card_alone_still_verifies_it(store, holder, keyset):
    """The guard against over-correcting.

    `allow_card_only` is the one opt-in that reaches the policy without a
    proof, and it must still run the whole procedure and still demand
    `claims_current_state`. Hoisting the proof gate must not hoist this door
    past its own verification.
    """
    place = open_door(allow_card_only=True)
    result = check_admission(holder.card, place, store, issuer_keys=keyset, now=fx.NOW)
    assert result.decision is Admission.DENIED
    assert result.todo == (door_mod.NEEDS_CURRENT_STATE,)

    forged = json.loads(json.dumps(holder.card))
    forged["signature"] = "A" * len(forged["signature"])
    invalid = check_admission(
        json.dumps(forged).encode("utf-8"),
        place,
        store,
        issuer_keys=keyset,
        now=fx.NOW,
    )
    assert invalid.decision is Admission.INVALID


def test_a_refusal_for_want_of_current_state_discloses_nothing_either(
    store, holder, keyset
):
    """`NEEDS_CURRENT_STATE` is the same shape and gets the same constructor."""
    logged_in(store, holder)
    store.apply(
        holder.issuer,
        holder.ain,
        event="vouched_by_admiral",
        granted_by="automatic",
        to=9,
        now=fx.NOW,
    )
    result = check_admission(
        holder.card,
        open_door(allow_card_only=True),
        store,
        issuer_keys=keyset,
        now=fx.NOW,
    )
    assert result.todo == (door_mod.NEEDS_CURRENT_STATE,)
    assert result.trust is None and result.rank is None and result.stage is None
    assert result.honor == "none"


def test_a_proof_that_names_another_subject_discloses_nothing(store, holder, keyset):
    """A mismatched proof is refused above the gate, so it learns nothing.

    The presenter supplied the card, so `issuer` and `ain` come back to them
    unchanged; the door's private opinion of that subject does not.
    """
    logged_in(store, holder)
    store.apply(
        holder.issuer,
        holder.ain,
        event="vouched_by_admiral",
        granted_by="automatic",
        to=9,
        now=fx.NOW,
    )
    other = check_admission(
        holder.card,
        open_door(),
        store,
        proof=possession(holder, ain=fx.new_ain()),
        issuer_keys=keyset,
        now=fx.NOW,
    )
    assert other.decision is Admission.INVALID
    assert other.trust is None and other.rank is None and other.stage is None


def test_a_refused_anonymous_presentation_does_not_grow_the_door_journal(
    store, holder, keyset
):
    """S-09. `Door.admit` journalled every decision, refusals included.

    An `fsync`-ed append per call, 302 bytes each, with no bound, no rotation
    and no sweep, driven by anyone holding a copy of somebody's public card.
    Measured before the repair: 20 presentations wrote 20 rows.
    """
    door = Door(open_door(), store)
    for _ in range(20):
        refused = door.admit(
            json.loads(json.dumps(holder.card)), now=fx.NOW, issuer_keys=keyset
        )
        assert not refused.ok
    assert len(door.admissions()) == 0, (
        f"{len(door.admissions())} journal rows were written for presentations"
        " that proved nothing, on a store nothing ever prunes"
    )
    assert door.refusals == 20, (
        "the rows an operator no longer gets have to be counted, or the traffic"
        f" becomes invisible instead of bounded: refusals={door.refusals}"
    )


def test_the_journal_still_records_a_decision_that_was_actually_made(
    store, holder, keyset
):
    """The guard against over-correcting: a policy refusal is still a decision."""
    logged_in(store, holder)
    door = Door(open_door(min_trust=9), store)
    refused = door.admit(
        holder.card, proof=possession(holder), now=fx.NOW, issuer_keys=keyset
    )
    assert refused.decision is Admission.DENIED
    assert len(door.admissions()) == 1
    assert door.refusals == 0

    # A second place, because a journal is keyed on `place_id` and two doors
    # sharing one would be counting each other's rows.
    open_room = Door(open_door(place_id="atrium", label="the atrium"), store)
    admitted = open_room.admit(
        holder.card, proof=possession(holder), now=fx.NOW, issuer_keys=keyset
    )
    assert admitted.ok
    assert len(open_room.admissions()) == 1
    assert open_room.refusals == 0


def test_the_summary_never_renders_the_trust_row(store, holder, keyset):
    """Ruling 9's sweep row: `summary()` must not gain `trust` or `rank`.

    `todo` is documented as prose meant to be shown to a person verbatim, so a
    deployment is actively encouraged to render the object. The score and the
    rank are public attributes beside it and the renderer must never reach for
    them -- including on the results that legitimately carry them.
    """
    logged_in(store, holder)
    store.apply(
        holder.issuer,
        holder.ain,
        event="vouched_by_admiral",
        granted_by="automatic",
        to=9,
        now=fx.NOW,
    )
    admitted = check_admission(
        holder.card,
        open_door(),
        store,
        proof=possession(holder),
        issuer_keys=keyset,
        now=fx.NOW,
    )
    assert admitted.ok
    assert admitted.trust == 9 and admitted.rank == "admiral"
    rendered = admitted.summary()
    assert "9" not in rendered.replace(admitted.ain, "").replace(fx.NOW, "")
    assert "admiral" not in rendered


def test_a_door_that_only_ever_checks_still_counts_its_refusals(
    store, holder, keyset
):
    """The counter is on the decision, not on the write.

    An operator watching refusal traffic should not have to know whether the
    deployment calls `check` or `admit`; `admit` is the one that used to leave
    evidence, and it is the one that no longer does.
    """
    door = Door(open_door(), store)
    for _ in range(5):
        assert not door.check(
            json.loads(json.dumps(holder.card)), now=fx.NOW, issuer_keys=keyset
        ).ok
    assert door.refusals == 5
    assert door.admissions() == ()


def test_a_receipt_that_did_not_verify_is_not_a_proof(store, holder, keyset):
    """C-6 item 5. The `ReceiptVerification` branch was the asymmetric sibling.

    `proof_failure` refuses a `LoginResult` whose `ok` is False and asked the
    receipt branch nothing at all. It was safe only because `verify_receipt`
    raises rather than returning a failed verification -- the safety resting on
    a neighbouring module's choice of failure mode, which is the shape that
    produced R-01, R-02 and R-05. A `ReceiptVerification` carrying no verified
    bytes proves nothing and must be refused as a proof.
    """
    from aida_id.login import ReceiptVerification

    hollow = ReceiptVerification(
        claims={
            "ain": holder.ain,
            "issuer": holder.issuer,
            "audience": AUDIENCE,
            "trust": 10,
            "rank": "admiral",
        },
        payload=b"",
        signature="",
        digest="",
    )
    place = open_door(audience=AUDIENCE)
    result = check_admission(
        holder.card, place, store, proof=hollow, issuer_keys=keyset, now=fx.NOW
    )
    assert result.decision is Admission.INVALID
    assert result.trust is None and result.rank is None


# --------------------------------------------------------------------------
# C-cluster: `allow_card_only` decides admission, and nothing else
# --------------------------------------------------------------------------


def _offline_door(**fields) -> PlaceRequirement:
    fields.setdefault("allow_card_only", True)
    return open_door(**fields)


def _current(_issuer: str, _ain: str) -> int:
    """The freshness source an offline door MUST pass; generation 1 is live."""
    return 1


def test_an_offline_door_does_not_disclose_its_private_opinion_of_a_holder(
    store, holder, keyset
):
    """T-03 / F4-03(b). One boolean switched off Ruling 9.

    Ruling 9's rule is that the door's private opinion of a holder is readable
    only by a party who proved they hold a key that holder's card names. It was
    implemented by hoisting one gate -- `proof is None and not
    place.allow_card_only` -- so setting the flag put `trust`, `rank` and
    `honor` back on the result for anyone holding a copy of a public card.
    Measured on the shipped tree: `trust=0 rank='crew' honor='full'
    stage='verified'` to a presenter with no key at all, at a door holding
    `trust=9 rank='admiral'`.

    `claims_current_state` is a property of the card, not a proof of
    possession, and must not unlock the row. The operator opted into admitting
    without proof; they did not opt into publishing their opinion of a holder
    to whoever obtained that holder's card.
    """
    logged_in(store, holder)
    store.apply(
        holder.issuer,
        holder.ain,
        event="vouched_by_admiral",
        granted_by="automatic",
        to=9,
        now=fx.NOW,
    )
    admitted = check_admission(
        json.loads(json.dumps(holder.card)),
        _offline_door(),
        store,
        issuer_keys=keyset,
        now=fx.NOW,
        generation_source=_current,
    )
    assert admitted.ok, "the operator's opt-in still admits; that is not the finding"
    assert admitted.trust is None and admitted.rank is None, (
        "a presenter who proved nothing was told the door's private trust row:"
        f" trust={admitted.trust} rank={admitted.rank}"
    )
    assert admitted.honor == "none"
    assert admitted.stage is None
    assert "admiral" not in admitted.summary()


def test_a_proved_presentation_still_gets_its_own_row_at_an_offline_door(
    store, holder, keyset
):
    """The guard against over-correcting: binding is what unlocks the row, and
    an offline door is not barred from disclosing to a bound presenter."""
    logged_in(store, holder)
    store.apply(
        holder.issuer,
        holder.ain,
        event="vouched_by_admiral",
        granted_by="automatic",
        to=9,
        now=fx.NOW,
    )
    admitted = check_admission(
        holder.card,
        _offline_door(),
        store,
        proof=possession(holder),
        issuer_keys=keyset,
        now=fx.NOW,
        generation_source=_current,
    )
    assert admitted.ok
    assert admitted.trust == 9 and admitted.rank == "admiral"
    assert admitted.honor == "full" and admitted.stage is not None


def test_an_offline_door_refuses_an_unaccepted_issuer_before_it_verifies(
    store, holder, keyset, monkeypatch
):
    """T-03 / F4-03, the cost half. Ruling 10(b) said the marginal cost of one
    anonymous request must not be a function of what the caller sends.

    At an offline door the whole thirteen-step procedure was bought by anyone
    who could send bytes: measured 23.77 ms per presentation, 29.66 ms for a
    64-device card. Admission on a card alone is the opt-in; spending the
    procedure on a card this door could never admit is not, and the refusals
    that need no cryptography have to come first. A counter, not a clock.
    """
    calls = 0
    real = card_mod.verify_card

    def counted(*args, **kwargs):
        nonlocal calls
        calls += 1
        return real(*args, **kwargs)

    monkeypatch.setattr(card_mod, "verify_card", counted)

    elsewhere = _offline_door(accepted_issuers={fx.ISSUER_B: IssuerFloor()})
    refused = Door(elsewhere, store).check(
        json.loads(json.dumps(holder.card)), now=fx.NOW, issuer_keys=keyset
    )
    assert not refused.ok
    assert calls == 0, (
        "a card from an issuer this door does not accept ran the procedure"
        f" {calls} time(s) before the free refusal"
    )
    assert refused.trust is None and refused.rank is None and refused.stage is None

    shut = _offline_door(accepted_issuers={})
    assert not Door(shut, store).check(
        json.loads(json.dumps(holder.card)), now=fx.NOW, issuer_keys=keyset
    ).ok
    assert calls == 0


def test_an_offline_door_reads_no_trust_row_for_a_card_it_cannot_accept(
    store, holder, keyset, monkeypatch
):
    """The other half of the same ordering, at the door the flag opens."""
    reads: list[str] = []
    monkeypatch.setattr(
        trust.TrustStore, "row", lambda self, issuer, ain: reads.append("row")
    )
    monkeypatch.setattr(
        trust.TrustStore, "honor", lambda self, issuer: reads.append("honor")
    )
    monkeypatch.setattr(
        Door, "membership", lambda self, issuer, ain: reads.append("membership")
    )
    door = Door(_offline_door(accepted_issuers={fx.ISSUER_B: IssuerFloor()}), store)
    assert not door.check(
        json.loads(json.dumps(holder.card)),
        now=fx.NOW,
        issuer_keys=keyset,
        generation_source=_current,
    ).ok
    assert reads == [], f"an unproved presentation drove {reads}"


def test_an_offline_door_does_not_journal_for_a_presenter_who_proved_nothing(
    store, holder, keyset
):
    """T-03 / F4-03, the journal half. Ruling 10(c): an audit trail an
    anonymous party writes to is not an audit trail.

    `_journal` states the bound in terms -- "every row here corresponds to a
    presentation that carried a valid proof of key possession, so the journal's
    growth is bounded by authenticated use. That is why no rotation is
    ordered" -- and one boolean removed it. Measured: 20 anonymous
    presentations, 20 `fsync`-ed rows, and `Door.refusals` reading 0 because
    they were not refusals.

    The membership record is where a card-only admission is durably kept: one
    record per member rather than one row per presentation, so an operator
    still knows who was let in and the growth is bounded by the roster.
    """
    logged_in(store, holder)
    door = Door(_offline_door(), store)
    for _ in range(20):
        admitted = door.admit(
            json.loads(json.dumps(holder.card)),
            now=fx.NOW,
            issuer_keys=keyset,
            generation_source=_current,
        )
        assert admitted.ok
    assert len(door.admissions()) == 0, (
        f"{len(door.admissions())} journal rows, each an fsync, written by a"
        " presenter who proved nothing -- on the store the module declines to"
        " rotate because it believes the growth is bounded by authenticated use"
    )
    assert door.unproved == 20, (
        "traffic that is no longer written has to stay visible, or the bound is"
        f" bought with a blind spot: unproved={door.unproved}"
    )
    assert len(door.roster()) == 1, "the admission itself is still recorded"


def test_the_journal_bound_holds_on_both_kinds_of_door(store, holder, keyset):
    """The bound `_journal` claims, stated as a test rather than as prose."""
    logged_in(store, holder)
    proved = Door(open_door(), store)
    assert proved.admit(
        holder.card, proof=possession(holder), now=fx.NOW, issuer_keys=keyset
    ).ok
    assert len(proved.admissions()) == 1
    assert proved.unproved == 0
    assert all(row["ain"] for row in proved.admissions())


# --------------------------------------------------------------------------
# U-03: the write a repeat presentation costs, and the one it does not
# --------------------------------------------------------------------------


class _Counted:
    """A counting stand-in for one module-level helper, restored on exit."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.calls: list = []
        self.real = getattr(door_mod, name)

    def __enter__(self) -> "_Counted":
        def counted(*args, **kwargs):
            self.calls.append(args[0] if args else None)
            return self.real(*args, **kwargs)

        setattr(door_mod, self.name, counted)
        return self

    def __exit__(self, *_exc) -> None:
        setattr(door_mod, self.name, self.real)

    def __len__(self) -> int:
        return len(self.calls)


def test_a_repeat_anonymous_presentation_does_not_rewrite_a_membership(
    store, holder, keyset
):
    """U-03. T-03's repair moved the anonymous cost; it did not remove it.

    `_journal` names the membership record as the bounded alternative to the
    journal, and it is bounded in the dimension that was not the problem: the
    **roster** is bounded by the roster, and the **write rate** is bounded by
    the request rate, which is what the verifier pays. Measured on the
    unrepaired tree at an `allow_card_only` door, by a party holding no key:
    50 anonymous presentations, 50 durable `write_store_file` calls and 50
    acquisitions of `exclusive_lock` on `(issuer, ain)` -- the same key
    `TrustStore.apply`, `open_row` and `Door.review` serialize on for that
    subject, so the flood contended the holder's own writes.

    The record's content did not change between presentations; only
    `changed_at` and `reason` moved. A timestamp is not a state change.
    """
    logged_in(store, holder)
    door = Door(_offline_door(), store)
    with _Counted("write_store_file") as writes, _Counted("store_lock") as locks:
        for _ in range(50):
            admitted = door.admit(
                json.loads(json.dumps(holder.card)),
                now=fx.NOW,
                issuer_keys=keyset,
                generation_source=_current,
            )
            assert admitted.ok
        assert len(writes) == 1, (
            f"{len(writes)} durable membership writes for 50 anonymous"
            " presentations of one unchanged member; the roster grew by one"
        )
        assert len(locks) == 1, (
            f"{len(locks)} acquisitions of the subject's own lock, driven by a"
            " party holding no key"
        )
    assert len(door.roster()) == 1


def test_a_state_change_is_still_written_at_the_first_presentation_and_at_an_unmute(
    store, holder, keyset, moderator
):
    """The guard against over-correcting: the two changes that must be durable.

    A new member and an unmute are state changes and are written. A repeat
    presentation of an unchanged member is a read.
    """
    logged_in(store, holder)
    door = Door(open_door(audience=AUDIENCE), store)
    with _Counted("write_store_file") as writes:
        assert door.admit(
            holder.card, proof=possession(holder), now=fx.NOW, issuer_keys=keyset
        ).ok
        assert len(writes) == 1, "a new member is a state change"

        store.set_honor(fx.ISSUER_A, "none", decided_by=moderator)
        muted = door.review(holder.issuer, holder.ain, now=fx.NOW)
        assert muted is not None and muted.muted
        assert len(writes) == 2, "a mute is a state change"

        store.set_honor(fx.ISSUER_A, "full", decided_by=moderator)
        assert door.admit(
            holder.card, proof=possession(holder), now=fx.NOW, issuer_keys=keyset
        ).ok
        assert len(writes) == 3, "an unmute is a state change"
        assert door.membership(holder.issuer, holder.ain).muted is False

        assert door.admit(
            holder.card, proof=possession(holder), now=fx.NOW, issuer_keys=keyset
        ).ok
        assert len(writes) == 3, (
            "an unchanged member was rewritten; only `changed_at` moved and a"
            " timestamp is not a state change"
        )


# --------------------------------------------------------------------------
# U-04: charter section 9.13's MUST, at every site the condition arises
# --------------------------------------------------------------------------


KEY_START = "2026-01-01T00:00:00Z"
"""Before every timestamp in this suite, so a withdrawal key is in window."""


def withdraw(holder, *, at: str = fx.NOW) -> ledger_mod.WithdrawalNotice:
    """Record a **verified** section 9.13 notice in this verifier's register.

    The register is `ledger.PinStore`'s, under the same store root the door
    keeps its memberships in, because that is where a verifier already keeps
    its per-`(issuer, subject)` state. Nothing here constructs a notice by
    hand: the document is signed and goes through `verify_withdrawal`, so the
    only path into the register is the one a real deployment has.
    """
    key = fx.new_key()
    statement = ledger_mod.withdrawal_statement(
        ain=holder.ain,
        issuer=holder.issuer,
        issuer_key_id=key.fingerprint,
        withdrawn_at=at,
    )
    document = {**statement, "sig": ledger_mod.sign_withdrawal(key, statement)}
    notice = ledger_mod.verify_withdrawal(
        document,
        key_set=ledger_mod.KeySet(
            [
                ledger_mod.IssuerKey(
                    key_id=key.fingerprint,
                    public_key=key.public_key,
                    not_before=KEY_START,
                )
            ]
        ),
        subject=holder.ain,
        now=at,
    )
    ledger_mod.PinStore().withdraw(holder.issuer, holder.ain, notice)
    return notice


def test_a_withdrawn_subject_is_refused_at_every_door_that_can_ask(
    store, holder, keyset
):
    """U-04. The MUST was enforced at exactly one call site, and a rule
    enforced in one place is advice.

    Charter v1.6 section 9.13: *a verifier holding a valid withdrawal notice
    for `(issuer, ain)` MUST NOT complete a login for that pair*. Round four
    wired `login.verify_response` and nothing else, so the erasure took effect
    on new logins immediately and on everything else after up to 24 hours (a
    receipt minted before the notice) or 90 days (a card at an offline door).
    Measured on the unrepaired tree: `verify_response` UNHONORED, and the same
    subject `ADMITTED` at an online door on a pre-notice receipt, at an
    offline door on a copy of the card, and through `check_admission`.

    A door admitting that pair on a stale bearer token is the same act under a
    different function name.
    """
    logged_in(store, holder)
    early = receipt(holder)  # minted before the notice, still inside its TTL
    withdraw(holder)

    online = Door(open_door(audience=AUDIENCE), store)
    with_login = online.admit(
        holder.card, proof=possession(holder), now=fx.NOW, issuer_keys=keyset
    )
    assert with_login.decision is Admission.DENIED, "a login proof for a withdrawn pair"
    assert "withdraw" in with_login.detail

    with_receipt = online.admit(
        holder.card, proof=early, now=fx.NOW, issuer_keys=keyset
    )
    assert with_receipt.decision is Admission.DENIED, (
        "a receipt minted before the notice outlives the erasure by its whole TTL"
    )

    offline = Door(_offline_door(audience=AUDIENCE), store)
    card_only = offline.admit(
        json.loads(json.dumps(holder.card)),
        now=fx.NOW,
        issuer_keys=keyset,
        generation_source=_current,
    )
    assert card_only.decision is Admission.DENIED, "a card alone at an offline door"

    free = check_admission(
        holder.card,
        open_door(audience=AUDIENCE),
        store,
        proof=possession(holder),
        issuer_keys=keyset,
        now=fx.NOW,
    )
    assert free.decision is Admission.DENIED, "the free function is a door too"

    assert online.roster() == () and offline.roster() == (), (
        "a withdrawn subject was recorded as a member of a room"
    )
    assert len(online.admissions()) == 0, (
        "a refusal that reached no policy step writes no journal row, and this"
        " one names a person who asked to be erased"
    )


def test_a_member_withdrawn_after_admission_is_muted_at_the_next_review(
    store, holder, keyset
):
    """The site the census finds that the finding did not name.

    `review` re-runs the local half of the policy for a member already on the
    roster. A withdrawal is the strongest local fact a verifier can hold about
    a subject, and a member kept in good standing after one is the same defect
    one call further on.
    """
    logged_in(store, holder)
    door = Door(open_door(audience=AUDIENCE), store)
    assert door.admit(
        holder.card, proof=possession(holder), now=fx.NOW, issuer_keys=keyset
    ).ok
    withdraw(holder)
    member = door.review(holder.issuer, holder.ain, now=fx.NOW)
    assert member is not None and member.muted, "a withdrawn member kept full standing"
    assert "withdraw" in member.reason


def test_a_door_that_holds_no_notices_says_so_rather_than_omitting_the_argument(
    store, holder, keyset
):
    """The explicit statement, and the fact that absence is not one.

    A door's register is the one under its own store root, so there is no way
    to build a door that does not ask -- absence cannot switch the check off.
    A verifier whose notices live somewhere else names its own index when the
    door is built, and one that holds none says so with
    `login.no_withdrawal_notices`, exactly as `verify_response` requires.

    It is a **constructor** argument and not a per-call one on purpose: a door
    has one answer to "do I hold a notice for this pair", and a keyword on
    `check` would be a way for one call to admit a pair the door's own register
    refuses -- the bypass this repair removes rather than relocates.
    """
    logged_in(store, holder)
    withdraw(holder)
    place = open_door(audience=AUDIENCE)
    assert not Door(place, store).admit(
        holder.card, proof=possession(holder), now=fx.NOW, issuer_keys=keyset
    ).ok

    declared = Door(place, store, withdrawn=no_withdrawal_notices).admit(
        holder.card, proof=possession(holder), now=fx.NOW, issuer_keys=keyset
    )
    assert declared.ok, "a configured answer is an answer"

    with pytest.raises(PolicyError):
        Door(place, store, withdrawn="yes")
    assert "withdrawn" not in door_mod.Door.check.__code__.co_varnames, (
        "a per-call withdrawn keyword is a way for one call to admit a pair the"
        " door's own register refuses"
    )


def test_the_withdrawal_refusal_costs_no_verification_and_no_store_read(
    store, holder, keyset
):
    """It is also the cheapest refusal the door has, and it asserts nothing.

    The pair is read from the presented document without verifying it -- the
    same standing `_declared_issuer` has, and for the same reason: the read may
    only ever subtract from what the door would have accepted.
    """
    logged_in(store, holder)
    withdraw(holder)
    door = Door(open_door(audience=AUDIENCE), store)
    calls: list[str] = []
    real = door_mod.verify_for
    door_mod.verify_for = lambda *a, **k: calls.append("verified") or real(*a, **k)
    try:
        refused = door.admit(
            holder.card, proof=possession(holder), now=fx.NOW, issuer_keys=keyset
        )
    finally:
        door_mod.verify_for = real
    assert not refused.ok
    assert calls == [], "a withdrawn pair bought the thirteen-step procedure"
    assert refused.trust is None and refused.rank is None and refused.stage is None
    assert door.refusals == 1
