"""
The per-verifier trust store.

The central test in this file is `test_reputation_laundering_buys_nothing`. It
is the paper's thesis expressed as an assertion: an attacker who stands up
their own issuer, enrolls themselves and self-grants the top rank presents a
card that is entirely valid, and gets nothing at a verifier that never watched
them. Everything else here is the machinery that makes that outcome
unavoidable rather than incidental -- default deny, rows keyed on the pair,
provenance on every event, and no code path anywhere that reads a score out of
a card.
"""
from __future__ import annotations

import json
import threading
import time

import pytest

import federation as fx
from aida_id import card as card_mod
from aida_id import trust
from aida_id.errors import EncodingError, PolicyError
from aida_id.trust import (
    AUTOMATIC,
    Corroboration,
    FirstContact,
    IssuerHonor,
    TrustStore,
)


@pytest.fixture
def store(store_root):
    return TrustStore(store_root)


@pytest.fixture
def moderator():
    return fx.operator_ain()


# --------------------------------------------------------------------------
# default deny
# --------------------------------------------------------------------------


def test_an_unknown_issuer_is_honored_none(store):
    honor = store.honor(fx.ISSUER_B)
    assert honor.honor == "none"
    assert not honor.honored
    assert honor.ceiling == 0


def test_an_absent_key_and_an_explicit_none_are_the_same_thing(store, moderator):
    absent = store.honor(fx.ISSUER_B)
    store.set_honor(fx.ISSUER_B, "none", decided_by=moderator)
    explicit = store.honor(fx.ISSUER_B)
    assert absent.honor == explicit.honor == "none"
    assert absent.ceiling == explicit.ceiling


def test_no_row_is_opened_for_an_issuer_this_verifier_will_not_act_on(store):
    with pytest.raises(PolicyError) as caught:
        store.open_row(fx.ISSUER_B, fx.new_ain(), now=fx.NOW)
    assert "honored none" in caught.value.message


def test_a_stranger_has_no_row_and_the_store_says_so_rather_than_guessing(store):
    assert store.row(fx.ISSUER_A, fx.new_ain()) is None
    assert store.trust(fx.ISSUER_A, fx.new_ain()) is None
    assert store.rank(fx.ISSUER_A, fx.new_ain()) is None


# --------------------------------------------------------------------------
# the attack this whole module exists to defeat
# --------------------------------------------------------------------------


def test_reputation_laundering_buys_nothing(store, moderator):
    """An attacker's own issuer, own ledger, own top rank -- and no standing here.

    Every step of the laundering path is genuine: the issuer key is real, the
    card verifies, the attacker's own trust store really does say `admiral`.
    Nothing is forged and there is nothing to detect cryptographically. The
    attack fails because the verifier reads its own store, keyed on
    `(issuer, ain)`, and has never seen this subject.
    """
    attacker_key = fx.new_key()
    attacker = fx.make_holder(issuer_key=attacker_key, issuer=fx.ISSUER_EVIL)

    own_store = TrustStore(store.root / "attacker")
    own_store.set_honor(fx.ISSUER_EVIL, "full", decided_by=AUTOMATIC)
    own_store.open_row(fx.ISSUER_EVIL, attacker.ain, now=fx.NOW)
    own_row, _ = own_store.apply(
        fx.ISSUER_EVIL,
        attacker.ain,
        event="self_grant",
        to=trust.MAX_TRUST,
        granted_by=AUTOMATIC,
        now=fx.NOW,
    )
    assert own_row.rank == "admiral"

    verification = card_mod.verify_card(
        attacker.card,
        issuer_keys=fx.key_set(fx.ISSUER_EVIL, attacker_key),
        trust_store={fx.ISSUER_EVIL: card_mod.IssuerPolicy(honor="full")},
        now=fx.NOW,
    )
    assert verification.outcome is card_mod.Outcome.VALID

    assert store.honor(fx.ISSUER_EVIL).honor == "none"
    assert store.row(fx.ISSUER_EVIL, attacker.ain) is None
    assert store.trust(fx.ISSUER_EVIL, attacker.ain) is None

    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator)
    assert store.row(fx.ISSUER_A, attacker.ain) is None


def test_the_card_cannot_carry_the_score_in_the_first_place():
    issuer_key = fx.new_key()
    holder = fx.make_holder(issuer_key=issuer_key, issuer=fx.ISSUER_A)
    laundered = {
        **holder.card,
        "payload": {**holder.card["payload"], "trust": 10, "rank": "admiral"},
    }
    with pytest.raises(PolicyError):
        trust.assert_no_reputation(laundered)


def test_a_trust_lookup_takes_a_pair_and_refuses_a_card(store):
    holder = fx.make_holder(issuer_key=fx.new_key(), issuer=fx.ISSUER_A)
    with pytest.raises(PolicyError) as caught:
        store.row(fx.ISSUER_A, holder.card)
    assert "never a card" in caught.value.message


def test_the_same_ain_at_two_issuers_is_two_unrelated_rows(store, moderator):
    subject = fx.new_ain()
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator)
    store.set_honor(fx.ISSUER_B, "full", decided_by=moderator)
    store.open_row(fx.ISSUER_A, subject, now=fx.NOW)
    store.apply(
        fx.ISSUER_A, subject, event="uptime", delta=7, granted_by=moderator, now=fx.NOW
    )
    assert store.trust(fx.ISSUER_A, subject) == 7
    assert store.row(fx.ISSUER_B, subject) is None


def test_trust_earned_at_another_verifier_is_invisible_here(store_root, moderator):
    subject = fx.new_ain()
    elsewhere = TrustStore(store_root / "elsewhere")
    elsewhere.set_honor(fx.ISSUER_A, "full", decided_by=moderator)
    elsewhere.open_row(fx.ISSUER_A, subject, now=fx.NOW)
    elsewhere.apply(
        fx.ISSUER_A, subject, event="grant", to=9, granted_by=moderator, now=fx.NOW
    )
    assert elsewhere.rank(fx.ISSUER_A, subject) == "admiral"

    here = TrustStore(store_root / "here")
    here.set_honor(fx.ISSUER_A, "full", decided_by=moderator)
    assert here.row(fx.ISSUER_A, subject) is None


# --------------------------------------------------------------------------
# honor levels
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "honor,ceiling",
    [("none", 0), ("provisional", trust.PROVISIONAL_CEILING), ("full", trust.MAX_TRUST)],
)
def test_the_ceiling_is_a_property_of_the_honor_level(honor, ceiling):
    assert IssuerHonor(issuer=fx.ISSUER_A, honor=honor).ceiling == ceiling


def test_a_provisional_issuer_s_holders_are_capped_at_the_crew_band(store, moderator):
    subject = fx.new_ain()
    store.set_honor(fx.ISSUER_B, "provisional", decided_by=moderator)
    store.open_row(fx.ISSUER_B, subject, now=fx.NOW)
    row, event = store.apply(
        fx.ISSUER_B, subject, event="grant", to=9, granted_by=moderator, now=fx.NOW
    )
    assert row.trust == trust.PROVISIONAL_CEILING
    assert row.rank == "crew"
    assert event.new == trust.PROVISIONAL_CEILING


def test_promotion_to_full_removes_the_cap(store, moderator):
    subject = fx.new_ain()
    store.set_honor(fx.ISSUER_B, "provisional", decided_by=moderator)
    store.open_row(fx.ISSUER_B, subject, now=fx.NOW)
    store.apply(
        fx.ISSUER_B, subject, event="grant", to=9, granted_by=moderator, now=fx.NOW
    )
    store.set_honor(fx.ISSUER_B, "full", decided_by=moderator)
    row, _ = store.apply(
        fx.ISSUER_B, subject, event="grant", to=9, granted_by=moderator, now=fx.NOW
    )
    assert row.trust == 9
    assert row.rank == "admiral"


def test_an_unrecognised_honor_is_a_configuration_error(store, moderator):
    with pytest.raises(PolicyError):
        store.set_honor(fx.ISSUER_A, "probationary", decided_by=moderator)


def test_an_unrecognised_min_stage_is_a_configuration_error_not_a_default():
    with pytest.raises(PolicyError):
        IssuerHonor(issuer=fx.ISSUER_A, honor="full", min_stage="local")


def test_an_initial_trust_above_the_crew_band_is_recorded_as_deliberate(store, moderator):
    row = store.set_honor(
        fx.ISSUER_A, "full", decided_by=moderator, initial_trust=5, reason="pilot"
    )
    assert row.deliberate_head_start
    decision = store.decisions()[-1]
    assert decision["deliberate_head_start"] is True
    assert decision["decided_by"] == moderator
    assert decision["reason"] == "pilot"


def test_the_honor_map_feeds_the_card_verification_procedure(store, moderator):
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator, min_stage="real")
    policies = store.policies()
    assert isinstance(policies[fx.ISSUER_A], card_mod.IssuerPolicy)
    assert policies[fx.ISSUER_A].min_stage == "real"


# --------------------------------------------------------------------------
# rows, ranks and events
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "score,rank",
    [
        (0, "crew"),
        (2, "crew"),
        (3, "pathfinder"),
        (5, "pathfinder"),
        (6, "captain"),
        (8, "captain"),
        (9, "admiral"),
        (10, "admiral"),
    ],
)
def test_rank_is_a_pure_function_of_score(score, rank):
    assert trust.rank_for(score) == rank


def test_there_is_no_fifth_tier():
    assert trust.RANKS == ("crew", "pathfinder", "captain", "admiral")
    with pytest.raises(PolicyError):
        trust.band_for("user")
    for score in range(trust.MIN_TRUST, trust.MAX_TRUST + 1):
        assert trust.rank_for(score) in trust.RANKS


def test_a_score_outside_the_band_is_refused():
    for score in (-1, 11):
        with pytest.raises(PolicyError):
            trust.require_trust(score)


def test_a_freshly_enrolled_holder_reads_trust_zero_rank_crew(store, moderator):
    subject = fx.new_ain()
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator)
    row, event = store.open_row(fx.ISSUER_A, subject, now=fx.NOW)
    assert (row.trust, row.rank) == (0, "crew")
    assert event.event == trust.FIRST_LOGIN
    assert event.granted_by == AUTOMATIC


def test_the_first_row_is_created_once(store, moderator):
    subject = fx.new_ain()
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator)
    store.open_row(fx.ISSUER_A, subject, now=fx.NOW)
    with pytest.raises(PolicyError):
        store.open_row(fx.ISSUER_A, subject, now=fx.NOW)


def test_a_grant_needs_a_row_that_a_login_created(store, moderator):
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator)
    with pytest.raises(PolicyError) as caught:
        store.apply(
            fx.ISSUER_A,
            fx.new_ain(),
            event="grant",
            delta=3,
            granted_by=moderator,
            now=fx.NOW,
        )
    assert "never by a grant" in caught.value.message


def test_the_rank_is_derived_and_cannot_desynchronise_from_the_score(store, moderator):
    subject = fx.new_ain()
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator)
    store.open_row(fx.ISSUER_A, subject, now=fx.NOW)
    row, _ = store.apply(
        fx.ISSUER_A, subject, event="grant", to=3, granted_by=moderator, now=fx.NOW
    )
    assert row.rank == "pathfinder"
    assert store.row(fx.ISSUER_A, subject).rank == "pathfinder"
    assert row.to_json()["rank"] == "pathfinder"


# --------------------------------------------------------------------------
# provenance
# --------------------------------------------------------------------------


def test_every_event_records_who_granted_it(store, moderator):
    subject = fx.new_ain()
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator)
    store.open_row(fx.ISSUER_A, subject, now=fx.NOW)
    store.apply(
        fx.ISSUER_A, subject, event="grant", delta=4, granted_by=moderator, now=fx.NOW
    )
    store.apply(
        fx.ISSUER_A,
        subject,
        event="capability_violation",
        delta=-2,
        granted_by=AUTOMATIC,
        now=fx.NOW,
    )
    events = store.events(fx.ISSUER_A, subject)
    assert len(events) == 3
    assert [event.granted_by for event in events] == [AUTOMATIC, moderator, AUTOMATIC]
    # The local row keeps the actor's AIN; the published detail may not carry
    # one, so the human-actor event needs its keyed tag and the automatic ones
    # do not. See `test_a_published_trust_event_never_carries_an_actors_ain`.
    tag = "A" * 21 + "Q"
    assert all(
        event.detail(actor_tag=None if event.granted_by == AUTOMATIC else tag)[
            "granted_by"
        ]
        for event in events
    )


def test_the_event_detail_is_the_ledger_row_s_exact_member_set(store, moderator):
    from aida_id import ledger

    subject = fx.new_ain()
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator)
    _, event = store.open_row(fx.ISSUER_A, subject, now=fx.NOW)
    row = ledger.EVENTS["trust_event"]
    assert frozenset(event.detail()) == frozenset(row.required)


def test_a_published_trust_event_never_carries_an_actors_ain(store, moderator):
    """Class (g): a writer that produces an artifact its own verifier refuses.

    `granted_by`'s charter section 8.5 refusal landed in `ledger.py` (B-11) and
    `trust.py` is in no cluster's file list, so `TrustEvent.detail()` went on
    emitting the actor's canonical AIN under a docstring calling itself "the
    `trust_event` ledger block's `detail`, in its exact member set". Executed
    against this tree before the repair:

        trust.py WROTE          : {'granted_by': 'AIDA-EN75-3JY1-J51P-X', ...}
        ledger VERIFIER REFUSES : ChainError - ... never an AIN, a fingerprint
                                  or a channel handle

    That is F-02's shape (`ledger.append`) and S-06's shape (`card.mint`) at a
    third site. The refusal belongs at the boundary, not at the append, because
    by the time `append` raises the caller has already decided to publish.

    Both directions are asserted: a local row still records the AIN, because
    that is the whole point of a verifier-local store, and no published detail
    can carry one.
    """
    from aida_id import ledger

    subject = fx.new_ain()
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator, initial_trust=0)
    store.open_row(fx.ISSUER_A, subject, now=fx.NOW)
    _row, event = store.apply(
        fx.ISSUER_A, subject, event="vouched", delta=2, granted_by=moderator,
        now=fx.NOW,
    )

    assert event.granted_by == moderator, "the local row lost its provenance"

    with pytest.raises(PolicyError) as refused:
        event.detail()
    assert "8.5" in str(refused.value)

    tag = "A" * 21 + "Q"                     # 22 base64url chars -> 16 bytes
    published = event.detail(actor_tag=tag)
    assert published["granted_by"] == tag
    # and the package's own verifier accepts exactly what its writer produced
    ledger.check_detail_members(
        {"event": "trust_event", "detail": published, "prev_hash": "0" * 64}
    )

    for refused_tag in [moderator, "discord:someone", "AAAA", ""]:
        with pytest.raises(PolicyError):
            event.detail(actor_tag=refused_tag)


def test_a_public_ledger_export_refuses_a_block_that_is_not_one(store, moderator):
    """A public export that raises a bare `AttributeError` is not fail-closed.

    `check_detail_members`, `detail_conforms` and `reconstruct_preimages` are
    the primitives documented for "a third party holding only the block", so an
    auditor calls them on material just parsed off the wire. Handed a string,
    all three did `block.get(...)` and raised `AttributeError` -- not an
    `AidaIdError`, so it walked through every `except AidaIdError` a caller
    wrote and turned a refusal into a crash. Ruling 15(a)'s standard, one
    argument earlier: an entry point owes a decided answer for every input,
    including the input that is not a block at all.
    """
    from aida_id import ledger
    from aida_id.errors import AidaIdError

    for entry in [ledger.check_detail_members, ledger.detail_conforms,
                  ledger.reconstruct_preimages]:
        for not_a_block in ["not a block", 7, None, ["event"], b"{}"]:
            with pytest.raises(AidaIdError):
                entry(not_a_block)


def test_provenance_is_required_and_a_channel_handle_is_refused(store, moderator):
    subject = fx.new_ain()
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator)
    store.open_row(fx.ISSUER_A, subject, now=fx.NOW)
    for actor in ("discord:pirateben", "", "pirateben"):
        with pytest.raises(PolicyError):
            store.apply(
                fx.ISSUER_A,
                subject,
                event="grant",
                delta=1,
                granted_by=actor,
                now=fx.NOW,
            )


def test_a_clamped_event_is_still_recorded(store, moderator):
    subject = fx.new_ain()
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator)
    store.open_row(fx.ISSUER_A, subject, now=fx.NOW)
    row, event = store.apply(
        fx.ISSUER_A,
        subject,
        event="capability_violation",
        delta=-2,
        granted_by=AUTOMATIC,
        now=fx.NOW,
    )
    assert row.trust == 0
    assert event.clamped
    assert store.events(fx.ISSUER_A, subject)[-1].event == "capability_violation"


def test_an_event_reaches_a_sink_so_a_ledger_append_can_carry_it(store_root, moderator):
    seen = []
    store = TrustStore(store_root, sink=seen.append)
    subject = fx.new_ain()
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator)
    store.open_row(fx.ISSUER_A, subject, now=fx.NOW)
    assert [event.event for event in seen] == [trust.FIRST_LOGIN]


def test_a_label_is_verifier_local_state_on_the_row(store, moderator):
    subject = fx.new_ain()
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator)
    store.open_row(fx.ISSUER_A, subject, now=fx.NOW)
    row = store.set_label(fx.ISSUER_A, subject, "<b>ben</b>", now=fx.NOW)
    assert row.label == "<b>ben</b>"
    assert store.row(fx.ISSUER_A, subject).label == "<b>ben</b>"
    assert "label" not in card_mod.PAYLOAD_MEMBERS


# --------------------------------------------------------------------------
# first contact
# --------------------------------------------------------------------------


def test_first_contact_with_no_policy_records_the_refusal(store, moderator):
    key = fx.new_key()
    contact = FirstContact(
        issuer=fx.ISSUER_B, key_id=key.fingerprint, at=fx.NOW
    )
    record = store.first_contact(contact, decided_by=moderator)
    assert not record.adopted
    assert record.honor == "none"
    assert store.honor(fx.ISSUER_B).honor == "none"
    assert store.first_contact_record(fx.ISSUER_B) == record


def test_trust_on_first_use_is_an_opt_in_decision(store, moderator):
    key = fx.new_key()
    contact = FirstContact(issuer=fx.ISSUER_B, key_id=key.fingerprint, at=fx.NOW)
    record = store.first_contact(
        contact, decided_by=moderator, policy=trust.trust_on_first_use()
    )
    assert record.adopted
    assert store.honor(fx.ISSUER_B).honor == "provisional"
    assert store.honor(fx.ISSUER_B).ceiling == trust.PROVISIONAL_CEILING


def test_corroboration_can_be_demanded_before_adoption(store, moderator):
    key = fx.new_key()
    policy = trust.trust_on_first_use(min_corroborations=2)
    thin = FirstContact(
        issuer=fx.ISSUER_B,
        key_id=key.fingerprint,
        at=fx.NOW,
        corroborations=(Corroboration(peer="peer-1", key_id=key.fingerprint),),
    )
    assert store.first_contact(thin, decided_by=moderator, policy=policy).honor == "none"


def test_one_dissenting_peer_stops_an_adoption(store, moderator):
    key, other = fx.new_key(), fx.new_key()
    contact = FirstContact(
        issuer=fx.ISSUER_B,
        key_id=key.fingerprint,
        at=fx.NOW,
        corroborations=(
            Corroboration(peer="peer-1", key_id=key.fingerprint),
            Corroboration(peer="peer-2", key_id=other.fingerprint),
        ),
    )
    assert contact.dissenting == ("peer-2",)
    record = store.first_contact(
        contact, decided_by=moderator, policy=trust.trust_on_first_use()
    )
    assert not record.adopted


def test_an_onion_first_contact_is_self_certifying():
    address, key = fx.onion_issuer()
    contact = FirstContact(issuer=address, key_id=key.fingerprint, at=fx.NOW)
    assert contact.self_certifying
    assert contact.pin().key_id == key.fingerprint


def test_a_later_different_key_is_an_alarm_never_a_silent_re_pin(store, moderator):
    first, second = fx.new_key(), fx.new_key()
    store.first_contact(
        FirstContact(issuer=fx.ISSUER_B, key_id=first.fingerprint, at=fx.NOW),
        decided_by=moderator,
        policy=trust.trust_on_first_use(),
    )
    with pytest.raises(PolicyError) as caught:
        store.first_contact(
            FirstContact(issuer=fx.ISSUER_B, key_id=second.fingerprint, at=fx.NOW),
            decided_by=moderator,
            policy=trust.trust_on_first_use(),
        )
    assert "alarm" in caught.value.message


def test_an_unknown_issuer_is_always_a_decision_that_leaves_a_record(store, moderator):
    assert store.first_contact_record(fx.ISSUER_B) is None
    store.first_contact(
        FirstContact(issuer=fx.ISSUER_B, key_id=fx.new_key().fingerprint, at=fx.NOW),
        decided_by=moderator,
        reason="not audited yet",
    )
    record = store.first_contact_record(fx.ISSUER_B)
    assert record is not None
    assert record.reason == "not audited yet"
    assert record.decided_by == moderator


# --------------------------------------------------------------------------
# mute, not eject -- the store half
# --------------------------------------------------------------------------


def test_a_downgrade_keeps_every_row_and_every_event(store, moderator):
    subject = fx.new_ain()
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator)
    store.open_row(fx.ISSUER_A, subject, now=fx.NOW)
    store.apply(
        fx.ISSUER_A, subject, event="grant", to=6, granted_by=moderator, now=fx.NOW
    )
    store.set_honor(fx.ISSUER_A, "none", decided_by=moderator, reason="under review")

    assert store.honor(fx.ISSUER_A).honor == "none"
    assert store.row(fx.ISSUER_A, subject).trust == 6
    assert len(store.events(fx.ISSUER_A, subject)) == 2
    assert store.rows(fx.ISSUER_A)[0].ain == subject


def test_a_downgrade_stops_new_grants_without_deleting_the_history(store, moderator):
    subject = fx.new_ain()
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator)
    store.open_row(fx.ISSUER_A, subject, now=fx.NOW)
    store.set_honor(fx.ISSUER_A, "none", decided_by=moderator)
    with pytest.raises(PolicyError):
        store.apply(
            fx.ISSUER_A,
            subject,
            event="grant",
            delta=1,
            granted_by=moderator,
            now=fx.NOW,
        )
    assert store.row(fx.ISSUER_A, subject) is not None


# --------------------------------------------------------------------------
# storage
# --------------------------------------------------------------------------


def test_every_store_path_lies_under_the_configured_root(store, store_root, moderator):
    subject = fx.new_ain()
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator)
    store.open_row(fx.ISSUER_A, subject, now=fx.NOW)
    for path in (
        store.honors_path,
        store.decisions_path,
        store.row_path(fx.ISSUER_A, subject),
        store.events_path(fx.ISSUER_A, subject),
        store.first_contact_path(fx.ISSUER_A),
    ):
        assert store_root in path.parents


def test_an_onion_locator_does_not_become_a_path_component(store, moderator):
    address, _ = fx.onion_issuer()
    store.set_honor(address, "provisional", decided_by=moderator)
    subject = fx.new_ain()
    store.open_row(address, subject, now=fx.NOW)
    path = store.row_path(address, subject)
    assert ":" not in path.name
    assert store.row(address, subject) is not None


def test_a_row_survives_a_round_trip_through_the_store(store, moderator):
    subject = fx.new_ain()
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator)
    store.open_row(fx.ISSUER_A, subject, now=fx.NOW)
    row, _ = store.apply(
        fx.ISSUER_A, subject, event="grant", to=7, granted_by=moderator, now=fx.NOW
    )
    reopened = TrustStore(store.root)
    assert reopened.row(fx.ISSUER_A, subject) == row
    assert reopened.honor(fx.ISSUER_A).honor == "full"


def test_an_ain_arriving_from_input_is_normalized_once_at_the_boundary(store, moderator):
    subject = fx.new_ain()
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator)
    store.open_row(fx.ISSUER_A, subject, now=fx.NOW)
    assert store.row(fx.ISSUER_A, subject.lower().replace("-", " ")) is not None
    with pytest.raises(EncodingError):
        store.row(fx.ISSUER_A, "not-an-ain")


# --------------------------------------------------------------------------
# a read-modify-write is one operation (E-5 / F-11)
# --------------------------------------------------------------------------


def test_two_concurrent_penalties_both_land(store, moderator):
    """The journal says the score fell by six; the row has to agree."""
    ain = fx.new_ain()
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator, initial_trust=10)
    store.open_row(fx.ISSUER_A, ain)

    barrier = threading.Barrier(2)
    errors: list[BaseException] = []

    def penalise() -> None:
        barrier.wait()
        try:
            store.apply(
                fx.ISSUER_A, ain, event="violation", granted_by=AUTOMATIC, delta=-3
            )
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=penalise) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert not errors, [type(exc).__name__ for exc in errors]
    assert store.trust(fx.ISSUER_A, ain) == 4, "one of the two penalties was lost"


def test_the_journal_and_the_row_agree_after_a_race(store, moderator):
    """The two disagreeing is worse than either being wrong on its own."""
    ain = fx.new_ain()
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator, initial_trust=10)
    store.open_row(fx.ISSUER_A, ain)

    barrier = threading.Barrier(4)

    def penalise() -> None:
        barrier.wait()
        store.apply(fx.ISSUER_A, ain, event="violation", granted_by=AUTOMATIC, delta=-1)

    threads = [threading.Thread(target=penalise) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    events = [item for item in store.events(fx.ISSUER_A, ain) if item.event == "violation"]
    assert len(events) == 4
    assert store.trust(fx.ISSUER_A, ain) == 6
    assert min(item.new for item in events) == 6


def test_two_concurrent_first_logins_open_one_row(store, moderator):
    """The existence check and the creation are one operation, or they are two rows."""
    ain = fx.new_ain()
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator, initial_trust=5)

    barrier = threading.Barrier(2)
    opened: list[object] = []
    refused: list[BaseException] = []

    def open_it() -> None:
        barrier.wait()
        try:
            opened.append(store.open_row(fx.ISSUER_A, ain))
        except BaseException as exc:  # noqa: BLE001
            refused.append(exc)

    threads = [threading.Thread(target=open_it) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert len(opened) == 1
    assert len(refused) == 1
    assert isinstance(refused[0], PolicyError)
    assert len(store.events(fx.ISSUER_A, ain)) == 1


def test_a_stale_row_lock_does_not_block_a_writer_forever(store, moderator):
    """A process that died holding the lock must not kill the row.

    **Converted for Ruling 7, and the conversion is the point.** This used to
    write `{"pid": 1, "taken_at": now - 3600}` and expect the next writer to
    reclaim the row -- which worked because staleness was *this* process's wall
    clock minus a timestamp another process wrote. That subtraction is the
    defect: a forward clock step breaks every live lock in the deployment at the
    same instant, and a backward one makes every lock unbreakable. A lock's
    liveness is now established only by evidence the deciding process can itself
    produce, so an aged foreign timestamp is deliberately no longer evidence of
    anything and this test would be asserting the defect if it were left alone.

    The property is unchanged and is now proved the way the module proves it: the
    lock names **this** host and a pid the platform can affirmatively report is
    gone, which is `dead`, and a dead lock is debris immediately with no waiting
    and no clock. `taken_at` is still written, because it is still in the record
    -- as evidence for an operator reading a broken lock, read by nothing that
    decides -- and this test now passes with it set to a plainly absurd value,
    which is the strongest possible statement that nothing reads it.
    """
    import subprocess
    import sys

    from aida_id import store as store_mod

    ain = fx.new_ain()
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator, initial_trust=10)
    store.open_row(fx.ISSUER_A, ain)

    # A pid that really is gone: start a process, wait for it, and let the
    # handle close. Guessing a free pid would make this test a coin flip.
    child = subprocess.Popen([sys.executable, "-c", "pass"])
    dead_pid = child.pid
    child.wait()
    child.__exit__(None, None, None)  # release the OS handle keeping the pid alive
    del child

    identity = store_mod.process_identity()
    record = {
        # `machine` is REQUIRED for a DEAD verdict since round four: a pid probe
        # only means anything when the record was written by this machine, and
        # two VMs booted from one ISO share a hostname. Without it this test
        # skipped on every platform, with a message that named the wrong reason
        # -- a test the repair silently disabled, which is the shape the repair
        # itself was written to close.
        "machine": identity["machine"],
        "host": identity["host"],
        "pid": dead_pid,
        "start": "0" * 16,
        "taken_at": int(time.time()) + 10_000_000,  # read by nothing that decides
        "token": "abandoned",
    }
    if store_mod.holder_liveness(record) != store_mod.DEAD:
        pytest.skip("this platform cannot affirmatively probe a departed process")

    lock = store.row_path(fx.ISSUER_A, ain).with_name(
        store.row_path(fx.ISSUER_A, ain).name + ".lock"
    )
    lock.write_bytes(json.dumps(record).encode("utf-8"))

    started = time.monotonic()
    row, _event = store.apply(
        fx.ISSUER_A, ain, event="violation", granted_by=AUTOMATIC, delta=-1
    )
    assert row.trust == 9
    assert time.monotonic() - started < store_mod.LOCK_WATCH_SECONDS, (
        "a lock whose holder is provably dead waited for the observation window"
        " instead of being reclaimed at once"
    )


# --------------------------------------------------------------------------
# repair round 2, Cluster C -- regression tests
# --------------------------------------------------------------------------


@pytest.mark.parametrize("target", ["9", 9.9, True, None.__class__])
def test_a_stored_trust_target_that_is_not_an_integer_is_refused(
    store, moderator, target
):
    """C-1 sweep. `int(raw)` ate the guard that exists to refuse the value.

    `require_trust` is written to refuse a float and a string, and it is the
    only thing standing between operator input and a trust row. `apply`
    computed `max(MIN_TRUST, min(MAX_TRUST, int(raw)))`, so `int("9")` is 9 and
    `int(9.9)` is 9 -- a target that never went through the guard reaching the
    row anyway. This one moves a trust score, so it is R-01's severity class.
    """
    ain = fx.new_ain()
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator)
    store.open_row(fx.ISSUER_A, ain, now=fx.NOW)
    with pytest.raises((EncodingError, PolicyError)):
        store.apply(
            fx.ISSUER_A,
            ain,
            event="grant",
            to=target,
            granted_by=moderator,
            now=fx.NOW,
        )
    assert store.trust(fx.ISSUER_A, ain) == 0


@pytest.mark.parametrize("step", ["-1", -1.5, True])
def test_a_trust_delta_that_is_not_an_integer_is_refused(store, moderator, step):
    """The same guard on the other argument; `delta` never went through one."""
    ain = fx.new_ain()
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator, initial_trust=5)
    store.open_row(fx.ISSUER_A, ain, now=fx.NOW)
    with pytest.raises((EncodingError, PolicyError)):
        store.apply(
            fx.ISSUER_A,
            ain,
            event="violation",
            delta=step,
            granted_by=moderator,
            now=fx.NOW,
        )
    assert store.trust(fx.ISSUER_A, ain) == 5


def test_a_target_outside_the_band_is_refused_rather_than_clamped(store, moderator):
    """`to` names a score, and a score outside `[0, 10]` is not a score."""
    ain = fx.new_ain()
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator)
    store.open_row(fx.ISSUER_A, ain, now=fx.NOW)
    with pytest.raises(PolicyError):
        store.apply(
            fx.ISSUER_A, ain, event="grant", to=11, granted_by=moderator, now=fx.NOW
        )


def test_an_earned_score_is_still_clamped_by_the_band_and_the_ceiling(
    store, moderator
):
    """The guard against over-correcting: a *delta* that overshoots still lands.

    `delta` is a step, not a score, so a step that would carry a row past the
    band is clamped and recorded rather than refused -- that is the behaviour
    `apply`'s docstring promises and the reason a violation at 0 still leaves a
    trace.
    """
    ain = fx.new_ain()
    store.set_honor(fx.ISSUER_A, "full", decided_by=moderator, initial_trust=8)
    store.open_row(fx.ISSUER_A, ain, now=fx.NOW)
    row, event = store.apply(
        fx.ISSUER_A, ain, event="uptime", delta=7, granted_by=moderator, now=fx.NOW
    )
    assert row.trust == trust.MAX_TRUST
    assert event.old == 8


def test_concurrent_honor_decisions_do_not_lose_one(store):
    """C-3/R-05. `set_honor` is the writer E-5 did not lock.

    `honors.json` is one file every issuer shares, so any two concurrent honor
    decisions collide rather than only two about one subject -- and the
    security shape is an operator revoking a compromised issuer losing the
    revocation to an unrelated decision, with the journal saying it happened.
    """
    locators = [f"https://iss{index}.example.test" for index in range(16)]
    barrier = threading.Barrier(len(locators))

    def decide(locator: str) -> None:
        barrier.wait()
        store.set_honor(locator, "full", decided_by=AUTOMATIC)

    threads = [threading.Thread(target=decide, args=(one,)) for one in locators]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    kept = store.honors()
    missing = [one for one in locators if one not in kept]
    assert not missing, (
        f"{len(missing)} of {len(locators)} honor decisions were lost while the"
        f" journal recorded {len(store.decisions())}"
    )
    assert len(store.decisions()) == len(locators)


def test_a_revocation_survives_a_concurrent_unrelated_honor_decision(store):
    """The security shape of R-05, stated as its own assertion."""
    compromised = "https://compromised.example.test"
    other = "https://other.example.test"
    store.set_honor(compromised, "full", decided_by=AUTOMATIC)

    for _round in range(8):
        barrier = threading.Barrier(2)

        def revoke() -> None:
            barrier.wait()
            store.set_honor(compromised, "none", decided_by=AUTOMATIC)

        def unrelated() -> None:
            barrier.wait()
            store.set_honor(other, "provisional", decided_by=AUTOMATIC)

        pair = [threading.Thread(target=revoke), threading.Thread(target=unrelated)]
        for thread in pair:
            thread.start()
        for thread in pair:
            thread.join()
        assert store.honor(compromised).honor == "none", (
            "the revocation of a compromised issuer was lost to a concurrent"
            " unrelated decision"
        )
        store.set_honor(compromised, "full", decided_by=AUTOMATIC)


def test_first_contact_adoption_survives_concurrent_adoptions(store):
    """`first_contact` ends by calling `set_honor` outside its own lock."""
    locators = [f"https://meet{index}.example.test" for index in range(12)]
    barrier = threading.Barrier(len(locators))

    def meet(locator: str) -> None:
        barrier.wait()
        store.first_contact(
            FirstContact(issuer=locator, key_id=fx.new_key().fingerprint, at=fx.NOW),
            decided_by=AUTOMATIC,
            policy=lambda contact: IssuerHonor(issuer=contact.issuer, honor="full"),
        )

    threads = [threading.Thread(target=meet, args=(one,)) for one in locators]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    kept = store.honors()
    assert [one for one in locators if one not in kept] == []
