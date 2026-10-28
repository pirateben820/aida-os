"""
The anchor rule (charter v1.7; Ben, 2026-10-28): a card starts LOCAL and
becomes REAL once it has earned enough trust from its anchors.

What is tested here, in the order the rule states it:

* the weights table and the threshold, including every combination the rule
  names (one strong anchor alone; vouches x2 + passkey; linked account + play
  history) and the near misses that must *not* reach REAL;
* each of the six anchor kinds through its own ceremony, with the refusals
  each ceremony exists for;
* expiry and revocation dropping a REAL card back to LOCAL -- at a verifier
  with no network (expiry), and with the chain's revocations (revocation);
* the ledger: `anchor_added` / `anchor_revoked`, the score each records, and
  the chain rules that make a recorded score impossible to fake;
* the vouch-abuse penalty and the bar it puts on the voucher;
* the admission to-do list naming the anchors a card could still add;
* backward compatibility: a card with no `anchors` member reads as before.

Every key, AIN, onion address and signature is generated here.
"""
from __future__ import annotations

from typing import Any

import pytest

import federation as fx
from aida_id import anchors as A
from aida_id import card as card_mod
from aida_id import keys
from aida_id.card import IssuerPolicy, Outcome, verify_card
from aida_id.claim import Issuer
from aida_id.door import Admission, IssuerFloor, PlaceRequirement, check_admission
from aida_id.errors import AidaIdError, EncodingError, PolicyError, SignatureError
from aida_id.ledger import ChainError, LedgerStore, make_block, seal_block, verify_chain
from aida_id.tags import TAG_ANCHOR, Signer
from aida_id.timefmt import format_ts, parse_ts
from aida_id.trust import TrustStore

ISSUER = fx.ISSUER_A
OFFICIAL = "https://play.openmag.example"
"""OpenMAG's official game server, an attester in its own right."""
PLACE = "openmag:official"
T = fx.BOUND_AT
"""Every anchor here is verified at the card's `bound_at`, before `issued_at`."""


def days_after(instant: str, days: float) -> str:
    from datetime import timedelta

    return format_ts(parse_ts(instant) + timedelta(days=days))


@pytest.fixture
def issuer_key() -> keys.SigningKey:
    return fx.new_key()


@pytest.fixture
def official_key() -> keys.SigningKey:
    return fx.new_key()


@pytest.fixture
def resolver(issuer_key, official_key):
    sets = {
        ISSUER: fx.key_set(ISSUER, issuer_key),
        OFFICIAL: fx.key_set(OFFICIAL, official_key),
    }
    return sets.get


def subject() -> tuple[str, keys.SigningKey]:
    return fx.new_ain(), fx.new_key()


def anchor(key, kind, *, attester=ISSUER, evidence=None, ain, root, at=T, lifetime_days=None):
    if evidence is None:
        evidence = {
            "countersign": "voice_check",
            "onion": fx.onion_issuer()[0],
            "linked_account": "github:holder",
            "play_history": PLACE,
            "passkey": A.passkey_evidence(b"\x01" * 32),
        }[kind]
    return A.make_anchor(
        key,
        kind=kind,
        attester=attester,
        evidence=evidence,
        ain=ain,
        issuer=ISSUER,
        root_key=root.public_key,
        verified_at=at,
        lifetime_days=lifetime_days,
    )


def vouch(ain, root, *, voucher_key=None, voucher_ain=None, at=T):
    voucher_key = voucher_key or fx.new_key()
    return A.sign_vouch(
        voucher_key,
        voucher_ain=voucher_ain or fx.new_ain(),
        ain=ain,
        issuer=ISSUER,
        root_key=root.public_key,
        verified_at=at,
    )


def points(anchors, ain, root, at=fx.NOW, revoked=None) -> A.AnchorScore:
    return A.score(anchors, at=at, ain=ain, root_key=root.public_key, revoked=revoked)


# --------------------------------------------------------------------------
# the table
# --------------------------------------------------------------------------


def test_the_weights_table_is_the_one_the_rule_publishes():
    assert A.THRESHOLD == 100
    assert A.KINDS == (
        "countersign", "onion", "vouch", "linked_account", "play_history", "passkey",
    )
    table = {row["kind"]: (row["points"], row["cap"], row["strength"]) for row in A.weights_table()}
    assert table == {
        "countersign": (100, 100, "strong"),
        "onion": (100, 100, "strong"),
        "vouch": (40, 100, "weak/medium"),
        "linked_account": (50, 75, "medium"),
        "play_history": (50, 50, "medium"),
        "passkey": (25, 25, "weak"),
    }
    lifetimes = {row["kind"]: row["max_lifetime_days"] for row in A.weights_table()}
    assert lifetimes == {
        "countersign": 365, "onion": None, "vouch": 365,
        "linked_account": 180, "play_history": 180, "passkey": None,
    }
    # Every kind's signer is a role its tag's registry row names.
    from aida_id.tags import row

    for rule in A.RULES.values():
        assert rule.signer in row(TAG_ANCHOR).signers


@pytest.mark.parametrize(
    "combination, total, real",
    [
        (("countersign",), 100, True),
        (("onion",), 100, True),
        (("vouch", "vouch", "passkey"), 105, True),
        (("linked_account", "play_history"), 100, True),
        (("vouch", "vouch", "vouch"), 100, True),
        (("linked_account", "linked_account", "passkey"), 100, True),
        (("passkey",), 25, False),
        (("vouch",), 40, False),
        (("vouch", "vouch"), 80, False),
        (("linked_account", "linked_account"), 75, False),
        (("linked_account", "linked_account", "linked_account"), 75, False),
        (("play_history", "passkey"), 75, False),
        (("linked_account", "vouch"), 90, False),
        (("vouch", "passkey"), 65, False),
        ((), 0, False),
    ],
)
def test_one_strong_anchor_or_two_weaker_ones_reach_real(issuer_key, combination, total, real):
    ain, root = subject()
    built = []
    for position, kind in enumerate(combination):
        if kind == "vouch":
            built.append(vouch(ain, root))
        elif kind == "linked_account":
            built.append(anchor(issuer_key, kind, evidence=f"github:holder{position}", ain=ain, root=root))
        else:
            built.append(anchor(issuer_key, kind, ain=ain, root=root))
    earned = points(built, ain, root)
    assert (earned.total, earned.real) == (total, real)
    assert earned.stage == ("real" if real else "verified")


def test_caps_are_per_kind_and_duplicates_count_once(issuer_key):
    ain, root = subject()
    first = anchor(issuer_key, "countersign", ain=ain, root=root)
    again = anchor(issuer_key, "countersign", evidence="known_tester", ain=ain, root=root)
    earned = points([first, again], ain, root)
    assert earned.total == 100
    assert earned.by_kind == {"countersign": 100}
    assert [why for _, why in earned.ignored] == ["already counted for this attester or evidence"]
    # One voucher signing twice is one vouch.
    voucher, voucher_ain = fx.new_key(), fx.new_ain()
    twice = [vouch(ain, root, voucher_key=voucher, voucher_ain=voucher_ain, at=at)
             for at in (T, days_after(T, -1))]
    assert points(twice, ain, root).total == 40


def test_a_holder_cannot_vouch_for_themself():
    ain, root = subject()
    with pytest.raises(PolicyError):
        A.sign_vouch(root, voucher_ain=ain, ain=ain, issuer=ISSUER, root_key=root.public_key)
    # Built by hand, past the guard: the scorer and the verifier still refuse it.
    own = A.make_anchor(
        root, kind="vouch", attester=fx.new_ain(), evidence=root.public_key,
        ain=ain, issuer=ISSUER, root_key=root.public_key, verified_at=T,
    )
    assert points([own], ain, root).total == 0
    with pytest.raises(PolicyError):
        A.verify_anchor(own, ain=ain, issuer=ISSUER, root_key=root.public_key)


# --------------------------------------------------------------------------
# structure and lifetime
# --------------------------------------------------------------------------


def test_the_anchor_kinds_and_evidence_grammars_are_closed(issuer_key):
    ain, root = subject()
    good = anchor(issuer_key, "countersign", ain=ain, root=root)
    for member, value in (
        ("kind", "selfie"),
        ("evidence", "trust_me"),
        ("attester", "https://Bad.Example/"),
        ("verified_at", "2026-08-04T12:19:52.5Z"),
        ("key_id", "nope"),
    ):
        with pytest.raises(EncodingError):
            A.require_anchor({**good, member: value})
    with pytest.raises(AidaIdError):
        A.require_anchor({k: v for k, v in good.items() if k != "sig"})
    for bad in ("email:me@example.org", "phone:+15551234", "github:", "GitHub:me", "github:two words"):
        with pytest.raises(EncodingError):
            A.require_account(bad)
    assert A.require_account("steam:76561198000000000") == "steam:76561198000000000"
    with pytest.raises(EncodingError):
        A.require_evidence("onion", "https://id.example.org")
    with pytest.raises(EncodingError):
        A.require_evidence("passkey", "webauthn:not base64!")


def test_a_kind_with_a_lifetime_ceiling_must_expire_within_it(issuer_key):
    ain, root = subject()
    with pytest.raises(PolicyError):
        anchor(issuer_key, "linked_account", ain=ain, root=root, lifetime_days=181)
    made = anchor(issuer_key, "linked_account", ain=ain, root=root)
    assert made["expires_at"] == days_after(T, 180)
    with pytest.raises(EncodingError):
        A.require_anchor({**made, "expires_at": ""})
    with pytest.raises(EncodingError):
        A.require_anchor({**made, "expires_at": days_after(T, 200)})
    # Onion and passkey carry no ceiling and may be open-ended.
    assert anchor(issuer_key, "onion", ain=ain, root=root)["expires_at"] == ""
    assert anchor(issuer_key, "passkey", ain=ain, root=root)["expires_at"] == ""


def test_an_anchor_is_bound_to_its_subject_and_its_root_key(issuer_key, resolver):
    ain, root = subject()
    made = anchor(issuer_key, "countersign", ain=ain, root=root)
    A.verify_anchor(made, ain=ain, issuer=ISSUER, root_key=root.public_key, resolver=resolver)
    for kwargs in (
        {"ain": fx.new_ain(), "root_key": root.public_key, "issuer": ISSUER},
        {"ain": ain, "root_key": fx.new_key().public_key, "issuer": ISSUER},
        {"ain": ain, "root_key": root.public_key, "issuer": fx.ISSUER_B},
    ):
        with pytest.raises(SignatureError):
            A.verify_anchor(made, resolver=resolver, **kwargs)


def test_an_unresolvable_attester_verifies_nothing(issuer_key, official_key):
    ain, root = subject()
    made = anchor(official_key, "play_history", attester=OFFICIAL, ain=ain, root=root)
    with pytest.raises(PolicyError):
        A.verify_anchor(made, ain=ain, issuer=ISSUER, root_key=root.public_key)
    with pytest.raises(PolicyError):
        A.verify_anchor(
            made, ain=ain, issuer=ISSUER, root_key=root.public_key, resolver=lambda _: None
        )
    revoked = fx.key_set(OFFICIAL, official_key, status="revoked")
    with pytest.raises(SignatureError):
        A.verify_anchor(
            made, ain=ain, issuer=ISSUER, root_key=root.public_key, resolver=lambda _: revoked
        )


# --------------------------------------------------------------------------
# the six ceremonies
# --------------------------------------------------------------------------


def test_countersign_takes_a_named_admin_check(issuer_key, resolver):
    ain, root = subject()
    made = A.countersign(
        issuer_key, attester=ISSUER, check="voice_check", ain=ain, issuer=ISSUER,
        root_key=root.public_key, verified_at=T,
    )
    assert made["evidence"] == "voice_check"
    A.verify_anchor(made, ain=ain, issuer=ISSUER, root_key=root.public_key, resolver=resolver)
    with pytest.raises(EncodingError):
        A.countersign(
            issuer_key, attester=ISSUER, check="looked_fine", ain=ain, issuer=ISSUER,
            root_key=root.public_key,
        )


def test_a_linked_account_is_a_signed_post_the_node_fetched(issuer_key, resolver):
    ain, root = subject()
    posted = A.link_proof_text(root, ain=ain, issuer=ISSUER, account="github:holder")
    page = f"my gist\n\n{posted}\nthanks for reading\n"
    made = A.link_account(
        issuer_key, attester=ISSUER, account="github:holder", fetched_text=page,
        ain=ain, issuer=ISSUER, root_key=root.public_key, verified_at=T,
    )
    assert made["evidence"] == "github:holder"
    A.verify_anchor(made, ain=ain, issuer=ISSUER, root_key=root.public_key, resolver=resolver)
    # The post names another account, or is signed by someone else, or is absent.
    with pytest.raises(SignatureError):
        A.verify_link_proof(page, ain=ain, issuer=ISSUER, root_key=root.public_key, account="github:other")
    stranger = A.link_proof_text(fx.new_key(), ain=ain, issuer=ISSUER, account="github:holder")
    with pytest.raises(SignatureError):
        A.verify_link_proof(stranger, ain=ain, issuer=ISSUER, root_key=root.public_key, account="github:holder")
    lines = posted.splitlines()
    forged = "\n".join([lines[0], lines[1], keys.b64u_encode(bytes(64))])
    with pytest.raises(SignatureError):
        A.verify_link_proof(forged, ain=ain, issuer=ISSUER, root_key=root.public_key, account="github:holder")
    with pytest.raises(EncodingError):
        A.verify_link_proof("nothing here", ain=ain, issuer=ISSUER, root_key=root.public_key, account="github:holder")


def test_a_vouch_is_signed_by_a_real_member_and_accepted_by_the_node(issuer_key):
    ain, root = subject()
    voucher = fx.make_holder(issuer_key=issuer_key, issuer=ISSUER, stage="real")
    made = A.sign_vouch(
        voucher.root, voucher_ain=voucher.ain, ain=ain, issuer=ISSUER,
        root_key=root.public_key, verified_at=T,
    )
    accepted = A.accept_vouch(
        made, voucher_payload=voucher.card["payload"], voucher_issuer=ISSUER,
        ain=ain, issuer=ISSUER, root_key=root.public_key, at=fx.NOW, barred=False,
    )
    assert accepted["attester"] == voucher.ain
    assert accepted["evidence"] == voucher.root.public_key
    common = dict(ain=ain, issuer=ISSUER, root_key=root.public_key, at=fx.NOW)

    local = fx.make_holder(issuer_key=issuer_key, issuer=ISSUER, stage="verified")
    from_local = A.sign_vouch(local.root, voucher_ain=local.ain, ain=ain, issuer=ISSUER, root_key=root.public_key, verified_at=T)
    with pytest.raises(PolicyError, match="only REAL members vouch"):
        A.accept_vouch(from_local, voucher_payload=local.card["payload"], voucher_issuer=ISSUER, barred=False, **common)
    with pytest.raises(PolicyError, match="may not vouch"):
        A.accept_vouch(made, voucher_payload=voucher.card["payload"], voucher_issuer=ISSUER, barred=True, **common)
    with pytest.raises(PolicyError, match="another AIN"):
        A.accept_vouch(made, voucher_payload=local.card["payload"], voucher_issuer=ISSUER, barred=False, **common)
    with pytest.raises(PolicyError, match="own issuer"):
        A.accept_vouch(made, voucher_payload=voucher.card["payload"], voucher_issuer=fx.ISSUER_B, barred=False, **common)
    rekeyed = {**voucher.card["payload"], "root_key": fx.new_key().public_key}
    with pytest.raises(SignatureError):
        A.accept_vouch(made, voucher_payload=rekeyed, voucher_issuer=ISSUER, barred=False, **common)


def test_play_history_is_earned_from_the_places_own_signed_days(official_key, resolver):
    ain, root = subject()
    stamp = days_after(T, 30)

    def day(offset, minutes=150, flags=()):
        date = days_after(stamp, -offset)[:10]
        return A.play_event(
            official_key, ain=ain, issuer=ISSUER, place=PLACE, day=date,
            active_minutes=minutes, flags=flags,
        )

    events = [day(offset) for offset in range(1, 6)]  # 5 days x 150 min = 750
    made = A.play_history(
        official_key, attester=OFFICIAL, place=PLACE, events=events, ain=ain,
        issuer=ISSUER, root_key=root.public_key, verified_at=stamp,
    )
    assert made["evidence"] == PLACE
    A.verify_anchor(made, ain=ain, issuer=ISSUER, root_key=root.public_key, resolver=resolver)

    common = dict(attester=OFFICIAL, place=PLACE, ain=ain, issuer=ISSUER, root_key=root.public_key, verified_at=stamp)
    with pytest.raises(PolicyError, match="needs 600 over 5"):
        A.play_history(official_key, events=events[:4], **common)
    with pytest.raises(PolicyError, match="needs 600 over 5"):
        A.play_history(official_key, events=[day(o, minutes=60) for o in range(1, 8)], **common)
    with pytest.raises(PolicyError, match="abuse flags"):
        A.play_history(official_key, events=events + [day(9, flags=("cheating",))], **common)
    with pytest.raises(PolicyError, match="repeats"):
        A.play_history(official_key, events=events + [day(1)], **common)
    forged = A.play_event(fx.new_key(), ain=ain, issuer=ISSUER, place=PLACE, day=stamp[:10], active_minutes=600)
    with pytest.raises(SignatureError):
        A.play_history(official_key, events=events + [forged], **common)
    # Days older than the window do not count toward it.
    old = [day(offset) for offset in range(100, 105)]
    with pytest.raises(PolicyError):
        A.play_history(official_key, events=old, **common)
    with pytest.raises(EncodingError):
        day(1, flags=("being_rude",))


def test_a_passkey_names_its_credential_and_nothing_else(issuer_key, resolver):
    ain, root = subject()
    credential = bytes(range(40))
    made = A.passkey(
        issuer_key, attester=ISSUER, credential_id=credential, ain=ain, issuer=ISSUER,
        root_key=root.public_key, verified_at=T,
    )
    assert made["evidence"] == "webauthn:" + keys.b64u_encode(credential)
    A.verify_anchor(made, ain=ain, issuer=ISSUER, root_key=root.public_key, resolver=resolver)
    for wrong in (b"short", bytes(200)):
        with pytest.raises(EncodingError):
            A.passkey_evidence(wrong)
    assert points([made], ain, root).total == 25


def test_an_onion_anchor_takes_the_holders_signed_answer_to_the_nodes_nonce(issuer_key, resolver):
    ain, root = subject()
    address, onion_key = fx.onion_issuer()
    nonce = "n-" + keys.b64u_encode(b"\x07" * 16)
    proof = A.onion_proof(onion_key, onion=address, nonce=nonce, proved_at=T)
    made = A.onion(
        issuer_key, attester=ISSUER, onion_address=address, proof=proof, nonce=nonce,
        ain=ain, issuer=ISSUER, root_key=root.public_key, verified_at=T,
    )
    assert made["evidence"] == address
    A.verify_anchor(made, ain=ain, issuer=ISSUER, root_key=root.public_key, resolver=resolver)
    common = dict(attester=ISSUER, ain=ain, issuer=ISSUER, root_key=root.public_key)
    with pytest.raises(PolicyError, match="another nonce"):
        A.onion(issuer_key, onion_address=address, proof=proof, nonce="other", verified_at=T, **common)
    with pytest.raises(PolicyError, match="old"):
        A.onion(issuer_key, onion_address=address, proof=proof, nonce=nonce, verified_at=days_after(T, 1), **common)
    other_address, _ = fx.onion_issuer()
    with pytest.raises(PolicyError):
        A.onion(issuer_key, onion_address=other_address, proof=proof, nonce=nonce, verified_at=T, **common)
    with pytest.raises(SignatureError):
        A.onion_proof(fx.new_key(), onion=address, nonce=nonce)
    tampered = {"proof": {**proof["proof"], "proved_at": days_after(T, 0.001)}, "sig": proof["sig"]}
    with pytest.raises(SignatureError):
        A.onion(issuer_key, onion_address=address, proof=tampered, nonce=nonce, verified_at=T, **common)


# --------------------------------------------------------------------------
# cards: the writer earns the stage, the reader recomputes it
# --------------------------------------------------------------------------


def real_card(issuer_key, official_key, *, play_days=None):
    """A card made REAL by a linked account (node) plus play history (OpenMAG)."""
    def build(ain, root):
        return [
            anchor(issuer_key, "linked_account", ain=ain, root=root),
            anchor(official_key, "play_history", attester=OFFICIAL, ain=ain, root=root,
                   lifetime_days=play_days),
        ]
    return build


def store(policy_stage="verified"):
    return {ISSUER: IssuerPolicy(honor="full", min_stage=policy_stage)}


def test_mint_computes_real_from_the_anchors(issuer_key, official_key, resolver):
    holder = fx.make_holder(
        issuer_key=issuer_key, issuer=ISSUER, anchors=real_card(issuer_key, official_key),
        anchor_keys=resolver,
    )
    assert holder.stage == "real"
    assert len(holder.card["payload"]["anchors"]) == 2
    result = verify_card(
        holder.card, issuer_keys=resolver(ISSUER), trust_store=store("real"),
        now=fx.NOW, anchor_keys=resolver,
    )
    assert result.outcome is Outcome.VALID
    assert (result.stage, result.anchor_points) == ("real", 100)


def test_mint_refuses_a_stage_the_anchors_do_not_earn(issuer_key, official_key, resolver):
    def weak(ain, root):
        return [anchor(issuer_key, "passkey", ain=ain, root=root)]

    holder = fx.make_holder(issuer_key=issuer_key, issuer=ISSUER, anchors=weak)
    assert holder.stage == "verified"
    payload = holder.card["payload"]
    common = dict(
        issuer_key=issuer_key, issuer=ISSUER, ain=payload["ain"], root_key=payload["root_key"],
        bound_at=payload["bound_at"], binding_sig=payload["binding_sig"],
        issued_at=fx.ISSUED_AT,
    )
    with pytest.raises(PolicyError, match="disagrees with the anchors"):
        card_mod.mint(stage="real", anchors=payload["anchors"], **common)
    strong = [anchor(issuer_key, "countersign", ain=payload["ain"], root=_RootProxy(payload["root_key"]))]
    with pytest.raises(PolicyError, match="disagrees with the anchors"):
        card_mod.mint(stage="verified", anchors=strong, **common)
    # Real without anchors is the onion-era shape, and only on request.
    with pytest.raises(PolicyError, match="legacy_real"):
        card_mod.mint(stage="real", **common)
    assert card_mod.mint(stage="real", legacy_real=True, **common)["payload"]["stage"] == "real"


class _RootProxy:
    """Only `public_key` is read when building a statement for a root key."""

    def __init__(self, public_key: str) -> None:
        self.public_key = public_key


def test_mint_verifies_every_anchor_before_it_signs(issuer_key, official_key, resolver):
    holder = fx.make_holder(issuer_key=issuer_key, issuer=ISSUER)
    payload = holder.card["payload"]
    root = _RootProxy(payload["root_key"])
    common = dict(
        issuer_key=issuer_key, issuer=ISSUER, ain=payload["ain"], root_key=payload["root_key"],
        bound_at=payload["bound_at"], binding_sig=payload["binding_sig"], issued_at=fx.ISSUED_AT,
    )
    from_official = anchor(official_key, "play_history", attester=OFFICIAL, ain=payload["ain"], root=root)
    with pytest.raises(PolicyError, match="no key set"):
        card_mod.mint(anchors=[from_official], **common)
    assert card_mod.mint(anchors=[from_official], anchor_keys=resolver, **common)
    forged = {**anchor(issuer_key, "countersign", ain=payload["ain"], root=root), "sig": keys.b64u_encode(bytes(64))}
    with pytest.raises(SignatureError):
        card_mod.mint(anchors=[forged], **common)
    future = anchor(issuer_key, "countersign", ain=payload["ain"], root=root, at=days_after(fx.ISSUED_AT, 1))
    with pytest.raises(PolicyError, match="after this card's issued_at"):
        card_mod.mint(anchors=[future], **common)
    with pytest.raises(PolicyError, match="registered payload member"):
        card_mod.mint(payload_extensions={"anchors": []}, **common)
    too_many = [
        anchor(issuer_key, "linked_account", evidence=f"github:h{i}", ain=payload["ain"], root=root)
        for i in range(A.MAX_ANCHORS + 1)
    ]
    with pytest.raises(AidaIdError):
        card_mod.mint(anchors=too_many, **common)


def test_an_expired_anchor_drops_real_to_local_at_an_offline_verifier(issuer_key, official_key, resolver):
    holder = fx.make_holder(
        issuer_key=issuer_key, issuer=ISSUER, anchors=real_card(issuer_key, official_key, play_days=10),
        anchor_keys=resolver,
    )
    assert holder.stage == "real"
    nine = days_after(T, 9)
    before = verify_card(holder.card, issuer_keys=fx.key_set(ISSUER, issuer_key, resolved_at=nine),
                         trust_store=store("real"), now=nine, anchor_keys=resolver)
    assert (before.outcome, before.stage) == (Outcome.VALID, "real")
    after = verify_card(holder.card, issuer_keys=fx.key_set(ISSUER, issuer_key, resolved_at=days_after(T, 11)),
                        trust_store=store("real"), now=days_after(T, 11), anchor_keys=resolver)
    assert after.outcome is Outcome.UNHONORED
    assert (after.stage, after.anchor_points) == ("verified", 50)
    assert "is now verified" in after.failure.detail
    # At a door that only needs `verified` the same card still gets in, as LOCAL.
    lenient = verify_card(holder.card, issuer_keys=fx.key_set(ISSUER, issuer_key, resolved_at=days_after(T, 11)),
                          trust_store=store("verified"), now=days_after(T, 11), anchor_keys=resolver)
    assert (lenient.outcome, lenient.stage) == (Outcome.VALID, "verified")


def test_a_revoked_anchor_drops_real_to_local_when_the_chain_is_consulted(issuer_key, official_key, resolver):
    holder = fx.make_holder(
        issuer_key=issuer_key, issuer=ISSUER, anchors=real_card(issuer_key, official_key), anchor_keys=resolver,
    )
    linked = holder.card["payload"]["anchors"][0]
    revocations = {A.natural_key(linked): fx.NOW}
    stale = verify_card(holder.card, issuer_keys=resolver(ISSUER), trust_store=store("real"),
                        now=fx.NOW, anchor_keys=resolver)
    assert (stale.stage, stale.anchors_current) == ("real", False)
    assert any("revocations were not consulted" in w for w in stale.warnings)
    current = verify_card(holder.card, issuer_keys=resolver(ISSUER), trust_store=store("real"),
                          now=fx.NOW, anchor_keys=resolver,
                          anchor_revocations=lambda issuer, ain: revocations)
    assert (current.outcome, current.stage, current.anchors_current) == (Outcome.UNHONORED, "verified", True)
    # A re-attestation after the revocation counts again.
    assert A.score([{**linked, "verified_at": days_after(fx.NOW, 1)}], at=days_after(fx.NOW, 2),
                   ain=holder.ain, root_key=holder.root.public_key, revoked=revocations).total == 50


def test_a_verifier_never_raises_a_stage(issuer_key):
    """A `verified` card carrying anchors that would score 100 stays verified."""
    holder = fx.make_holder(issuer_key=issuer_key, issuer=ISSUER)
    document = holder.card
    document["payload"]["anchors"] = [
        anchor(issuer_key, "countersign", ain=holder.ain, root=holder.root)
    ]
    document["signature"] = issuer_key.sign(
        card_mod.TAG_CARD, card_mod.signed_region(document), signer=Signer.ISSUER_KEY
    )
    result = verify_card(document, issuer_keys=fx.key_set(ISSUER, issuer_key), trust_store=store("real"), now=fx.NOW)
    assert (result.outcome, result.stage) == (Outcome.UNHONORED, "verified")
    assert A.effective_stage(document["payload"], at=fx.NOW) == "verified"


def test_an_anchor_whose_signature_fails_counts_for_nothing(issuer_key, official_key, resolver):
    """An issuer that signed a card over a broken anchor: the card verifies, the anchor does not count."""
    holder = fx.make_holder(issuer_key=issuer_key, issuer=ISSUER, anchors=real_card(issuer_key, official_key), anchor_keys=resolver)
    document = holder.card
    document["payload"]["anchors"][0]["sig"] = keys.b64u_encode(bytes(64))
    document["signature"] = issuer_key.sign(
        card_mod.TAG_CARD, card_mod.signed_region(document), signer=Signer.ISSUER_KEY
    )
    result = verify_card(document, issuer_keys=resolver(ISSUER), trust_store=store("real"), now=fx.NOW, anchor_keys=resolver)
    assert (result.outcome, result.stage, result.anchor_points) == (Outcome.UNHONORED, "verified", 50)
    assert any("does not count" in w for w in result.warnings)


def test_an_attester_the_verifier_cannot_resolve_counts_on_the_issuers_word(issuer_key, official_key, resolver):
    holder = fx.make_holder(issuer_key=issuer_key, issuer=ISSUER, anchors=real_card(issuer_key, official_key), anchor_keys=resolver)
    result = verify_card(holder.card, issuer_keys=resolver(ISSUER), trust_store=store("real"), now=fx.NOW)
    assert (result.outcome, result.stage) == (Outcome.VALID, "real")
    assert any("counted on the issuer's signature" in w for w in result.warnings)


def test_a_malformed_anchor_is_a_step_five_rejection(issuer_key):
    holder = fx.make_holder(issuer_key=issuer_key, issuer=ISSUER)
    document = holder.card
    document["payload"]["anchors"] = [{"kind": "countersign"}]
    document["signature"] = issuer_key.sign(
        card_mod.TAG_CARD, card_mod.signed_region(document), signer=Signer.ISSUER_KEY
    )
    result = verify_card(document, issuer_keys=fx.key_set(ISSUER, issuer_key), trust_store=store(), now=fx.NOW)
    assert result.outcome is Outcome.INVALID
    assert result.failure.step == 5


# --------------------------------------------------------------------------
# backward compatibility
# --------------------------------------------------------------------------


def test_an_onion_era_card_is_still_real_and_still_loads(issuer_key):
    """No `anchors` member: the card's stage is read exactly as the issuer asserted it."""
    legacy = fx.make_holder(issuer_key=issuer_key, issuer=ISSUER, stage="real", legacy_real=True)
    assert "anchors" not in legacy.card["payload"]
    result = verify_card(legacy.card, issuer_keys=fx.key_set(ISSUER, issuer_key), trust_store=store("real"), now=fx.NOW)
    assert (result.outcome, result.stage, result.anchor_points) == (Outcome.VALID, "real", None)
    assert not any("anchor" in w for w in result.warnings)
    assert A.effective_stage(legacy.card["payload"], at=fx.NOW) == "real"
    card_mod.Card.model_validate(legacy.card)


def test_a_card_with_anchors_still_verifies_for_a_reader_that_ignores_them(issuer_key, official_key, resolver):
    """Section 4.8: a pre-revision reader preserves `anchors`, covers it with the
    signature and acts on its `stage` alone. The signature region is the raw
    document, so the member is covered and verification passes."""
    holder = fx.make_holder(issuer_key=issuer_key, issuer=ISSUER, anchors=real_card(issuer_key, official_key), anchor_keys=resolver)
    ok = keys.verify(
        issuer_key.public_key, holder.card["signature"], card_mod.TAG_CARD,
        card_mod.signed_region(holder.card), signer=Signer.ISSUER_KEY,
    )
    assert ok
    stripped = {**holder.card, "payload": {k: v for k, v in holder.card["payload"].items() if k != "anchors"}}
    assert not keys.verify(
        issuer_key.public_key, holder.card["signature"], card_mod.TAG_CARD,
        card_mod.signed_region(stripped), signer=Signer.ISSUER_KEY,
    )


# --------------------------------------------------------------------------
# the ledger
# --------------------------------------------------------------------------


@pytest.fixture
def node(tmp_path, issuer_key):
    """An issuer with one enrolled subject: genesis on the chain, nothing else."""
    clock = {"now": fx.ISSUED_AT}
    node = Issuer(
        issuer=ISSUER, issuer_key=issuer_key, store=tmp_path / "claims",
        ledger=tmp_path / "ledger", clock=lambda: clock["now"],
    )
    node.clock = clock
    return node


def enrol(node, issuer_key) -> fx.Holder:
    holder = fx.make_holder(issuer_key=issuer_key, issuer=ISSUER)
    payload = holder.card["payload"]
    node.ledger.append(
        holder.ain, "binding",
        {
            "issuer": ISSUER, "root_key": payload["root_key"], "generation": 1,
            "bound_at": payload["bound_at"], "binding_sig": payload["binding_sig"],
        },
        key=issuer_key, ts=fx.ISSUED_AT,
    )
    return holder


def test_the_ledger_records_every_gain_and_loss_with_its_score(node, issuer_key, official_key, resolver):
    holder = enrol(node, issuer_key)
    linked = anchor(issuer_key, "linked_account", ain=holder.ain, root=holder.root)
    play = anchor(official_key, "play_history", attester=OFFICIAL, ain=holder.ain, root=holder.root)
    first = node.add_anchor(holder.ain, linked)
    second = node.add_anchor(holder.ain, play, anchor_keys=resolver)
    assert (first["detail"]["score"], first["detail"]["stage"]) == (50, "verified")
    assert (second["detail"]["score"], second["detail"]["stage"]) == (100, "real")
    node.clock["now"] = fx.NOW
    dropped = node.revoke_anchor(
        holder.ain, kind="play_history", attester=OFFICIAL, evidence=PLACE, reason="evidence_withdrawn"
    )
    assert (dropped["detail"]["score"], dropped["detail"]["stage"]) == (50, "verified")
    verdict = verify_chain(node.ledger.read(holder.ain), key_set=node.key_set, subject=holder.ain)
    assert verdict.events[-3:] == ("anchor_added", "anchor_added", "anchor_revoked")
    assert [a["kind"] for a in verdict.anchors] == ["linked_account"]
    assert verdict.revocations_for(ISSUER, holder.ain) == {("play_history", OFFICIAL, PLACE): fx.NOW}
    # The node attested by OpenMAG is not on this chain's key set: recorded, not trusted.
    assert any(item.endswith(".anchor.sig") for item in verdict.unverified)
    assert verdict.anchor_score(fx.NOW).stage == "verified"
    with pytest.raises(PolicyError):
        verdict.revocations_for(ISSUER, fx.new_ain())


def test_expiry_is_written_into_the_chain_when_the_node_notices(node, issuer_key):
    holder = enrol(node, issuer_key)
    node.add_anchor(holder.ain, anchor(issuer_key, "countersign", ain=holder.ain, root=holder.root, lifetime_days=5))
    node.clock["now"] = days_after(T, 6)
    blocks = node.expire_anchors(holder.ain)
    assert [(b["detail"]["reason"], b["detail"]["stage"]) for b in blocks] == [("expired", "verified")]
    assert node.expire_anchors(holder.ain) == []


def _tamper(node, holder, event, detail, ts):
    blocks = node.ledger.read(holder.ain)
    body = make_block(
        index=len(blocks), subject=holder.ain, issuer_key_id=node.issuer_key_id,
        event=event, detail=detail, ts=ts, prev_hash=blocks[-1]["hash"],
    )
    return blocks + [seal_block(body, node.issuer_key)]


def test_a_recorded_score_the_chain_does_not_compute_is_refused(node, issuer_key):
    holder = enrol(node, issuer_key)
    made = anchor(issuer_key, "passkey", ain=holder.ain, root=holder.root)
    for score, stage in ((100, "real"), (25, "real"), (0, "verified")):
        chain = _tamper(node, holder, "anchor_added", {
            "issuer": ISSUER, "root_key": holder.root.public_key, "anchor": made,
            "score": score, "stage": stage,
        }, fx.ISSUED_AT)
        with pytest.raises(ChainError, match="the chain computes 25"):
            verify_chain(chain, key_set=node.key_set, subject=holder.ain)


def test_the_chain_refuses_what_an_anchor_block_must_not_be(node, issuer_key):
    holder = enrol(node, issuer_key)
    made = anchor(issuer_key, "countersign", ain=holder.ain, root=holder.root)
    good = {"issuer": ISSUER, "root_key": holder.root.public_key, "anchor": made, "score": 100, "stage": "real"}
    cases = {
        "another root key": {**good, "root_key": fx.new_key().public_key},
        "another issuer": {**good, "issuer": fx.ISSUER_B},
        "a forged anchor": {**good, "anchor": {**made, "sig": keys.b64u_encode(bytes(64))}},
    }
    for label, detail in cases.items():
        with pytest.raises(ChainError):
            verify_chain(_tamper(node, holder, "anchor_added", detail, fx.ISSUED_AT),
                         key_set=node.key_set, subject=holder.ain)
    forged_vouch = {**vouch(holder.ain, holder.root), "sig": keys.b64u_encode(bytes(64))}
    with pytest.raises(ChainError):
        verify_chain(_tamper(node, holder, "anchor_added", {**good, "anchor": forged_vouch, "score": 40, "stage": "verified"}, fx.ISSUED_AT),
                     key_set=node.key_set, subject=holder.ain)
    # Revoking what was never added, and re-adding what was revoked.
    with pytest.raises(ChainError, match="not an active anchor"):
        verify_chain(_tamper(node, holder, "anchor_revoked", {
            "kind": "countersign", "attester": ISSUER, "evidence": "voice_check",
            "revoked_at": fx.ISSUED_AT, "reason": "abuse", "score": 0, "stage": "verified",
        }, fx.ISSUED_AT), key_set=node.key_set, subject=holder.ain)
    node.add_anchor(holder.ain, made)
    node.clock["now"] = fx.NOW
    node.revoke_anchor(holder.ain, kind="countersign", attester=ISSUER, evidence="voice_check", reason="abuse")
    with pytest.raises(ChainError, match="re-attested, never re-added"):
        verify_chain(_tamper(node, holder, "anchor_added", good, fx.NOW), key_set=node.key_set, subject=holder.ain)
    with pytest.raises(ChainError):
        verify_chain(_tamper(node, holder, "anchor_revoked", {
            "kind": "countersign", "attester": ISSUER, "evidence": "voice_check",
            "revoked_at": fx.NOW, "reason": "because", "score": 0, "stage": "verified",
        }, fx.NOW), key_set=node.key_set, subject=holder.ain)


def test_the_writer_cannot_append_an_anchor_its_reader_would_refuse(node, issuer_key):
    holder = enrol(node, issuer_key)
    with pytest.raises(SignatureError):
        node.add_anchor(holder.ain, anchor(issuer_key, "countersign", ain=holder.ain, root=fx.new_key()))
    with pytest.raises(PolicyError):
        node.revoke_anchor(holder.ain, kind="onion", attester=ISSUER, evidence=fx.onion_issuer()[0], reason="abuse")
    assert [b["event"] for b in node.ledger.read(holder.ain)] == ["binding"]


# --------------------------------------------------------------------------
# vouch abuse
# --------------------------------------------------------------------------


def test_vouching_for_an_abuser_costs_the_voucher_and_bars_them(node, issuer_key, tmp_path):
    trust = TrustStore(tmp_path / "trust")
    trust.set_honor(ISSUER, "full", decided_by=fx.operator_ain(), min_stage="verified")
    holder = enrol(node, issuer_key)
    vouchers = [enrol(node, issuer_key) for _ in range(2)]
    for voucher in vouchers:
        trust.open_row(ISSUER, voucher.ain, now=fx.ISSUED_AT)
        trust.apply(ISSUER, voucher.ain, event="grant", to=5, granted_by=fx.operator_ain(), now=fx.ISSUED_AT)
        node.add_anchor(holder.ain, vouch(holder.ain, holder.root, voucher_key=voucher.root, voucher_ain=voucher.ain))
    node.add_anchor(holder.ain, anchor(issuer_key, "passkey", ain=holder.ain, root=holder.root))
    assert node.chain_verdict(holder.ain).anchor_score(fx.ISSUED_AT).total == 105

    node.clock["now"] = fx.NOW
    blocks, events = node.revoke_for_abuse(holder.ain, trust)
    assert [b["detail"]["reason"] for b in blocks] == ["abuse"] * 3
    assert blocks[-1]["detail"]["stage"] == "verified"
    assert [(e.ain, e.event, e.old, e.new) for e in events] == [
        (v.ain, "vouch_abuse", 5, 2) for v in vouchers
    ]
    for voucher in vouchers:
        assert trust.trust(ISSUER, voucher.ain) == 2
        assert A.vouch_barred(trust, issuer=ISSUER, voucher_ain=voucher.ain, at=fx.NOW)
        assert not A.vouch_barred(trust, issuer=ISSUER, voucher_ain=voucher.ain, at=days_after(fx.NOW, 366))
        chain = node.ledger.read(voucher.ain)
        assert chain[-1]["event"] == "trust_event"
        assert chain[-1]["detail"] == {"event": "vouch_abuse", "granted_by": "automatic", "new": 2, "old": 5}
        verify_chain(chain, key_set=node.key_set, subject=voucher.ain)
    # Who vouched is answerable from the abuser's own chain, after the revocation.
    added = [b for b in node.ledger.read(holder.ain) if b["event"] == "anchor_added" and b["detail"]["anchor"]["kind"] == "vouch"]
    assert {b["detail"]["anchor"]["attester"] for b in added} == {v.ain for v in vouchers}


def test_the_penalty_is_recorded_even_at_zero_and_opens_a_missing_row(tmp_path):
    trust = TrustStore(tmp_path / "trust")
    trust.set_honor(ISSUER, "full", decided_by=fx.operator_ain(), min_stage="verified")
    ain, root = subject()
    stranger_ain = fx.new_ain()
    vouched = [vouch(ain, root, voucher_ain=stranger_ain)]
    events = A.penalize_vouchers(trust, issuer=ISSUER, anchors=vouched, at=fx.NOW)
    assert [(e.old, e.new) for e in events] == [(0, 0)]
    assert A.vouch_barred(trust, issuer=ISSUER, voucher_ain=stranger_ain, at=fx.NOW)


# --------------------------------------------------------------------------
# the door: min_stage keeps working, and the to-do list names the anchors
# --------------------------------------------------------------------------


@pytest.fixture
def door_store(tmp_path, issuer_key):
    trust = TrustStore(tmp_path / "door")
    trust.set_honor(ISSUER, "full", decided_by=fx.operator_ain(), min_stage="verified")
    return trust


def real_door():
    return PlaceRequirement(
        place_id="discord:guild/1", label="Real room", min_stage="verified",
        accepted_issuers={ISSUER: IssuerFloor(min_stage="real")},
    )


def test_the_to_do_list_names_the_anchors_the_card_could_add(door_store, issuer_key, resolver):
    def some(ain, root):
        return [vouch(ain, root), anchor(issuer_key, "passkey", ain=ain, root=root)]

    holder = fx.make_holder(issuer_key=issuer_key, issuer=ISSUER, anchors=some)
    door_store.open_row(ISSUER, holder.ain, now=fx.NOW)
    # A card-only door, so the test is about the policy and not the login
    # protocol; freshness is supplied because such a door requires it.
    result = check_admission(
        holder.card, PlaceRequirement(**{**real_door().__dict__, "allow_card_only": True}),
        door_store, issuer_keys=resolver, now=fx.NOW,
        generation_source=lambda _i, _a: 1,
    )
    assert result.decision is Admission.DENIED
    todo = list(result.todo)
    assert todo[0].startswith("earn enough trust from anchors")
    assert todo[1].startswith("earn REAL trust from anchors: you have 65 of 100 points")
    named = " | ".join(todo[2:])
    assert "countersign" in named and "Tor onion" in named and "vouch" in named
    assert "link an account" in named and "play on an official place" in named
    # The passkey is spent (25 of 25): the list does not offer it again.
    assert "passkey" not in named
    assert "prove ownership of a Tor onion address" not in " ".join(todo)


def test_a_real_card_clears_a_real_floor_and_a_lapsed_one_does_not(door_store, issuer_key, official_key, resolver):
    holder = fx.make_holder(
        issuer_key=issuer_key, issuer=ISSUER, anchors=real_card(issuer_key, official_key, play_days=3),
        anchor_keys=resolver,
    )
    door_store.open_row(ISSUER, holder.ain, now=fx.NOW)
    place = PlaceRequirement(**{**real_door().__dict__, "allow_card_only": True})

    def at(now, keysets):
        return check_admission(
            holder.card, place, door_store, issuer_keys=keysets, now=now,
            anchor_keys=resolver, generation_source=lambda _i, _a: 1,
        )

    admitted = at(fx.NOW, resolver)
    assert admitted.decision is Admission.ADMITTED
    later = days_after(T, 4)
    lapsed = at(later, lambda issuer: fx.key_set(ISSUER, issuer_key, resolved_at=later))
    assert lapsed.decision is Admission.DENIED
    # `stage` is withheld from a presenter who proved no key (`_disclosable`);
    # the to-do list is what tells them the card fell back to LOCAL.
    assert lapsed.stage is None
    assert any("you have 50 of 100" in item for item in lapsed.todo)
    assert any("play on an official place" in item for item in lapsed.todo)


# --------------------------------------------------------------------------
# the v0 package carries its own copy of the table; it must not drift
# --------------------------------------------------------------------------


def test_the_v0_table_is_the_v1_table():
    """`identity/anchors.py` shares no code with `aida_id`, by design, so the
    weights are written twice. This is what makes the second copy a program
    rather than a promise (code-that-holds, practice 4)."""
    from identity import anchors as v0

    assert v0.THRESHOLD == A.THRESHOLD
    assert v0.KINDS == A.KINDS
    for kind, (points, cap, strength, lifetime, text) in v0.TABLE.items():
        rule = A.RULES[kind]
        assert (points, cap, strength, lifetime, text) == (
            rule.points, rule.cap, rule.strength, rule.max_lifetime_days, rule.todo,
        ), kind
    assert v0.REVOKE_REASONS == A.REVOKE_REASONS


def test_a_provisional_issuers_word_does_not_count_for_an_anchor(issuer_key, official_key, resolver):
    """Section 8.3: for an issuer honored `provisional`, only anchors the verifier
    can check itself count. The same card is REAL from a `full` issuer."""
    holder = fx.make_holder(issuer_key=issuer_key, issuer=ISSUER, anchors=real_card(issuer_key, official_key), anchor_keys=resolver)
    provisional = {ISSUER: IssuerPolicy(honor="provisional", min_stage="real")}
    unresolved = verify_card(holder.card, issuer_keys=resolver(ISSUER), trust_store=provisional, now=fx.NOW)
    assert (unresolved.outcome, unresolved.stage, unresolved.anchor_points) == (Outcome.UNHONORED, "verified", 50)
    assert any("honored provisional" in w for w in unresolved.warnings)
    checked = verify_card(holder.card, issuer_keys=resolver(ISSUER), trust_store=provisional, now=fx.NOW, anchor_keys=resolver)
    assert (checked.outcome, checked.stage) == (Outcome.VALID, "real")
