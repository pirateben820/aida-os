"""
The registry's job is that no signature exists without a tag and no tag
covers two message shapes. These tests exercise both halves: the construction
of the signing bytes, and the closure of every member set against it.
"""
from __future__ import annotations

import pytest

from aida_id.errors import MemberSetError, PolicyError
from aida_id.jcs import canonicalize
from aida_id.tags import (
    require_keyed,
    require_unkeyed,
    DOMAIN_LABELS,
    LABEL_ACTOR,
    LABEL_CLAIM_CODE,
    LABEL_FPR,
    LABEL_GFPR,
    LABEL_SESSION,
    REGISTRY,
    SEPARATOR,
    SIGNATURE_TAGS,
    TAG_AGREEMENT,
    TAG_ANCHOR,
    TAG_BINDING,
    TAG_CARD,
    TAG_CLAIM,
    TAG_CANCEL,
    TAG_DEVICE_REVOKE,
    TAG_KEYCHAIN,
    TAG_LEDGER,
    TAG_LINK_PROOF,
    TAG_ONION_PROOF,
    TAG_PLAY,
    TAG_REBIND,
    TAG_WITHDRAWAL,
    Signer,
    check_members,
    check_signer,
    label_preimage,
    row,
    signing_bytes,
)

CLOSED_TAGS = [tag for tag, entry in REGISTRY.items() if entry.closed]


def sample(tag: str) -> dict:
    """A minimally well-formed object for `tag`, honouring any fixed literal."""
    entry = REGISTRY[tag]
    return {
        member: entry.literals.get(member, f"value:{member}")
        for member in entry.members
    }


def test_the_registry_is_twenty_one_tags_and_five_labels():
    """Charter v1.7 §3.1/§3.2: twenty-one signature tags, five domain labels.

    v1.7 adds the three anchor tags and no label; the v1.6 assertions below
    (the withdrawal row, the keyed labels) still hold and are kept.

    The counts moved for the first time since v1.2, and the charter requires
    every site stating them to move in the same round. This asserts the counts,
    the three new identifiers, the withdrawal row's closed member set, and --
    the part that stops an over-broad edit -- that `LABEL_FPR` is **still
    unkeyed**. Two of the five labels are keyed and three are not; a label that
    covered both constructions would be the same defect as a tag covering two
    message shapes.
    """
    assert len(REGISTRY) == 21
    assert len(SIGNATURE_TAGS) == 21
    assert len(DOMAIN_LABELS) == 5

    assert {TAG_ANCHOR, TAG_LINK_PROOF, TAG_PLAY} <= set(REGISTRY)
    anchor = row(TAG_ANCHOR)
    assert anchor.signers == (Signer.ATTESTER_KEY, Signer.VOUCHER_ROOT_KEY)
    assert anchor.members == (
        "ain", "issuer", "root_key", "kind", "attester", "key_id", "evidence",
        "verified_at", "expires_at",
    )
    assert anchor.closed
    assert row(TAG_LINK_PROOF).signers == (Signer.ROOT_KEY,)
    assert row(TAG_LINK_PROOF).members == ("ain", "issuer", "root_key", "account")
    assert row(TAG_PLAY).signers == (Signer.ATTESTER_KEY,)
    # A holder's onion anchor reuses the onion proof unchanged: no new row.
    assert row(TAG_ONION_PROOF).members == ("issuer", "nonce", "proved_at")

    assert TAG_WITHDRAWAL in REGISTRY
    withdrawal = row(TAG_WITHDRAWAL)
    assert withdrawal.signers == (Signer.ISSUER_KEY,)
    assert withdrawal.members == ("ain", "issuer", "issuer_key_id", "withdrawn_at")
    assert withdrawal.closed
    assert withdrawal.section == "9.13"

    assert LABEL_GFPR in DOMAIN_LABELS
    assert LABEL_ACTOR in DOMAIN_LABELS
    assert DOMAIN_LABELS[LABEL_GFPR].keyed is True
    assert DOMAIN_LABELS[LABEL_GFPR].key_name
    assert DOMAIN_LABELS[LABEL_ACTOR].keyed is True
    assert DOMAIN_LABELS[LABEL_ACTOR].key_name

    assert DOMAIN_LABELS[LABEL_FPR].keyed is False
    assert DOMAIN_LABELS[LABEL_FPR].key_name == ""
    assert DOMAIN_LABELS[LABEL_CLAIM_CODE].keyed is False
    assert DOMAIN_LABELS[LABEL_SESSION].keyed is False


def test_the_module_docstring_states_the_registry_counts():
    """A published count stated in two places is two places for it to go stale.

    `tags.py`'s opening sentence is one of the sites charter §3.1 requires to
    move in the same round as the tables. It moved once by hand and would have
    to again; this makes the next omission a test failure rather than a
    reviewer's finding.
    """
    import aida_id.tags as tags_module

    text = (tags_module.__doc__ or "").lower()
    assert "twenty-one signature tags" in text
    assert "five non-signature domain labels" in text
    assert "eighteen signature tags" not in text
    # The superseded counts, as counts. The ordinal "seventeenth" survives on
    # purpose: the module records *why* the seventeenth tag was refused a row
    # of its own, and that disposition is what tells a reader the registry
    # grows only when the registration rule says so.
    assert "seventeen signature tags" not in text
    assert "three non-signature domain labels" not in text


def test_every_row_is_documented_and_versioned():
    for tag, entry in REGISTRY.items():
        assert entry.tag == tag
        assert tag.startswith("aida-id.v1.")
        assert entry.signers, tag
        assert entry.purpose.strip(), tag
        assert entry.section.strip(), tag
        assert entry.members, tag
        assert len(set(entry.members)) == len(entry.members), tag


def test_labels_are_documented_and_disjoint_from_the_signature_tags():
    assert set(DOMAIN_LABELS) == {
        LABEL_FPR,
        LABEL_CLAIM_CODE,
        LABEL_SESSION,
        LABEL_GFPR,
        LABEL_ACTOR,
    }
    assert set(DOMAIN_LABELS).isdisjoint(REGISTRY)
    for label, entry in DOMAIN_LABELS.items():
        assert entry.label == label
        assert entry.purpose.strip()
        assert entry.section.strip()
        # A keyed label names the secret it is keyed under, and an unkeyed one
        # names none. A row that said "keyed" without saying under what would
        # be the written-and-never-read column D-2 removed from `TagRow`.
        assert bool(entry.key_name) is entry.keyed, label


def test_no_tag_contains_the_separator_byte():
    for tag in list(REGISTRY) + list(DOMAIN_LABELS):
        assert SEPARATOR not in tag.encode("utf-8")


def test_no_two_closed_rows_share_a_member_set():
    seen: dict[frozenset, str] = {}
    for tag in CLOSED_TAGS:
        members = REGISTRY[tag].member_set
        assert members not in seen, f"{tag} and {seen.get(members)} are indistinguishable"
        seen[members] = tag


@pytest.mark.parametrize("tag", CLOSED_TAGS)
def test_signing_bytes_is_tag_then_nul_then_jcs(tag):
    obj = sample(tag)
    produced = signing_bytes(tag, obj)
    assert produced == tag.encode("utf-8") + b"\x00" + canonicalize(obj)
    assert produced.startswith(tag.encode("utf-8"))
    assert produced[len(tag)] == 0


@pytest.mark.parametrize("tag", CLOSED_TAGS)
def test_missing_member_is_rejected(tag):
    obj = sample(tag)
    dropped = REGISTRY[tag].members[0]
    del obj[dropped]
    with pytest.raises(MemberSetError) as exc:
        signing_bytes(tag, obj)
    assert dropped in exc.value.message
    assert tag in exc.value.rule


@pytest.mark.parametrize("tag", CLOSED_TAGS)
def test_extra_member_is_rejected(tag):
    obj = sample(tag)
    obj["display_name"] = "Ben"
    with pytest.raises(MemberSetError) as exc:
        signing_bytes(tag, obj)
    assert "display_name" in exc.value.message


def test_right_members_under_the_wrong_tag_are_rejected():
    binding = sample(TAG_BINDING)
    signing_bytes(TAG_BINDING, binding)
    with pytest.raises(MemberSetError):
        signing_bytes(TAG_CLAIM, binding)


def test_a_ledger_block_is_not_a_keychain_block():
    block = sample(TAG_LEDGER)
    with pytest.raises(MemberSetError):
        signing_bytes(TAG_KEYCHAIN, block)


def test_the_card_extends_but_never_carries_its_own_signature():
    card = sample(TAG_CARD)
    card["experimental_hint"] = {"nested": [1, 2]}
    signing_bytes(TAG_CARD, card)

    card["signature"] = "value:signature"
    with pytest.raises(MemberSetError) as exc:
        signing_bytes(TAG_CARD, card)
    assert "signature" in exc.value.message


def test_the_card_still_requires_its_registered_members():
    card = sample(TAG_CARD)
    del card["payload"]
    with pytest.raises(MemberSetError) as exc:
        signing_bytes(TAG_CARD, card)
    assert "payload" in exc.value.message


def test_the_card_is_the_only_open_row():
    open_rows = [tag for tag, entry in REGISTRY.items() if not entry.closed]
    assert open_rows == [TAG_CARD]


def test_the_agreement_type_literal_is_enforced():
    agreement = sample(TAG_AGREEMENT)
    assert agreement["type"] == "agreement"
    signing_bytes(TAG_AGREEMENT, agreement)

    agreement["type"] = "guardians"
    with pytest.raises(MemberSetError) as exc:
        signing_bytes(TAG_AGREEMENT, agreement)
    assert "literal" in exc.value.rule


@pytest.mark.parametrize(
    "tag",
    ["aida-id.v1.logout", "aida-id.v2.card", "card", "", LABEL_FPR, None],
)
def test_an_unattributable_tag_is_refused(tag):
    with pytest.raises(PolicyError):
        row(tag)
    with pytest.raises(PolicyError):
        signing_bytes(tag, {"a": 1})


@pytest.mark.parametrize("obj", ["a string", b"raw bytes", 7, None, ["a", "list"]])
def test_signing_bytes_refuses_anything_that_is_not_an_object(obj):
    with pytest.raises(MemberSetError):
        signing_bytes(TAG_BINDING, obj)


def test_check_members_accepts_an_exact_row():
    check_members(TAG_BINDING, sample(TAG_BINDING))


def test_label_preimage_uses_the_same_construction():
    key_bytes = bytes(range(32))
    assert label_preimage(LABEL_FPR, key_bytes) == LABEL_FPR.encode() + b"\x00" + key_bytes

    code = "CLAIM-C1-ABCD"
    assert (
        label_preimage(LABEL_CLAIM_CODE, code)
        == LABEL_CLAIM_CODE.encode() + b"\x00" + code.encode()
    )

    session = {"b": 2, "a": 1}
    assert (
        label_preimage(LABEL_SESSION, session)
        == LABEL_SESSION.encode() + b"\x00" + canonicalize(session)
    )


def test_a_signature_tag_is_not_a_domain_label():
    with pytest.raises(PolicyError):
        label_preimage(TAG_CARD, b"anything")


def test_label_preimage_and_signing_bytes_never_collide():
    obj = sample(TAG_ONION_PROOF)
    assert signing_bytes(TAG_ONION_PROOF, obj) != label_preimage(LABEL_SESSION, obj)


# --------------------------------------------------------------------------
# D-2 (N5)  the `signers` column is read, not documentation
# --------------------------------------------------------------------------


def test_check_signer_accepts_a_role_the_row_names():
    check_signer(TAG_CARD, Signer.ISSUER_KEY)
    check_signer(TAG_BINDING, Signer.ROOT_KEY)
    check_signer(TAG_DEVICE_REVOKE, Signer.ROOT_KEY, Signer.DEVICE_KEY)


def test_check_signer_refuses_a_role_the_row_does_not_name():
    """The card row names the issuer key and nothing else."""
    with pytest.raises(PolicyError) as exc:
        check_signer(TAG_CARD, Signer.DEVICE_KEY)
    assert TAG_CARD in exc.value.message
    with pytest.raises(PolicyError):
        check_signer(TAG_DEVICE_REVOKE, Signer.ROOT_KEY, Signer.ISSUER_KEY)


def test_check_signer_refuses_an_empty_role_set():
    """An omitted argument must not silently weaken the check."""
    with pytest.raises(PolicyError):
        check_signer(TAG_CARD)


def test_check_signer_refuses_a_role_that_is_not_a_signer():
    """`Signer` is a str enum, so a bare string compares equal to a member;
    a malformed argument fails closed rather than matching by value."""
    with pytest.raises(PolicyError):
        check_signer(TAG_CARD, "issuer key")
    with pytest.raises(PolicyError):
        check_signer(TAG_CARD, None)


def test_check_signer_refuses_an_unattributable_tag():
    with pytest.raises(PolicyError):
        check_signer("aida-id.v1.logout", Signer.ISSUER_KEY)


def test_every_registry_row_has_a_reachable_signer_role():
    """Every row's own roles pass its own check -- the column is a closed set."""
    for tag, entry in REGISTRY.items():
        check_signer(tag, *entry.signers)
        for one in entry.signers:
            check_signer(tag, one)


# --------------------------------------------------------------------------
# D-5 (Ruling 5)  the `.device_revoke` signer column returns to two roles
# --------------------------------------------------------------------------


def test_the_device_revoke_row_names_only_the_root_and_device_roles():
    """Charter v1.5 §3.1: *root key, or an unrevoked device key other than the
    target*. The `guardians` authority left `device_revoked` altogether, so a
    row still naming `GUARDIAN_ROOT_KEY` would advertise a role no conforming
    block can carry -- a registry row and its call sites disagreeing, which is
    the F3 condition from the other side.

    The second half of the assertion is the guard against over-correcting:
    `Signer.GUARDIAN_ROOT_KEY` is untouched as an enum member and stays on
    `.rebind` and `.cancel`, where the guardian power the charter argues for
    actually lives.
    """
    assert REGISTRY[TAG_DEVICE_REVOKE].signers == (Signer.ROOT_KEY, Signer.DEVICE_KEY)
    check_signer(TAG_DEVICE_REVOKE, Signer.ROOT_KEY, Signer.DEVICE_KEY)
    with pytest.raises(PolicyError) as exc:
        check_signer(TAG_DEVICE_REVOKE, Signer.GUARDIAN_ROOT_KEY)
    assert "GUARDIAN_ROOT_KEY" in exc.value.message

    assert Signer.GUARDIAN_ROOT_KEY in REGISTRY[TAG_REBIND].signers
    assert Signer.GUARDIAN_ROOT_KEY in REGISTRY[TAG_CANCEL].signers
    check_signer(TAG_REBIND, Signer.GUARDIAN_ROOT_KEY)
    check_signer(TAG_CANCEL, Signer.GUARDIAN_ROOT_KEY)


def test_no_row_but_rebind_and_cancel_names_the_guardian_role():
    """The class sweep of the order, pinned: `GUARDIAN_ROOT_KEY` is a recovery
    role and nothing else. A future widening of any third row has to delete
    this line to land, which is the point of writing it down."""
    named = {tag for tag, entry in REGISTRY.items()
             if Signer.GUARDIAN_ROOT_KEY in entry.signers}
    assert named == {TAG_REBIND, TAG_CANCEL}


def test_the_device_revoke_purpose_no_longer_advertises_a_guardian_signer():
    """`purpose` is documentation, and documentation that contradicts the
    column beside it is how the column stops being read. It transcribes the
    charter's signer cell, so it narrows with it."""
    purpose = REGISTRY[TAG_DEVICE_REVOKE].purpose
    assert "guardian" not in purpose.lower()
    assert "root" in purpose.lower() and "device" in purpose.lower()


# --------------------------------------------------------------------------
# D-7, swept: a keyed/unkeyed distinction no construction consults
# --------------------------------------------------------------------------


def test_the_keyed_and_unkeyed_guards_refuse_each_others_labels():
    """`require_unkeyed` and `require_keyed` are the readers of `LabelRow.keyed`.

    Charter v1.6 §3.2 adds two **keyed** labels beside three unkeyed ones, and
    a plain digest under a keyed label is a lookup table rather than a
    pseudonym -- the defect the keyed construction exists to close, arriving by
    the other door. The pair also refuses the reverse: keying `aida-id.v1.fpr`
    would move every `issuer_key_id`, `device_id` and `revoked_by` the
    specification publishes.
    """
    assert require_unkeyed(LABEL_FPR).keyed is False
    assert require_unkeyed(LABEL_CLAIM_CODE).keyed is False
    assert require_keyed(LABEL_GFPR).key_name == "gfpr_key"
    assert require_keyed(LABEL_ACTOR).key_name == "actor_key"

    for keyed_label in (LABEL_GFPR, LABEL_ACTOR):
        with pytest.raises(PolicyError):
            require_unkeyed(keyed_label)
    for unkeyed_label in (LABEL_FPR, LABEL_CLAIM_CODE, LABEL_SESSION):
        with pytest.raises(PolicyError):
            require_keyed(unkeyed_label)


def test_every_label_construction_in_the_package_consults_its_row(monkeypatch):
    """The column is read at the construction, or it is decoration.

    This is `TagRow.signers` again, in this round's own new code: `keyed` and
    `key_name` were added to `LabelRow`, `require_unkeyed` and `require_keyed`
    were written and exported, `keys.py` imported both -- and **nothing in the
    package called either**, so a construction reaching for the wrong kind of
    label would have produced a digest that looked right. A guard nobody calls
    is a comment.

    Each construction is checked by making its own guard raise and asserting
    the refusal reaches the caller. Patching the name *in the consuming
    module* is the point: each imports the guard directly, so a construction
    that stopped calling it would keep passing a test that patched `tags`.
    """
    from aida_id import claim as claim_mod
    from aida_id import keys as keys_mod

    def boom(_label):
        raise PolicyError("the guard was consulted", rule="keyed vs unkeyed")

    key = keys_mod.SigningKey.generate()
    code = claim_mod.generate_code()

    monkeypatch.setattr(keys_mod, "require_unkeyed", boom)
    with pytest.raises(PolicyError):
        keys_mod.fingerprint(key.public_key)
    monkeypatch.undo()

    monkeypatch.setattr(keys_mod, "require_keyed", boom)
    with pytest.raises(PolicyError):
        keys_mod.guardian_fingerprint(b"\x11" * 32, key.public_key)
    monkeypatch.undo()

    monkeypatch.setattr(claim_mod, "require_unkeyed", boom)
    with pytest.raises(PolicyError):
        claim_mod.code_id(code)
