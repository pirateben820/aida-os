"""
The anchor rule against the paper's published vectors, V28-V34.

No value from `VECTORS.md` is written down here: every object, key, instant
and expected score is read from the file at run time, and the package's own
code is held to it. A vector the paper has not published yet is a skip.

* V28 / V29 -- an anchor statement signed by a node, and a vouch signed by a
  member's root key, each verifying through `anchors.verify_anchor`;
* V30 -- the posted link proof, verifying through `anchors.verify_link_proof`;
* V31 -- a signed play day;
* V32 -- the anchored card: `verify_card` reads it `real` at issue and
  `verified` once its play-history anchor has expired;
* V33 -- the weights table and every published combination, re-scored by
  `anchors.score`;
* V34 -- the anchored holder's chain through `ledger.verify_chain`, whose
  recomputed scores must agree with the ones the chain records.
"""
from __future__ import annotations

import pytest

from aida_id import anchors as A
from aida_id import card as card_mod
from aida_id import keys
from aida_id.card import IssuerKey, IssuerKeySet, IssuerPolicy, Outcome, verify_card
from aida_id.ledger import verify_chain, verify_keychain
from aida_id.tags import TAG_ANCHOR, TAG_PLAY, Signer


def _statement_anchor(statement: dict, sig: str) -> dict:
    """The anchor object a card carries: the statement minus its subject, plus `sig`."""
    return {
        **{m: statement[m] for m in A.ANCHOR_MEMBERS if m != "sig"},
        "sig": sig,
    }


def _key_set(issuer: str, public_key: str, at: str) -> IssuerKeySet:
    return IssuerKeySet(
        issuer=issuer, keys=(IssuerKey.from_public_key(public_key),), resolved_at=at
    )


@pytest.fixture
def key_table(vector_set):
    return vector_set.key_by_fingerprint


def test_v28_a_countersign_verifies_through_the_package(vector):
    published = vector("V28", requires=("object", "signature"))
    st = published.object
    anchor = _statement_anchor(st, published.signature)
    assert anchor["kind"] == "countersign"
    A.require_anchor(anchor)
    resolver = {st["attester"]: _key_set(st["attester"], published.verifying_key, st["verified_at"])}.get
    A.verify_anchor(anchor, ain=st["ain"], issuer=st["issuer"], root_key=st["root_key"], resolver=resolver)
    # The same bytes under the package's own signing-bytes construction.
    assert keys.verify(published.verifying_key, published.signature, TAG_ANCHOR, st,
                       signer=Signer.ATTESTER_KEY)
    from aida_id.errors import SignatureError

    with pytest.raises(SignatureError):
        A.verify_anchor(anchor, ain=st["ain"], issuer=st["issuer"],
                        root_key=keys.SigningKey.generate().public_key, resolver=resolver)


def test_v29_a_vouch_verifies_from_the_card_alone(vector):
    published = vector("V29", requires=("object", "signature"))
    st = published.object
    anchor = _statement_anchor(st, published.signature)
    assert anchor["kind"] == "vouch"
    assert anchor["evidence"] == published.verifying_key
    assert anchor["key_id"] == keys.fingerprint(anchor["evidence"])
    # No resolver: a vouch carries its own key.
    A.verify_anchor(anchor, ain=st["ain"], issuer=st["issuer"], root_key=st["root_key"])
    assert A.score([anchor], at=st["verified_at"], ain=st["ain"], root_key=st["root_key"]).total == 40


def test_v30_the_posted_link_proof_verifies(vector):
    published = vector("V30", requires=("object", "signature"))
    st = published.object
    posted = "\n".join([A.LINK_PROOF_HEADER, published.jcs, published.signature])
    A.verify_link_proof(posted, ain=st["ain"], issuer=st["issuer"], root_key=st["root_key"],
                        account=st["account"])
    with pytest.raises(Exception):
        A.verify_link_proof(posted, ain=st["ain"], issuer=st["issuer"], root_key=st["root_key"],
                            account="github:someone-else")


def test_v31_a_signed_play_day_verifies(vector):
    published = vector("V31", requires=("object", "signature"))
    event = published.object
    assert set(event) == {"ain", "issuer", "place", "day", "active_minutes", "flags"}
    assert keys.verify(published.verifying_key, published.signature, TAG_PLAY, event,
                       signer=Signer.ATTESTER_KEY)
    A.require_place(event["place"])
    assert event["flags"] == []


def test_v32_the_anchored_card_is_real_at_issue_and_local_after_expiry(vector, key_table):
    published = vector("V32", requires=("object", "signature"))
    document = published.object
    payload = document["payload"]
    issuer = document["issuer"]

    def resolver_at(at):
        sets = {issuer: _key_set(issuer, published.verifying_key, at)}
        for anchor in payload["anchors"]:
            row = key_table.get(anchor["key_id"])
            if row and anchor["attester"] not in sets:
                sets[anchor["attester"]] = _key_set(anchor["attester"], row["public_key"], at)
        return sets.get

    strict = {issuer: IssuerPolicy(honor="full", min_stage="real")}
    issued = payload["issued_at"]
    at_issue = verify_card(document, issuer_keys=resolver_at(issued)(issuer), trust_store=strict,
                           now=issued, anchor_keys=resolver_at(issued))
    assert at_issue.outcome is Outcome.VALID, at_issue.summary()
    assert (at_issue.stage, at_issue.anchor_points) == ("real", 125)
    assert not any("does not count" in w for w in at_issue.warnings), at_issue.warnings

    later = published.get("evaluated_again_at")
    assert later and later < payload["expires_at"]
    afterwards = verify_card(document, issuer_keys=resolver_at(later)(issuer), trust_store=strict,
                             now=later, anchor_keys=resolver_at(later))
    assert afterwards.outcome is Outcome.UNHONORED
    assert (afterwards.stage, afterwards.anchor_points) == ("verified", 75)
    assert published.get("effective_stage_then") == "verified"
    # The package's structural model accepts the published card.
    card_mod.Card.model_validate(document)


def test_v33_every_published_combination_scores_as_published(vector):
    published = vector("V33")
    assert int(published.get("threshold")) == A.THRESHOLD
    for kind in A.KINDS:
        rule = A.RULES[kind]
        life = f"{rule.max_lifetime_days} days" if rule.max_lifetime_days else "none"
        assert published.get(f"weight {kind}") == f"points {rule.points}, cap {rule.cap}, lifetime {life}"
    cases = {k[len("case_"):]: v for k, v in published.fields.items() if k.startswith("case_")}
    assert len(cases) >= 10
    for key, result in cases.items():
        kinds = [k for k in _split_kinds(key)]
        built = []
        for n, kind in enumerate(kinds):
            built.append({
                "kind": kind,
                "attester": f"voucher-{n}" if kind == "vouch" else "node",
                "evidence": f"{kind}-{n}",
                "verified_at": "2026-01-01T00:00:00Z",
                "expires_at": "",
            })
        earned = A.score(built, at="2026-06-01T00:00:00Z", ain="x", root_key="y")
        assert result == f"{earned.total} → {earned.stage}", (key, result)


def _split_kinds(normalised: str) -> list[str]:
    """`vouch_vouch_passkey` back into kinds; kind names themselves contain `_`."""
    out, rest = [], normalised
    while rest:
        for kind in sorted(A.KINDS, key=len, reverse=True):
            if rest == kind or rest.startswith(kind + "_"):
                out.append(kind)
                rest = rest[len(kind) + 1:]
                break
        else:  # pragma: no cover - a parse failure is a test failure
            raise AssertionError(f"cannot split {normalised!r}")
    return out


def test_v34_the_anchored_chain_verifies_and_its_scores_are_the_packages(vector):
    chain = [part.object for part in vector("V34").parts]
    history = [part.object for part in vector("V17").parts]
    if not chain or not history:
        pytest.skip("V34 or V17 publishes no blocks")
    key_set = verify_keychain(history).key_set
    verdict = verify_chain(chain, key_set=key_set, subject=chain[0]["ain"])
    assert verdict.events == ("binding", "anchor_added", "anchor_added", "anchor_added", "anchor_revoked")
    assert [b["detail"]["stage"] for b in chain[1:]] == ["verified", "verified", "real", "verified"]
    assert [a["kind"] for a in verdict.anchors] == ["linked_account", "passkey"]
    revoked = verdict.revocations_for(chain[0]["detail"]["issuer"], chain[0]["ain"])
    assert list(revoked) == [("play_history", chain[3]["detail"]["anchor"]["attester"],
                              chain[3]["detail"]["anchor"]["evidence"])]
    # The official place is not this chain's issuer: its anchor is recorded, not trusted.
    assert any(item.endswith(".anchor.sig") for item in verdict.unverified)
    assert verdict.anchor_score(chain[-1]["ts"]).total == chain[-1]["detail"]["score"]


def test_v34_a_resealed_block_with_a_score_the_chain_does_not_compute_is_refused(vector, key_table):
    """Re-signed with the real issuer key, so hash and signature hold and only
    the score rule can refuse it. The key derives from its published label
    (`seed = SHA-256(label)`), exactly as every key in the set does."""
    import hashlib

    from aida_id.ledger import ChainError, make_block, seal_block

    chain = [dict(part.object) for part in vector("V34").parts]
    history = [part.object for part in vector("V17").parts]
    if not chain or not history:
        pytest.skip("V34 or V17 publishes no blocks")
    key_set = verify_keychain(history).key_set
    label = key_table[chain[0]["issuer_key_id"]]["label"]
    issuer_key = keys.SigningKey.from_seed(hashlib.sha256(label.encode("utf-8")).digest())
    assert issuer_key.fingerprint == chain[0]["issuer_key_id"]

    def reseal(blocks, at, detail):
        out = blocks[:at]
        for index in range(at, len(blocks)):
            source = blocks[index]
            body = make_block(
                index=index, subject=source["ain"], issuer_key_id=source["issuer_key_id"],
                event=source["event"], detail=detail if index == at else source["detail"],
                ts=source["ts"], prev_hash=out[-1]["hash"],
            )
            out.append(seal_block(body, issuer_key))
        return out

    honest = reseal(chain, 3, chain[3]["detail"])
    assert [b["hash"] for b in honest] == [b["hash"] for b in chain]  # resealing is faithful
    forged = reseal(chain, 3, {**chain[3]["detail"], "score": 75, "stage": "verified"})
    with pytest.raises(ChainError, match="the chain computes 125"):
        verify_chain(forged, key_set=key_set, subject=chain[0]["ain"])
