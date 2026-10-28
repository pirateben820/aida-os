"""
The v0 side of the anchor rule (2026-10-28): an .id starts LOCAL and becomes
REAL once its anchors earn 100 trust points. The v1 package has its own,
fuller suite (`tests_v1/test_anchors.py`); this one covers the v0 model, the
enrollment funnel, admission to-do lists, the ledger and backward
compatibility for .id files written before the rule existed.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from identity import anchors, enroll, issuer, ledger, trust
from identity.model import Anchor, IdentityFile, VerifiedChannel


@pytest.fixture
def issued(paths):
    return issuer.issue(
        username="holder",
        display_name="Holder",
        session_dir=paths["session_dir"],
        private_key_path=paths["private_key_path"],
        ain_registry_path=paths["ain_registry_path"],
        ledger_dir=paths["ledger_dir"],
    )


def add(id_file, paths, kind, evidence, **kw):
    return anchors.add_anchor(
        id_file, kind, evidence,
        session_dir=paths["session_dir"],
        private_key_path=paths["private_key_path"],
        ledger_dir=paths["ledger_dir"],
        **kw,
    )


def test_a_fresh_id_is_local_with_zero_points(issued):
    assert issued.grade() == "local"
    assert issued.anchor_points() == 0
    assert enroll.stage_of(issued) == "local"


@pytest.mark.parametrize(
    "kinds, real",
    [
        ((("countersign", "voice_check"),), True),
        ((("onion", "x" * 56),), True),
        ((("vouch", "AIDA-AAAA-BBBB-CCCC-1"), ("vouch", "AIDA-AAAA-BBBB-CCCC-2"), ("passkey", "webauthn:abc")), True),
        ((("linked_account", "github:holder"), ("play_history", "openmag:official")), True),
        ((("passkey", "webauthn:abc"),), False),
        ((("vouch", "AIDA-AAAA-BBBB-CCCC-1"), ("vouch", "AIDA-AAAA-BBBB-CCCC-2")), False),
        ((("linked_account", "github:a"), ("linked_account", "github:b")), False),
    ],
)
def test_the_weights_decide_the_grade(issued, paths, kinds, real):
    for kind, evidence in kinds:
        attester = evidence if kind == "vouch" else None
        add(issued, paths, kind, evidence, attester=attester)
    assert (issued.grade() == "real") is real
    assert (enroll.stage_of(issued) == "real") is real


def test_an_id_that_proved_an_onion_before_the_rule_is_still_real(issued):
    """No `anchors` list on disk at all: the legacy pair counts as one onion."""
    issued.payload.onion_address = "p" * 56
    issued.payload.onion_verified_at = "2026-07-01T00:00:00Z"
    raw = json.loads(json.dumps(issued.model_dump()))
    del raw["payload"]["anchors"]
    legacy = IdentityFile.model_validate(raw)
    assert legacy.payload.anchors == []
    assert legacy.grade() == "real"
    assert legacy.anchor_points() == 100
    assert enroll.stage_of(legacy) == "real"


def test_expiry_drops_real_back_to_local_with_no_write(issued, paths):
    add(issued, paths, "countersign", "known_tester", lifetime_days=10)
    assert issued.grade() == "real"
    later = datetime.now(timezone.utc) + timedelta(days=11)
    assert anchors.grade(issued.payload, later) == "local"


def test_revocation_drops_real_and_the_ledger_records_both_directions(issued, paths):
    add(issued, paths, "linked_account", "github:holder")
    add(issued, paths, "play_history", "openmag:official")
    assert issued.grade() == "real"
    anchors.revoke_anchor(
        issued, "play_history", issued.payload.issuer, "openmag:official",
        reason="abuse", session_dir=paths["session_dir"],
        private_key_path=paths["private_key_path"], ledger_dir=paths["ledger_dir"],
    )
    assert issued.grade() == "local"
    chain = ledger.read(issued.payload.ain, ledger_dir=paths["ledger_dir"])
    events = [(b["event"], b["detail"].get("grade")) for b in chain]
    assert ("anchor_added", "real") in events
    assert ("anchor_revoked", "local") in events
    assert [b["detail"] for b in chain if b["event"] == "grade_changed"] == [
        {"from": "local", "to": "real"}, {"from": "real", "to": "local"},
    ]
    assert ledger.verify_chain(issued.payload.ain, ledger_dir=paths["ledger_dir"])[0]
    with pytest.raises(ValueError):
        anchors.revoke_anchor(issued, "play_history", issued.payload.issuer, "openmag:official", reason="abuse")
    with pytest.raises(ValueError):
        anchors.revoke_anchor(issued, "linked_account", issued.payload.issuer, "github:holder", reason="because")


def test_adding_an_anchor_re_signs_the_file(issued, paths, system_keys):
    from identity import verify

    fresh = issuer.issue(
        username="signed", display_name="Signed",
        session_dir=paths["session_dir"], private_key_path=paths["private_key_path"],
        ain_registry_path=paths["ain_registry_path"], ledger_dir=paths["ledger_dir"],
    )
    add(fresh, paths, "countersign", "voice_check")
    on_disk = verify.load(fresh.payload.session_id, session_dir=paths["session_dir"],
                          public_key_path=paths["public_key_path"])
    assert on_disk.grade() == "real"
    assert on_disk.payload.anchors[0].sig


def test_unknown_kinds_and_over_long_lifetimes_are_refused(issued, paths):
    with pytest.raises(ValueError):
        add(issued, paths, "selfie", "me")
    with pytest.raises(ValueError):
        add(issued, paths, "linked_account", "github:holder", lifetime_days=400)
    # An unknown kind already on disk earns nothing and does not break a load.
    issued.payload.anchors.append(Anchor(kind="selfie", attester="x", evidence="y", verified_at="2026-01-01T00:00:00Z"))
    assert issued.anchor_points() == 0


def test_a_holder_cannot_vouch_for_themself(issued, paths):
    add(issued, paths, "vouch", issued.payload.ain, attester=issued.payload.ain)
    assert issued.anchor_points() == 0


def test_the_admission_to_do_list_names_the_anchors_left(issued, paths):
    issued.payload.verified_channels.append(
        VerifiedChannel(kind="discord", handle="holder", verified_at="2026-01-01T00:00:00Z")
    )
    add(issued, paths, "passkey", "webauthn:abc")
    place = enroll.PlaceRequirement(place_id="pim", min_stage="real")
    ok, missing = enroll.check_admission(issued, place)
    assert not ok
    assert missing[0] == "earn enough trust from anchors to read REAL"
    assert missing[1].startswith("earn REAL trust from anchors: you have 25 of 100")
    rest = " ".join(missing[2:])
    assert "countersign" in rest and "Tor onion" in rest and "vouch" in rest
    assert "passkey" not in rest  # spent: 25 of 25
    assert "prove ownership of a Tor onion address" not in " ".join(missing)
    add(issued, paths, "countersign", "voice_check")
    assert enroll.check_admission(issued, place) == (True, [])


def test_a_stranger_is_told_every_anchor(paths):
    ok, missing = enroll.check_admission(None, enroll.PlaceRequirement(place_id="p", min_stage="real"))
    assert not ok
    assert "earn REAL trust from anchors: you have 0 of 100" in missing[3]
    assert len(missing) == 4 + len(anchors.KINDS)


def test_vouch_abuse_is_a_trust_event(issued, paths):
    issued.payload.trust_score = 5
    trust.apply_event(issued, "vouch_abuse", session_dir=paths["session_dir"],
                      private_key_path=paths["private_key_path"], ledger_dir=paths["ledger_dir"])
    assert issued.payload.trust_score == 2
    assert trust.EVENTS["vouch_abuse"] == -3


def test_the_public_record_lists_anchors_and_points(issued, paths):
    add(issued, paths, "linked_account", "github:holder")
    record = issued.public_record()
    assert record["anchor_points"] == 50
    assert record["grade"] == "local"
    assert record["anchors"][0]["evidence"] == "github:holder"
    assert "sig" not in record["anchors"][0]
    assert "email" not in record
