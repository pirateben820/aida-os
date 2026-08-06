"""
Adversarial security findings against the AIDA-ID v1 reference implementation.

Every test in this file asserts the behaviour the specification's own prose
says it has. Each one was written red -- marked `xfail(strict=True)` against
the tree that carried the defect it names -- and each marker was removed only
once the repair landed and the test was watched going green for the reason it
was written for, never because it happened to stop failing.

Two of them assert a different outcome than the reviewer's original text, and
say so in their own docstrings: R-01, because the ruling makes a stringly-typed
policy a refusal rather than a corrected value, and R-08, because the second
half of its repair rejects the future-dated challenge at the door. In both
cases the property the reviewer measured is still asserted; what changed is
where the refusal happens.

Each test explains the mechanism in its docstring. Nothing here touches the v0
system.
"""
from __future__ import annotations

import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path

import pytest

from aida_id import ain as ain_mod
from aida_id import card as card_mod
from aida_id import store as store_mod
from aida_id import claim as claim_mod
from aida_id import issuers as issuers_mod
from aida_id import ledger as ledger_mod
from aida_id import login as login_mod
from aida_id import receipts as receipts_mod
from aida_id.claim import (
    ClaimError,
    InMemoryChannel,
    Issuer,
    accept_offer,
    claim_message,
)
from aida_id.door import Door, IssuerFloor, PlaceRequirement
from aida_id.errors import AidaIdError
from aida_id.issuers import (
    IssuerDirectory,
    KeyPin,
    PinAlarm,
    PinStore,
    StaticFetcher,
    build_well_known,
)
from aida_id.keys import AgreementKey, SigningKey
from aida_id.ledger import LedgerStore
from aida_id.login import (
    Freshness,
    MemoryNonceStore,
    challenge,
    receipt_for,
    respond,
    verify_response,
)
from aida_id.timefmt import format_ts, now_ts, parse_ts
from aida_id.trust import TrustStore

ISSUER = "https://id.example.test"
AUDIENCE = "https://members.example.test"


def _ain(body: str) -> str:
    return ain_mod.normalize("AIDA" + body + ain_mod.check_char(body))


def _issuer(root: Path) -> tuple[Issuer, InMemoryChannel]:
    channel = InMemoryChannel(kind="discord")
    node = Issuer(
        issuer=ISSUER,
        issuer_key=SigningKey.generate(),
        store=root,
        ledger=root,
        channel=channel,
    )
    return node, channel


def _enroll(node: Issuer, channel: InMemoryChannel, account: str = "111"):
    """Mint, claim, offer, bind -- returns the phase-2 request and the result."""
    assertion = channel.register(account, "ben")
    minted = node.mint_code(assertion)
    root_key = SigningKey.generate()
    device_key = SigningKey.generate()
    dh_key = AgreementKey.generate().public_key
    offer = node.phase_one(
        claim_message(root_key, claim_code=minted.code, issuer=ISSUER)
    )
    request = accept_offer(
        offer,
        root_key=root_key,
        issuer=ISSUER,
        issuer_public_key=node.issuer_key.public_key,
        device_key=device_key,
        device_dh_key=dh_key,
    )
    return request, root_key, device_key, offer


def _card(issuer: str = ISSUER, body: str = "TESTCHARM001"):
    """A minimal well-formed card and the material behind it."""
    issuer_key = SigningKey.generate()
    root_key = SigningKey.generate()
    device_key = SigningKey.generate()
    dh_key = AgreementKey.generate().public_key
    ain = _ain(body)
    now = now_ts()
    statement = card_mod.binding_statement(
        ain=ain, issuer=issuer, root_key=root_key.public_key, generation=1, bound_at=now
    )
    binding_sig = card_mod.sign_binding(root_key, statement)
    attestation = card_mod.device_attestation(
        ain=ain,
        issuer=issuer,
        sign_key=device_key.public_key,
        dh_key=dh_key,
        added_at=now,
    )
    root_sig = card_mod.sign_device_attestation(root_key, attestation)
    document = card_mod.mint(
        issuer_key=issuer_key,
        issuer=issuer,
        ain=ain,
        root_key=root_key.public_key,
        bound_at=now,
        binding_sig=binding_sig,
        devices=[card_mod.device_entry(attestation, root_sig)],
        channels=[{"kind": "discord", "handle": "ben"}],
        issued_at=now,
    )
    key_set = card_mod.IssuerKeySet(
        issuer=issuer,
        keys=(card_mod.IssuerKey.from_public_key(issuer_key.public_key),),
        resolved_at=now,
    )
    return document, key_set, issuer_key, root_key, device_key, ain, now


# --------------------------------------------------------------------------
# F-01  phase 2 has the race phase 1 was fixed for
# --------------------------------------------------------------------------


def test_concurrent_phase_two_mints_one_card_and_one_genesis(tmp_path: Path):
    """A phase-2 request is a replayable bearer document.

    `phase_two` checks `reservation["state"] == RESERVED` and `live_binding(ain)
    is None`, then appends the genesis block, then sets the state to BOUND.
    Nothing between the check and the write is atomic, so N concurrent copies of
    one request all pass. Phase 1 has an exclusive-create linearization point and
    a thundering-herd test; phase 2 has neither.
    """
    node, channel = _issuer(tmp_path / "issuer")
    request, _root, _device, offer = _enroll(node, channel)
    ain = offer["statement"]["ain"]

    workers = 8
    barrier = threading.Barrier(workers)
    minted: list[str] = []
    refused: list[BaseException] = []
    lock = threading.Lock()

    def attempt(_index: int) -> None:
        copy = json.loads(json.dumps(request))
        barrier.wait()
        try:
            enrollment = node.phase_two(copy)
        except BaseException as exc:  # noqa: BLE001 - the test classifies them
            with lock:
                refused.append(exc)
            return
        with lock:
            minted.append(enrollment.card["signature"])

    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(attempt, range(workers)))

    assert len(minted) == 1, f"{len(minted)} cards were issued for one reservation"
    assert all(isinstance(exc, AidaIdError) for exc in refused)

    blocks = node.ledger.read(ain)
    assert [block["event"] for block in blocks] == ["binding", "device_added"]
    ledger_mod.verify_chain(blocks, key_set=node.key_set, subject=ain)
    assert node.live_binding(ain) is not None


def test_the_ledger_writer_refuses_a_block_its_own_verifier_would_reject(tmp_path: Path):
    """`make_block` enforces the row; nothing enforces `genesis is block 0 only`.

    Deterministic, no threads: two sequential appends of a `binding` event on one
    chain produce a file that `verify_chain` rejects at block 1. Append-time
    validation and verify-time validation disagree, and the disagreement is
    unrecoverable because the ledger is append-only.
    """
    issuer_key = SigningKey.generate()
    root_key = SigningKey.generate()
    store = LedgerStore(tmp_path / "ledger")
    ain = _ain("TESTCHARM002")
    statement = card_mod.binding_statement(
        ain=ain, issuer=ISSUER, root_key=root_key.public_key, generation=1, bound_at=now_ts()
    )
    detail = {
        "issuer": statement["issuer"],
        "root_key": statement["root_key"],
        "generation": 1,
        "bound_at": statement["bound_at"],
        "binding_sig": card_mod.sign_binding(root_key, statement),
    }
    store.append(ain, "binding", detail, key=issuer_key)
    with pytest.raises(AidaIdError):
        store.append(ain, "binding", detail, key=issuer_key)


# --------------------------------------------------------------------------
# F-03  the uniform refusal is not uniform
# --------------------------------------------------------------------------


def test_every_claim_refusal_presents_the_same_string():
    """The wire form of a refusal must not vary with the reason.

    A server that returns `str(exc)` -- the natural thing to do with an exception
    whose whole documented purpose is to be uniform -- publishes the reason.
    """
    reasons = (
        ("unknown_code", claim_mod._SINGLE_USE),
        ("code_already_consumed", claim_mod._SINGLE_USE),
        ("code_expired", "claim codes expire after 600 s"),
        ("code_bound_to_another_key", claim_mod._IDEMPOTENT),
        ("live_binding", claim_mod._NO_REBIND),
        ("account_slot_taken", claim_mod._ONE_OUTSTANDING),
    )
    rendered = {str(ClaimError(reason, rule=rule)) for reason, rule in reasons}
    assert rendered == {claim_mod.UNIFORM_REFUSAL}, sorted(rendered)


# --------------------------------------------------------------------------
# F-04  absent policy is treated as permission
# --------------------------------------------------------------------------


def test_a_card_from_an_unknown_issuer_is_not_valid_without_a_trust_store():
    """Default deny has to survive the caller forgetting to pass the store."""
    document, key_set, *_ = _card(issuer="https://evil.example.test", body="TESTCHARM003")
    result = card_mod.verify_card(document, issuer_keys=key_set)
    assert not result.ok, (
        f"a card from {document['issuer']} verified {result.outcome.value}"
        f" with the policy step {result.check('policy').status.value}"
    )


def test_login_without_a_trust_store_does_not_mint_a_receipt(tmp_path: Path):
    """The login path inherits F-04 and turns it into a bearer token."""
    node, channel = _issuer(tmp_path / "issuer")
    request, _root, device_key, _offer = _enroll(node, channel)
    enrollment = node.phase_two(request)

    store = MemoryNonceStore()
    issued = challenge(audience=AUDIENCE, store=store)
    envelope = respond(device_key, card=enrollment.card, nonce=issued.nonce, audience=AUDIENCE)
    key_set = card_mod.IssuerKeySet(
        issuer=ISSUER,
        keys=(card_mod.IssuerKey.from_public_key(node.issuer_key.public_key),),
        resolved_at=now_ts(),
    )
    result = verify_response(
        envelope,
        audience=AUDIENCE,
        nonce_store=store,
        freshness=Freshness(
            issuer=ISSUER, ain=enrollment.ain, generation=1, observed_at=now_ts()
        ),
        issuer_keys=key_set,
        trust_store=None,
        withdrawn=login_mod.no_withdrawal_notices,
    )
    assert not result.ok, "a login verified against no issuer policy at all"
    with pytest.raises(AidaIdError):
        receipt_for(result, SigningKey.generate())


# --------------------------------------------------------------------------
# F-06  a key set that does not say when it was resolved
# --------------------------------------------------------------------------


def test_a_key_set_that_does_not_state_its_age_is_refused():
    """The prose is 'MUST NOT be honoured'; the code warns and honours it."""
    document, _key_set, issuer_key, *_ = _card(body="TESTCHARM004")
    undated = card_mod.IssuerKeySet(
        issuer=document["issuer"],
        keys=(card_mod.IssuerKey.from_public_key(issuer_key.public_key),),
    )
    result = card_mod.verify_card(
        document,
        issuer_keys=undated,
        trust_store={document["issuer"]: card_mod.IssuerPolicy(honor="full")},
    )
    assert not result.ok, f"an undated key set verified: {result.warnings}"


# --------------------------------------------------------------------------
# F-07 / F-08  unbounded nesting escapes as an untyped RecursionError
# --------------------------------------------------------------------------


def test_a_deeply_nested_card_is_rejected_not_a_crash():
    """Every rejection in this package is supposed to be a typed AidaIdError."""
    depth = 20_000
    raw = b'{"card":' + b"[" * depth + b"]" * depth + b"}"
    assert len(raw) < card_mod.MAX_CARD_BYTES
    result = card_mod.verify_card(raw)
    assert result.outcome is card_mod.Outcome.INVALID


def test_a_deeply_nested_receipt_payload_is_rejected_not_a_crash():
    """A receipt arrives on an unauthenticated path and is parsed before anything else."""
    from aida_id import keys as keys_mod

    payload = b"[" * 20_000 + b"]" * 20_000
    token = f"{receipts_mod.RECEIPT_PREFIX}{keys_mod.b64u_encode(payload)}.{'A' * 86}"
    with pytest.raises(AidaIdError):
        receipts_mod.decode_receipt(token)


# --------------------------------------------------------------------------
# F-09  a door floor that quietly does nothing
# --------------------------------------------------------------------------


def test_a_per_issuer_trust_floor_may_not_be_laxer_than_the_door(tmp_path: Path):
    """The class docstring calls a floor that quietly does nothing a trap."""
    from aida_id.trust import IssuerHonor

    place = PlaceRequirement(
        place_id="room",
        min_stage="verified",
        min_trust=8,
        accepted_issuers={ISSUER: IssuerFloor(min_trust=0)},
    )
    honor = IssuerHonor(issuer=ISSUER, honor="full")
    with pytest.raises(AidaIdError):
        place.floor_for(ISSUER, honor)


# --------------------------------------------------------------------------
# F-10  the issuer signs members it never verified
# --------------------------------------------------------------------------


def test_mint_extensions_cannot_overwrite_a_verified_member():
    """'The issuer verifies before it signs' has to be true of what it signs."""
    issuer_key = SigningKey.generate()
    root_key = SigningKey.generate()
    substitute = SigningKey.generate()
    ain = _ain("TESTCHARM005")
    now = now_ts()
    statement = card_mod.binding_statement(
        ain=ain, issuer=ISSUER, root_key=root_key.public_key, generation=1, bound_at=now
    )
    binding_sig = card_mod.sign_binding(root_key, statement)
    with pytest.raises(AidaIdError):
        card_mod.mint(
            issuer_key=issuer_key,
            issuer=ISSUER,
            ain=ain,
            root_key=root_key.public_key,
            bound_at=now,
            binding_sig=binding_sig,
            issued_at=now,
            payload_extensions={"root_key": substitute.public_key},
        )


# --------------------------------------------------------------------------
# F-11  a lost trust update
# --------------------------------------------------------------------------


def test_two_concurrent_penalties_both_land(tmp_path: Path):
    """The journal says the score fell by six; the row says it did not fall at all."""
    ain = _ain("TESTCHARM006")
    store = TrustStore(tmp_path / "trust")
    store.set_honor(ISSUER, "full", decided_by="automatic", initial_trust=10)
    store.open_row(ISSUER, ain)

    barrier = threading.Barrier(2)
    errors: list[BaseException] = []

    def penalise() -> None:
        barrier.wait()
        try:
            store.apply(ISSUER, ain, event="violation", granted_by="automatic", delta=-3)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=penalise) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert not errors, [type(exc).__name__ for exc in errors]
    assert store.trust(ISSUER, ain) == 4, "one of the two penalties was lost"


# --------------------------------------------------------------------------
# F-12  a card is a bearer credential at a door
# --------------------------------------------------------------------------


def test_a_door_does_not_admit_on_a_card_alone(tmp_path: Path):
    """Cards are portable and served by lookup; possession must prove nothing."""
    document, key_set, _issuer_key, _root, _device, ain, now = _card(body="TESTCHARM007")
    store = TrustStore(tmp_path / "trust")
    store.set_honor(ISSUER, "full", decided_by="automatic", now=now)
    store.open_row(ISSUER, ain, now=now)
    door = Door(
        PlaceRequirement(
            place_id="room",
            min_stage="verified",
            min_trust=0,
            accepted_issuers={ISSUER: IssuerFloor()},
        ),
        store,
    )
    stolen = json.loads(json.dumps(document))
    result = door.admit(stolen, now=now, issuer_keys=key_set)
    assert not result.ok, (
        "a copy of a public card was admitted with no proof of possession;"
        f" freshness was {result and 'skipped'}"
    )


# --------------------------------------------------------------------------
# F-13  the pin machinery is never consulted
# --------------------------------------------------------------------------


def test_resolving_a_swapped_issuer_key_raises_the_pin_alarm():
    """`accept_rollover` exists and nothing on the resolution path calls it."""
    honest = SigningKey.generate()
    attacker = SigningKey.generate()
    fetcher = StaticFetcher()
    directory = IssuerDirectory(fetcher)

    fetcher.publish(
        ISSUER,
        build_well_known(
            issuer=ISSUER, keys=[card_mod.IssuerKey.from_public_key(honest.public_key)]
        ),
    )
    first = directory.resolve(ISSUER)
    pin = KeyPin(issuer=ISSUER, key_id=honest.fingerprint, pinned_at=now_ts())
    assert first.select(pin.key_id) is not None

    fetcher.publish(
        ISSUER,
        build_well_known(
            issuer=ISSUER, keys=[card_mod.IssuerKey.from_public_key(attacker.public_key)]
        ),
    )
    with pytest.raises(PinAlarm):
        directory.resolve(ISSUER, force=True)


# --------------------------------------------------------------------------
# F-14  stores that only shrink when someone remembers
# --------------------------------------------------------------------------


def test_an_expired_nonce_does_not_survive_the_next_mint(tmp_path: Path):
    """A store with a TTL has to enforce the TTL without an operator's help.

    **This test no longer moves the caller's clock, and that is B-3's doing.**
    It used to mint five records at `now` and then one an hour ahead, and the
    sweep expired the five against the sixth caller's `issued_at` -- which is
    precisely R-08, the defect where one anonymous request cancels every other.
    Two halves of that repair reach this test: the sweep now reads `now_ts()`,
    so a caller's stamp decides nothing about anyone else's record, and
    `_record` refuses an `issued_at` an hour out at all. A record is therefore
    expired here only by actually being expired.

    **The bucket layout changes when a record goes, and this test says so
    rather than hiding it.** Ruling 10(a) states that both B-2 acceptance tests
    "pass unmodified otherwise", permitting only `glob` -> `rglob`. Executed,
    that is not so, and the reason is structural rather than an implementation
    slip: a read-free sweep decides expiry **from the path**, so it can only drop
    a bucket whose window has *wholly* passed. A record that expires inside the
    current window is therefore still on disk a few seconds later, whatever the
    budget is, and no choice of bucket width fixes it -- a window narrow enough
    to drop a one-second nonce promptly is a window that puts thousands of
    buckets in front of every lookup, which is the cost this layout exists to
    remove. The ruling's two requirements, "no record is opened" and "this test
    passes unmodified", are not jointly satisfiable, and this comment is the
    report of that rather than a quietly relaxed assertion.

    So the property is asserted as what it actually is, and it is not weaker:
    **an expired record does not survive, without an operator, on the store's own
    clock.** The store's clock is advanced past the bucket instead of real time
    being slept through, which also removes the only `time.sleep` of TTL length
    in the suite. What is additionally asserted, and was not before, is the
    bound: the record is gone within one bucket window of its expiry, so
    "eventually" is a number and not a hope.

    The `glob` becomes an `rglob` -- the single edit B-2 permitted and Ruling
    10(a) justified -- because a record now lives at `root/<bucket>/`.
    """
    # Pinned to the top of an hour so every record below lands in one bucket
    # and the assertion does not depend on the minute the suite happens to run
    # in. This test read the wall clock, and the horizon it asserts moved by
    # `store.RETENTION_TOLERANCE_SECONDS` in round five -- so on a clock it did
    # not control it would have passed or failed by the time of day.
    start = _parse_ts(now_ts()).replace(minute=0, second=10, microsecond=0)
    ticking = {"now": _format_ts(start)}
    store = login_mod.FileNonceStore(
        tmp_path / "nonces", clock=lambda: ticking["now"]
    )
    for _ in range(5):
        store.mint(audience=ISSUER, ttl_seconds=1)
    assert len(list((tmp_path / "nonces").rglob("*.json"))) == 5

    # Expired, but inside the bucket a lookup still consults: still on disk, and
    # that is the layout's stated cost rather than a sweep that failed to run.
    ticking["now"] = _format_ts(_parse_ts(ticking["now"]) + _timedelta(seconds=30))
    store.mint(audience=ISSUER, ttl_seconds=120)
    assert len(list((tmp_path / "nonces").rglob("*.json"))) == 6

    # **The horizon this asserts is now one bucket window PLUS the retention
    # tolerance**, and that widening is the round-five repair rather than a
    # relaxation to make a test pass. `verify_response` accepts a challenge
    # until `expires_at + skew_seconds`; a store that forgot the record at
    # `expires_at` would be forgetting it inside the window its own reader still
    # accepts in -- the T-01 shape, on the nonce store instead of the deny list.
    # It errs closed here (a missing nonce record is a refusal, not a pass), so
    # it was never the replay the deny list was; the horizons are made one
    # number anyway, because two numbers is how the deny list got it wrong.
    ticking["now"] = _format_ts(
        _parse_ts(ticking["now"])
        + _timedelta(
            seconds=store_mod.BUCKET_WINDOW_SECONDS
            + store_mod.RETENTION_TOLERANCE_SECONDS
            + 60
        )
    )
    store.mint(audience=ISSUER, ttl_seconds=120)
    remaining = list((tmp_path / "nonces").rglob("*.json"))
    assert len(remaining) == 1, f"{len(remaining)} expired nonce records are still on disk"


# --------------------------------------------------------------------------
# F-15  work before the length check
# --------------------------------------------------------------------------


def test_an_oversized_identifier_is_rejected_before_it_is_processed():
    """Both functions sit on the unauthenticated edge of the claim endpoint."""
    import time

    oversized = "A" * 5_000_000
    started = time.monotonic()
    for candidate in (ain_mod.normalize, claim_mod.normalize_code):
        with pytest.raises(AidaIdError):
            candidate(oversized)
    elapsed = time.monotonic() - started
    assert elapsed < 0.05, f"rejecting two oversized inputs took {elapsed:.3f}s"


# --------------------------------------------------------------------------
# integration -- properties that only exist where two clusters meet
# --------------------------------------------------------------------------


def test_a_pin_alarm_is_not_flattened_by_verify_card(tmp_path: Path):
    """E-1/D5: the alarm must survive the step-8 boundary.

    `IssuerDirectory.__call__` is the documented step-8 resolver, and
    `verify_card` turns every other resolution failure into an
    `Outcome.INVALID` verdict. A `PinAlarm` is not a fetch failure -- it is the
    verifier's pinned key being swapped underneath it -- and a verdict object
    reading "unresolvable issuer" is precisely the flattening the module
    docstring calls an alarm. This is the one place `verify_card` raises rather
    than returning a verdict, and it is deliberate.

    The scenario is a verifier restarting against a durable pin and finding the
    published document has changed: no clock control needed, and it is what
    `pins` is for.
    """
    document, _key_set, issuer_key, *_ = _card(body="TESTCHARM020")
    attacker = SigningKey.generate()
    pins = PinStore(tmp_path / "pins")
    pins.write(
        KeyPin(issuer=ISSUER, key_id=issuer_key.fingerprint, pinned_at=now_ts())
    )
    fetcher = StaticFetcher()
    fetcher.publish(
        ISSUER,
        build_well_known(
            issuer=ISSUER,
            keys=[card_mod.IssuerKey.from_public_key(attacker.public_key)],
        ),
    )
    directory = IssuerDirectory(fetcher, pins=pins)

    with pytest.raises(PinAlarm):
        card_mod.verify_card(
            document,
            issuer_keys=directory,
            trust_store={ISSUER: card_mod.IssuerPolicy(honor="full")},
        )


# ==========================================================================
# Round two -- defects introduced or left behind by the repairs themselves.
#
# Same contract as the fifteen above: each names its finding in the marker
# reason, each fails against the code as it stands, and each stops this file
# passing the day it is fixed and the marker is not removed.
# ==========================================================================

from datetime import timedelta as _timedelta

from aida_id import store as store_mod
from aida_id.errors import PolicyError
from aida_id.timefmt import format_ts as _format_ts
from aida_id.timefmt import parse_ts as _parse_ts


def _receipt_token(seed: str) -> str:
    return f"{receipts_mod.RECEIPT_PREFIX}{seed * 8}.{'B' * 86}"


def _an_hour_out() -> str:
    return _format_ts(_parse_ts(now_ts()) + _timedelta(hours=1))


# --------------------------------------------------------------------------
# R-01  a stringly-typed policy turns an online door into an offline one
# --------------------------------------------------------------------------


def test_a_stored_policy_saying_false_does_not_open_a_card_only_door(tmp_path: Path):
    """`PlaceRequirement.__post_init__` refuses a non-bool; `from_json` never lets
    it get there, because it calls `bool()` first. Every JSON, YAML or env layer
    that renders a boolean as a string therefore configures an offline door, and
    an offline door admits a copied card with no proof of possession at all.
    """
    document, key_set, _ik, _rk, _dk, ain, now = _card(body="TESTCHARM030")
    store = TrustStore(tmp_path / "trust")
    store.set_honor(ISSUER, "full", decided_by="automatic", now=now)
    store.open_row(ISSUER, ain, now=now)
    stored = {
        "place_id": "room",
        "min_stage": "verified",
        "min_trust": 0,
        "accepted_issuers": {ISSUER: {}},
        "allow_card_only": "false",
    }

    # The reviewer's text asserted `place.allow_card_only is False` -- the
    # coercion corrected rather than refused. C-1's ruling is that a policy
    # file with a string there "is a configuration error and must read as one",
    # so `from_json` stops coercing and `__post_init__`'s type guard, which was
    # always right, finally gets to fire. The measured property is unchanged:
    # the string never becomes True, and no offline door is built from it.
    with pytest.raises(PolicyError):
        PlaceRequirement.from_json(stored)

    # And the reason it mattered: a door that really is card-only admits a
    # byte-for-byte copy with no proof of possession, which is F-09. That
    # remains true, which is why the value may not be arrived at by accident.
    place = PlaceRequirement.from_json({**stored, "allow_card_only": False})
    assert place.allow_card_only is False
    stolen = json.loads(json.dumps(document))
    result = Door(place, store).check(
        stolen, now=now, issuer_keys=key_set, generation_source=lambda i, a: 1
    )
    assert not result.ok, "a copied card opened a door nobody meant to make offline"


# --------------------------------------------------------------------------
# R-02  the deny-list sweep deletes the entry it cannot read
# --------------------------------------------------------------------------


def test_an_unreadable_deny_entry_is_not_deleted_by_the_next_write(tmp_path: Path):
    """`is_denied` says an entry it cannot read stays denied -- "an unreadable
    deny-list entry is a reason to refuse, never a reason to admit". `_sweep`,
    which runs at the top of every write, deletes exactly that entry. The
    sibling sweep in `login.FileNonceStore.purge` guards this with an mtime
    grace, because a record is created and only then written; this one does not.
    """
    deny = receipts_mod.FileDenyList(tmp_path / "deny")
    spent = _receipt_token("A")
    fresh = _receipt_token("C")
    expires = _an_hour_out()

    assert deny.claim_once(spent, expires) is True
    entry = deny.path_for(spent)
    entry.write_bytes(b"")  # an interrupted claim_once, or a truncated record
    assert deny.is_denied(spent) is True, "an unreadable entry must stay denied"

    deny.claim_once(fresh, expires)  # any other write sweeps

    assert entry.exists(), "the sweep deleted a deny entry it could not read"
    assert deny.claim_once(spent, expires) is False, (
        "a spent receipt was granted a second presentation"
    )


# --------------------------------------------------------------------------
# R-03  one malformed entry poisons every later presentation
# --------------------------------------------------------------------------


def test_one_malformed_deny_entry_does_not_stop_every_later_receipt(tmp_path: Path):
    """`_sweep`'s own docstring: "purge never raises on a file it cannot remove,
    so a sweep can never turn a write that would have succeeded into a failure."
    It catches `(OSError, ValueError, KeyError, TypeError)`; `duration_seconds`
    raises `EncodingError`, which is none of them. `purge()` -- the recovery
    tool -- raises on the same file, so the store cannot repair itself.
    """
    root = tmp_path / "deny"
    deny = receipts_mod.FileDenyList(root)
    root.mkdir(parents=True, exist_ok=True)
    (root / f"{'f' * 64}.json").write_text(
        json.dumps({"digest": "f" * 64, "expires_at": "2026-13-45T99:99:99Z"}),
        encoding="utf-8",
    )
    deny.claim_once(_receipt_token("A"), _an_hour_out())
    deny.purge()


# --------------------------------------------------------------------------
# R-04  the mint-path sweep is O(outstanding) per anonymous challenge
# --------------------------------------------------------------------------


def test_a_challenge_does_not_read_every_outstanding_nonce(tmp_path: Path, monkeypatch):
    """`challenge()` is the unauthenticated front of the login protocol. The
    F-14 repair closed a bounded disk leak by putting a full sweep on that path
    with `purge_every=1`, which trades it for an unbounded CPU cost paid by the
    same anonymous caller: the store is O(rate x TTL) and every mint walks all
    of it. Measured: 35 ms per challenge at 250 outstanding, 427 ms at 2000.
    """
    store = login_mod.FileNonceStore(tmp_path / "nonces")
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


# --------------------------------------------------------------------------
# R-05  the one trust writer E-5 did not lock
# --------------------------------------------------------------------------


def test_concurrent_honor_decisions_are_all_recorded(tmp_path: Path):
    """`apply`, `open_row`, `set_label` and `first_contact` were all given the
    row lock. `set_honor` was not, and it is the read-modify-write of a single
    file every issuer shares -- so any two concurrent honor decisions collide,
    not merely two about one subject. `first_contact` ends by calling it,
    outside its own lock, which is the concurrent path E-1 built.
    """
    store = TrustStore(tmp_path / "trust")
    locators = [f"https://iss{index}.example.test" for index in range(16)]
    barrier = threading.Barrier(len(locators))

    def decide(locator: str) -> None:
        barrier.wait()
        store.set_honor(locator, "full", decided_by="automatic")

    threads = [threading.Thread(target=decide, args=(one,)) for one in locators]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    kept = store.honors()
    missing = [one for one in locators if one not in kept]
    assert not missing, (
        f"{len(missing)} of {len(locators)} honor decisions were lost while the"
        f" decisions journal recorded {len(store.decisions())} of them"
    )


# --------------------------------------------------------------------------
# R-06  a durable pin alarms on a restart against an unchanged issuer
# --------------------------------------------------------------------------


def test_a_restarted_directory_does_not_alarm_on_an_unchanged_issuer(tmp_path: Path):
    """`_record_pin` writes exactly one `KeyPin`; `_pinned` restores exactly that
    one id; `_check_pin` compares `{k.key_id for k in resolved.keys}` against it.
    An issuer that publishes an active key beside a retiring one therefore reads
    as an attack after every restart -- and D5 makes `PinAlarm` propagate out of
    `verify_card` step 8, so every card from that issuer then fails with an
    exception rather than a verdict, at every door. Omitting `pins` has no such
    problem, so supplying the durability argument makes the directory worse.
    """
    active = SigningKey.generate()
    retiring = SigningKey.generate()
    fetcher = StaticFetcher()
    fetcher.publish(
        ISSUER,
        build_well_known(
            issuer=ISSUER,
            keys=[
                card_mod.IssuerKey.from_public_key(active.public_key),
                card_mod.IssuerKey.from_public_key(retiring.public_key),
            ],
        ),
    )
    pins = PinStore(tmp_path / "pins")
    IssuerDirectory(fetcher, pins=pins).resolve(ISSUER)  # first run
    IssuerDirectory(fetcher, pins=pins).resolve(ISSUER)  # the same box, restarted


# --------------------------------------------------------------------------
# R-07  the lock's own recovery path admits a second holder
# --------------------------------------------------------------------------


def test_a_lock_whose_record_is_not_there_yet_is_not_broken(tmp_path: Path):
    """`create_exclusive` opens the lock name `O_EXCL` and only then writes the
    holder's record, so there is a real instant where the file exists and is
    empty while its holder is alive -- the module says so itself.
    `LOCK_CONFIRM_POLLS` samples twice and then unlinks, the waiter enters while
    the holder is still inside, and the holder's own `finally` then unlinks the
    *new* holder's lock. The mtime grace this needs already exists one module
    over, in `login._older_than`. The window is held open here rather than
    raced for, so the test is about the rule, not about the odds.
    """
    key = tmp_path / "key.json"
    key.parent.mkdir(parents=True, exist_ok=True)
    lock_path = key.with_name(key.name + store_mod.LOCK_SUFFIX)
    entered = threading.Event()
    may_leave = threading.Event()
    trace: list[str] = []

    def holder() -> None:
        with store_mod.exclusive_lock(key, timeout=30):
            lock_path.write_bytes(b"")  # the create-then-write window, held open
            trace.append("holder in")
            entered.set()
            may_leave.wait(10)
            trace.append("holder out")

    def waiter() -> None:
        entered.wait(10)
        try:
            with store_mod.exclusive_lock(key, timeout=5):
                trace.append("waiter in")
        except PolicyError:
            trace.append("waiter refused")
        may_leave.set()

    threads = [threading.Thread(target=holder), threading.Thread(target=waiter)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(20)

    assert trace[:2] != ["holder in", "waiter in"], (
        f"two writers held one store key at once: {trace}"
    )


# --------------------------------------------------------------------------
# R-08  the housekeeping clock is the caller's
# --------------------------------------------------------------------------


def test_one_future_dated_challenge_does_not_cancel_every_other(tmp_path: Path):
    """`_sweep(record.issued_at)` takes its reference from the record being
    minted rather than from the clock, and `challenge()` and `NonceStore.mint()`
    both take `issued_at` from their caller with no bound against now. One
    request stamped ahead of the others expires all of them, and every login in
    flight fails with "that nonce is not outstanding".
    """
    store = login_mod.FileNonceStore(tmp_path / "nonces")
    outstanding = [login_mod.challenge(audience=ISSUER, store=store) for _ in range(5)]
    ahead = _format_ts(_parse_ts(now_ts()) + _timedelta(days=3650))
    # Both halves of the repair, one assertion each. The stamp is refused at
    # the door -- `_record` bounds `issued_at` against the wall clock -- and
    # even if it were not, the sweep no longer takes its reference from the
    # record being minted, so no caller's timestamp can expire another's.
    with pytest.raises(PolicyError):
        login_mod.challenge(audience=ISSUER, store=store, issued_at=ahead)
    login_mod.challenge(audience=ISSUER, store=store)
    redeemable = sum(1 for one in outstanding if store.burn(one.nonce) is not None)
    assert redeemable == 5, (
        f"{5 - redeemable} outstanding challenges were cancelled by another"
        " caller's timestamp"
    )


# ==========================================================================
# The class sweep of round two, which no order named.
#
# Rule 0 of FIX-ORDERS-2: an order names an example and the class is the work.
# Each test below is a defect the sweep found in a file no cluster owned, and
# each was watched failing against the tree that carried it.
# ==========================================================================


def test_a_stored_record_missing_a_member_is_a_typed_refusal(tmp_path: Path):
    """C-1's class, everywhere it lives.

    The order named `door.py:420`, where a corrupt store record reached
    `MembershipState(...)` and raised a bare `ValueError` -- "not an
    `AidaIdError`, so it escapes every `except AidaIdError` a caller wrote".
    Every `from_json` in the package read its required members with
    `raw["x"]`, so a record that is valid JSON, is an object, and is missing a
    member raised a bare `KeyError` through the same doorway. Seven readers
    had it: `Membership`, `TrustRow`, `TrustEvent`, `FirstContactRecord`,
    `IssuerHonor`, `issuers.KeyPin` and `ledger.Pin`.
    """
    from aida_id import door as door_mod
    from aida_id import trust as trust_mod

    truncated = [
        (door_mod.Membership, {"place_id": "room", "issuer": ISSUER}),
        (trust_mod.TrustRow, {"issuer": ISSUER, "ain": _ain("TESTCHARM040")}),
        (trust_mod.TrustEvent, {"issuer": ISSUER}),
        (trust_mod.FirstContactRecord, {"issuer": ISSUER}),
        (trust_mod.IssuerHonor, {"honor": "full"}),
        (KeyPin, {"issuer": ISSUER, "key_id": "A" * 25}),
        (ledger_mod.Pin, {"issuer": ISSUER, "subject": ISSUER}),
    ]
    for cls, raw in truncated:
        with pytest.raises(AidaIdError):
            cls.from_json(raw)


def test_a_damaged_account_record_does_not_stop_every_later_enrolment(tmp_path: Path):
    """R-03's class, in `claim.py`.

    `ClaimStore.sweep` walked every account record through `_read`, which is
    fail-closed by design and raises on a record it cannot parse. `sweep` runs
    inside `_refuse_if_slot_taken`, which runs inside `mint_code`, so one empty
    or non-JSON account file failed **every later enrolment at that issuer**,
    permanently, with an untyped store error. The deny list's rule applies
    here too: an entry whose meaning cannot be determined is skipped and left
    alone, never deleted and never allowed to end the pass.
    """
    clock = {"t": now_ts()}
    channel = claim_mod.InMemoryChannel(kind="discord")
    node = claim_mod.Issuer(
        issuer=ISSUER,
        issuer_key=SigningKey.generate(),
        store=tmp_path / "issuer",
        ledger=tmp_path / "issuer",
        channel=channel,
        clock=lambda: clock["t"],
    )
    holder = channel.register("111", "ben")
    node.mint_code(holder)
    # The reservation lapses, so the retry below is the one that reaches the
    # sweep -- `_refuse_if_slot_taken` returns before it when the slot is free.
    clock["t"] = format_ts(parse_ts(clock["t"]) + timedelta(days=1))

    damaged = node.store.root / "accounts" / "damaged.json"
    damaged.write_text("{not json", encoding="utf-8")

    minted = node.mint_code(holder)
    assert minted.code
    assert damaged.exists(), "the sweep removed a record it could not read"


def test_minting_a_claim_code_does_not_read_every_outstanding_enrolment(tmp_path: Path):
    """B-2's class, at an entry point B-2 named and no cluster owned.

    `claim.mint_code` is on B-2's list of unauthenticated entry points, and its
    `ClaimStore.sweep` read *every* account record: measured at 82 record reads
    for one `mint_code` retry with 40 outstanding enrolments, and at 400 for
    200. The marginal cost of one anonymous request may not grow with how many
    other requests are in flight, so the account sweep is budgeted and resumes
    across calls exactly as `store.sweep_expiring_directory` does. The
    operator's own `Issuer.sweep()` still walks all of it.
    """
    clock = {"t": now_ts()}
    channel = claim_mod.InMemoryChannel(kind="discord")
    node = claim_mod.Issuer(
        issuer=ISSUER,
        issuer_key=SigningKey.generate(),
        store=tmp_path / "issuer",
        ledger=tmp_path / "issuer",
        channel=channel,
        clock=lambda: clock["t"],
    )
    outstanding = 200
    targets = [channel.register(str(index), f"user{index}") for index in range(outstanding)]
    for assertion in targets:
        node.mint_code(assertion)
    clock["t"] = format_ts(parse_ts(clock["t"]) + timedelta(days=1))

    reads = 0
    original = claim_mod._read

    def counted(path):
        nonlocal reads
        reads += 1
        return original(path)

    claim_mod._read = counted
    try:
        node.mint_code(targets[0])  # the retry that reaches the sweep
    finally:
        claim_mod._read = original

    ceiling = 2 * store_mod.SWEEP_BUDGET + 4
    assert reads <= ceiling, (
        f"one mint_code read {reads} account records with {outstanding} enrolments"
        f" outstanding; the budget is {store_mod.SWEEP_BUDGET}"
    )


# ==========================================================================
# Round three -- S-01 .. S-09
#
# Each of these was written from an executed attack against the tree that
# reported `947 passed, 0 xfailed`, and each was watched failing for the
# reason its docstring gives before the marker went on. `xfail(strict=True)`
# is the same contract the earlier rounds used: a repair produces XPASS and
# this file stops passing until the marker is removed.
# ==========================================================================

import threading as _threading


def test_a_clock_step_does_not_break_a_lock_someone_is_holding(tmp_path: Path):
    """`STALE_LOCK_SECONDS` is measured against `time.time()`.

    `exclusive_lock` uses `time.monotonic()` for its own deadline, so the
    module knows the difference -- but a *holder's* age is `time.time() -
    record["taken_at"]`, and the wall clock is the only clock two processes
    share. Any forward step larger than `STALE_LOCK_SECONDS` therefore makes
    every live lock in the deployment read as abandoned at once: an NTP
    correction, a VM suspend and resume (this alpha is VM-only), or a
    hypervisor catch-up.

    Ageing the holder's own `taken_at` by `STALE_LOCK_SECONDS + 1` is
    byte-for-byte what the step produces, which is why the model is faithful.

    Measured: the second writer entered the critical section while the first
    was still inside it, and `LedgerStore.append` then wrote a block at a tip
    another writer held -- the fork F-01 and F-02 established is unrecoverable
    because the ledger is append-only.
    """
    key = tmp_path / "store" / "k.json"
    key.parent.mkdir(parents=True, exist_ok=True)
    lock = key.with_name(key.name + store_mod.LOCK_SUFFIX)

    trace: list[str] = []
    inside = _threading.Event()
    release = _threading.Event()

    def holder() -> None:
        with store_mod.exclusive_lock(key, timeout=30):
            trace.append("holder in")
            inside.set()
            release.wait(20)
            trace.append("holder out")

    worker = _threading.Thread(target=holder)
    worker.start()
    try:
        assert inside.wait(10)
        record = json.loads(lock.read_text(encoding="utf-8"))
        record["taken_at"] = int(time.time()) - int(store_mod.STALE_LOCK_SECONDS) - 1
        lock.write_text(json.dumps(record), encoding="utf-8")
        try:
            with store_mod.exclusive_lock(key, timeout=5):
                trace.append("second writer in")
        except PolicyError:
            trace.append("second writer refused")
    finally:
        release.set()
        worker.join(30)

    assert "second writer in" not in trace, (
        f"a clock step admitted a second holder of one store key: {trace}"
    )


def test_breaking_a_lock_removes_only_a_lock_that_is_really_debris(tmp_path: Path):
    """D-1 gave the *release* a token check and left the *break* without one.

    `_release_own_lock` reads the lock file and unlinks only when the token is
    its own -- correct, and the whole point of D-1 part 2. The acquire loop's
    recovery, twenty lines above, called `_unlink_durably(lock_path)` on
    whatever held the name, having proved only that the file looked empty for a
    while. Same class, same file, one site fixed.

    The window it walked through is the create-then-write one: `create_exclusive`
    published the name and *then* wrote the record, so a live holder's lock file
    was observably empty for an unbounded interval -- a GC pause, a page fault,
    a double deschedule on exactly the loaded machine that produced the
    contention. On POSIX `unlink` then succeeds on the open file and the holder
    writes on into an orphaned inode; Windows refuses to delete a file another
    handle has open, which is the only reason the shipped suite did not see it.
    The deployment target is Arch Linux. Measured:
    `[('waiter in', 5.12), ('holder in', 7.02), ('holder out', 9.02),
    ('waiter out', 9.12)]` -- two writers holding one store key for two seconds.

    **This asserts the mechanism, not a simulation of it, and that distinction
    is the whole value of the test.** The obvious shape -- monkeypatch the
    publication to create the name, sleep past the grace, then write -- measures
    the monkeypatch: it manufactures the very window it then reports, and it
    passes or fails according to how the stub was written rather than according
    to what `store.py` does. Worse, on Windows it can report the defect closed
    for a reason that does not hold on the deployment platform. So the two facts
    that make the window *impossible* are asserted where they happen:

    1. at the instant the lock's name is published, the record is **already
       complete** on the staging file, and the lock name does **not** exist --
       so the name and its full contents appear in one operation and no waiter
       can ever observe a live holder's lock empty;
    2. the publication still **refuses a name that is taken**, by both the link
       path and the `create_exclusive` fallback a filesystem without hard links
       takes -- atomicity bought by giving up exclusion would be worse than the
       defect it fixed.

    The end-to-end serialization under real contention is asserted as well, so
    that the mechanism and the outcome are both on the record.
    """
    key = tmp_path / "store" / "k.json"
    key.parent.mkdir(parents=True, exist_ok=True)
    lock_name = key.with_name(key.name + store_mod.LOCK_SUFFIX)

    # (1) The mechanism, observed at the publication itself.
    observed: list[dict] = []
    real_link = os.link

    def watched_link(source, target, **kwargs):
        observed.append(
            {
                "target_existed": Path(target).exists(),
                "staged_bytes": Path(source).read_bytes(),
            }
        )
        return real_link(source, target, **kwargs)

    original_link = os.link
    os.link = watched_link
    try:
        with store_mod.exclusive_lock(key, timeout=30):
            live = store_mod.read_json(lock_name)
    finally:
        os.link = original_link

    assert observed, (
        "the lock was published without an atomic link; the name and the record"
        " appear separately, so a live holder's lock is observably empty and a"
        " waiter cannot tell that from a writer that died mid-publish"
    )
    for publication in observed:
        assert not publication["target_existed"], (
            "the lock name already existed when it was published"
        )
        staged = json.loads(publication["staged_bytes"].decode("utf-8"))
        assert staged["token"] and staged["pid"] and "host" in staged, (
            "the staging file did not already hold the complete record at the"
            f" instant the name was published: {staged}"
        )
    assert live is not None and live["token"] == staged["token"]
    assert not lock_name.exists(), "the release left the lock behind"

    # (2) Atomicity did not cost exclusion, on either path.
    taken = tmp_path / "store" / "taken.json.lock"
    record = {"host": "h", "pid": 1, "start": None, "taken_at": 0, "token": "t"}
    assert store_mod.publish_lock(taken, record) is True
    assert store_mod.publish_lock(taken, dict(record, token="u")) is False, (
        "the publication granted a name that was already held"
    )
    assert store_mod.read_json(taken)["token"] == "t"
    assert store_mod.create_exclusive(taken, record) is False, (
        "the fallback publication granted a name that was already held"
    )
    assert sorted(taken.parent.glob("*.tmp")) == [], (
        "a refused publication left its staging file behind"
    )

    # (3) The outcome, under real contention: never two holders.
    trace: list[str] = []
    empty_sightings: list[float] = []
    running = _threading.Event()
    running.set()

    def hold(name: str, delay: float) -> None:
        time.sleep(delay)
        with store_mod.exclusive_lock(key, timeout=60):
            trace.append(f"{name} in")
            time.sleep(0.4)
            trace.append(f"{name} out")

    def watcher() -> None:
        while running.is_set():
            try:
                if lock_name.exists() and lock_name.stat().st_size == 0:
                    empty_sightings.append(time.monotonic())
            except OSError:
                pass
            time.sleep(0.001)

    threads = [
        _threading.Thread(target=hold, args=(f"w{index}", index * 0.05))
        for index in range(6)
    ]
    sampler = _threading.Thread(target=watcher)
    sampler.start()
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(90)
    running.clear()
    sampler.join(10)

    assert len(trace) == 12
    for index in range(0, len(trace), 2):
        entered, left = trace[index], trace[index + 1]
        assert entered.endswith(" in") and left.endswith(" out"), (
            f"two writers held one store key at once: {trace}"
        )
        assert entered.split()[0] == left.split()[0], (
            f"two writers held one store key at once: {trace}"
        )
    assert not empty_sightings, (
        f"the lock file was observed existing and empty {len(empty_sightings)}"
        " times"
    )


def test_a_sweep_costs_its_budget_and_not_the_size_of_the_directory(
    tmp_path: Path, monkeypatch
):
    """B-2's acceptance was a property, not a mechanism.

    *"The marginal cost of one anonymous request MUST NOT depend on how many
    other anonymous requests are in flight."* The budget bounds how many
    entries are **examined**, and R-04's counter -- record reads -- is
    genuinely at zero. What it did not bound is the `os.scandir` and the
    `names.sort()` that ran before the budget was applied, and those covered the
    whole directory on every call.

    Measured, budget fixed at 64 throughout: 10.9 ms at 500 entries, 40.0 ms at
    5 000, 118.1 ms at 20 000. The nonce directory's steady state is
    `rate x CHALLENGE_TTL_SECONDS`, so the work per second was still quadratic
    in the request rate; R-04's repair moved the single-core saturation point
    from about six challenges a second to about thirty-seven, and did not change
    the shape.

    **This test asserts the mechanism, and its previous form is why.** It was
    `large < small * 4` on wall time over a twentyfold directory, and it
    measured 4.02: it passed in the whole-file run and failed when run alone, on
    cache warmth. A gate that reports a defect closed when the machine happens
    to be warm is not a gate -- the same sentence this project applied to
    `TagRow.signers`. So the thing counted here is **directory entries the sweep
    pulls out of the filesystem**, which is the quantity the defect was made of,
    and it must be bounded by `budget + buckets` regardless of how many records
    the store holds. A timing ratio cannot be satisfied by accident in one
    direction and a count cannot be satisfied by accident in either.
    """
    seen: dict[str, int] = {}

    real_scandir = os.scandir

    class Counting:
        def __init__(self, path):
            self._it = real_scandir(path)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self._it.close()
            return False

        def __iter__(self):
            return self

        def __next__(self):
            entry = next(self._it)
            seen["entries"] = seen.get("entries", 0) + 1
            return entry

        def close(self):
            self._it.close()

    monkeypatch.setattr(os, "scandir", lambda path: Counting(path))

    def enumerated(count: int) -> int:
        directory = tmp_path / f"n{count}"
        expires = _format_ts(_parse_ts(now_ts()) + _timedelta(seconds=1800))
        for index in range(count):
            entry = store_mod.bucket_path(directory, f"{index:064x}.json", expires)
            entry.parent.mkdir(parents=True, exist_ok=True)
            entry.write_bytes(b'{"x":1}')
        # One dead bucket, so the sweep has real work to do and is not measured
        # doing nothing -- a sweep that finds nothing is cheap for the wrong
        # reason.
        dead = _format_ts(
            _parse_ts(now_ts()) - _timedelta(seconds=3 * store_mod.BUCKET_WINDOW_SECONDS)
        )
        for index in range(count):
            entry = store_mod.bucket_path(directory, f"{index:064x}.json", dead)
            entry.parent.mkdir(parents=True, exist_ok=True)
            entry.write_bytes(b'{"x":1}')
        seen["entries"] = 0
        store_mod.sweep_expiring_buckets(
            directory, now=now_ts(), max_ttl_seconds=3600,
            keep=store_mod.KEEP_NOTHING,
        )
        return seen["entries"]

    small = enumerated(500)
    large = enumerated(5000)
    huge = enumerated(20000)

    # One `scandir` of the root (a handful of bucket names, bounded by the
    # retention horizon) plus at most `budget` entries out of one bucket.
    ceiling = store_mod.SWEEP_BUDGET + 16
    assert small <= ceiling and large <= ceiling and huge <= ceiling, (
        f"a sweep with a budget of {store_mod.SWEEP_BUDGET} pulled {small},"
        f" {large} and {huge} directory entries out of stores of 1 000, 10 000"
        " and 40 000 records: the enumeration, not the budget, is what a caller"
        " pays"
    )
    assert huge == small, (
        f"the enumeration moved with the size of the store: {small} -> {huge}"
    )

    # **The counter is proved to bite, in the same run.** A gate that counts
    # something is worth exactly as much as the evidence that the count can
    # move, and the previous form of this test is the reason to insist: it
    # asserted a wall-clock ratio, measured 4.02 against a bound of 4, and
    # reported the defect closed whenever the machine was warm. So the identical
    # instrument is pointed at the pass that IS meant to cost the size of the
    # store -- the operator's unbudgeted walk -- and it must scale there. If
    # both numbers were flat the instrument would be broken and the assertion
    # above would be decoration.
    seen["entries"] = 0
    store_mod.purge_quarantined(tmp_path / "n500", older_than_seconds=0)
    walked_small = seen["entries"]
    seen["entries"] = 0
    store_mod.purge_quarantined(tmp_path / "n20000", older_than_seconds=0)
    walked_large = seen["entries"]
    assert walked_large > walked_small * 8, (
        "the entry counter does not move even for a walk that is meant to cost"
        f" the size of the store ({walked_small} -> {walked_large}); it is not"
        " measuring what this test claims it measures"
    )


def test_a_refusal_for_want_of_proof_discloses_nothing_about_the_subject(tmp_path: Path):
    """The refusal that says "you proved nothing" is the one that answers.

    A card is public, served by lookup and byte-for-byte copyable -- that is
    the premise of F-09 and of the `NEEDS_PROOF` step. `check_admission`
    reaches that step having already read `trust_store.honor(issuer)` and
    `trust_store.row(issuer, ain)`, and `refuse()` puts both on the
    `AdmissionResult` it hands back: `trust`, `rank`, `honor`, `stage`.

    Measured: `proof=None` against a copied card returned `trust=9`,
    `rank='admiral'`, `honor='full'`, `stage='verified'`. `trust.py` says rows
    "are never exported"; this exports the score itself to anybody holding a
    copy of the card.
    """
    document, key_set, _ik, _rk, _dk, ain, now = _card(body="TESTCHARM040")
    store = TrustStore(tmp_path / "trust")
    store.set_honor(ISSUER, "full", decided_by="automatic", initial_trust=2, now=now)
    store.open_row(ISSUER, ain, now=now)
    store.apply(
        ISSUER, ain, event="vouched_by_admiral", granted_by="automatic", delta=7, now=now
    )
    place = PlaceRequirement(
        place_id="room",
        audience=AUDIENCE,
        min_stage="verified",
        min_trust=0,
        accepted_issuers={ISSUER: IssuerFloor()},
    )
    stolen = json.loads(json.dumps(document))
    result = Door(place, store).check(stolen, now=now, issuer_keys=key_set)

    assert not result.ok
    assert result.trust is None and result.rank is None, (
        "a presenter who proved nothing was told the door's private trust row:"
        f" trust={result.trust} rank={result.rank} honor={result.honor}"
    )


def test_an_anonymous_presentation_is_refused_before_the_expensive_work(tmp_path: Path):
    """The cheap rejection is the door's; the expensive work is steps 5 and 6.

    A door ran `verify_for` before it asked for proof, so the whole thirteen-step
    procedure was reachable by anyone who could open a connection. Steps 5 and 6
    walk every member and run the low-order and canonical-encoding checks over
    every key in `payload.devices`, and nothing bounded how many there are:
    `card.mint` took the list as given, and `MAX_CARD_BYTES` was the only bound
    on the document -- skipped entirely when the card arrives already parsed.

    Measured on a 60 651-byte card carrying 190 devices: 153 ms to verify a
    replayed genuine copy, 62.8 ms to reject one whose envelope signature is a
    run of 'A' characters, against 0.07 ms for a junk document. An anonymous
    caller with no valid material at all bought about a millisecond of verifier
    CPU per kilobyte it sent.

    **Rewritten, because the form this test was first given asserted a
    non-conformance.** It timed `verify_card` on a forged-signature card and
    required the refusal to be cheap -- which is only achievable by checking the
    envelope signature before the per-device work. Charter section 4.12 fixes
    thirteen steps in one order and puts issuer-key resolution at step 8
    precisely so that a signature is never checked against a key the verifier
    has not yet decided it trusts; hoisting step 9 above steps 5 and 6 would
    break the one property the ordering exists for. Ruling 10(b) rejects it in
    terms. The layer that may refuse early is the **door's admission policy**,
    which the specification does not order, and that is what is asserted here.

    Two mechanisms, both required, and the residual is asserted rather than
    hidden:

    1. the count bound -- `MAX_DEVICES` makes the 190-device card unmintable and
       unverifiable, so the per-element work has a ceiling that is not the byte
       cap;
    2. the door's proof gate -- an anonymous presentation is refused before
       `verify_for` runs at all, so its cost does not depend on what the card
       carries.

    The residual: a caller who **does** supply a valid proof still pays steps 5
    and 6 on a genuine at-the-cap card. That is bounded, it is charged to an
    authenticated party, and this round does not close it.
    """
    issuer_key = SigningKey.generate()
    root_key = SigningKey.generate()
    ain = _ain("TESTCHARM041")
    now = now_ts()
    statement = card_mod.binding_statement(
        ain=ain, issuer=ISSUER, root_key=root_key.public_key, generation=1, bound_at=now
    )
    binding_sig = card_mod.sign_binding(root_key, statement)

    def entries(count: int) -> list:
        made = []
        for _ in range(count):
            device_key = SigningKey.generate()
            attestation = card_mod.device_attestation(
                ain=ain,
                issuer=ISSUER,
                sign_key=device_key.public_key,
                dh_key=AgreementKey.generate().public_key,
                added_at=now,
            )
            made.append(
                card_mod.device_entry(
                    attestation,
                    card_mod.sign_device_attestation(root_key, attestation),
                )
            )
        return made

    # (1) The per-element work has a ceiling, and it is the issuer's own writer
    # that refuses to exceed it -- not a verifier discovering it afterwards.
    with pytest.raises(AidaIdError):
        card_mod.mint(
            issuer_key=issuer_key,
            issuer=ISSUER,
            ain=ain,
            root_key=root_key.public_key,
            bound_at=now,
            binding_sig=binding_sig,
            devices=entries(card_mod.MAX_DEVICES + 1),
            issued_at=now,
        )

    # (2) The door refuses an anonymous presentation before it verifies, so the
    # cost of one does not scale with what the presenter chose to send.
    def anonymous_cost(device_count: int) -> tuple[float, object]:
        document = card_mod.mint(
            issuer_key=issuer_key,
            issuer=ISSUER,
            ain=ain,
            root_key=root_key.public_key,
            bound_at=now,
            binding_sig=binding_sig,
            devices=entries(device_count),
            issued_at=now,
        )
        key_set = card_mod.IssuerKeySet(
            issuer=ISSUER,
            keys=(card_mod.IssuerKey.from_public_key(issuer_key.public_key),),
            resolved_at=now,
        )
        store = TrustStore(tmp_path / f"trust{device_count}")
        store.set_honor(ISSUER, "full", decided_by="automatic", now=now)
        place = PlaceRequirement(
            place_id="room",
            audience=AUDIENCE,
            min_stage="verified",
            min_trust=0,
            accepted_issuers={ISSUER: IssuerFloor()},
        )
        door = Door(place, store)
        stolen = json.loads(json.dumps(document))
        door.check(stolen, now=now, issuer_keys=key_set)  # warm
        started = time.perf_counter()
        for _ in range(20):
            verdict = door.check(stolen, now=now, issuer_keys=key_set)
        return (time.perf_counter() - started) / 20, verdict

    cheap, small_verdict = anonymous_cost(1)
    dear, large_verdict = anonymous_cost(card_mod.MAX_DEVICES)

    assert not small_verdict.ok and not large_verdict.ok
    assert large_verdict.trust is None and large_verdict.stage is None, (
        "a refusal that reached no policy step carried a policy result"
    )
    # The refusal ran no per-device work, so a card at the cap costs a presenter
    # essentially what a one-device card costs. The bound is generous because it
    # is a wall clock and a wall clock is not a gate; the *mechanism* is pinned
    # by the two assertions above, which cannot be satisfied by a warm cache.
    assert dear < cheap * 4 + 0.002, (
        f"an anonymous presentation of a {card_mod.MAX_DEVICES}-device card cost"
        f" {dear * 1000:.2f} ms against {cheap * 1000:.2f} ms for a one-device"
        " card; the door is doing per-device work for a stranger"
    )


def test_mint_does_not_build_a_card_its_own_verifier_rejects():
    """F-02's class, one module over, and never swept into `card.py`.

    F-02 was *the ledger writer builds chains its own verifier rejects*, and
    the repair put the verifier's genesis predicate inside `append`. `mint` has
    the same shape and did not get the same treatment: it takes `devices` as
    given, applies no count bound, and emits a document larger than
    `MAX_CARD_BYTES`, which `verify_card` refuses at step 1 for exactly that
    reason. Measured: 400 devices produced a 131 842-byte card against a 65 536
    cap, `Outcome.INVALID` as bytes and `Outcome.UNHONORED` as a mapping -- so
    whether the artifact its issuer just signed is verifiable depends on which
    argument type the verifier is handed.

    The same call also accepts 300 entries naming one device identifier, which
    `login.device_entry_of` refuses by name ("two entries under one identifier
    make 'which key signed this' a question the document cannot answer") and
    `verify_card` step 11 counts three hundred times.
    """
    issuer_key = SigningKey.generate()
    root_key = SigningKey.generate()
    ain = _ain("TESTCHARM042")
    now = now_ts()
    statement = card_mod.binding_statement(
        ain=ain, issuer=ISSUER, root_key=root_key.public_key, generation=1, bound_at=now
    )
    binding_sig = card_mod.sign_binding(root_key, statement)
    device_key = SigningKey.generate()
    attestation = card_mod.device_attestation(
        ain=ain,
        issuer=ISSUER,
        sign_key=device_key.public_key,
        dh_key=AgreementKey.generate().public_key,
        added_at=now,
    )
    entry = card_mod.device_entry(
        attestation, card_mod.sign_device_attestation(root_key, attestation)
    )

    with pytest.raises(AidaIdError):
        card_mod.mint(
            issuer_key=issuer_key,
            issuer=ISSUER,
            ain=ain,
            root_key=root_key.public_key,
            bound_at=now,
            binding_sig=binding_sig,
            devices=[entry] * 400,
            issued_at=now,
        )


def test_purge_can_clear_an_entry_a_sweep_set_aside(tmp_path: Path):
    """The R-02 repair traded a deletion for a leak nothing can clear.

    Quarantining rather than deleting is right -- an unreadable deny entry is
    still a presented receipt. But `_NOT_A_RECORD_SUFFIXES` excludes
    `.quarantine` from `os.scandir`, so the operator's own `purge()` -- the
    repair path R-03 exists to keep working -- cannot see one either. Measured:
    the entry survives five `purge()` calls long after its own `expires_at`,
    `is_denied` reports it denied forever, and the count only ever grows. R-03's
    own words were that the store "cannot heal itself and the only recovery is
    a human with a shell"; that is again true, for the entries the R-02 repair
    creates.

    **Two things are asserted and the second is the one that keeps the first
    honest.** A set-aside entry is reclaimable, *and* it is not reclaimed while
    any receipt it could name is still valid -- because it is evidence that a
    single-use token was presented, and destroying it early un-spends that
    token. The horizon is `MAX_RECEIPT_TTL_SECONDS`, past which no receipt the
    entry could name verifies, so removing it un-spends nothing. A test that
    asserted only reclaimability would pass against a `purge` that deleted
    evidence on sight, which is the defect the quarantine rule exists to
    prevent.

    Which pass sets the entry aside moved with the bucket layout (Ruling 10(a)):
    the write path no longer reads a record, so `purge` is both the pass that
    sets one aside and the pass that later reclaims it.
    """
    root = tmp_path / "receipts"
    root.mkdir(parents=True, exist_ok=True)
    deny = receipts_mod.FileDenyList(root)
    soon = _format_ts(_parse_ts(now_ts()) + _timedelta(seconds=2))
    token = _receipt_token("Q")
    assert deny.claim_once(token, soon)

    entry = deny.path_for(token)
    entry.write_bytes(b"")
    old = time.time() - 600
    os.utime(entry, (old, old))
    deny.purge()                                        # sets the unreadable one aside
    set_aside = deny.quarantine_path_for(token)
    assert set_aside.exists()

    # Inside the horizon: evidence of a presentation, and it stays.
    for _ in range(5):
        deny.purge()
    assert set_aside.exists(), (
        "purge destroyed the record of a presented single-use token while a"
        " receipt naming it could still have been valid"
    )
    assert deny.is_denied(token) is True
    assert deny.claim_once(token, soon) is False

    # Past it: no receipt the entry could name still verifies, so it is
    # reclaimable and the store can heal itself without a human with a shell.
    beyond = time.time() - (receipts_mod.MAX_RECEIPT_TTL_SECONDS + 600)
    os.utime(set_aside, (beyond, beyond))
    deny.purge()
    assert not set_aside.exists(), (
        "purge cannot clear what a sweep set aside; the store has no in-package"
        " recovery and the directory only grows"
    )


def test_a_sweep_policy_refuses_a_member_that_is_not_a_number():
    """`purge_every` gets a type guard and a range guard; `SweepPolicy` gets none.

    Both stores refuse a `purge_every` that is a `bool` or below 1, and say
    why. The two knobs published beside it in the same round -- E-0's `budget`
    and `grace_seconds` -- reach the mechanism unchecked, which is the R-01
    class on the objects the R-02 and R-04 repairs introduced.

    Measured: `SweepPolicy(budget="64")` raises `TypeError` out of
    `FileNonceStore.mint`, which breaks D-3's un-tradeable requirement that
    `sweep_expiring_directory` never raises and that a sweep can never turn a
    write that would have succeeded into a failure. `budget=0` and `budget=-3`
    are silently corrected to 1, and `grace_seconds=-1` quarantines an entry
    zero seconds old -- a write in flight -- which is the window the grace
    exists to hold open.
    """
    with pytest.raises(AidaIdError):
        store_mod.SweepPolicy(budget="64")
    with pytest.raises(AidaIdError):
        store_mod.SweepPolicy(budget=0)
    with pytest.raises(AidaIdError):
        store_mod.SweepPolicy(grace_seconds=-1)


def test_the_third_sweep_refuses_a_budget_it_used_to_repair(tmp_path: Path):
    """S-08's class at the sweep F-06 found, which A-10's sweep did not reach.

    A-10 closed the repaired-not-refused defect on `SweepPolicy`, and its own
    sweep instruction was `grep -rnE "if .* (<|<=|>|>=) [0-9]+ else|max\\(|min\\("`
    over `aida_id/` -- but the order was scoped to `store.py`, so
    `claim.ClaimStore.sweep`'s `max(budget, 1)` was not in anybody's file list.
    That is the third of this package's three automatic directory sweeps, the
    one FIX-ORDERS-2 said did not exist, reached from `mint_code` by way of
    `_refuse_if_slot_taken`.

    Measured before the repair: `budget=0`, `budget=-3` and `budget=True` were
    all silently corrected to a budget of one, and a string budget reached
    `max("64", 1)` and raised a bare `TypeError` -- not an `AidaIdError`, so it
    walked through every `except AidaIdError` a caller wrote, out of a mint,
    breaking the requirement D-3 wrote down as un-tradeable: a sweep can never
    turn a write that would have succeeded into a failure.

    `None` stays a configured answer -- the operator's full, unbudgeted walk --
    and is asserted so that the refusal cannot be satisfied by refusing
    everything.
    """
    store = claim_mod.ClaimStore(tmp_path / "claims")
    for value in [0, -3, True, "64", 1.5]:
        with pytest.raises(AidaIdError):
            store.sweep(now_ts(), budget=value)
    assert store.sweep(now_ts(), budget=None) == ()
    assert store.sweep(now_ts(), budget=64) == ()


def test_a_refused_anonymous_presentation_does_not_grow_the_door_journal(tmp_path: Path):
    """`Door.admit` journals every decision, including the ones it refused.

    The journal is an `fsync`-ed append per call with no bound, no rotation and
    no sweep -- the only store in the package with none, after F-14 and R-04
    put one on the nonce store and the deny list. A presenter needs nothing but
    a copy of somebody's public card. Measured: 50 refused presentations wrote
    50 rows and 15 100 bytes, at about 302 bytes and one `fsync` each.
    """
    document, key_set, _ik, _rk, _dk, ain, now = _card(body="TESTCHARM043")
    store = TrustStore(tmp_path / "trust")
    store.set_honor(ISSUER, "full", decided_by="automatic", now=now)
    place = PlaceRequirement(
        place_id="room",
        audience=AUDIENCE,
        min_stage="verified",
        min_trust=0,
        accepted_issuers={ISSUER: IssuerFloor()},
    )
    door = Door(place, store)
    for _ in range(20):
        refused = door.admit(json.loads(json.dumps(document)), now=now, issuer_keys=key_set)
        assert not refused.ok
    assert len(door.admissions()) == 0, (
        f"{len(door.admissions())} journal rows were written for presentations"
        " that proved nothing, on a store nothing ever prunes"
    )


# ==========================================================================
# Round four -- defects introduced or left behind by the round-three repairs.
#
# Same contract as the thirty-two above: each names its finding in the marker
# reason, each was watched failing against the tree that reported
# `1062 passed, 0 failed, 0 xfailed`, and each stops this file passing the day
# it is fixed and the marker is not removed.
# ==========================================================================

from aida_id.login import mint_receipt as _mint_receipt
from aida_id.login import verify_receipt as _verify_receipt
from aida_id.receipts import FileDenyList as _FileDenyList
from aida_id.receipts import MAX_RECEIPT_TTL_SECONDS as _MAX_RECEIPT_TTL
from aida_id.store import exclusive_lock as _exclusive_lock
from aida_id.store import publish_lock as _publish_lock
from aida_id.timefmt import SKEW_SECONDS as _SKEW


# --------------------------------------------------------------------------
# T-01  a spent single-use receipt replays across a bucket boundary
# --------------------------------------------------------------------------


def test_a_spent_receipt_does_not_replay_across_a_bucket_boundary(tmp_path: Path):
    """`claim_once` is the single-use guarantee, and a bucket boundary voids it.

    `verify_receipt` accepts a token until `expires_at + SKEW_SECONDS`
    (300 s). `store.live_buckets(now, max_ttl)` starts at the bucket containing
    `now` and never looks back, so once the wall clock crosses into the next
    bucket the store cannot find the entry it wrote; and
    `sweep_expiring_buckets` drops a wholly-past bucket with no skew allowance,
    so the entry is gone by the time the second presentation asks for it.

    `FileDenyList`'s own docstring states the premise this breaks: "a receipt
    whose bucket window has wholly passed has expired and cannot be presented
    again whatever this store does". It can, for `SKEW_SECONDS` -- 300 s out
    of every 3 600, which is one presentation in twelve at the default TTL.

    Measured against the shipped tree, end to end through `verify_receipt`
    with `single_use=True`: presentation 1 at :59:10 ok, presentation 2 at the
    following :00:01 **also ok**.
    """
    base = _parse_ts(now_ts()).replace(minute=0, second=0, microsecond=0)

    def at(seconds: int) -> str:
        return _format_ts(base + _timedelta(seconds=seconds))

    document, key_set, _ik, _rk, _dk, ain, _now = _card(body="TESTCHARM060")
    service = SigningKey.generate()

    def issue(issued_at: str, trust: int, rank: str) -> str:
        return _mint_receipt(
            service,
            issuer=ISSUER,
            ain=ain,
            audience=AUDIENCE,
            device_id=document["payload"]["devices"][0]["id"],
            stage="verified",
            trust=trust,
            rank=rank,
            issued_at=issued_at,
            ttl_seconds=900,
        )

    token = issue(at(3599 - 900), 9, "admiral")
    deny = _FileDenyList(tmp_path / "deny")
    options = dict(
        withdrawn=login_mod.no_withdrawal_notices,
        key=service.public_key,
        expected_audience=AUDIENCE,
        accepted_issuers=[ISSUER],
        deny_list=deny,
        single_use=True,
    )
    real_now = receipts_mod.now_ts
    try:
        receipts_mod.now_ts = lambda: at(3550)
        assert _verify_receipt(token, now=at(3550), **options).ok

        # The clock crosses the hour. The receipt is two seconds past its own
        # expiry, which verify_receipt accepts because the skew tolerance is
        # 300 s -- so this is a live presentation of a spent token. One
        # ordinary later login is what sweeps the bucket the entry is in.
        receipts_mod.now_ts = lambda: at(3601)
        _verify_receipt(issue(at(3601), 1, "crew"), now=at(3601), **options)
        with pytest.raises(AidaIdError):
            _verify_receipt(token, now=at(3601), **options)
    finally:
        receipts_mod.now_ts = real_now


# --------------------------------------------------------------------------
# T-02  "this host" is a hostname, and two machines that share one collide
# --------------------------------------------------------------------------


def test_a_lock_held_by_another_machine_is_not_declared_dead(tmp_path: Path):
    """S-01's ruling replaced the shared wall clock with *evidence this process
    can itself produce*. The first kind of evidence is "the pid this record
    names is not here", and it is sound only if the record's `host` really
    names this machine.

    It does not. On Windows `_this_host()` is `socket.gethostname()`; on Linux
    it appends `/proc/self/ns/pid`'s inode, which is a fixed kernel constant in
    the initial namespace and therefore identical on every host. Two machines
    with the same hostname -- the default for VMs booted from one ISO, and this
    alpha is VM-only -- produce the same string, so each probes the other's pid
    in its own process table, does not find it, and gets `DEAD`.

    Measured against the shipped tree: the lock was broken after 15 ms and
    `LedgerStore.append` wrote index 1 while another writer held it. That is
    the unrecoverable fork S-01 was written to prevent, reached with no clock
    step at all.
    """
    target = tmp_path / "key.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    lock_path = target.with_name(target.name + store_mod.LOCK_SUFFIX)
    mine = store_mod.process_identity()
    foreign = {
        "host": mine["host"],
        "pid": 999_999,
        "start": "104857600",
        "taken_at": int(time.time()),
        "token": "not-ours",
    }
    # A live holder on a second machine that reports the same host string. The
    # pid it names is not in this machine's process table.
    _publish_lock(lock_path, foreign)
    assert store_mod.holder_liveness(foreign) != store_mod.DEAD, (
        "a lock record naming a pid absent from THIS machine was declared dead,"
        " and the only thing tying that record to this machine is a hostname"
    )


# --------------------------------------------------------------------------
# T-03  an offline door gets none of round three's three repairs
# --------------------------------------------------------------------------


def test_an_offline_door_does_not_journal_for_an_anonymous_presenter(tmp_path: Path):
    """`allow_card_only` is the documented opt-in for an offline door, and it
    switches off all three of round three's protections at once.

    `_refusal_before_verification` returns None, so `verify_for` runs; the
    membership read and both trust-store reads run; `_admission` returns
    `reached=True`, so `Door.admit` writes a journal row with an `fsync`. The
    `_journal` docstring asserts the bound this breaks: "every row here
    corresponds to a presentation that carried a valid proof of key
    possession, so the journal's growth is bounded by authenticated use. That
    is why no rotation is ordered."

    Measured against the shipped tree: 50 anonymous presentations of a
    byte-for-byte copy of a public card cost 23.8 ms of verifier CPU each,
    wrote 50 journal rows and 8 000 bytes, and returned `trust=0 rank='crew'
    honor='full' stage='verified'` to a party holding no key at all.

    The operator opted into admitting without proof. They did not opt into an
    audit trail a stranger writes, or into publishing their private opinion of
    a holder to whoever obtained a copy of that holder's card.
    """
    document, key_set, _ik, _rk, _dk, ain, now = _card(body="TESTCHARM061")
    store = TrustStore(tmp_path / "trust")
    store.set_honor(ISSUER, "full", decided_by="automatic", now=now)
    store.open_row(ISSUER, ain, now=now)
    place = PlaceRequirement(
        place_id="offline-room",
        audience=AUDIENCE,
        accepted_issuers={ISSUER: IssuerFloor()},
        allow_card_only=True,
    )
    door = Door(place, store)
    for _ in range(20):
        door.admit(
            json.loads(json.dumps(document)),
            now=now,
            issuer_keys=key_set,
            generation_source=lambda _issuer, _ain: 1,
        )
    assert len(door.admissions()) == 0, (
        f"{len(door.admissions())} journal rows, each an fsync, written by a"
        " presenter who proved nothing -- on the store the module declines to"
        " rotate because it believes the growth is bounded by authenticated use"
    )


# --------------------------------------------------------------------------
# T-04  the section 9.13 withdrawal rule is opt-in and silently absent
# --------------------------------------------------------------------------


def test_a_login_verifier_must_state_whether_it_holds_withdrawal_notices(tmp_path: Path):
    """Charter section 9.13: a verifier holding a valid withdrawal notice for
    `(issuer, ain)` MUST NOT complete a login for that pair.

    `verify_response` obeys it when `withdrawn=` is wired and skips it in
    silence when it is not. That is exactly the shape F-04 and F-05 closed for
    `trust_store`, and the fix is the one `verify_receipt` already uses for
    `accepted_issuers` a hundred lines away: keep the `None` default so the
    omission is reported as the deployment error it is, and make `None` raise,
    with an explicit "this verifier holds none" the caller can pass instead.

    Measured against the shipped tree: with `withdrawn` omitted the login
    returned `ok=True, outcome=VALID` for an erased subject and `receipt_for`
    minted a receipt naming that subject's trust and rank.
    """
    document, key_set, _ik, _rk, device_key, ain, _now = _card(body="TESTCHARM062")
    store = MemoryNonceStore()
    issued = challenge(audience=AUDIENCE, store=store)
    envelope = respond(
        device_key, card=document, nonce=issued.nonce, audience=AUDIENCE
    )
    with pytest.raises(AidaIdError):
        verify_response(
            envelope,
            audience=AUDIENCE,
            nonce_store=store,
            freshness=Freshness(
                issuer=ISSUER, ain=ain, generation=1, observed_at=now_ts()
            ),
            issuer_keys=key_set,
            trust_store={ISSUER: card_mod.IssuerPolicy(honor="full")},
        )


# --------------------------------------------------------------------------
# T-05  a deny entry can land where no reader looks and no sweep reaches
# --------------------------------------------------------------------------


def test_a_deny_entry_is_never_written_where_no_reader_looks(tmp_path: Path):
    """The bucket layout's writer and its reader disagree at the far edge.

    `bucket_path` puts an entry at `expires_at` truncated to the window.
    `live_buckets(now, MAX_RECEIPT_TTL_SECONDS)` stops at `now + 24 h`.
    `sweep_expiring_buckets` only removes a bucket whose window has *wholly
    passed*. An entry past the last live bucket therefore satisfies none of the
    three: `is_denied` reports it not denied -- the revocation is a silent
    no-op -- and neither the write-path sweep nor the operator's `purge()` can
    ever remove its directory.

    Measured against the shipped tree: 200 such entries left 200 bucket
    directories that survived 20 sweeps and a `purge()` (which returned 0), and
    the per-sweep enumeration -- paid on every anonymous receipt presentation
    -- went from 6.4 ms at 50 buckets to 57.8 ms at 500. That is S-03's shape
    one directory level up, against the layout docstring's claim that the
    bucket set is "bounded by the retention horizon and never by the request
    rate".

    A conforming receipt reaches this too: `verify_receipt` accepts `issued_at`
    up to `now + 300 s` with a 24 h TTL, so `expires_at` can be `now + 86 700`,
    past the last bucket `live_buckets` consults.
    """
    # Pinned, not sampled: the whole construction is that `now + 24 h` and
    # `now + 300 s + 24 h` fall in different bucket windows, and a test that
    # reads the wall clock reproduces that only in the last minutes of an hour.
    # `now=` on the writer is what makes the pin reach the store at all, and it
    # is the second half of this repair -- see U-04.
    base = _parse_ts(now_ts()).replace(minute=0, second=0, microsecond=0)
    reference = _format_ts(base + _timedelta(seconds=3400))
    deny = _FileDenyList(tmp_path / "deny")

    # (a) the far edge a conforming receipt can actually reach is kept, and is
    #     visible to the store's own reader. This is the assertion the original
    #     T-05 made, and it now holds rather than failing.
    at_the_edge = _format_ts(
        base + _timedelta(seconds=3400 + _SKEW + _MAX_RECEIPT_TTL)
    )
    token = _receipt_token("Q")
    deny.deny(token, at_the_edge, now=reference)
    assert deny.is_denied(token, reference), (
        "an entry this store just wrote is invisible to its own reader, so the"
        " token it names is not denied at all"
    )

    # (b) one second past it, the store REFUSES rather than filing a record
    #     where no reader looks and no sweep reaches. A revocation that returns
    #     a DeniedReceipt and denies nothing is worse than one that raises.
    beyond = _format_ts(
        base + _timedelta(seconds=3401 + _SKEW + _MAX_RECEIPT_TTL)
    )
    with pytest.raises(AidaIdError):
        deny.deny(_receipt_token("R"), beyond, now=reference)
    with pytest.raises(AidaIdError):
        deny.claim_once(_receipt_token("S"), beyond, now=reference)
    with pytest.raises(AidaIdError):
        receipts_mod.MemoryDenyList().deny(
            _receipt_token("R"), beyond, now=reference
        )



# --------------------------------------------------------------------------
# T-06  a contended lock costs a durable write per poll
# --------------------------------------------------------------------------


def _wait_for_lock(target: Path) -> None:
    try:
        with _exclusive_lock(target, timeout=10.0):
            pass
    except AidaIdError:
        pass


def test_waiting_for_a_held_lock_does_not_cost_a_durable_write_per_poll(tmp_path: Path):
    """Ruling 8 closed the create-then-write window by staging the record and
    `os.link`-ing it into place. The staging happens first and unconditionally,
    so a waiter pays a create + write + `fsync` + unlink on every poll of a
    lock it is not going to get.

    `create_exclusive`, which it replaced, returned False out of the failed
    `os.open(O_EXCL)` before touching the disk.

    Measured against the shipped tree: one waiter polling a held lock for
    1.0 s performed 44 `os.open` and 44 `os.fsync` calls. The same primitive
    serializes `LedgerStore.append`, `TrustStore.apply`, `TrustStore.open_row`,
    `TrustStore.set_honor` and `Door.admit`; an uncontended `set_honor`
    measured 34.6 ms and 64 concurrent ones took 4.6 s on the single shared
    `honors.json`.

    A `lock_path.exists()` before the staging, or staging only once the link
    target is known to be free, costs nothing and removes it.
    """
    target = tmp_path / "key.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    real_fsync = os.fsync
    counted = {"n": 0}

    def counting_fsync(handle):
        counted["n"] += 1
        return real_fsync(handle)

    with _exclusive_lock(target, timeout=10.0):
        waiter = _threading.Thread(target=_wait_for_lock, args=(target,), daemon=True)
        os.fsync = counting_fsync
        try:
            waiter.start()
            time.sleep(0.5)
            during = counted["n"]
        finally:
            os.fsync = real_fsync
        waiter.join(timeout=15.0)
    assert during <= 1, (
        f"{during} fsyncs in half a second of waiting for one lock; a poll that"
        " cannot succeed should cost no durable write at all"
    )


# --------------------------------------------------------------------------
# T-07  `stale_after` is the knob that decides when a live lock may be taken
# --------------------------------------------------------------------------


def test_a_lock_refuses_a_staleness_window_shorter_than_one_poll(tmp_path: Path):
    """`timeout` below `MINT_GRACE_SECONDS` raises, because a caller that cannot
    outwait the grace can never reclaim an abandoned lock. The argument beside
    it is stronger and was not made: `stale_after` decides how long this process
    must watch a lock before taking it from whoever holds it, and a value below
    one poll interval means the very first observation is already stale.

    Measured against the shipped tree: `stale_after=0.001` is accepted, and a
    waiter entered a critical section a holder was still inside --
    `['holder in', 'waiter in', 'waiter out', 'holder out']`.

    Standing rule 1: a malformed argument MUST NOT silently weaken a check.
    """
    target = tmp_path / "key.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    with pytest.raises(AidaIdError):
        with _exclusive_lock(target, timeout=10.0, stale_after=0.001):
            pass


# --------------------------------------------------------------------------
# Round five -- the disappearing-check class, swept across the whole package
#
# Three consecutive rounds have produced findings of one shape: a check that
# does not run when its input is absent, and says nothing about it. Round four
# closed three instances (T-04's `withdrawn`, T-03's `allow_card_only`, F4-06's
# `_unlink_if_token`). This block is the sweep of the remaining package, run
# independently of what the fixers reported, and it is four more sites of the
# same shape plus one boundary pair stated in two places.
# --------------------------------------------------------------------------


def _onion_proof() -> tuple[str, dict, str]:
    """An address that IS a key, a signed ownership proof, and its signature."""
    key = SigningKey.generate()
    address = issuers_mod.onion_address(key.public_key)
    statement = {
        "issuer": address,
        "nonce": "PKuEQ0d2sMYhkfj3iQxRZw",
        "proved_at": now_ts(),
    }
    return address, statement, issuers_mod.sign_onion_proof(key, statement)


def test_an_onion_ownership_proof_is_not_verifiable_without_the_challenge():
    """U-01. Charter section 8.2.2 makes the onion proof answer a **minted,
    single-use** nonce, and section 3.1 registers the tag on that basis: the
    verifier mints a >=128-bit nonce recorded with purpose `onion_proof`, the
    service signs it, and the verifier checks it under the key the address
    encodes.

    `verify_onion_proof` implements the check and then defaults the input that
    turns it on. Omit `nonce=` and a proof captured from any previous exchange
    verifies forever; omit `issuer=` and the proof is not bound to the locator
    it was requested for. That is T-04's shape -- an omitted argument silently
    removing a normative check -- on a second public entry point, and it is the
    reason this sweep was run rather than the three named sites patched.

    Measured against the tree this test was written for: a proof replayed with
    `verify_onion_proof(statement, signature)` returned **True**, while the
    same proof against a wrong nonce raised `PolicyError`. The check existed
    and the default removed it.

    `check_onion_ownership` is the driver that mints, burns and passes both,
    and stays the intended path.
    """
    _address, statement, signature = _onion_proof()

    with pytest.raises(AidaIdError) as omitted:
        issuers_mod.verify_onion_proof(statement, signature)
    assert "check_onion_ownership" in str(omitted.value)

    with pytest.raises(AidaIdError):
        issuers_mod.verify_onion_proof(statement, signature, issuer=statement["issuer"])
    with pytest.raises(AidaIdError):
        issuers_mod.verify_onion_proof(statement, signature, nonce=statement["nonce"])

    assert issuers_mod.verify_onion_proof(
        statement, signature, issuer=statement["issuer"], nonce=statement["nonce"]
    )
    with pytest.raises(AidaIdError):
        issuers_mod.verify_onion_proof(
            statement, signature, issuer=statement["issuer"], nonce="a-different-one"
        )


def test_a_future_dated_withdrawal_notice_is_refused_with_no_clock_argument():
    """U-02. `verify_withdrawal` refuses a notice dated in the future -- and
    only when the caller supplies `now`. Omitted, the refusal does not run.

    A withdrawal notice instructs a verifier to *forget*: it drops a pin and
    lets an issuer equivocate unwatched afterwards. A notice dated a year ahead
    is the one an issuer would write to pre-authorize that, and the check that
    catches it is the one an omitted argument removes.

    A clock is not a policy input the way a trust store is: there is always a
    real one. So the fix is not a raise but a default -- `now_ts()` -- which
    makes the check run always and refuses nothing a past-dated notice could
    ever hit.
    """
    issuer_key = SigningKey.generate()
    key_set = ledger_mod.KeySet(
        [
            ledger_mod.IssuerKey(
                key_id=issuer_key.fingerprint,
                public_key=issuer_key.public_key,
                not_before="2026-01-01T00:00:00Z",
            )
        ]
    )
    ain = _ain("W1THDRAWN0AN")
    ahead = format_ts(parse_ts(now_ts()) + timedelta(days=365))
    statement = ledger_mod.withdrawal_statement(
        ain=ain,
        issuer=ISSUER,
        issuer_key_id=issuer_key.fingerprint,
        withdrawn_at=ahead,
    )
    document = {**statement, "sig": ledger_mod.sign_withdrawal(issuer_key, statement)}

    with pytest.raises(AidaIdError):
        ledger_mod.verify_withdrawal(document, key_set=key_set)


def test_a_pin_does_not_take_its_issuer_from_the_document_it_is_checked_against():
    """U-03. `Pin.from_checkpoint(checkpoint, issuer=...)` reads
    `checkpoint.get("issuer", issuer)`, so a caller that states which issuer it
    expects is silently overruled by the document whenever the document carries
    one -- which a per-AIN checkpoint always does, `issuer` being one of its six
    closed members.

    The caller's expectation is not a fallback. A pin is the record a verifier
    keeps *about* an issuer, so a pin filed under a locator the reader never
    asked about is exactly the equivocation the pin exists to detect, recorded
    as if it were agreement.

    Measured against the tree this test was written for: a checkpoint naming
    `https://evil.example.test`, passed with `issuer="https://good.example.org"`,
    produced a pin whose `issuer` was the evil one, with no error.
    """
    checkpoint = {
        "ain": _ain("TESTPNSAME12"),
        "index": 3,
        "issuer": "https://evil.example.test",
        "issuer_key_id": "AAAAA-AAAAA-AAAAA-AAAAA-AAAAA",
        "tip_hash": "0" * 64,
        "ts": "2026-03-01T00:00:00Z",
        "sig": "x",
    }
    with pytest.raises(AidaIdError):
        ledger_mod.Pin.from_checkpoint(checkpoint, issuer="https://good.example.org")
    agreed = ledger_mod.Pin.from_checkpoint(checkpoint, issuer=checkpoint["issuer"])
    assert agreed.issuer == checkpoint["issuer"]
    assert (
        ledger_mod.Pin.from_checkpoint(checkpoint).issuer == checkpoint["issuer"]
    )


def test_a_deny_list_decides_on_the_caller_s_clock_and_not_a_second_one():
    """U-04. The boundary pair, stated in two places.

    `is_denied` takes the caller's `now` -- R-08's rule, that the housekeeping
    clock is the caller's -- and `deny` and `claim_once` do not. Both go
    through `_retained`, which falls back to `now_ts()`, so inside one
    `verify_receipt` call the acceptance decision is taken against `reference`
    and the retention decision against a different clock. A verifier whose
    request clock is the one it was handed then records a presentation the
    reader of that record evaluates on other terms, and at the near edge
    `claim_once` raises `ExpiryError` for a receipt the caller has just
    accepted.

    One instant per call, passed to every store the call touches.
    """
    reference = format_ts(parse_ts(now_ts()) - timedelta(seconds=600))
    expires_at = format_ts(parse_ts(reference) + timedelta(seconds=120))

    memory = receipts_mod.MemoryDenyList()
    assert memory.claim_once("aida-receipt.v1." + "Q" * 40, expires_at, now=reference)
    assert not memory.claim_once("aida-receipt.v1." + "Q" * 40, expires_at, now=reference)
    assert memory.is_denied("aida-receipt.v1." + "Q" * 40, reference)


def test_a_pin_alarm_is_not_raised_by_an_observation_about_someone_else():
    """U-05. `check_consistency` compared `index` and `tip_hash` against the pin
    and never asked whether the document in front of it was about the pin's own
    subject.

    A false *pass* was unreachable -- `EXTENDED` requires the observed blocks to
    carry this pin's own tip at this pin's own index, and `ALARM_*` is what
    every other path returns. What was reachable is a **misattributed alarm**:
    a checkpoint for a different AIN at the same index, with a different tip,
    returned `ALARM_FORK`, which is an accusation of equivocation recorded
    against an issuer that had done nothing. For a mechanism whose entire
    output is an accusation, an accusation about the wrong party is the failure
    that matters.

    Same shape as U-03 one function along, and the same rule: an observation
    whose subject is absent, or names somebody else, is not evidence about this
    pin. Absence is not agreement.
    """
    pin = ledger_mod.Pin(
        issuer=ISSUER,
        subject=_ain("TESTPNSAME12"),
        index=2,
        tip_hash="a" * 64,
        ts="2026-03-01T00:00:00Z",
        issuer_key_id="AAAAA-AAAAA-AAAAA-AAAAA-AAAAA",
        sig="x",
    )
    stranger = {
        "ain": _ain("TESTPN0THER1"),
        "index": 2,
        "issuer": ISSUER,
        "issuer_key_id": "AAAAA-AAAAA-AAAAA-AAAAA-AAAAA",
        "tip_hash": "b" * 64,
        "ts": "2026-03-01T00:00:00Z",
        "sig": "x",
    }
    with pytest.raises(AidaIdError):
        ledger_mod.check_consistency(pin, checkpoint=stranger)

    # A checkpoint with no subject member at all is refused for the same
    # reason, not accepted because there is nothing to disagree with.
    with pytest.raises(AidaIdError):
        ledger_mod.check_consistency(
            pin, checkpoint={k: v for k, v in stranger.items() if k != "ain"}
        )

    # And the pin's own subject still reaches the comparison it is for.
    same = {**stranger, "ain": pin.subject}
    assert (
        ledger_mod.check_consistency(pin, checkpoint=same).verdict
        is ledger_mod.Consistency.ALARM_FORK
    )


# ---------------------------------------------------------------------------
# The integration pass over round five: the two classes, swept independently
# of what the fixers reported.
#
# (a) a decision taken against a clock other than the one threaded into the
#     operation, and (b) a public bound, limit or tolerance with no ceiling
#     where widening it removes a check. Each test below names the site, the
#     measurement taken before the ceiling landed, and what the widened value
#     switched off.
# ---------------------------------------------------------------------------


_WIDE = 10**9


def _dead_key_pair():
    from aida_id.keys import fingerprint

    key = SigningKey.generate()
    window = dict(
        alg="ed25519",
        status="active",
        not_before="2020-01-01T00:00:00Z",
        not_after="2020-02-01T00:00:00Z",
    )
    key_id = fingerprint(key.public_key)
    return (
        card_mod.IssuerKey(key_id=key_id, public_key=key.public_key, **window),
        ledger_mod.IssuerKey(key_id=key_id, public_key=key.public_key, **window),
    )


def test_a_key_validity_window_cannot_be_widened_into_nothing():
    """U-02's class, at the two sites that *are* an issuer key's window.

    `IssuerKey.covers` is public on a public dataclass and is what
    `verify_card` step 8 and `KeySet.check` decide a signature's key on. The
    tolerance is there so a hand-off block signed at exactly `not_after` still
    verifies -- five minutes, not five years.

    Measured before the ceiling landed, on a key whose window closed in
    February 2020, asked about an instant in August 2026::

        card.IssuerKey.covers(now)                      -> False
        card.IssuerKey.covers(now, tolerance=10**9)     -> True
        ledger.IssuerKey.covers(now)                    -> False
        ledger.IssuerKey.covers(now, tolerance=10**9)   -> True

    A key rotation that never takes effect, by one positional argument.
    """
    from aida_id.timefmt import SKEW_SECONDS

    now = "2026-08-06T12:00:00Z"
    for key in _dead_key_pair():
        assert key.covers(now) is False
        assert key.covers(now, SKEW_SECONDS) is False
        with pytest.raises(AidaIdError) as refused:
            key.covers(now, _WIDE)
        assert "tolerance_seconds" in str(refused.value)
        # Tightening stays legal: a verifier that wants no grace at all says so.
        assert key.covers(now, 0) is False


def test_the_only_third_party_stall_signal_cannot_be_widened_into_silence():
    """`unresolved_recoveries` is the whole of what a third party can see about
    a stalled recovery -- charter section 9.11 -- and both its numbers were
    unbounded.

    Measured before, on a chain carrying one matured, unresolved recovery::

        unresolved_recoveries(blocks, now=NOW)                        -> ('R1',)
        unresolved_recoveries(blocks, now=NOW, delay_seconds=10**9)   -> ()
        unresolved_recoveries(blocks, now=NOW, tolerance_seconds=1e9) -> ()

    Not an alarm that fires late. An alarm that does not fire.
    """
    blocks = [
        {
            "event": "rebind_requested",
            "detail": {"recovery_id": "R1", "expires_at": "2026-01-01T00:00:00Z"},
        }
    ]
    now = "2026-08-06T12:00:00Z"
    assert ledger_mod.unresolved_recoveries(blocks, now=now) == ("R1",)
    for widened in ({"delay_seconds": _WIDE}, {"tolerance_seconds": _WIDE}):
        with pytest.raises(AidaIdError) as refused:
            ledger_mod.unresolved_recoveries(blocks, now=now, **widened)
        assert next(iter(widened)) in str(refused.value)
    # Tightening reports sooner, which is a stricter monitor, and is allowed.
    assert ledger_mod.unresolved_recoveries(
        blocks, now=now, delay_seconds=0, tolerance_seconds=0
    ) == ("R1",)


def test_a_withdrawal_notices_future_dating_refusal_cannot_be_widened_away():
    """Charter section 9.13. Last round gave `verify_withdrawal`'s clock a
    default so the refusal runs on every call; the tolerance the refusal is
    measured against kept no ceiling, so the same check came off by keyword.

    A notice dated a year ahead is precisely what an issuer would sign to
    pre-authorize dropping a pin it has not yet earned the right to drop.
    """
    with pytest.raises(AidaIdError) as refused:
        ledger_mod.verify_withdrawal(
            {"ain": "x"}, key_set=ledger_mod.KeySet(), tolerance_seconds=_WIDE
        )
    assert "tolerance_seconds" in str(refused.value)


def test_an_issuer_directory_cannot_be_configured_to_never_refetch():
    """F-06's ceiling, one layer up from the argument that got it.

    `card.verify_card` refuses a `key_set_max_age_seconds` past the constant.
    `IssuerDirectory` holds the number `is_stale` actually decides on, and it
    took `10**9` silently -- so the bound landed on the argument and not on the
    field the argument exists to configure. Widened, a key set resolved once is
    never refetched and an issuer's revocation never reaches this verifier,
    which is the entire purpose of the ceiling.
    """
    from aida_id.card import KEY_SET_MAX_AGE_SECONDS

    with pytest.raises(AidaIdError) as refused:
        IssuerDirectory(max_age_seconds=_WIDE)
    assert "max_age_seconds" in str(refused.value)
    with pytest.raises(AidaIdError):
        IssuerDirectory(max_bytes=_WIDE)
    # The ceiling itself is a configured answer, and tighter is allowed.
    assert IssuerDirectory(max_age_seconds=KEY_SET_MAX_AGE_SECONDS) is not None
    assert IssuerDirectory(max_age_seconds=60) is not None


def test_an_onion_challenge_and_its_proof_are_bounded_in_both_directions():
    """`issuers.NonceStore` refused a `bits` below the entropy floor and
    accepted any `ttl_seconds` at all -- two directions of one rule on one
    constructor, and only one of them was written down.

    `verify_onion_proof`'s and `check_onion_ownership`'s freshness grace had
    the same shape. The second is bounded before the burn, not only inside the
    call it forwards to, because the burn is irreversible: a value that is
    going to be refused must not spend a single-use nonce on the way.
    """
    with pytest.raises(AidaIdError) as refused:
        issuers_mod.NonceStore(ttl_seconds=_WIDE)
    assert "ttl_seconds" in str(refused.value)
    store = issuers_mod.NonceStore(ttl_seconds=60)
    with pytest.raises(AidaIdError):
        store.mint(purpose="onion_proof", audience="x", ttl_seconds=_WIDE)

    with pytest.raises(AidaIdError) as proof_refused:
        issuers_mod.verify_onion_proof({}, "sig", tolerance_seconds=_WIDE)
    assert "tolerance_seconds" in str(proof_refused.value)
    with pytest.raises(AidaIdError):
        issuers_mod.check_onion_ownership(
            {}, "sig", store=store, tolerance_seconds=_WIDE
        )
    assert len(store) == 0, "a refused tolerance must not have spent a nonce"


def test_an_enrollment_lifetime_is_refused_rather_than_clamped(tmp_path: Path):
    """Two knobs on one constructor, and the second one *clamped*.

    `_offer_expiry`'s own docstring reasons that an offer "can never exceed
    600 s from now because the code was minted earlier" -- true only if
    `code_ttl_seconds` is bounded, and it was not: `10**9` was accepted and
    produced an enrollment code good for thirty years. `offer_ttl_seconds` was
    held by `min(...)`, which is a configured value silently replaced by a
    different one -- the handling `SweepPolicy` and `stale_after` were both
    ruled against. Both are refused at the boundary now, so the invariant the
    expiry helper reasons from is one the object actually has.
    """
    common = dict(
        issuer=ISSUER,
        issuer_key=SigningKey.generate(),
        store=tmp_path / "s",
        ledger=tmp_path / "l",
    )
    for knob in ("code_ttl_seconds", "offer_ttl_seconds"):
        with pytest.raises(AidaIdError) as refused:
            Issuer(**common, **{knob: _WIDE})
        assert knob in str(refused.value)
    assert Issuer(**common, code_ttl_seconds=60, offer_ttl_seconds=60) is not None


def test_the_ceiling_rule_has_exactly_one_implementation():
    """`require_bounded` was written twice -- once in `card`, once in `login` --
    with a test running both against the same inputs and a docstring recording
    that a shared home was impossible because `login` imports `card` and not
    the reverse.

    That was right about those two and wrong about the package: `ledger`
    imports neither and needed the same rule, so the third copy would have been
    the one that drifted. Two implementations of one rule is the
    asymmetric-sibling shape this package has closed five times. There is one
    now, in `timefmt`, below everything that needs it.
    """
    from aida_id import timefmt as timefmt_mod

    assert card_mod.require_bounded is timefmt_mod.require_bounded
    assert login_mod.require_bounded is timefmt_mod.require_bounded


def test_a_receipt_consumer_states_whether_it_holds_a_withdrawal_notice():
    """U-04's last site. Charter section 9.13's MUST was enforced in
    `verify_response` and nowhere else that grants on a bearer token.

    Measured before: `verify_receipt` had no `withdrawn` parameter at all, so a
    consumer holding a notice went on honouring a receipt minted before it
    arrived for up to `MAX_RECEIPT_TTL_SECONDS` -- twenty-four hours of a
    withdrawal that had already taken effect on every new login. A door covered
    the pairs it saw; a non-door consumer of receipts was covered by nothing.

    REQUIRED on the same discipline as `accepted_issuers` and `deny_list`:
    omitted raises, and `no_withdrawal_notices` is the configured "this
    consumer holds none".
    """
    document, _key_set, _ik, _rk, _dk, ain, _now = _card(body="TESTWDRAW001")
    service = SigningKey.generate()
    issued_at = "2026-03-01T00:00:00Z"
    token = _mint_receipt(
        service,
        issuer=ISSUER,
        ain=ain,
        audience=AUDIENCE,
        device_id=document["payload"]["devices"][0]["id"],
        stage="verified",
        trust=5,
        rank="pathfinder",
        issued_at=issued_at,
        ttl_seconds=900,
    )
    options = dict(
        key=service.public_key,
        expected_audience=AUDIENCE,
        accepted_issuers=(ISSUER,),
        deny_list=login_mod.no_replay_protection,
        now=issued_at,
    )

    # Omitted is a deployment error, not a skipped check.
    with pytest.raises(AidaIdError) as refused:
        _verify_receipt(token, **options)
    assert "no_withdrawal_notices" in str(refused.value)

    # The configured "none" answer verifies.
    assert _verify_receipt(
        token, withdrawn=login_mod.no_withdrawal_notices, **options
    ).ok

    # And a consumer that holds the notice refuses the pre-notice token.
    with pytest.raises(AidaIdError) as withheld:
        _verify_receipt(
            token,
            withdrawn=lambda issuer, subject: (issuer, subject) == (ISSUER, ain),
            **options,
        )
    assert "withdrawal notice" in str(withheld.value)


def test_a_withdrawn_subjects_receipt_is_refused_without_spending_it(tmp_path: Path):
    """The section 9.13 question is asked after the signature verifies -- so the
    pair is one this verifier's own key attested rather than one a presenter
    chose -- and before the deny-list write, so refusing a withdrawn subject
    does not consume the single-use record of a token they may not use anyway.
    """
    document, _key_set, _ik, _rk, _dk, ain, _now = _card(body="TESTWDRAW002")
    service = SigningKey.generate()
    issued_at = "2026-03-01T00:00:00Z"
    token = _mint_receipt(
        service,
        issuer=ISSUER,
        ain=ain,
        audience=AUDIENCE,
        device_id=document["payload"]["devices"][0]["id"],
        stage="verified",
        trust=5,
        rank="pathfinder",
        issued_at=issued_at,
        ttl_seconds=900,
    )
    deny = receipts_mod.FileDenyList(tmp_path / "deny")
    options = dict(
        key=service.public_key,
        expected_audience=AUDIENCE,
        accepted_issuers=(ISSUER,),
        deny_list=deny,
        single_use=True,
        now=issued_at,
    )
    with pytest.raises(AidaIdError):
        _verify_receipt(token, withdrawn=lambda _i, _a: True, **options)
    assert deny.is_denied(token, issued_at) is False


def test_one_admission_resolves_one_instant_and_threads_it(tmp_path: Path):
    """Class (a), at the door. `Door.admit` read `now_ts()` for the record it
    writes while `_admission` read `now_ts()` again for the verdict, so with
    `now` omitted a single call could stamp a membership and a journal row at
    an instant the verification never saw.

    The same two-clocks-disagreeing shape U-01 found in `FileDenyList._sweep`,
    at the layer where it costs an audit trail rather than a replay. The
    instant is resolved once at the top of `admit` and passed down.

    Asserted structurally rather than by racing a second boundary: the clock is
    replaced by a generator returning a different instant on every read, and
    one admission must consume exactly one of them.
    """
    import aida_id.door as door_mod

    reads: list[str] = []
    base = parse_ts("2026-03-01T00:00:00Z")

    def counting_clock() -> str:
        stamp = format_ts(base + timedelta(seconds=len(reads)))
        reads.append(stamp)
        return stamp

    door = Door(
        PlaceRequirement(
            place_id="room",
            min_stage="verified",
            min_trust=0,
            accepted_issuers={ISSUER: IssuerFloor()},
        ),
        TrustStore(tmp_path / "trust"),
    )
    real = door_mod.now_ts
    try:
        door_mod.now_ts = counting_clock
        door.admit(None)
    finally:
        door_mod.now_ts = real
    assert len(reads) == 1, (
        f"one admission read the wall clock {len(reads)} times; a durable"
        " record and the verdict it records must not disagree about when"
    )


def test_a_watched_lock_is_not_evicted_by_locks_nobody_is_waiting_on():
    """U-05. After T-02, `holder_liveness` can never return DEAD for a record
    another machine wrote, so for the configuration the owner record exists for
    -- two machines sharing one store root -- `_LOCK_WATCH` is the *whole* of
    the recovery of an abandoned lock rather than a fallback.

    The map is bounded at `WATCH_MEMORY` and was a plain dict re-inserted only
    when the watched bytes changed, so an entry that had been watched longest
    kept its position at the front and was the first one dropped. The lock
    closest to reaching `stale_after` was the lock the process forgot first,
    and a forgotten lock is never reclaimed at all.

    Measured before: one waiter enters the watch, then `WATCH_MEMORY` other
    contended paths are observed, and the victim is gone -- while it is the
    entry with the longest observation. Eviction is by recency of observation
    now, so re-reading the victim between the floods keeps it.
    """
    watch = store_mod._LOCK_WATCH
    watch.clear()
    try:
        victim = Path("victim.lock")
        store_mod._watch_seconds(victim, b"held")
        # Fill the map exactly to the bound. The victim is the oldest entry by
        # first insertion and has the longest observation, which is precisely
        # the entry the recovery depends on.
        for index in range(store_mod.WATCH_MEMORY - 1):
            store_mod._watch_seconds(Path(f"other{index}.lock"), b"x")
        assert len(watch) == store_mod.WATCH_MEMORY

        # A waiter observes the victim again -- the bytes have not changed, so
        # this is a *read*. Then one unrelated contended path arrives and one
        # entry has to go.
        store_mod._watch_seconds(victim, b"held")
        store_mod._watch_seconds(Path("newcomer.lock"), b"x")

        assert len(watch) == store_mod.WATCH_MEMORY
        assert str(victim) in watch, (
            "the lock a waiter is still observing was evicted in favour of one"
            " nobody has looked at since it was inserted"
        )
        assert "other0.lock" not in watch, "the least recently observed survived"

        # And the bound still holds: a victim nobody observes is dropped.
        for index in range(store_mod.WATCH_MEMORY):
            store_mod._watch_seconds(Path(f"late{index}.lock"), b"x")
        assert len(watch) == store_mod.WATCH_MEMORY
        assert str(victim) not in watch
    finally:
        watch.clear()
