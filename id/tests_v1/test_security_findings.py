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

    Real time passes, once, in this one test. The wait is the TTL plus
    `store.MINT_GRACE_SECONDS`, because the mint-path sweep answers from the
    directory entry rather than by reading records (B-2) and a stamped mtime
    within the grace of now is not distinguishable from a record that was
    created and not yet written. The grace is a shared constant, not a number
    chosen here, so a change to it changes this wait and nothing else.
    """
    store = login_mod.FileNonceStore(tmp_path / "nonces")
    for _ in range(5):
        store.mint(audience=ISSUER, ttl_seconds=1)
    time.sleep(1.0 + store_mod.MINT_GRACE_SECONDS + 0.5)

    # One mint, one sweep: five records dropped by a single automatic pass, so
    # the budget cannot be what makes this pass.
    store.mint(audience=ISSUER, ttl_seconds=120)
    remaining = list((tmp_path / "nonces").glob("*.json"))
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


@pytest.mark.xfail(strict=True, reason="S-01 a wall-clock step breaks every live lock")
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


@pytest.mark.xfail(strict=True, reason="S-02 the break path unlinks without proving debris")
def test_breaking_a_lock_removes_only_a_lock_that_is_really_debris(tmp_path: Path):
    """D-1 gave the *release* a token check and left the *break* without one.

    `_release_own_lock` reads the lock file and unlinks only when the token is
    its own -- correct, and the whole point of D-1 part 2. The acquire loop's
    recovery, twenty lines above, calls `_unlink_durably(lock_path)` on
    whatever holds the name, having proved only that the file looked empty for
    a while. Same class, same file, one site fixed.

    The window this walks through is the one the module documents and does not
    remove: `create_exclusive` publishes the name and then writes the record.
    Here the holder is modelled as publishing, being descheduled past the
    grace, and completing -- and the model closes the descriptor first, because
    on POSIX `unlink` succeeds on an open file and the holder writes on into an
    orphaned inode. Windows refuses to delete a file another handle has open,
    which is the only reason the shipped suite does not see this; the
    deployment target is Arch Linux.
    """
    key = tmp_path / "store" / "k.json"
    key.parent.mkdir(parents=True, exist_ok=True)
    trace: list[str] = []
    published = _threading.Event()
    once = {"first": True}
    original = store_mod.create_exclusive

    def descheduled(path, obj):
        if str(path).endswith(store_mod.LOCK_SUFFIX) and once["first"]:
            once["first"] = False
            flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
            try:
                handle = os.open(path, flags, 0o600)
            except FileExistsError:
                return False
            os.close(handle)
            published.set()
            time.sleep(store_mod.MINT_GRACE_SECONDS + 2.0)
            try:
                Path(path).write_text(json.dumps(dict(obj)), encoding="utf-8")
            except OSError:
                pass
            return True
        return original(path, obj)

    store_mod.create_exclusive = descheduled
    try:
        def holder() -> None:
            with store_mod.exclusive_lock(key, timeout=60):
                trace.append("holder in")
                time.sleep(2.0)
                trace.append("holder out")

        def waiter() -> None:
            published.wait(20)
            time.sleep(0.05)
            try:
                with store_mod.exclusive_lock(key, timeout=60):
                    trace.append("waiter in")
                    time.sleep(4.0)
                    trace.append("waiter out")
            except PolicyError:
                trace.append("waiter refused")

        threads = [_threading.Thread(target=holder), _threading.Thread(target=waiter)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(90)
    finally:
        store_mod.create_exclusive = original

    if "waiter in" in trace and "holder out" in trace:
        assert trace.index("waiter in") > trace.index("holder out"), (
            f"two writers held one store key at once: {trace}"
        )


@pytest.mark.xfail(strict=True, reason="S-03 the budgeted sweep is still O(directory)")
def test_a_sweep_costs_its_budget_and_not_the_size_of_the_directory(tmp_path: Path):
    """B-2's acceptance was a property, not a mechanism.

    *"The marginal cost of one anonymous request MUST NOT depend on how many
    other anonymous requests are in flight."* The budget bounds how many
    entries are **examined**, and R-04's counter -- record reads -- is
    genuinely at zero. What it does not bound is the `os.scandir` and the
    `names.sort()` that run before the budget is applied, and those cover the
    whole directory on every call.

    Measured, budget fixed at 64 throughout: 10.9 ms at 500 entries, 40.0 ms at
    5 000, 118.1 ms at 20 000. The nonce directory's steady state is
    `rate x CHALLENGE_TTL_SECONDS`, so the work per second is still quadratic
    in the request rate; the repair moved the single-core saturation point from
    about six challenges a second to about thirty-seven, and did not change the
    shape.
    """
    def cost(count: int) -> float:
        directory = tmp_path / f"n{count}"
        directory.mkdir(parents=True, exist_ok=True)
        future = time.time() + 3600
        for index in range(count):
            entry = directory / f"{index:064x}.json"
            entry.write_bytes(b'{"x":1}')
            os.utime(entry, (future, future))
        store_mod.sweep_expiring_directory(
            directory, expiry_of=lambda _p: None, now=now_ts()
        )
        started = time.perf_counter()
        for _ in range(10):
            store_mod.sweep_expiring_directory(
                directory, expiry_of=lambda _p: None, now=now_ts()
            )
        return (time.perf_counter() - started) / 10

    small = cost(400)
    large = cost(8000)
    assert large < small * 4, (
        f"a sweep with a fixed budget of {store_mod.SWEEP_BUDGET} cost"
        f" {small * 1000:.1f} ms over 400 entries and {large * 1000:.1f} ms over"
        f" 8000: the enumeration, not the budget, is what a caller pays"
    )


@pytest.mark.xfail(strict=True, reason="S-04 the no-proof refusal carries the trust row")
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


@pytest.mark.xfail(strict=True, reason="S-05 an anonymous card presentation is expensive")
def test_a_card_that_fails_its_signature_is_refused_before_the_expensive_work():
    """The cheap rejection is step 9; the expensive work is steps 5 and 6.

    A door runs `verify_for` before it asks for proof, so the whole procedure
    is reachable by anyone who can open a connection. Steps 5 and 6 walk every
    member and run the low-order and canonical-encoding checks over every key
    in `payload.devices`, and there is no bound on how many there are:
    `card.mint` takes the list as given, and `MAX_CARD_BYTES` is the only bound
    on the document -- skipped entirely when the card arrives already parsed.

    Measured on a 60 651-byte card carrying 190 devices: 153 ms to verify a
    replayed genuine copy and 62.8 ms to reject one whose envelope signature is
    a run of 'A' characters, against 0.07 ms for a junk document. An anonymous
    caller with no valid material at all buys about a millisecond of verifier
    CPU per kilobyte it sends.
    """
    issuer_key = SigningKey.generate()
    root_key = SigningKey.generate()
    ain = _ain("TESTCHARM041")
    now = now_ts()
    statement = card_mod.binding_statement(
        ain=ain, issuer=ISSUER, root_key=root_key.public_key, generation=1, bound_at=now
    )
    binding_sig = card_mod.sign_binding(root_key, statement)
    devices = []
    for _ in range(150):
        device_key = SigningKey.generate()
        attestation = card_mod.device_attestation(
            ain=ain,
            issuer=ISSUER,
            sign_key=device_key.public_key,
            dh_key=AgreementKey.generate().public_key,
            added_at=now,
        )
        devices.append(
            card_mod.device_entry(
                attestation, card_mod.sign_device_attestation(root_key, attestation)
            )
        )
    document = card_mod.mint(
        issuer_key=issuer_key,
        issuer=ISSUER,
        ain=ain,
        root_key=root_key.public_key,
        bound_at=now,
        binding_sig=binding_sig,
        devices=devices,
        issued_at=now,
    )
    key_set = card_mod.IssuerKeySet(
        issuer=ISSUER,
        keys=(card_mod.IssuerKey.from_public_key(issuer_key.public_key),),
        resolved_at=now,
    )
    forged = dict(document)
    forged["signature"] = "A" * len(document["signature"])
    raw = json.dumps(forged, separators=(",", ":")).encode("utf-8")

    started = time.perf_counter()
    for _ in range(5):
        verdict = card_mod.verify_card(raw, issuer_keys=key_set, trust_store={})
    each = (time.perf_counter() - started) / 5
    assert verdict.outcome is card_mod.Outcome.INVALID
    assert each < 0.020, (
        f"rejecting one {len(raw)}-byte card with a forged signature cost"
        f" {each * 1000:.1f} ms; nothing an anonymous caller sends should buy"
        " that much verifier time before the signature is even considered"
    )


@pytest.mark.xfail(strict=True, reason="S-06 mint builds cards its own verifier refuses")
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


@pytest.mark.xfail(strict=True, reason="S-07 a quarantined entry is invisible to purge")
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
    deny.claim_once(_receipt_token("R"), soon)          # the sweep sets it aside
    assert deny.quarantine_path_for(token).exists()

    time.sleep(3)
    for _ in range(5):
        deny.purge()
    assert not deny.quarantine_path_for(token).exists(), (
        "purge cannot clear what the write-path sweep set aside; the store has"
        " no in-package recovery and the directory only grows"
    )


@pytest.mark.xfail(strict=True, reason="S-08 SweepPolicy has no validation")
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


@pytest.mark.xfail(strict=True, reason="S-09 the door journal grows on anonymous refusals")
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
