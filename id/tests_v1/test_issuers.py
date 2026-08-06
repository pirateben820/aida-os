"""
Issuer identity, discovery and key rollover.

Two locator grammars, one document, one chain and one proof. The interesting
assertions here are the refusals: a well-known document that is malformed in
any of the ways the specification calls fatal makes its issuer *unresolvable*
rather than partly usable, a fetch failure is never answered from the cache,
and a key the pin cannot reach is an alarm rather than a re-pin.

No published value is written down in this file. Where a vector is exercised
it is loaded through the harness at runtime, so a regenerated set is tested
against rather than silently ignored.
"""
from __future__ import annotations

import json
from datetime import timedelta

import pytest

import federation as fx
from aida_id import card as card_mod
from aida_id import issuers, keys, ledger
from aida_id.errors import EncodingError, ExpiryError, PolicyError, SignatureError
from aida_id.issuers import PinAlarm, UnresolvableIssuer
from aida_id.timefmt import format_ts, parse_ts


def _shift(instant: str, seconds: int) -> str:
    """A fixture instant `seconds` from `instant`, canonically rendered."""
    return format_ts(parse_ts(instant) + timedelta(seconds=seconds))


# --------------------------------------------------------------------------
# the origin grammar
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "locator",
    [
        "https://id.example.org",
        "https://id.example.org:8443",
        "https://a.b.c.example",
    ],
)
def test_https_origins_are_accepted(locator):
    assert issuers.require_issuer(locator) == locator


@pytest.mark.parametrize(
    "locator",
    [
        "https://id.example.org/",
        "https://id.example.org/issuer",
        "https://id.example.org?q=1",
        "https://id.example.org#f",
        "https://user@id.example.org",
        "https://ID.example.org",
        "https://id.example.org:443",
        "http://id.example.org",
        "id.example.org",
        "",
    ],
)
def test_non_origins_are_refused(locator):
    with pytest.raises(EncodingError):
        issuers.require_issuer(locator)


def test_user_input_is_normalized_then_compared_byte_for_byte():
    assert issuers.normalize_issuer("  HTTPS://ID.Example.org:443/  ") == fx.ISSUER_A


def test_the_well_known_url_is_the_origin_plus_the_path():
    assert issuers.well_known_url(fx.ISSUER_A) == fx.ISSUER_A + issuers.WELL_KNOWN_PATH


def test_an_onion_issuer_publishes_no_well_known_document():
    address, _ = fx.onion_issuer()
    with pytest.raises(PolicyError):
        issuers.well_known_url(address)


# --------------------------------------------------------------------------
# the onion address is the key
# --------------------------------------------------------------------------


def test_the_address_encodes_its_own_key():
    address, key = fx.onion_issuer()
    assert len(address) == issuers.ONION_ADDRESS_LENGTH
    assert address.endswith(".onion")
    assert issuers.onion_public_key(address) == key.public_key


def test_every_v3_address_ends_in_d_but_that_is_not_sufficient():
    address, _ = fx.onion_issuer()
    assert address[issuers.ONION_BODY_LENGTH - 1] == "d"


def test_a_mutated_address_fails_its_checksum():
    address, _ = fx.onion_issuer()
    body = address[: issuers.ONION_BODY_LENGTH]
    swapped = "b" if body[0] != "b" else "c"
    mutated = swapped + body[1:] + issuers.ONION_SUFFIX
    assert mutated != address
    with pytest.raises(EncodingError) as caught:
        issuers.validate_onion_address(mutated)
    assert "checksum" in caught.value.message


def test_a_wrong_version_byte_is_refused_even_with_a_good_shape():
    _, key = fx.onion_issuer()
    import base64
    import hashlib

    raw = keys.parse_ed25519(key.public_key)
    checksum = hashlib.sha3_256(
        issuers.ONION_CHECKSUM_LABEL + raw + bytes([4])
    ).digest()[:2]
    body = base64.b32encode(raw + checksum + bytes([4])).decode("ascii").lower()
    with pytest.raises(EncodingError) as caught:
        issuers.validate_onion_address(body + issuers.ONION_SUFFIX)
    assert "version" in caught.value.message


def test_an_onion_key_set_needs_no_fetch_at_all():
    address, key = fx.onion_issuer()
    fetcher = issuers.StaticFetcher()
    directory = issuers.IssuerDirectory(fetcher)
    resolved = directory.resolve(address, now=fx.NOW)
    assert fetcher.calls == []
    assert [entry.public_key for entry in resolved.keys] == [key.public_key]


def test_the_published_onion_issuer_reproduces_its_own_address(vector):
    published = vector("V19")
    address = published.get("onion_address")
    raw_hex = published.get("issuer_key_raw_hex")
    if address is None or raw_hex is None:
        pytest.skip("V19 does not publish the address and its raw key bytes")
    encoding = keys.format_ed25519(bytes.fromhex(raw_hex))
    assert issuers.onion_address(encoding) == address
    assert issuers.onion_public_key(address) == encoding


# --------------------------------------------------------------------------
# the well-known document
# --------------------------------------------------------------------------


def test_a_well_formed_document_yields_a_key_set():
    key = fx.new_key()
    document = fx.well_known(fx.ISSUER_A, key)
    parsed = issuers.parse_well_known(document, issuer=fx.ISSUER_A)
    assert parsed.issuer == fx.ISSUER_A
    assert parsed.select(key.fingerprint) is not None
    assert parsed.key_set(resolved_at=fx.NOW).issuer == fx.ISSUER_A


def test_the_published_well_known_document_parses(vector):
    published = vector("V18")
    document = published.object
    if not isinstance(document, dict):
        pytest.skip("V18 publishes no object")
    parsed = issuers.parse_well_known(document, issuer=document["issuer"])
    assert len(parsed.keys) == len(document["keys"])
    for entry in parsed.keys:
        assert entry.key_id == keys.fingerprint(entry.public_key)


def test_a_key_id_that_is_not_its_key_s_fingerprint_is_fatal():
    first, second = fx.new_key(), fx.new_key()
    document = fx.well_known(fx.ISSUER_A, first)
    document["keys"][0]["key_id"] = second.fingerprint
    with pytest.raises(UnresolvableIssuer) as caught:
        issuers.parse_well_known(document, issuer=fx.ISSUER_A)
    assert "fingerprint" in caught.value.message


def test_a_duplicate_key_id_is_fatal_for_the_whole_document():
    key = fx.new_key()
    document = fx.well_known(fx.ISSUER_A, key, key)
    with pytest.raises(UnresolvableIssuer) as caught:
        issuers.parse_well_known(document, issuer=fx.ISSUER_A)
    assert "repeats" in caught.value.message


def test_a_non_ed25519_alg_is_fatal():
    document = fx.well_known(fx.ISSUER_A, fx.new_key())
    document["keys"][0]["alg"] = "ed448"
    with pytest.raises(UnresolvableIssuer):
        issuers.parse_well_known(document, issuer=fx.ISSUER_A)


def test_an_empty_keys_array_is_fatal():
    document = fx.well_known(fx.ISSUER_A, fx.new_key())
    document["keys"] = []
    with pytest.raises(UnresolvableIssuer):
        issuers.parse_well_known(document, issuer=fx.ISSUER_A)


def test_an_unrecognised_status_fails_closed_rather_than_permissively():
    document = fx.well_known(fx.ISSUER_A, fx.new_key())
    document["keys"][0]["status"] = "probationary"
    with pytest.raises(UnresolvableIssuer):
        issuers.parse_well_known(document, issuer=fx.ISSUER_A)


def test_a_document_naming_another_issuer_is_refused():
    document = fx.well_known(fx.ISSUER_A, fx.new_key())
    with pytest.raises(UnresolvableIssuer) as caught:
        issuers.parse_well_known(document, issuer=fx.ISSUER_B)
    assert "names issuer" in caught.value.message


def test_a_partial_entry_does_not_get_partial_acceptance():
    document = fx.well_known(fx.ISSUER_A, fx.new_key())
    del document["keys"][0]["not_after"]
    with pytest.raises(UnresolvableIssuer):
        issuers.parse_well_known(document, issuer=fx.ISSUER_A)


def test_a_document_beyond_the_cap_is_never_read():
    body = b"{" + b" " * (issuers.MAX_DOCUMENT_BYTES + 1) + b"}"
    with pytest.raises(UnresolvableIssuer) as caught:
        issuers.parse_well_known(body, issuer=fx.ISSUER_A)
    assert "cap" in caught.value.message


def test_a_duplicate_member_is_not_silently_resolved():
    key = fx.new_key()
    document = json.dumps(fx.well_known(fx.ISSUER_A, key))
    doubled = document[:-1] + ',"issuer":"https://evil.example"}'
    with pytest.raises(UnresolvableIssuer):
        issuers.parse_well_known(doubled, issuer=fx.ISSUER_A)


def test_a_retired_key_still_covers_cards_issued_inside_its_window():
    key = fx.new_key()
    document = fx.well_known(
        fx.ISSUER_A, key, statuses=("retired",), not_befores=(fx.GENESIS_AT,)
    )
    document["keys"][0]["not_after"] = fx.ROLLOVER_AT
    parsed = issuers.parse_well_known(document, issuer=fx.ISSUER_A)
    entry = parsed.select(key.fingerprint)
    assert entry.status == "retired"
    assert entry.covers("2025-06-01T00:00:00Z")
    assert not entry.covers(fx.ISSUED_AT)


# --------------------------------------------------------------------------
# discovery, and the fetcher that keeps it out of the network
# --------------------------------------------------------------------------


def test_resolution_reads_the_static_fetcher_and_caches_the_result():
    key = fx.new_key()
    fetcher = issuers.StaticFetcher()
    fetcher.publish(fx.ISSUER_A, fx.well_known(fx.ISSUER_A, key))
    directory = issuers.IssuerDirectory(fetcher)
    first = directory.resolve(fx.ISSUER_A, now=fx.NOW)
    second = directory.resolve(fx.ISSUER_A, now=fx.NOW)
    assert first.issuer == second.issuer
    assert len(fetcher.calls) == 1


def test_a_stale_key_set_is_re_resolved_rather_than_honored():
    key = fx.new_key()
    fetcher = issuers.StaticFetcher()
    fetcher.publish(fx.ISSUER_A, fx.well_known(fx.ISSUER_A, key))
    directory = issuers.IssuerDirectory(fetcher)
    directory.resolve(fx.ISSUER_A, now="2026-08-04T00:00:00Z")
    assert directory.is_stale(fx.ISSUER_A, now="2026-08-06T00:00:00Z")
    directory.resolve(fx.ISSUER_A, now="2026-08-06T00:00:00Z")
    assert len(fetcher.calls) == 2


def test_a_fetch_failure_is_fail_closed_and_never_a_stale_cache_fallback():
    key = fx.new_key()
    fetcher = issuers.StaticFetcher()
    fetcher.publish(fx.ISSUER_A, fx.well_known(fx.ISSUER_A, key))
    directory = issuers.IssuerDirectory(fetcher)
    directory.resolve(fx.ISSUER_A, now="2026-08-04T00:00:00Z")
    fetcher.withdraw(fx.ISSUER_A)
    with pytest.raises(UnresolvableIssuer):
        directory.resolve(fx.ISSUER_A, now="2026-08-06T00:00:00Z")


def test_a_cross_origin_redirect_is_refused():
    key = fx.new_key()
    fetcher = issuers.StaticFetcher()
    fetcher.publish(
        fx.ISSUER_A,
        fx.well_known(fx.ISSUER_A, key),
        final_url="https://mirror.example/.well-known/aida-id",
    )
    directory = issuers.IssuerDirectory(fetcher)
    with pytest.raises(UnresolvableIssuer) as caught:
        directory.resolve(fx.ISSUER_A, now=fx.NOW)
    assert "different origin" in caught.value.message


def test_a_non_200_answer_is_unresolvable():
    fetcher = issuers.StaticFetcher()
    fetcher.publish(fx.ISSUER_A, fx.well_known(fx.ISSUER_A, fx.new_key()), status=503)
    directory = issuers.IssuerDirectory(fetcher)
    with pytest.raises(UnresolvableIssuer):
        directory.resolve(fx.ISSUER_A, now=fx.NOW)


def test_the_resolver_form_answers_none_so_step_eight_can_record_a_failed_check():
    directory = issuers.IssuerDirectory(issuers.StaticFetcher())
    assert directory(fx.ISSUER_A) is None


def test_a_directory_with_no_fetcher_refuses_rather_than_guessing():
    directory = issuers.IssuerDirectory()
    with pytest.raises(UnresolvableIssuer):
        directory.resolve(fx.ISSUER_A, now=fx.NOW)


def test_a_resolved_card_verifies_through_the_directory():
    issuer_key = fx.new_key()
    holder = fx.make_holder(issuer_key=issuer_key, issuer=fx.ISSUER_A)
    directory = fx.directory((fx.ISSUER_A, fx.well_known(fx.ISSUER_A, issuer_key)))
    verification = card_mod.verify_card(
        holder.card,
        issuer_keys=directory,
        trust_store={fx.ISSUER_A: card_mod.IssuerPolicy(honor="full")},
        now=fx.NOW,
    )
    assert verification.ok


# --------------------------------------------------------------------------
# pins and key rollover
# --------------------------------------------------------------------------


def test_a_rollover_across_the_attested_history_is_accepted():
    first, second = fx.new_key(), fx.new_key()
    blocks = fx.keychain(
        fx.ISSUER_A, [(first, fx.GENESIS_AT), (second, fx.ROLLOVER_AT)]
    )
    pin = issuers.KeyPin(
        issuer=fx.ISSUER_A, key_id=first.fingerprint, pinned_at=fx.GENESIS_AT
    )
    advanced = issuers.accept_rollover(
        pin, blocks, key_id=second.fingerprint, now=fx.NOW
    )
    assert advanced.key_id == second.fingerprint
    assert advanced.issuer == fx.ISSUER_A


def test_reachability_walks_forward_from_the_pin_and_never_backward():
    first, second = fx.new_key(), fx.new_key()
    blocks = fx.keychain(
        fx.ISSUER_A, [(first, fx.GENESIS_AT), (second, fx.ROLLOVER_AT)]
    )
    from_genesis = issuers.KeyPin(
        issuer=fx.ISSUER_A, key_id=first.fingerprint, pinned_at=fx.GENESIS_AT
    )
    from_second = issuers.KeyPin(
        issuer=fx.ISSUER_A, key_id=second.fingerprint, pinned_at=fx.ROLLOVER_AT
    )
    assert issuers.reachable_key_ids(blocks, pin=from_genesis) == frozenset(
        {first.fingerprint, second.fingerprint}
    )
    assert issuers.reachable_key_ids(blocks, pin=from_second) == frozenset(
        {second.fingerprint}
    )


def test_a_rollover_to_an_unattested_key_is_refused():
    first, second, stranger = fx.new_key(), fx.new_key(), fx.new_key()
    blocks = fx.keychain(
        fx.ISSUER_A, [(first, fx.GENESIS_AT), (second, fx.ROLLOVER_AT)]
    )
    pin = issuers.KeyPin(
        issuer=fx.ISSUER_A, key_id=first.fingerprint, pinned_at=fx.GENESIS_AT
    )
    with pytest.raises(PinAlarm) as caught:
        issuers.accept_rollover(pin, blocks, key_id=stranger.fingerprint, now=fx.NOW)
    assert "attested key history" in caught.value.message


def test_a_backward_rollover_is_refused_even_though_the_key_is_attested():
    first, second = fx.new_key(), fx.new_key()
    blocks = fx.keychain(
        fx.ISSUER_A, [(first, fx.GENESIS_AT), (second, fx.ROLLOVER_AT)]
    )
    pin = issuers.KeyPin(
        issuer=fx.ISSUER_A, key_id=second.fingerprint, pinned_at=fx.ROLLOVER_AT
    )
    with pytest.raises(PinAlarm) as caught:
        issuers.accept_rollover(pin, blocks, key_id=first.fingerprint, now=fx.NOW)
    assert "unreachable from the pin" in caught.value.message


def test_a_revoked_key_verifies_nothing_ever():
    first, second = fx.new_key(), fx.new_key()
    blocks = fx.keychain(
        fx.ISSUER_A, [(first, fx.GENESIS_AT), (second, fx.ROLLOVER_AT)]
    )
    blocks.append(
        fx.revoke_block(
            fx.ISSUER_A,
            blocks,
            key_id=second.fingerprint,
            signer=first,
            at="2026-02-01T00:00:00Z",
        )
    )
    pin = issuers.KeyPin(
        issuer=fx.ISSUER_A, key_id=first.fingerprint, pinned_at=fx.GENESIS_AT
    )
    with pytest.raises(PinAlarm) as caught:
        issuers.accept_rollover(pin, blocks, key_id=second.fingerprint, now=fx.NOW)
    assert "revoked" in caught.value.message


def test_a_pin_absent_from_the_history_is_an_alarm():
    first, stranger = fx.new_key(), fx.new_key()
    blocks = fx.keychain(fx.ISSUER_A, [(first, fx.GENESIS_AT)])
    pin = issuers.KeyPin(
        issuer=fx.ISSUER_A, key_id=stranger.fingerprint, pinned_at=fx.GENESIS_AT
    )
    with pytest.raises(PinAlarm):
        issuers.follow_key_history(blocks, pin=pin)


def test_the_key_chain_tip_of_a_generated_history_is_its_tip_hash():
    first, second = fx.new_key(), fx.new_key()
    blocks = fx.keychain(
        fx.ISSUER_A, [(first, fx.GENESIS_AT), (second, fx.ROLLOVER_AT)]
    )
    verdict = ledger.verify_keychain(blocks, subject=fx.ISSUER_A)
    document = fx.well_known(
        fx.ISSUER_A, first, second, key_chain_tip=verdict.key_chain_tip
    )
    parsed = issuers.parse_well_known(document, issuer=fx.ISSUER_A)
    assert parsed.key_chain_tip == blocks[-1]["hash"]


def test_the_published_key_history_reproduces_the_published_tip(vector):
    history = vector("V17")
    document = vector("V18")
    blocks = [part.object for part in history.blocks]
    published = document.object
    if not blocks or not isinstance(published, dict):
        pytest.skip("V17 or V18 publishes no objects")
    verdict = ledger.verify_keychain(blocks, subject=published["issuer"])
    assert verdict.key_chain_tip == published["key_chain_tip"]


def test_a_pin_store_writes_under_its_configured_root(store_root):
    pins = issuers.PinStore(store_root)
    pin = issuers.KeyPin(
        issuer=fx.ISSUER_A, key_id=fx.new_key().fingerprint, pinned_at=fx.GENESIS_AT
    )
    path = pins.write(pin)
    assert store_root in path.parents
    assert pins.read(fx.ISSUER_A) == pin
    assert pins.pinned() == (fx.ISSUER_A,)


def test_a_store_root_is_taken_from_the_environment_not_compiled_in(store_root):
    assert issuers.store_root() == store_root
    assert issuers.store_root(store_root / "elsewhere") == store_root / "elsewhere"


# --------------------------------------------------------------------------
# the onion ownership proof
# --------------------------------------------------------------------------


def test_the_proof_verifies_under_the_key_the_address_encodes():
    address, key = fx.onion_issuer()
    # The store's clock is the fixture's, so R-08's bound on `issued_at` is
    # measured against a clock the scenario actually shares.
    store = issuers.NonceStore(clock=lambda: fx.NOW)
    challenge = issuers.challenge_onion_issuer(store, address, now=fx.NOW)
    statement = issuers.onion_proof_statement(
        issuer=address, nonce=challenge.nonce, proved_at=fx.NOW
    )
    signature = issuers.sign_onion_proof(key, statement)
    assert issuers.check_onion_ownership(
        statement, signature, store=store, now=fx.NOW
    ) == address


def test_the_proof_object_is_exactly_three_members():
    address, key = fx.onion_issuer()
    statement = issuers.onion_proof_statement(
        issuer=address, nonce="0" * 22, proved_at=fx.NOW
    )
    assert sorted(statement) == ["issuer", "nonce", "proved_at"]
    signature = issuers.sign_onion_proof(key, statement)
    with pytest.raises(Exception):
        issuers.verify_onion_proof({**statement, "extra": 1}, signature)


def test_a_proof_signed_by_any_other_key_is_refused():
    address, _ = fx.onion_issuer()
    statement = issuers.onion_proof_statement(
        issuer=address, nonce="0" * 22, proved_at=fx.NOW
    )
    with pytest.raises(SignatureError):
        issuers.sign_onion_proof(fx.new_key(), statement)


def test_a_proof_answering_a_different_challenge_is_refused():
    address, key = fx.onion_issuer()
    # The store's clock is the fixture's, so R-08's bound on `issued_at` is
    # measured against a clock the scenario actually shares.
    store = issuers.NonceStore(clock=lambda: fx.NOW)
    challenge = issuers.challenge_onion_issuer(store, address, now=fx.NOW)
    statement = issuers.onion_proof_statement(
        issuer=address, nonce=challenge.nonce, proved_at=fx.NOW
    )
    signature = issuers.sign_onion_proof(key, statement)
    with pytest.raises(PolicyError):
        issuers.verify_onion_proof(
            statement, signature, nonce="a different challenge", now=fx.NOW
        )


def test_a_stale_proof_is_refused():
    address, key = fx.onion_issuer()
    statement = issuers.onion_proof_statement(
        issuer=address, nonce="0" * 22, proved_at="2026-08-04T11:00:00Z"
    )
    signature = issuers.sign_onion_proof(key, statement)
    with pytest.raises(ExpiryError):
        issuers.verify_onion_proof(
            statement,
            signature,
            issuer=statement["issuer"],
            nonce=statement["nonce"],
            now=fx.NOW,
        )


def test_the_published_onion_proof_verifies(vector):
    published = vector("V22")
    statement = published.object
    signature = published.signature
    if not isinstance(statement, dict) or signature is None:
        pytest.skip("V22 publishes no object and signature")
    # The vector is evaluated at its own stated instant and against its own
    # challenge, exactly as the `proved_at` argument beside it already was:
    # `issuer` and `nonce` are REQUIRED, and the check that a *different*
    # challenge is refused is the test above this one.
    assert issuers.verify_onion_proof(
        statement,
        signature,
        issuer=statement["issuer"],
        nonce=statement["nonce"],
        now=statement["proved_at"],
    )


def test_a_challenge_is_single_use_and_burned_atomically():
    address, _ = fx.onion_issuer()
    # The store's clock is the fixture's, so R-08's bound on `issued_at` is
    # measured against a clock the scenario actually shares.
    store = issuers.NonceStore(clock=lambda: fx.NOW)
    challenge = issuers.challenge_onion_issuer(store, address, now=fx.NOW)
    assert store.burn(challenge.nonce, purpose="onion_proof", now=fx.NOW) == challenge
    with pytest.raises(PolicyError):
        store.burn(challenge.nonce, purpose="onion_proof", now=fx.NOW)


def test_a_nonce_minted_for_one_purpose_does_not_satisfy_another():
    # The store's clock is the fixture's, so R-08's bound on `issued_at` is
    # measured against a clock the scenario actually shares.
    store = issuers.NonceStore(clock=lambda: fx.NOW)
    challenge = store.mint(purpose="login", audience=fx.ISSUER_A, now=fx.NOW)
    with pytest.raises(PolicyError) as caught:
        store.burn(challenge.nonce, purpose="onion_proof", now=fx.NOW)
    assert "minted for" in caught.value.message


def test_a_challenge_carries_at_least_128_bits():
    # The store's clock is the fixture's, so R-08's bound on `issued_at` is
    # measured against a clock the scenario actually shares.
    store = issuers.NonceStore(clock=lambda: fx.NOW)
    challenge = store.mint(purpose="onion_proof", audience=fx.ISSUER_A, now=fx.NOW)
    assert len(keys.b64u_decode(challenge.nonce, expect=16)) == 16
    with pytest.raises(PolicyError):
        issuers.NonceStore(bits=64)


def test_an_expired_challenge_is_refused_and_purged():
    store = issuers.NonceStore(ttl_seconds=60, clock=lambda: fx.NOW)
    challenge = store.mint(purpose="onion_proof", audience=fx.ISSUER_A, now=fx.NOW)
    with pytest.raises(ExpiryError):
        # An hour after the fixture instant. `burn`'s `now` is the presenting
        # caller's clock and is bounded by nothing, which is correct: a late
        # presentation is refused, and refusing is the safe direction.
        store.burn(
            challenge.nonce,
            purpose="onion_proof",
            now=_shift(fx.NOW, 3600),
        )
    assert len(store) == 0


# --------------------------------------------------------------------------
# the pin is on the resolution path (E-1 / F-13)
# --------------------------------------------------------------------------


def test_resolving_a_swapped_issuer_key_raises_the_pin_alarm():
    """`accept_rollover` exists, and the resolution path has to call it.

    The reviewer's chain, with nothing but a fetcher: a directory built the
    ordinary way pins on first contact, so a document root that later serves an
    unrelated key is an alarm rather than a rotation nobody was told about.
    """
    honest, attacker = fx.new_key(), fx.new_key()
    fetcher = issuers.StaticFetcher()
    directory = issuers.IssuerDirectory(fetcher)

    fetcher.publish(fx.ISSUER_A, fx.well_known(fx.ISSUER_A, honest))
    first = directory.resolve(fx.ISSUER_A, now=fx.NOW)
    assert first.select(honest.fingerprint) is not None
    assert directory.accepted(fx.ISSUER_A) == frozenset({honest.fingerprint})

    fetcher.publish(fx.ISSUER_A, fx.well_known(fx.ISSUER_A, attacker))
    with pytest.raises(PinAlarm):
        directory.resolve(fx.ISSUER_A, force=True, now=fx.NOW)


def test_the_swapped_key_set_is_not_installed_by_the_alarm():
    """Fail closed: an alarm leaves the pinned set in place, not the new one."""
    honest, attacker = fx.new_key(), fx.new_key()
    fetcher = issuers.StaticFetcher()
    directory = issuers.IssuerDirectory(fetcher)
    fetcher.publish(fx.ISSUER_A, fx.well_known(fx.ISSUER_A, honest))
    directory.resolve(fx.ISSUER_A, now=fx.NOW)

    fetcher.publish(fx.ISSUER_A, fx.well_known(fx.ISSUER_A, attacker))
    with pytest.raises(PinAlarm):
        directory.resolve(fx.ISSUER_A, force=True, now=fx.NOW)
    cached = directory.cached(fx.ISSUER_A)
    assert cached.select(honest.fingerprint) is not None
    assert cached.select(attacker.fingerprint) is None


def test_a_pin_alarm_is_not_flattened_into_an_unresolvable_issuer():
    """`__call__` is step 8's resolver; an alarm must not become 'no key set'."""
    honest, attacker = fx.new_key(), fx.new_key()
    fetcher = issuers.StaticFetcher()
    directory = issuers.IssuerDirectory(fetcher)
    fetcher.publish(fx.ISSUER_A, fx.well_known(fx.ISSUER_A, honest))
    assert directory(fx.ISSUER_A) is not None

    fetcher.publish(fx.ISSUER_A, fx.well_known(fx.ISSUER_A, attacker))
    directory.forget(fx.ISSUER_A)
    with pytest.raises(PinAlarm):
        directory(fx.ISSUER_A)


def test_a_rollover_attested_by_the_key_history_is_accepted(store_root):
    """A new key the pin can reach is a rotation, and rotations are routine."""
    first, second = fx.new_key(), fx.new_key()
    blocks = fx.keychain(
        fx.ISSUER_A, [(first, fx.GENESIS_AT), (second, fx.ROLLOVER_AT)]
    )
    fetcher = issuers.StaticFetcher()
    pins = issuers.PinStore(store_root)
    directory = issuers.IssuerDirectory(
        fetcher, pins=pins, keychain=lambda locator: blocks
    )

    fetcher.publish(fx.ISSUER_A, fx.well_known(fx.ISSUER_A, first))
    directory.resolve(fx.ISSUER_A, now=fx.NOW)
    assert pins.read(fx.ISSUER_A).key_id == first.fingerprint

    fetcher.publish(fx.ISSUER_A, fx.well_known(fx.ISSUER_A, first, second))
    resolved = directory.resolve(fx.ISSUER_A, force=True, now=fx.NOW)
    assert resolved.select(second.fingerprint) is not None
    assert pins.read(fx.ISSUER_A).key_id == second.fingerprint
    assert directory.accepted(fx.ISSUER_A) == frozenset(
        {first.fingerprint, second.fingerprint}
    )


def test_an_unattested_key_is_an_alarm_even_with_a_keychain(store_root):
    """A history that never introduces the key does not make it reachable."""
    first, second, stranger = fx.new_key(), fx.new_key(), fx.new_key()
    blocks = fx.keychain(
        fx.ISSUER_A, [(first, fx.GENESIS_AT), (second, fx.ROLLOVER_AT)]
    )
    fetcher = issuers.StaticFetcher()
    directory = issuers.IssuerDirectory(
        fetcher, pins=issuers.PinStore(store_root), keychain=lambda locator: blocks
    )
    fetcher.publish(fx.ISSUER_A, fx.well_known(fx.ISSUER_A, first))
    directory.resolve(fx.ISSUER_A, now=fx.NOW)

    fetcher.publish(fx.ISSUER_A, fx.well_known(fx.ISSUER_A, first, stranger))
    with pytest.raises(PinAlarm):
        directory.resolve(fx.ISSUER_A, force=True, now=fx.NOW)


def test_a_key_that_leaves_the_document_is_a_retirement_not_an_alarm(store_root):
    """The pin is monotonic: what disappears cannot sign, and raises nothing."""
    first, second = fx.new_key(), fx.new_key()
    blocks = fx.keychain(
        fx.ISSUER_A, [(first, fx.GENESIS_AT), (second, fx.ROLLOVER_AT)]
    )
    fetcher = issuers.StaticFetcher()
    directory = issuers.IssuerDirectory(
        fetcher, pins=issuers.PinStore(store_root), keychain=lambda locator: blocks
    )
    fetcher.publish(fx.ISSUER_A, fx.well_known(fx.ISSUER_A, first, second))
    directory.resolve(fx.ISSUER_A, now=fx.NOW)

    fetcher.publish(fx.ISSUER_A, fx.well_known(fx.ISSUER_A, second))
    resolved = directory.resolve(fx.ISSUER_A, force=True, now=fx.NOW)
    assert resolved.select(first.fingerprint) is None
    assert directory.accepted(fx.ISSUER_A) == frozenset(
        {first.fingerprint, second.fingerprint}
    )


def test_a_durable_pin_survives_a_restart_of_the_directory(store_root):
    """`pins` makes the in-memory pin durable; it does not create the check."""
    honest, attacker = fx.new_key(), fx.new_key()
    fetcher = issuers.StaticFetcher()
    pins = issuers.PinStore(store_root)
    fetcher.publish(fx.ISSUER_A, fx.well_known(fx.ISSUER_A, honest))
    issuers.IssuerDirectory(fetcher, pins=pins).resolve(fx.ISSUER_A, now=fx.NOW)

    fetcher.publish(fx.ISSUER_A, fx.well_known(fx.ISSUER_A, attacker))
    restarted = issuers.IssuerDirectory(fetcher, pins=pins)
    with pytest.raises(PinAlarm):
        restarted.resolve(fx.ISSUER_A, now=fx.NOW)


def test_an_onion_issuer_never_consults_the_pin():
    """The address is the key, so there is nothing to pin and nothing to swap."""
    address, _key = fx.onion_issuer()
    directory = issuers.IssuerDirectory()
    assert directory.resolve(address, now=fx.NOW).issuer == address
    assert directory.accepted(address) == frozenset()


# --------------------------------------------------------------------------
# repair round 2, Cluster C -- regression tests
# --------------------------------------------------------------------------


def test_a_restarted_directory_does_not_alarm_on_an_unchanged_issuer(store_root):
    """C-4/R-06. A durable pin persisted one key and the check compared the set.

    An issuer publishing an active key beside a retiring one is the ordinary
    state during any rotation. `_record_pin` wrote exactly one `KeyPin` and
    `_pinned` restored exactly that id, so every other published key read as
    new after a restart -- and with no `keychain`, new means `PinAlarm`, which
    D5 propagates out of `verify_card` step 8 at every door.
    """
    active, retiring = fx.new_key(), fx.new_key()
    fetcher = issuers.StaticFetcher()
    fetcher.publish(fx.ISSUER_A, fx.well_known(fx.ISSUER_A, active, retiring))
    pins = issuers.PinStore(store_root)

    first = issuers.IssuerDirectory(fetcher, pins=pins)
    first.resolve(fx.ISSUER_A, now=fx.NOW)
    assert first.accepted(fx.ISSUER_A) == frozenset(
        {active.fingerprint, retiring.fingerprint}
    )

    restarted = issuers.IssuerDirectory(fetcher, pins=pins)
    restarted.resolve(fx.ISSUER_A, now=fx.NOW)
    assert restarted.accepted(fx.ISSUER_A) == first.accepted(fx.ISSUER_A)


def test_a_restarted_directory_still_alarms_on_a_swapped_key(store_root):
    """The guard against over-correcting into 'a restart accepts anything'."""
    active, retiring, attacker = fx.new_key(), fx.new_key(), fx.new_key()
    fetcher = issuers.StaticFetcher()
    fetcher.publish(fx.ISSUER_A, fx.well_known(fx.ISSUER_A, active, retiring))
    pins = issuers.PinStore(store_root)
    issuers.IssuerDirectory(fetcher, pins=pins).resolve(fx.ISSUER_A, now=fx.NOW)

    fetcher.publish(fx.ISSUER_A, fx.well_known(fx.ISSUER_A, active, attacker))
    restarted = issuers.IssuerDirectory(fetcher, pins=pins)
    with pytest.raises(PinAlarm):
        restarted.resolve(fx.ISSUER_A, now=fx.NOW)


def test_a_pre_repair_pin_record_reads_as_the_stricter_set(store_root):
    """A record written before C-4 has no `key_ids`, and the fallback alarms.

    The migration is a one-time false alarm for an issuer publishing more than
    one key rather than a silent widening, which is the direction standing
    rule 1 requires.
    """
    anchor, other = fx.new_key(), fx.new_key()
    pins = issuers.PinStore(store_root)
    path = pins.path_for(fx.ISSUER_A)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "issuer": fx.ISSUER_A,
                "key_id": anchor.fingerprint,
                "pinned_at": fx.NOW,
            }
        ),
        encoding="utf-8",
    )
    restored = pins.read(fx.ISSUER_A)
    assert restored.key_ids == (anchor.fingerprint,)
    assert other.fingerprint not in restored.key_ids


def test_a_pin_always_carries_its_own_anchor(store_root):
    """`__post_init__` normalizes `key_ids` to a sorted tuple containing `key_id`."""
    anchor, second = fx.new_key(), fx.new_key()
    pin = issuers.KeyPin(
        issuer=fx.ISSUER_A,
        key_id=anchor.fingerprint,
        pinned_at=fx.NOW,
        key_ids=(second.fingerprint,),
    )
    assert pin.key_ids == tuple(sorted({anchor.fingerprint, second.fingerprint}))
    assert "key_ids" in pin.to_json()
    assert issuers.KeyPin.from_json(pin.to_json()) == pin


def test_a_rollover_still_advances_the_anchor_and_keeps_the_whole_set(store_root):
    """`key_id` keeps its meaning as the rollover anchor after C-4."""
    first, second = fx.new_key(), fx.new_key()
    blocks = fx.keychain(
        fx.ISSUER_A, [(first, fx.GENESIS_AT), (second, fx.ROLLOVER_AT)]
    )
    fetcher = issuers.StaticFetcher()
    pins = issuers.PinStore(store_root)
    directory = issuers.IssuerDirectory(
        fetcher, pins=pins, keychain=lambda locator: blocks
    )
    fetcher.publish(fx.ISSUER_A, fx.well_known(fx.ISSUER_A, first))
    directory.resolve(fx.ISSUER_A, now=fx.NOW)
    fetcher.publish(fx.ISSUER_A, fx.well_known(fx.ISSUER_A, first, second))
    directory.resolve(fx.ISSUER_A, force=True, now=fx.NOW)

    stored = pins.read(fx.ISSUER_A)
    assert stored.key_id == second.fingerprint
    assert set(stored.key_ids) == {first.fingerprint, second.fingerprint}
    restarted = issuers.IssuerDirectory(
        fetcher, pins=pins, keychain=lambda locator: blocks
    )
    restarted.resolve(fx.ISSUER_A, now=fx.NOW)
    assert restarted.accepted(fx.ISSUER_A) == frozenset(
        {first.fingerprint, second.fingerprint}
    )


def test_the_pin_decision_is_serialized_across_processes(store_root):
    """C-3 sweep. `_check_pin` had no lock around its read-decide-write.

    `_pinned` reads the durable pin and `_record_pin` writes it back with the
    whole rollover decision in between. Two directories over one pin store --
    the two processes an operator actually runs -- therefore both take the
    first-contact branch and both write, and one pin advance is lost. Under the
    lock the second one reads what the first wrote and writes nothing.
    """
    import threading
    import time as _time

    active, retiring = fx.new_key(), fx.new_key()
    fetcher = issuers.StaticFetcher()
    fetcher.publish(fx.ISSUER_A, fx.well_known(fx.ISSUER_A, active, retiring))
    pins = issuers.PinStore(store_root)

    log: list[str] = []
    guard = threading.Lock()
    real_write = issuers.PinStore.write

    def slow_write(self, pin):
        with guard:
            log.append("in")
        _time.sleep(0.05)
        result = real_write(self, pin)
        with guard:
            log.append("out")
        return result

    issuers.PinStore.write = slow_write
    try:
        barrier = threading.Barrier(2)

        def first_contact() -> None:
            barrier.wait()
            issuers.IssuerDirectory(fetcher, pins=pins).resolve(fx.ISSUER_A, now=fx.NOW)

        threads = [threading.Thread(target=first_contact) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    finally:
        issuers.PinStore.write = real_write

    assert log == ["in", "out"], (
        f"two resolutions decided one issuer's pin at once: {log}"
    )
    assert set(pins.read(fx.ISSUER_A).key_ids) == {
        active.fingerprint,
        retiring.fingerprint,
    }


def test_a_stored_key_pin_that_is_not_an_object_is_a_typed_refusal():
    """C-4 sweep. The `key_ids` read runs ahead of the guarded ones.

    `from_json` builds `partial(require_member, raw, ...)` -- which types a
    non-mapping via its own `TypeError` catch -- and then reads
    `raw.get("key_ids")` on the line *before* the first `member(...)` call. So
    C-4's own repair inserted an unguarded read ahead of the guard, and a pin
    store record that is valid JSON but not an object raises a bare
    `AttributeError` out of `PinStore.get`. `store.require_member`'s docstring
    names `KeyPin` as one of the parsers it covers; on this path it never runs.
    """
    with pytest.raises(EncodingError):
        issuers.KeyPin.from_json("not-an-object")


def test_a_stored_key_pin_that_is_a_list_is_a_typed_refusal():
    """The same read, the other non-object JSON shape."""
    with pytest.raises(EncodingError):
        issuers.KeyPin.from_json([])


def test_a_stored_key_pin_missing_a_member_is_still_a_typed_refusal():
    """The guard must not displace `require_member`'s own message."""
    with pytest.raises(EncodingError) as caught:
        issuers.KeyPin.from_json({"issuer": fx.ISSUER_A})
    assert "key_id" in caught.value.message
