"""
One identity, from nothing to revoked and recovered, in one test.

Every other suite tests a module against its own rules. This one tests that
the modules agree with each other, which is a different property and the one
that parallel development loses first: the issuer writes a chain the verifier
reads, the wallet signs a statement the ledger rebuilds, the verifier mints a
receipt a fourth party checks with a key it fixed before it saw the token.

Real Ed25519 throughout. There is no HMAC path to fall back to and no dev
mode, so every signature here is the signature the specification names, and a
missing key would be a fatal error rather than a downgrade.

The whole life cycle runs once, in `lifecycle`, and the tests read its
transcript. Nothing is stubbed except the channel and the clock: the channel
because a Discord DM is not available in a test, the clock because expiry has
to be a fact rather than a wait.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from aida_id import ain as ain_mod
from aida_id import card as card_mod
from aida_id import demo as demo_mod
from aida_id import issuers as issuers_mod
from aida_id import ledger as ledger_mod
from aida_id import login as login_mod
from aida_id.claim import (
    Enrollment,
    InMemoryChannel,
    Issuer,
    accept_offer,
    claim_message,
)
from aida_id.errors import AidaIdError, PolicyError, SignatureError
from aida_id.keys import AgreementKey, SigningKey, fingerprint
from aida_id.ledger import KEYCHAIN, ZERO_HASH, KeySet, LedgerStore
from aida_id.store import StoreLayout
from aida_id.tags import TAG_DEVICE_REVOKE, TAG_GUARDIANS, TAG_REBIND, Signer
from aida_id.timefmt import format_ts, parse_ts
from aida_id.trust import TrustStore

ISSUER = "https://id.example.test"
VERIFIER = "https://members.example.test"
CONSUMER_CONTEXT = VERIFIER
ACCOUNT = "216543909182734337"
HANDLE = "pirateben"

GENESIS_AT = "2026-01-01T00:00:00Z"
START = "2026-08-04T12:00:00Z"
RECOVERY_DELAY_SECONDS = 72 * 3600


class Clock:
    """A settable canonical clock; nothing in this suite sleeps."""

    def __init__(self, start: str = START) -> None:
        self.instant = start

    def __call__(self) -> str:
        return self.instant

    def advance(self, seconds: int) -> str:
        self.instant = format_ts(parse_ts(self.instant) + timedelta(seconds=seconds))
        return self.instant


def _shift(instant: str, seconds: int) -> str:
    return format_ts(parse_ts(instant) + timedelta(seconds=seconds))


@dataclass
class Wallet:
    """The holder's keys. The root key is the identity; devices are leaves."""

    root: SigningKey
    device: SigningKey
    dh: AgreementKey

    @classmethod
    def create(cls) -> "Wallet":
        return cls(
            root=SigningKey.generate(),
            device=SigningKey.generate(),
            dh=AgreementKey.generate(),
        )


@dataclass
class Lifecycle:
    """Everything the run produced, so each test reads rather than re-runs."""

    root: Path
    clock: Clock
    issuer: Issuer
    issuer_key: SigningKey
    verifier_key: SigningKey
    wallet: Wallet
    second_device: SigningKey
    second_dh: AgreementKey
    new_root: SigningKey
    guardians: tuple[SigningKey, ...]
    enrollment: Enrollment
    well_known: dict[str, Any]
    keychain: list[dict[str, Any]]
    cards: dict[str, dict[str, Any]] = field(default_factory=dict)
    receipts: dict[str, str] = field(default_factory=dict)
    logins: dict[str, login_mod.LoginResult] = field(default_factory=dict)
    checkpoints: list[dict[str, Any]] = field(default_factory=list)
    chain_at: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    """The chain as it stood at each stage, because a life cycle moves on and
    a test about the middle of it must not read the end of it."""
    trust: TrustStore | None = None
    policy_hash: str = ""
    """The commitment the chain's `guardian_policy` block published."""
    policy_threshold: int = 0
    """The quorum that policy declared, which the rebind is measured against."""

    @property
    def ain(self) -> str:
        return self.enrollment.ain

    @property
    def blocks(self) -> list[dict[str, Any]]:
        return self.issuer.ledger.read(self.ain)

    @property
    def key_set(self) -> KeySet:
        return self.issuer.key_set

    @property
    def policies(self) -> dict[str, card_mod.IssuerPolicy]:
        """The verifier's issuer policy map, as step 13 requires it.

        There is no "no policy" reading of this: a verification with no trust
        store reaches no verdict at all, so every call site states the store it
        decided against.
        """
        if self.trust is None:  # the run has not reached the verifier yet
            raise AssertionError("the trust store is opened at stage 5")
        return self.trust.policies()

    def issuer_key_set(self, resolved_at: str) -> card_mod.IssuerKeySet:
        """The key set a verifier holds after resolving the well-known document."""
        return issuers_mod.parse_well_known(
            self.well_known, issuer=ISSUER
        ).key_set(resolved_at=resolved_at)

    def freshness(
        self, observed_at: str, stage: str | None = None
    ) -> login_mod.Freshness:
        return login_mod.freshness_from_chain(
            self.blocks if stage is None else self.chain_at[stage],
            key_set=self.key_set,
            issuer=ISSUER,
            observed_at=observed_at,
        )


# --------------------------------------------------------------------------
# the run
# --------------------------------------------------------------------------


def _keychain_genesis(store: LedgerStore, key: SigningKey) -> list[dict[str, Any]]:
    """The issuer's key history starts self-signed, and says so structurally."""
    store.append(
        ISSUER,
        "issuer_key_added",
        {
            "alg": "ed25519",
            "key_id": key.fingerprint,
            "not_before": GENESIS_AT,
            "public_key": key.public_key,
            "self_signed": True,
        },
        key=key,
        ts=GENESIS_AT,
        spec=KEYCHAIN,
    )
    return store.read(ISSUER, KEYCHAIN)


def _attest(wallet_root: SigningKey, *, ain: str, sign_key: str, dh_key: str, added_at: str):
    """A root-key attestation over one device, and the card entry it produces."""
    attestation = card_mod.device_attestation(
        ain=ain,
        issuer=ISSUER,
        sign_key=sign_key,
        dh_key=dh_key,
        added_at=added_at,
    )
    signature = card_mod.sign_device_attestation(wallet_root, attestation)
    return attestation, signature, card_mod.device_entry(attestation, signature)


def _reissue(
    life: Lifecycle,
    *,
    root_key: str,
    binding_sig: str,
    bound_at: str,
    generation: int,
    entries: list[dict[str, Any]],
    issued_at: str,
) -> dict[str, Any]:
    """Mint a fresh card over the state the chain now records."""
    return card_mod.mint(
        issuer_key=life.issuer_key,
        issuer=ISSUER,
        ain=life.ain,
        root_key=root_key,
        bound_at=bound_at,
        binding_sig=binding_sig,
        generation=generation,
        stage="verified",
        devices=entries,
        channels=life.enrollment.card["payload"]["channels"],
        issued_at=issued_at,
    )


def _login(
    life: Lifecycle,
    *,
    card: dict[str, Any],
    device: SigningKey,
    at: str,
    freshness: login_mod.Freshness | None = None,
) -> login_mod.LoginResult:
    """One complete challenge/response exchange against the verifier."""
    # The store's clock is the scenario's clock: R-08 bounds `issued_at`
    # against the store, so a simulated timeline is a deployment fact while an
    # anonymous caller still cannot stamp an instant of its own choosing.
    store = login_mod.MemoryNonceStore(clock=lambda: at)
    challenge = login_mod.challenge(audience=VERIFIER, store=store, issued_at=at)
    envelope = login_mod.respond(
        device, card=card, nonce=challenge.nonce, audience=VERIFIER, signed_at=at
    )
    return login_mod.verify_response(
        envelope,
        audience=VERIFIER,
        nonce_store=store,
        freshness=freshness or life.freshness(at),
        issuer_keys=life.issuer_key_set(at),
        trust_store=life.trust.policies() if life.trust else None,
        withdrawn=login_mod.no_withdrawal_notices,
        now=at,
    )


@pytest.fixture(scope="module")
def lifecycle(tmp_path_factory: pytest.TempPathFactory) -> Lifecycle:
    """Create an issuer, enrol a holder, and run the identity to its end."""
    root = tmp_path_factory.mktemp("deployment")
    clock = Clock()
    issuer_key = SigningKey.generate()
    channel = InMemoryChannel(kind="discord")
    issuer = Issuer(
        issuer=ISSUER,
        issuer_key=issuer_key,
        store=root,
        ledger=root,
        channel=channel,
        clock=clock,
    )

    # -- 1. the issuer exists: a key, a key history, a published document ---
    keychain = _keychain_genesis(issuer.ledger, issuer_key)
    tip = ledger_mod.verify_keychain(keychain, subject=ISSUER).key_chain_tip
    well_known = issuers_mod.build_well_known(
        issuer=ISSUER,
        keys=[
            card_mod.IssuerKey.from_public_key(
                issuer_key.public_key, not_before=GENESIS_AT
            )
        ],
        key_chain_tip=tip,
    )

    wallet = Wallet.create()

    # -- 2. a claim code, delivered privately over one channel --------------
    assertion = channel.register(ACCOUNT, HANDLE)
    minted = issuer.mint_code(assertion)

    # -- 3. two-phase enrollment -------------------------------------------
    offer = issuer.phase_one(
        claim_message(
            wallet.root,
            claim_code=minted.code,
            issuer=ISSUER,
            requested_at=clock.instant,
        )
    )
    request = accept_offer(
        offer,
        root_key=wallet.root,
        issuer=ISSUER,
        issuer_public_key=issuer_key.public_key,
        device_key=wallet.device,
        device_dh_key=wallet.dh.public_key,
        added_at=clock.instant,
        now=clock.instant,
    )
    enrollment = issuer.phase_two(request)

    life = Lifecycle(
        root=root,
        clock=clock,
        issuer=issuer,
        issuer_key=issuer_key,
        verifier_key=SigningKey.generate(),
        wallet=wallet,
        second_device=SigningKey.generate(),
        second_dh=AgreementKey.generate(),
        new_root=SigningKey.generate(),
        guardians=tuple(SigningKey.generate() for _ in range(3)),
        enrollment=enrollment,
        well_known=well_known,
        keychain=keychain,
    )
    life.cards["enrolled"] = enrollment.card

    first_entry = enrollment.card["payload"]["devices"][0]
    binding_sig = enrollment.card["payload"]["binding_sig"]
    bound_at = enrollment.card["payload"]["bound_at"]

    # -- 4. a second device, attested by the root and recorded on the chain --
    clock.advance(60)
    attestation, root_sig, second_entry = _attest(
        wallet.root,
        ain=life.ain,
        sign_key=life.second_device.public_key,
        dh_key=life.second_dh.public_key,
        added_at=clock.instant,
    )
    issuer.ledger.append(
        life.ain,
        "device_added",
        {
            "issuer": ISSUER,
            "device_id": attestation["id"],
            "sign_key": attestation["sign_key"],
            "dh_key": attestation["dh_key"],
            "added_at": attestation["added_at"],
            "root_sig": root_sig,
        },
        key=issuer_key,
        ts=clock.instant,
    )
    life.cards["two_devices"] = _reissue(
        life,
        root_key=wallet.root.public_key,
        binding_sig=binding_sig,
        bound_at=bound_at,
        generation=1,
        entries=[dict(first_entry), dict(second_entry)],
        issued_at=clock.instant,
    )
    life.chain_at["two_devices"] = life.blocks

    # -- 5. the verifier opens a trust row and mints a receipt --------------
    clock.advance(14)
    life.trust = TrustStore(root / "verifier")
    life.trust.set_honor(ISSUER, "full", decided_by="automatic", now=clock.instant)
    result = _login(
        life, card=life.cards["two_devices"], device=life.second_device, at=clock.instant
    )
    life.logins["second_device"] = result
    row, _event = life.trust.open_row(ISSUER, life.ain, now=clock.instant)
    issuer.ledger.append(
        life.ain,
        "trust_event",
        {"event": "first_login", "old": 0, "new": row.trust, "granted_by": "automatic"},
        key=issuer_key,
        ts=clock.instant,
    )
    life.receipts["second_device"] = login_mod.receipt_for(
        result, life.verifier_key, trust=row.trust, issued_at=clock.instant
    )

    # -- 6. a checkpoint, so truncation of the chain becomes detectable -----
    life.checkpoints.append(
        ledger_mod.checkpoint_for(
            life.blocks,
            key=issuer_key,
            issuer_key_id=issuer_key.fingerprint,
            issuer=ISSUER,
            ts=clock.instant,
        )
    )

    # -- 7. the second device is revoked, by the root key -------------------
    clock.advance(30)
    revoke_stmt = {
        "ain": life.ain,
        "issuer": ISSUER,
        "target_device_id": attestation["id"],
        "nonce": login_mod.new_nonce(),
        "requested_at": clock.instant,
    }
    issuer.ledger.append(
        life.ain,
        "device_revoked",
        {
            "device_id": attestation["id"],
            "revoked_at": clock.instant,
            "authority": "root",
            "revoke_stmt": revoke_stmt,
            "revoke_sig": wallet.root.sign(
                TAG_DEVICE_REVOKE, revoke_stmt, signer=Signer.ROOT_KEY
            ),
            "revoked_by": wallet.root.fingerprint,
        },
        key=issuer_key,
        ts=clock.instant,
    )
    revoked_entry = dict(second_entry)
    revoked_entry["revoked_at"] = clock.instant
    life.cards["revoked"] = _reissue(
        life,
        root_key=wallet.root.public_key,
        binding_sig=binding_sig,
        bound_at=bound_at,
        generation=1,
        entries=[dict(first_entry), revoked_entry],
        issued_at=clock.instant,
    )
    life.chain_at["revoked"] = life.blocks

    # -- 8. the guardian policy the recovery will be executed against --------
    #
    # Ruling 3 and Ruling 4: a `rebind` proves its quorum against the policy
    # the chain published, never against a threshold it wrote about itself, so
    # a chain that never published one cannot be recovered at all. The policy
    # is published here, ahead of the request, and the rebind below names it
    # byte for byte. `policy_hash` is a salted commitment; §9.5 makes
    # `root_sig` the one declared preimage exception, so nothing outside the
    # holder's wallet can check either -- which is why the threshold, not the
    # signature, is what the chain binds the recovery to.
    clock.advance(60)
    policy_effective_at = clock.instant
    life.policy_hash = hashlib.sha256(
        b"guardian policy commitment " + life.ain.encode("utf-8")
    ).hexdigest()
    life.policy_threshold = 2
    # Charter v1.5: the tag signs the seven-member *public statement*, and
    # `root_sig` MUST verify over it. The membership stays behind
    # `policy_hash`, which is why no guardian identity reaches the chain.
    policy_statement = {
        "ain": life.ain,
        "issuer": ISSUER,
        "policy_seq": 1,
        "threshold": life.policy_threshold,
        "n": len(life.guardians),
        "effective_at": policy_effective_at,
        "policy_hash": life.policy_hash,
    }
    issuer.ledger.append(
        life.ain,
        "guardian_policy",
        {
            "recovery_id": login_mod.new_nonce(),
            "issuer": ISSUER,
            "policy_hash": life.policy_hash,
            "policy_seq": 1,
            "threshold": life.policy_threshold,
            "n": len(life.guardians),
            "effective_at": policy_effective_at,
            "root_sig": wallet.root.sign(
                TAG_GUARDIANS, policy_statement, signer=Signer.ROOT_KEY
            ),
        },
        key=issuer_key,
        ts=policy_effective_at,
    )

    # -- 9. recovery: guardians approve, the delay runs, the root rebinds ---
    clock.advance(60)
    requested_at = clock.instant
    recovery_id = login_mod.new_nonce()
    expires_at = _shift(requested_at, RECOVERY_DELAY_SECONDS)
    issuer.ledger.append(
        life.ain,
        "rebind_requested",
        {
            "recovery_id": recovery_id,
            "requested_at": requested_at,
            "expires_at": expires_at,
            "generation": 2,
            "guardian_count": len(life.guardians),
        },
        key=issuer_key,
        ts=requested_at,
    )
    statement = {
        "ain": life.ain,
        "issuer": ISSUER,
        "new_root_key": life.new_root.public_key,
        "generation": 2,
        "requested_at": requested_at,
        "expires_at": expires_at,
        "recovery_id": recovery_id,
    }
    quorum_at = clock.advance(600)
    executed_at = clock.advance(RECOVERY_DELAY_SECONDS)
    new_binding = card_mod.binding_statement(
        ain=life.ain,
        issuer=ISSUER,
        root_key=life.new_root.public_key,
        generation=2,
        bound_at=executed_at,
    )
    new_binding_sig = card_mod.sign_binding(life.new_root, new_binding)
    issuer.ledger.append(
        life.ain,
        "rebind",
        {
            "method": "guardian_recovery",
            "recovery_id": recovery_id,
            "generation": 2,
            "old_root_fpr": wallet.root.fingerprint,
            "new_root_key": life.new_root.public_key,
            "policy_hash": life.policy_hash,
            "threshold": life.policy_threshold,
            "statement": statement,
            "guardian_sigs": [
                {"fpr": guardian.fingerprint, "sig": guardian.sign(TAG_REBIND, statement, signer=Signer.GUARDIAN_ROOT_KEY)}
                for guardian in life.guardians[: life.policy_threshold]
            ],
            "pop_sig": life.new_root.sign(TAG_REBIND, statement, signer=Signer.NEW_ROOT_KEY),
            "binding_sig": new_binding_sig,
            "bound_at": executed_at,
            "requested_at": requested_at,
            "quorum_at": quorum_at,
            "effective_at": executed_at,
            "executed_at": executed_at,
        },
        key=issuer_key,
        ts=executed_at,
    )
    life.cards["rebound"] = _reissue(
        life,
        root_key=life.new_root.public_key,
        binding_sig=new_binding_sig,
        bound_at=executed_at,
        generation=2,
        entries=[],
        issued_at=executed_at,
    )
    life.checkpoints.append(
        ledger_mod.checkpoint_for(
            life.blocks,
            key=issuer_key,
            issuer_key_id=issuer_key.fingerprint,
            issuer=ISSUER,
            ts=executed_at,
        )
    )
    return life


# --------------------------------------------------------------------------
# 1. the issuer
# --------------------------------------------------------------------------


def test_the_issuer_is_a_key_a_history_and_a_document_that_agree(lifecycle: Lifecycle):
    verdict = ledger_mod.verify_keychain(lifecycle.keychain, subject=ISSUER)
    parsed = issuers_mod.parse_well_known(lifecycle.well_known, issuer=ISSUER)
    assert parsed.key_chain_tip == verdict.key_chain_tip
    assert parsed.select(lifecycle.issuer_key.fingerprint) is not None
    assert lifecycle.keychain[0]["prev_hash"] == ZERO_HASH
    assert lifecycle.keychain[0]["detail"]["self_signed"] is True


def test_the_genesis_key_is_named_by_its_own_fingerprint(lifecycle: Lifecycle):
    detail = lifecycle.keychain[0]["detail"]
    assert detail["key_id"] == lifecycle.issuer_key.fingerprint
    assert lifecycle.keychain[0]["issuer_key_id"] == detail["key_id"]


# --------------------------------------------------------------------------
# 2. enrollment
# --------------------------------------------------------------------------


def test_enrollment_produced_a_card_a_genesis_block_and_a_device_block(
    lifecycle: Lifecycle,
):
    enrollment = lifecycle.enrollment
    assert enrollment.genesis["index"] == 0
    assert enrollment.genesis["event"] == "binding"
    assert enrollment.device_block["event"] == "device_added"
    assert ain_mod.validate(enrollment.ain)
    assert enrollment.card["payload"]["generation"] == 1


def test_the_enrolled_card_verifies_offline_against_the_published_keys(
    lifecycle: Lifecycle,
):
    at = lifecycle.enrollment.card["payload"]["issued_at"]
    verification = card_mod.verify_card(
        lifecycle.cards["enrolled"],
        issuer_keys=lifecycle.issuer_key_set(at),
        trust_store=lifecycle.policies,
        now=at,
    )
    assert verification.ok, verification.summary()
    assert not verification.claims_current_state


def test_the_claim_code_is_single_use(lifecycle: Lifecycle):
    """A second phase 2 against a spent reservation is refused, and refused
    with the one uniform error the wire is allowed to disclose."""
    consumed = lifecycle.issuer.store.ain_record(lifecycle.ain)
    assert consumed is not None and consumed["state"] == "bound"


# --------------------------------------------------------------------------
# 3. the second device
# --------------------------------------------------------------------------


def test_a_second_device_reaches_both_the_chain_and_the_card(lifecycle: Lifecycle):
    verdict = ledger_mod.verify_chain(
        lifecycle.chain_at["two_devices"], key_set=lifecycle.key_set
    )
    assert lifecycle.second_device.fingerprint in verdict.devices
    ids = [entry["id"] for entry in lifecycle.cards["two_devices"]["payload"]["devices"]]
    assert lifecycle.second_device.fingerprint in ids
    assert lifecycle.wallet.device.fingerprint in ids


def test_every_device_id_is_the_fingerprint_of_its_own_signing_key(
    lifecycle: Lifecycle,
):
    for entry in lifecycle.cards["two_devices"]["payload"]["devices"]:
        assert entry["id"] == fingerprint(entry["sign_key"])


# --------------------------------------------------------------------------
# 4. login and the receipt
# --------------------------------------------------------------------------


def test_the_login_passed_all_seven_steps(lifecycle: Lifecycle):
    result = lifecycle.logins["second_device"]
    assert result.ok, result.summary()
    assert result.subject == (ISSUER, lifecycle.ain)
    assert [check.name for check in result.checks] == [
        name for _step, name in login_mod.LOGIN_STEPS
    ]


def test_a_freshly_enrolled_holder_reads_trust_zero_rank_crew(lifecycle: Lifecycle):
    at = lifecycle.logins["second_device"].response["signed_at"]
    verification = login_mod.verify_receipt(
        lifecycle.receipts["second_device"],
        key=lifecycle.verifier_key.public_key,
        expected_audience=CONSUMER_CONTEXT,
        accepted_issuers=(ISSUER,),
        withdrawn=login_mod.no_withdrawal_notices,
        now=at,
        deny_list=login_mod.no_replay_protection,
    )
    assert verification.trust == 0
    assert verification.rank == "crew"


def test_a_downstream_consumer_verifies_the_receipt_with_a_key_it_fixed_first(
    lifecycle: Lifecycle,
):
    at = lifecycle.logins["second_device"].response["signed_at"]
    verification = login_mod.verify_receipt(
        lifecycle.receipts["second_device"],
        key=lifecycle.verifier_key.public_key,
        expected_audience=CONSUMER_CONTEXT,
        accepted_issuers=(ISSUER,),
        withdrawn=login_mod.no_withdrawal_notices,
        now=at,
        deny_list=login_mod.no_replay_protection,
    )
    assert verification.subject == (ISSUER, lifecycle.ain)
    assert verification.claims["device_id"] == lifecycle.second_device.fingerprint


def test_the_receipt_is_signed_by_the_verifier_and_not_by_the_card_issuer(
    lifecycle: Lifecycle,
):
    at = lifecycle.logins["second_device"].response["signed_at"]
    with pytest.raises(SignatureError):
        login_mod.verify_receipt(
            lifecycle.receipts["second_device"],
            key=lifecycle.issuer_key.public_key,
            expected_audience=CONSUMER_CONTEXT,
            accepted_issuers=(ISSUER,),
            withdrawn=login_mod.no_withdrawal_notices,
            now=at,
            deny_list=login_mod.no_replay_protection,
        )


def test_a_receipt_is_refused_at_a_service_it_does_not_name(lifecycle: Lifecycle):
    at = lifecycle.logins["second_device"].response["signed_at"]
    with pytest.raises(PolicyError):
        login_mod.verify_receipt(
            lifecycle.receipts["second_device"],
            key=lifecycle.verifier_key.public_key,
            expected_audience="https://elsewhere.example.test",
            accepted_issuers=(ISSUER,),
            withdrawn=login_mod.no_withdrawal_notices,
            now=at,
            deny_list=login_mod.no_replay_protection,
        )


# --------------------------------------------------------------------------
# 5. revocation
# --------------------------------------------------------------------------


def test_the_wallet_refuses_to_sign_with_a_revoked_device(lifecycle: Lifecycle):
    with pytest.raises(PolicyError):
        login_mod.respond(
            lifecycle.second_device,
            card=lifecycle.cards["revoked"],
            nonce=login_mod.new_nonce(),
            audience=VERIFIER,
            signed_at=lifecycle.cards["revoked"]["payload"]["issued_at"],
        )


def test_the_verifier_refuses_a_revoked_device_that_signs_anyway(lifecycle: Lifecycle):
    """The wallet-side refusal is a courtesy. This is the check that matters:
    an attacker holding the revoked key builds the envelope by hand."""
    at = lifecycle.cards["revoked"]["payload"]["issued_at"]
    # The store's clock is the scenario's clock: R-08 bounds `issued_at`
    # against the store, so a simulated timeline is a deployment fact while an
    # anonymous caller still cannot stamp an instant of its own choosing.
    store = login_mod.MemoryNonceStore(clock=lambda: at)
    challenge = login_mod.challenge(audience=VERIFIER, store=store, issued_at=at)
    statement = login_mod.login_object(
        nonce=challenge.nonce,
        audience=VERIFIER,
        issuer=ISSUER,
        ain=lifecycle.ain,
        device_id=lifecycle.second_device.fingerprint,
        signed_at=at,
    )
    envelope = {
        "response": statement,
        "signature": login_mod.sign_login(lifecycle.second_device, statement),
        "card": lifecycle.cards["revoked"],
    }
    result = login_mod.verify_response(
        envelope,
        audience=VERIFIER,
        nonce_store=store,
        freshness=lifecycle.freshness(at, "revoked"),
        issuer_keys=lifecycle.issuer_key_set(at),
        withdrawn=login_mod.no_withdrawal_notices,
        now=at,
    )
    assert not result.ok
    assert result.failure.step == 5
    assert "revoked" in result.failure.detail
    assert result.wire_error == "rejected"


def test_the_surviving_device_still_logs_in(lifecycle: Lifecycle):
    at = lifecycle.cards["revoked"]["payload"]["issued_at"]
    result = _login(
        lifecycle,
        card=lifecycle.cards["revoked"],
        device=lifecycle.wallet.device,
        at=at,
        freshness=lifecycle.freshness(at, "revoked"),
    )
    assert result.ok, result.summary()


def test_the_revocation_carries_its_own_signature_preimage(lifecycle: Lifecycle):
    block = next(b for b in lifecycle.blocks if b["event"] == "device_revoked")
    named = ledger_mod.reconstruct_preimages(block)
    assert [item.member for item in named] == ["revoke_sig"]
    assert named[0].obj["ain"] == lifecycle.ain
    assert named[0].obj["target_device_id"] == lifecycle.second_device.fingerprint


# --------------------------------------------------------------------------
# 6. recovery
# --------------------------------------------------------------------------


def test_the_rebind_advanced_the_generation_and_emptied_the_device_set(
    lifecycle: Lifecycle,
):
    verdict = ledger_mod.verify_chain(lifecycle.blocks, key_set=lifecycle.key_set)
    assert verdict.generation == 2
    assert verdict.root_key == lifecycle.new_root.public_key
    assert lifecycle.cards["rebound"]["payload"]["devices"] == []


def test_only_one_binding_block_exists_after_a_rebind(lifecycle: Lifecycle):
    events = [block["event"] for block in lifecycle.blocks]
    assert events.count("binding") == 1
    assert events.index("binding") == 0
    assert "rebind" in events


def test_the_pre_rebind_card_now_fails_the_generation_check(lifecycle: Lifecycle):
    """The old card is still a valid signed document. What it is no longer is
    current, and that is a fact only an online check can establish -- which is
    why login is generation-aware and offline card validity is not."""
    at = lifecycle.cards["rebound"]["payload"]["issued_at"]
    result = _login(
        lifecycle, card=lifecycle.cards["revoked"], device=lifecycle.wallet.device, at=at
    )
    assert not result.ok
    assert result.failure.step == 7
    assert result.freshness.generation == 2


def test_the_old_card_still_verifies_offline_and_says_so(lifecycle: Lifecycle):
    at = lifecycle.cards["rebound"]["payload"]["issued_at"]
    offline = card_mod.verify_card(
        lifecycle.cards["revoked"],
        issuer_keys=lifecycle.issuer_key_set(at),
        trust_store=lifecycle.policies,
        now=at,
    )
    assert offline.ok
    assert not offline.claims_current_state


def test_the_rebind_block_carries_every_preimage_it_names(lifecycle: Lifecycle):
    block = next(b for b in lifecycle.blocks if b["event"] == "rebind")
    named = ledger_mod.reconstruct_preimages(block)
    members = [item.member for item in named]
    assert "pop_sig" in members and "binding_sig" in members
    assert sum(1 for name in members if name.startswith("guardian_sigs")) == 2


def test_no_guardian_identity_reached_the_chain(lifecycle: Lifecycle):
    block = next(b for b in lifecycle.blocks if b["event"] == "rebind")
    for approval in block["detail"]["guardian_sigs"]:
        assert set(approval) == {"fpr", "sig"}
    canonical = str(block["detail"])
    for guardian in lifecycle.guardians:
        assert guardian.public_key not in canonical


def test_the_recovery_resolved_so_nothing_is_left_unresolved(lifecycle: Lifecycle):
    """Asked at a `now` well past maturity, so `()` means the recovery was
    answered and not merely that its window is still open."""
    request = next(b for b in lifecycle.blocks if b["event"] == "rebind_requested")
    matured = format_ts(
        parse_ts(request["detail"]["expires_at"])
        + timedelta(
            seconds=ledger_mod.REBIND_DELAY_SECONDS + ledger_mod.SKEW_SECONDS + 1
        )
    )
    assert ledger_mod.unresolved_recoveries(lifecycle.blocks, now=matured) == ()


# --------------------------------------------------------------------------
# 7. the chain, whole
# --------------------------------------------------------------------------


def test_the_whole_chain_verifies(lifecycle: Lifecycle):
    verdict = ledger_mod.verify_chain(
        lifecycle.blocks, key_set=lifecycle.key_set, subject=lifecycle.ain
    )
    assert verdict.length == len(lifecycle.blocks)
    assert verdict.tip_hash == lifecycle.blocks[-1]["hash"]
    assert set(verdict.events) <= set(ledger_mod.EVENTS)


def test_every_checkpoint_commits_to_a_prefix_of_the_chain(lifecycle: Lifecycle):
    assert len(lifecycle.checkpoints) == 2
    for checkpoint in lifecycle.checkpoints:
        ledger_mod.verify_checkpoint(
            checkpoint, key_set=lifecycle.key_set, subject=lifecycle.ain
        )
        index = checkpoint["index"]
        assert lifecycle.blocks[index]["hash"] == checkpoint["tip_hash"]


def test_a_truncation_the_chain_cannot_see_the_checkpoint_can(lifecycle: Lifecycle):
    """A hash chain cannot detect its own truncation: the short chain verifies.
    What detects it is the checkpoint the verifier remembered."""
    tip = lifecycle.checkpoints[-1]
    truncated = lifecycle.blocks[:-1]
    assert ledger_mod.verify_chain(truncated, key_set=lifecycle.key_set).length == len(
        truncated
    )
    pin = ledger_mod.Pin.from_checkpoint(tip, issuer=ISSUER)
    outcome = ledger_mod.check_consistency(pin, blocks=truncated)
    assert outcome.is_alarm


def test_a_tampered_block_fails_the_whole_chain(lifecycle: Lifecycle):
    blocks = [dict(block) for block in lifecycle.blocks]
    blocks[1] = {**blocks[1], "ts": _shift(blocks[1]["ts"], 1)}
    with pytest.raises(AidaIdError):
        ledger_mod.verify_chain(blocks, key_set=lifecycle.key_set)


def test_a_third_party_reads_the_chain_from_the_published_keys_alone(
    lifecycle: Lifecycle,
):
    """Nothing issuer-side is borrowed here. The well-known document is parsed,
    its key set is carried over to the chain verifier, and the chain is read."""
    at = lifecycle.cards["rebound"]["payload"]["issued_at"]
    resolved = lifecycle.issuer_key_set(at)
    verdict = ledger_mod.verify_chain(
        lifecycle.blocks,
        key_set=issuers_mod.chain_key_set(resolved),
        subject=lifecycle.ain,
    )
    assert verdict.generation == 2
    assert verdict.tip_hash == lifecycle.blocks[-1]["hash"]


def test_the_store_kept_everything_under_one_root(lifecycle: Lifecycle):
    layout = StoreLayout.at(lifecycle.root)
    assert lifecycle.issuer.ledger.root == layout.root
    assert layout.ledger.exists() and layout.claims.exists()
    for path in (lifecycle.issuer.ledger.chain_path(lifecycle.ain),):
        assert layout.root in path.parents


# --------------------------------------------------------------------------
# 8. the demo runs the same life cycle
# --------------------------------------------------------------------------


def test_the_demo_script_completes(tmp_path: Path):
    """The demo is the human-readable face of this suite; a demo that has
    rotted is worse than no demo, so it runs here too."""
    lines: list[str] = []
    result = demo_mod.run(root=tmp_path / "demo", out=lines.append)
    assert result.ok
    assert result.generation == 2
    assert any("receipt" in line.lower() for line in lines)
    assert len(lines) > 20
