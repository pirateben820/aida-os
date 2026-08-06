"""
Watch one AIDA-ID identity live its whole life, in plain language.

Run it with no arguments and no network::

    python -m aida_id.demo

Everything is real: real Ed25519 keys, real signatures over the real signing
bytes, a real hash chain written to real files. Two things are simulated,
because they are not available in a terminal — the channel that delivers a
claim code (a Discord DM in a deployment) and the clock, which is advanced by
hand so the seventy-two hour recovery delay does not take seventy-two hours.

Nothing is written outside the directory this script chooses: a temporary one
by default, or `--root` if you want to look at the files afterwards.
"""
from __future__ import annotations

import argparse
import hashlib
import shutil
import tempfile
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Callable

from . import ain as ain_mod
from . import card as card_mod
from . import issuers as issuers_mod
from . import ledger as ledger_mod
from . import login as login_mod
from .claim import InMemoryChannel, Issuer, accept_offer, claim_message
from .jcs import canonicalize
from .keys import AgreementKey, SigningKey
from .ledger import KEYCHAIN
from .store import StoreLayout
from .tags import TAG_DEVICE_REVOKE, TAG_GUARDIANS, TAG_REBIND, Signer
from .timefmt import format_ts, parse_ts
from .trust import TrustStore

ISSUER = "https://id.example.test"
VERIFIER = "https://members.example.test"
ACCOUNT = "216543909182734337"
HANDLE = "pirateben"

GENESIS_AT = "2026-01-01T00:00:00Z"
START = "2026-08-04T12:00:00Z"
RECOVERY_DELAY_SECONDS = 72 * 3600

Writer = Callable[[str], None]


@dataclass
class Result:
    """What the run ended up with, for a caller that wants to check it."""

    ain: str
    generation: int
    blocks: int
    receipt: str
    ok: bool
    root: Path


class _Clock:
    """A settable clock, so a three-day delay costs no wall time."""

    def __init__(self, start: str = START) -> None:
        self.instant = start

    def __call__(self) -> str:
        return self.instant

    def advance(self, seconds: int) -> str:
        self.instant = format_ts(parse_ts(self.instant) + timedelta(seconds=seconds))
        return self.instant


class _Narrator:
    """Prints the story, with the numbers indented under each step."""

    def __init__(self, out: Writer) -> None:
        self.out = out
        self.step = 0

    def act(self, title: str) -> None:
        self.step += 1
        self.out("")
        self.out(f"{self.step}. {title}")
        self.out("   " + "-" * (len(title) + 1))

    def say(self, line: str = "") -> None:
        self.out(f"   {line}" if line else "")

    def fact(self, label: str, value: object) -> None:
        self.out(f"   {label:<22} {value}")


def _shift(instant: str, seconds: int) -> str:
    return format_ts(parse_ts(instant) + timedelta(seconds=seconds))


def run(*, root: str | Path | None = None, out: Writer = print) -> Result:
    """Run the whole life cycle under `root`, narrating it to `out`."""
    base = (
        Path(root)
        if root is not None
        else Path(tempfile.mkdtemp(prefix="aida-id-demo-"))
    )
    base.mkdir(parents=True, exist_ok=True)
    layout = StoreLayout.at(base)
    clock = _Clock()
    say = _Narrator(out)

    out("AIDA-ID v1 — one identity, from nothing to recovered.")
    out(f"Everything below is written under {base}")

    # ---------------------------------------------------------------- 1 ---
    say.act("An issuer comes into existence")
    issuer_key = SigningKey.generate()
    channel = InMemoryChannel(kind="discord")
    issuer = Issuer(
        issuer=ISSUER,
        issuer_key=issuer_key,
        store=base,
        ledger=base,
        channel=channel,
        clock=clock,
    )
    issuer.ledger.append(
        ISSUER,
        "issuer_key_added",
        {
            "alg": "ed25519",
            "key_id": issuer_key.fingerprint,
            "not_before": GENESIS_AT,
            "public_key": issuer_key.public_key,
            "self_signed": True,
        },
        key=issuer_key,
        ts=GENESIS_AT,
        spec=KEYCHAIN,
    )
    keychain = issuer.ledger.read(ISSUER, KEYCHAIN)
    tip = ledger_mod.verify_keychain(keychain, subject=ISSUER).key_chain_tip
    well_known = issuers_mod.build_well_known(
        issuer=ISSUER,
        keys=[card_mod.IssuerKey.from_public_key(issuer_key.public_key, not_before=GENESIS_AT)],
        key_chain_tip=tip,
    )
    say.say("It generates one Ed25519 key, starts a key history whose first block")
    say.say("signs itself, and publishes both at /.well-known/aida-id.")
    say.fact("issuer", ISSUER)
    say.fact("key fingerprint", issuer_key.fingerprint)
    say.fact("key history tip", tip)

    # ---------------------------------------------------------------- 2 ---
    say.act("A holder is invited, by one private message")
    assertion = channel.register(ACCOUNT, HANDLE)
    minted = issuer.mint_code(assertion)
    say.say("The issuer mints a single-use claim code and hands it to the channel,")
    say.say("which delivers it privately. The issuer stores an index of the code,")
    say.say("never the code itself.")
    say.fact("delivered to", f"{channel.kind}:{HANDLE}")
    say.fact("code", minted.code)
    say.fact("stored index", minted.code_id)
    say.fact("expires", minted.expires_at)

    # ---------------------------------------------------------------- 3 ---
    say.act("Enrollment, in two phases")
    root_key = SigningKey.generate()
    device_one = SigningKey.generate()
    dh_one = AgreementKey.generate()
    offer = issuer.phase_one(
        claim_message(
            root_key, claim_code=minted.code, issuer=ISSUER, requested_at=clock.instant
        )
    )
    say.say("Phase 1: the wallet signs the code together with the issuer it believes")
    say.say("it is talking to, so a relayed bare code buys an attacker nothing. The")
    say.say("issuer answers with a signed binding offer — the AIN did not exist")
    say.say("until this moment, so no single round trip could have produced it.")
    say.fact("AIN offered", offer["statement"]["ain"])
    say.fact("offer expires", offer["expires_at"])

    request = accept_offer(
        offer,
        root_key=root_key,
        issuer=ISSUER,
        issuer_public_key=issuer_key.public_key,
        device_key=device_one,
        device_dh_key=dh_one.public_key,
        added_at=clock.instant,
        now=clock.instant,
    )
    enrollment = issuer.phase_two(request)
    ain = enrollment.ain
    card = enrollment.card
    binding_sig = card["payload"]["binding_sig"]
    bound_at = card["payload"]["bound_at"]
    say.say()
    say.say("Phase 2: the wallet verifies the offer's signature before signing")
    say.say("anything, then returns its binding signature and its first device.")
    say.say("Only now do a card and a genesis block exist.")
    say.fact("AIN", ain)
    say.fact("root key", root_key.fingerprint)
    say.fact("first device", device_one.fingerprint)
    say.fact("card expires", card["payload"]["expires_at"])
    say.fact("genesis block", enrollment.genesis["hash"][:16] + "...")

    # ---------------------------------------------------------------- 4 ---
    say.act("A second device is added")
    clock.advance(60)
    device_two = SigningKey.generate()
    dh_two = AgreementKey.generate()
    attestation = card_mod.device_attestation(
        ain=ain,
        issuer=ISSUER,
        sign_key=device_two.public_key,
        dh_key=dh_two.public_key,
        added_at=clock.instant,
    )
    root_sig = card_mod.sign_device_attestation(root_key, attestation)
    issuer.ledger.append(
        ain,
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
    entries = [
        dict(card["payload"]["devices"][0]),
        card_mod.device_entry(attestation, root_sig),
    ]
    card = card_mod.mint(
        issuer_key=issuer_key,
        issuer=ISSUER,
        ain=ain,
        root_key=root_key.public_key,
        bound_at=bound_at,
        binding_sig=binding_sig,
        generation=1,
        devices=entries,
        channels=enrollment.card["payload"]["channels"],
        issued_at=clock.instant,
    )
    say.say("The root key attests the new device; the issuer records the attestation")
    say.say("on the chain and reissues the card. The device's identifier is the")
    say.say("fingerprint of its own signing key, so anyone can recompute it.")
    say.fact("second device", device_two.fingerprint)
    say.fact("devices on card", len(card["payload"]["devices"]))

    # ---------------------------------------------------------------- 5 ---
    say.act("The holder logs in to a service")
    clock.advance(14)
    verifier_key = SigningKey.generate()
    trust = TrustStore(base / "verifier")
    trust.set_honor(ISSUER, "full", decided_by="automatic", now=clock.instant)
    # The store's clock is the demo's clock. R-08's bound on `issued_at` is
    # measured against the store, never against the caller, so a simulated
    # three-day recovery delay is a deployment fact and not a caller lying.
    nonces = login_mod.MemoryNonceStore(clock=clock)
    challenge = login_mod.challenge(
        audience=VERIFIER, store=nonces, issued_at=clock.instant
    )
    envelope = login_mod.respond(
        device_two,
        card=card,
        nonce=challenge.nonce,
        audience=VERIFIER,
        signed_at=clock.instant,
    )
    freshness = login_mod.freshness_from_chain(
        issuer.ledger.read(ain),
        key_set=issuer.key_set,
        issuer=ISSUER,
        observed_at=clock.instant,
    )
    result = login_mod.verify_response(
        envelope,
        audience=VERIFIER,
        nonce_store=nonces,
        freshness=freshness,
        issuer_keys=issuers_mod.parse_well_known(well_known, issuer=ISSUER).key_set(
            resolved_at=clock.instant
        ),
        trust_store=trust.policies(),
        withdrawn=login_mod.no_withdrawal_notices,
        now=clock.instant,
    )
    say.say("The service sends a nonce. The wallet signs it together with the name")
    say.say("of the service it is actually connected to — never the name the")
    say.say("challenge asserted — so a relayed challenge collects a signature that")
    say.say("names the relay and is useless anywhere else.")
    for check in result.checks:
        say.fact(f"step {check.step} {check.name}", check.status.value)
    row, _event = trust.open_row(ISSUER, ain, now=clock.instant)
    receipt = login_mod.receipt_for(
        result, verifier_key, trust=row.trust, issued_at=clock.instant
    )
    say.say()
    say.say("The service opens its own trust row — a freshly enrolled holder starts")
    say.say("at zero, with no first-login bonus — and mints a receipt.")
    say.fact("trust / rank", f"{row.trust} / {row.rank}")
    say.fact("receipt", receipt[:56] + "...")

    # ---------------------------------------------------------------- 6 ---
    say.act("A fourth party checks the receipt")
    verification = login_mod.verify_receipt(
        receipt,
        key=verifier_key.public_key,
        expected_audience=VERIFIER,
        accepted_issuers=(ISSUER,),
        withdrawn=login_mod.no_withdrawal_notices,
        now=clock.instant,
        deny_list=login_mod.no_replay_protection,
    )
    say.say("It fixes the expected audience and exactly one key from the context the")
    say.say("request arrived on, before it parses the token. Nothing inside the")
    say.say("token is allowed to choose its own verification key.")
    say.fact("subject", " / ".join(verification.subject))
    say.fact("device", verification.claims["device_id"])
    say.fact("expires", verification.claims["expires_at"])

    checkpoint = ledger_mod.checkpoint_for(
        issuer.ledger.read(ain),
        key=issuer_key,
        issuer_key_id=issuer_key.fingerprint,
        issuer=ISSUER,
        ts=clock.instant,
    )

    # ---------------------------------------------------------------- 7 ---
    say.act("A device is lost, and revoked")
    clock.advance(30)
    revoke_stmt = {
        "ain": ain,
        "issuer": ISSUER,
        "target_device_id": device_two.fingerprint,
        "nonce": login_mod.new_nonce(),
        "requested_at": clock.instant,
    }
    issuer.ledger.append(
        ain,
        "device_revoked",
        {
            "device_id": device_two.fingerprint,
            "revoked_at": clock.instant,
            "authority": "root",
            "revoke_stmt": revoke_stmt,
            "revoke_sig": root_key.sign(
                TAG_DEVICE_REVOKE, revoke_stmt, signer=Signer.ROOT_KEY
            ),
            "revoked_by": root_key.fingerprint,
        },
        key=issuer_key,
        ts=clock.instant,
    )
    revoked_entry = dict(entries[1])
    revoked_entry["revoked_at"] = clock.instant
    card = card_mod.mint(
        issuer_key=issuer_key,
        issuer=ISSUER,
        ain=ain,
        root_key=root_key.public_key,
        bound_at=bound_at,
        binding_sig=binding_sig,
        generation=1,
        devices=[dict(entries[0]), revoked_entry],
        channels=enrollment.card["payload"]["channels"],
        issued_at=clock.instant,
    )
    # The store's clock is the demo's clock. R-08's bound on `issued_at` is
    # measured against the store, never against the caller, so a simulated
    # three-day recovery delay is a deployment fact and not a caller lying.
    nonces = login_mod.MemoryNonceStore(clock=clock)
    challenge = login_mod.challenge(
        audience=VERIFIER, store=nonces, issued_at=clock.instant
    )
    statement = login_mod.login_object(
        nonce=challenge.nonce,
        audience=VERIFIER,
        issuer=ISSUER,
        ain=ain,
        device_id=device_two.fingerprint,
        signed_at=clock.instant,
    )
    refused = login_mod.verify_response(
        {
            "response": statement,
            "signature": login_mod.sign_login(device_two, statement),
            "card": card,
        },
        audience=VERIFIER,
        nonce_store=nonces,
        freshness=login_mod.freshness_from_chain(
            issuer.ledger.read(ain),
            key_set=issuer.key_set,
            issuer=ISSUER,
            observed_at=clock.instant,
        ),
        issuer_keys=issuers_mod.parse_well_known(well_known, issuer=ISSUER).key_set(
            resolved_at=clock.instant
        ),
        trust_store=trust.policies(),
        withdrawn=login_mod.no_withdrawal_notices,
        now=clock.instant,
    )
    say.say("The root key authorizes the revocation, the issuer records it, and the")
    say.say("card is reissued. The thief still holds the device key and signs a")
    say.say("perfectly valid login with it anyway:")
    say.fact("login accepted", "no")
    say.fact("failed at", f"step {refused.failure.step} ({refused.failure.name})")
    say.fact("told to the client", refused.wire_error)

    # ---------------------------------------------------------------- 8 ---
    say.act("The issuer says a device is bad, and is not simply believed")
    clock.advance(30)
    issuer.ledger.append(
        ain,
        "device_revoked",
        {
            "device_id": device_one.fingerprint,
            "revoked_at": clock.instant,
            "authority": "issuer",
            "reason": "operational",
        },
        key=issuer_key,
        ts=clock.instant,
    )
    advised = ledger_mod.verify_chain(
        issuer.ledger.read(ain), key_set=issuer.key_set, subject=ain
    )
    advisory = advised.advisory_revocations[device_one.fingerprint]
    say.say("The same block shape, signed by the same issuer — but the authority is")
    say.say("`issuer`, not the holder's root key, and the issuer does not own the")
    say.say("holder's devices. So it changes no state: the device stays active, its")
    say.say("identifier is not retired, and the holder could re-attest the same key")
    say.say("tomorrow. The assertion is recorded, and what a verifier does about it")
    say.say("is the verifier's own policy — this library will not decide it, because")
    say.say("an issuer that could revoke devices by decree would hold a total-lockout")
    say.say("primitive over every identity it ever issued.")
    say.fact("device still active", device_one.fingerprint in advised.active_devices)
    say.fact("revoked_at", advised.devices[device_one.fingerprint].revoked_at)
    say.fact("recorded as advisory", f"{advisory.reason} (block {advisory.index})")

    # The identifier was not retired, and the proof of that is that the holder
    # can re-attest the very same signing key -- which a holder-authorized
    # revocation makes permanently impossible, because the identifier IS the
    # fingerprint of the key.
    clock.advance(30)
    readded = card_mod.device_attestation(
        ain=ain,
        issuer=ISSUER,
        sign_key=device_one.public_key,
        dh_key=dh_one.public_key,
        added_at=clock.instant,
    )
    issuer.ledger.append(
        ain,
        "device_added",
        {
            "issuer": ISSUER,
            "device_id": readded["id"],
            "sign_key": readded["sign_key"],
            "dh_key": readded["dh_key"],
            "added_at": readded["added_at"],
            "root_sig": card_mod.sign_device_attestation(root_key, readded),
        },
        key=issuer_key,
        ts=clock.instant,
    )
    cleared = ledger_mod.verify_chain(
        issuer.ledger.read(ain), key_set=issuer.key_set, subject=ain
    )
    say.say()
    say.say("The holder answers on the chain rather than asking the issuer to take")
    say.say("it back: re-attesting the same key clears the advisory. A holder's own")
    say.say("revocation retires the identifier forever and this re-add would be")
    say.say("refused — which is the whole difference between the two authorities.")
    say.fact("same key re-attested", device_one.fingerprint in cleared.active_devices)
    say.fact("advisory now", cleared.advisory_revocations or "cleared")

    # ---------------------------------------------------------------- 9 ---
    say.act("The root key is lost, and recovery rebinds the name")
    clock.advance(60)
    requested_at = clock.instant
    recovery_id = login_mod.new_nonce()
    expires_at = _shift(requested_at, RECOVERY_DELAY_SECONDS)
    guardians = [SigningKey.generate() for _ in range(3)]
    new_root = SigningKey.generate()

    # Ruling 3 / Ruling 4: a recovery is executed against the policy the chain
    # published, so the policy is published first and the rebind below names it
    # byte for byte. Raising the quorum is done by advancing the policy, never
    # by lowering the number the rebind writes about itself -- that number is
    # now only a self-consistency check on a malformed block.
    policy_threshold = 2
    policy_effective_at = clock.instant
    # The membership object never reaches the chain. Only its salted
    # commitment does, and `policy_hash` is the SHA-256 of that object's
    # tag-prefixed preimage.
    membership = {
        "policy": "guardian policy, this deployment",
        "ain": ain,
        "issuer": ISSUER,
        "generation": 1,
        "guardians": [
            {"ain": ain_mod.generate(), "issuer": ISSUER, "root_key": g.public_key}
            for g in guardians
        ],
        "threshold": policy_threshold,
        "policy_seq": 1,
        "effective_at": policy_effective_at,
        "salt": login_mod.new_nonce(),
    }
    policy_hash = hashlib.sha256(
        TAG_GUARDIANS.encode("utf-8") + b"\x00" + canonicalize(membership)
    ).hexdigest()
    # Charter v1.5: what the root key signs under this tag is the seven-member
    # *public statement*, and every reader MUST be able to verify it. The
    # earlier revision withheld the preimage, which is what let an issuer
    # publish `threshold: 1` under a signature nobody could check.
    policy_statement = {
        "ain": ain,
        "issuer": ISSUER,
        "policy_seq": 1,
        "threshold": policy_threshold,
        "n": len(guardians),
        "effective_at": policy_effective_at,
        "policy_hash": policy_hash,
    }
    issuer.ledger.append(
        ain,
        "guardian_policy",
        {
            "recovery_id": login_mod.new_nonce(),
            "issuer": ISSUER,
            "policy_hash": policy_hash,
            "policy_seq": 1,
            "threshold": policy_threshold,
            "n": len(guardians),
            "effective_at": policy_effective_at,
            "root_sig": root_key.sign(
                TAG_GUARDIANS, policy_statement, signer=Signer.ROOT_KEY
            ),
        },
        key=issuer_key,
        ts=policy_effective_at,
    )
    say.say(
        f"guardian policy {policy_threshold}-of-{len(guardians)} is published"
        " first, signed by the holder's own root key; the recovery is measured"
        " against it, not against the threshold the rebind writes about itself"
    )
    issuer.ledger.append(
        ain,
        "rebind_requested",
        {
            "recovery_id": recovery_id,
            "requested_at": requested_at,
            "expires_at": expires_at,
            "generation": 2,
            "guardian_count": len(guardians),
        },
        key=issuer_key,
        ts=requested_at,
    )
    rebind_stmt = {
        "ain": ain,
        "issuer": ISSUER,
        "new_root_key": new_root.public_key,
        "generation": 2,
        "requested_at": requested_at,
        "expires_at": expires_at,
        "recovery_id": recovery_id,
    }
    quorum_at = clock.advance(600)
    executed_at = clock.advance(RECOVERY_DELAY_SECONDS)
    new_binding = card_mod.binding_statement(
        ain=ain,
        issuer=ISSUER,
        root_key=new_root.public_key,
        generation=2,
        bound_at=executed_at,
    )
    new_binding_sig = card_mod.sign_binding(new_root, new_binding)
    issuer.ledger.append(
        ain,
        "rebind",
        {
            "method": "guardian_recovery",
            "recovery_id": recovery_id,
            "generation": 2,
            "old_root_fpr": root_key.fingerprint,
            "new_root_key": new_root.public_key,
            "policy_hash": policy_hash,
            "threshold": policy_threshold,
            "statement": rebind_stmt,
            "guardian_sigs": [
                {
                    "fpr": g.fingerprint,
                    "sig": g.sign(
                        TAG_REBIND, rebind_stmt, signer=Signer.GUARDIAN_ROOT_KEY
                    ),
                }
                for g in guardians[:policy_threshold]
            ],
            "pop_sig": new_root.sign(
                TAG_REBIND, rebind_stmt, signer=Signer.NEW_ROOT_KEY
            ),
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
    reissued = card_mod.mint(
        issuer_key=issuer_key,
        issuer=ISSUER,
        ain=ain,
        root_key=new_root.public_key,
        bound_at=executed_at,
        binding_sig=new_binding_sig,
        generation=2,
        devices=[],
        channels=enrollment.card["payload"]["channels"],
        issued_at=executed_at,
    )
    say.say("Two of three guardians sign the rebind statement with their own root")
    say.say("keys; the new root key signs it too, as proof it exists. Seventy-two")
    say.say("hours pass. The issuer records one rebind block — the chain keeps its")
    say.say("single binding block at index 0 — and reissues the card at generation")
    say.say("2 with an empty device set. The old devices died with the old root.")
    say.say("What a stranger reading this chain can check is the policy — its")
    say.say("threshold, its n and its date, all under the holder's root signature —")
    say.say("and that enough well-formed, distinct approvals are present. It cannot")
    say.say("check that they came from the enrolled guardians: v1 publishes no")
    say.say("guardian public keys, so it counts them and verifies none of them.")
    say.fact("guardian approvals", "2 of 3 (fingerprints only on the chain)")
    say.fact("approvals verified", "0 of 2 — counted, not verified")
    say.fact("new generation", reissued["payload"]["generation"])
    say.fact("devices on card", len(reissued["payload"]["devices"]))

    # --------------------------------------------------------------- 10 ---
    say.act("The old card stops working — but only online")
    blocks = issuer.ledger.read(ain)
    fresh = login_mod.freshness_from_chain(
        blocks, key_set=issuer.key_set, issuer=ISSUER, observed_at=executed_at
    )
    # The store's clock is the demo's clock. R-08's bound on `issued_at` is
    # measured against the store, never against the caller, so a simulated
    # three-day recovery delay is a deployment fact and not a caller lying.
    nonces = login_mod.MemoryNonceStore(clock=clock)
    challenge = login_mod.challenge(
        audience=VERIFIER, store=nonces, issued_at=executed_at
    )
    stale = login_mod.verify_response(
        login_mod.respond(
            device_one,
            card=card,
            nonce=challenge.nonce,
            audience=VERIFIER,
            signed_at=executed_at,
        ),
        audience=VERIFIER,
        nonce_store=nonces,
        freshness=fresh,
        issuer_keys=issuers_mod.parse_well_known(well_known, issuer=ISSUER).key_set(
            resolved_at=executed_at
        ),
        trust_store=trust.policies(),
        withdrawn=login_mod.no_withdrawal_notices,
        now=executed_at,
    )
    offline = card_mod.verify_card(
        card,
        issuer_keys=issuers_mod.parse_well_known(well_known, issuer=ISSUER).key_set(
            resolved_at=executed_at
        ),
        trust_store=trust.policies(),
        now=executed_at,
    )
    say.say("The pre-rebind card is still a valid signed document and still passes")
    say.say("offline verification — it just is not current any more, and only an")
    say.say("online check can know that. The card says so about itself.")
    say.fact("offline verification", "valid" if offline.ok else "invalid")
    say.fact("claims current state", offline.claims_current_state)
    say.fact("login accepted", "yes" if stale.ok else "no")
    say.fact("failed at", f"step {stale.failure.step} ({stale.failure.name})")
    say.fact("chain says generation", fresh.generation)

    # --------------------------------------------------------------- 11 ---
    say.act("The whole record is checked, end to end")
    verdict = ledger_mod.verify_chain(blocks, key_set=issuer.key_set, subject=ain)
    tip_checkpoint = ledger_mod.checkpoint_for(
        blocks,
        key=issuer_key,
        issuer_key_id=issuer_key.fingerprint,
        issuer=ISSUER,
        ts=executed_at,
    )
    for point in (checkpoint, tip_checkpoint):
        ledger_mod.verify_checkpoint(point, key_set=issuer.key_set, subject=ain)
    pin = ledger_mod.Pin.from_checkpoint(tip_checkpoint, issuer=ISSUER)
    truncated = ledger_mod.check_consistency(pin, blocks=blocks[:-1])
    say.say("Every block is signed by the issuer and links to the one before it.")
    say.say("A hash chain cannot detect its own truncation — the short chain")
    say.say("verifies perfectly — so what catches a missing tail is the checkpoint")
    say.say("the verifier remembered.")
    say.fact("blocks", verdict.length)
    say.fact("events", ", ".join(sorted(set(verdict.events))))
    say.fact("current generation", verdict.generation)
    say.fact("tip hash", verdict.tip_hash[:16] + "...")
    say.fact("truncated chain", "alarm" if truncated.is_alarm else "accepted")

    out("")
    out(f"Done. The files are under {layout.root}")
    out(f"  chains      {layout.ledger}")
    out(f"  claims      {layout.claims}")
    out(f"  key history {layout.keychain}")
    return Result(
        ain=ain,
        generation=verdict.generation,
        blocks=verdict.length,
        receipt=receipt,
        ok=all(
            (
                result.ok,
                verification.subject == (ISSUER, ain),
                not refused.ok,
                not stale.ok,
                offline.ok,
                truncated.is_alarm,
            )
        ),
        root=layout.root,
    )


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point: `python -m aida_id.demo`."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument(
        "--root",
        default=None,
        help="where to write the stores; a temporary directory by default",
    )
    parser.add_argument(
        "--keep",
        action="store_true",
        help="keep the temporary directory instead of removing it",
    )
    args = parser.parse_args(argv)
    temporary = (
        Path(tempfile.mkdtemp(prefix="aida-id-demo-")) if args.root is None else None
    )
    run(root=args.root if temporary is None else temporary)
    if temporary is not None and not args.keep:
        shutil.rmtree(temporary, ignore_errors=True)
        print("\n(the temporary directory was removed; pass --keep to look inside)")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())


__all__ = ["Result", "main", "run"]
