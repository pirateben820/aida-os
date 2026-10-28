"""
Builders shared by the federation suites: issuers, trust stores and doors.

Every key, AIN, fingerprint, signature and onion address here is generated at
import time from real Ed25519 keys, so nothing this module compares against is
a value the paper publishes. The published vectors are loaded through the
`vectors` harness instead; a builder that hardcoded one would silently stop
testing the thing it names the moment the set was regenerated. The timestamps
below are ordinary fixtures — they order the scenario and nothing asserts them
against the vector file.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping, Sequence

from aida_id import ain as ain_mod
from aida_id import anchors as anchors_mod
from aida_id import card as card_mod
from aida_id import issuers, keys, ledger

ISSUER_A = "https://id.example.org"
ISSUER_B = "https://id.other.example"
ISSUER_EVIL = "https://issuer.evil.example"

BOUND_AT = "2026-08-04T12:19:52Z"
ISSUED_AT = "2026-08-04T12:20:00Z"
NOW = "2026-08-04T12:20:14Z"

GENESIS_AT = "2025-03-01T00:00:00Z"
ROLLOVER_AT = "2026-01-01T00:00:00Z"

OPERATOR = "operator"


@dataclass(frozen=True)
class Holder:
    """A root key, one device and the card an issuer minted over both."""

    ain: str
    issuer: str
    root: keys.SigningKey
    device: keys.SigningKey
    dh: keys.AgreementKey
    card: dict[str, Any]

    @property
    def device_id(self) -> str:
        return self.device.fingerprint

    @property
    def stage(self) -> str:
        return self.card["payload"]["stage"]


def new_key() -> keys.SigningKey:
    return keys.SigningKey.generate()


def new_ain() -> str:
    return ain_mod.generate()


def operator_ain() -> str:
    """A canonical AIN standing in for a human moderator at this verifier."""
    return ain_mod.generate()


def onion_issuer() -> tuple[str, keys.SigningKey]:
    """An onion locator and the key it encodes; the address is built, not typed."""
    key = new_key()
    return issuers.onion_address(key.public_key), key


def make_holder(
    *,
    issuer_key: keys.SigningKey,
    issuer: str,
    ain: str | None = None,
    stage: str = "verified",
    generation: int = 1,
    kind: str = "human",
    bound_at: str = BOUND_AT,
    issued_at: str = ISSUED_AT,
    channels: Sequence[Mapping[str, Any]] = (),
    anchors: "Callable[[str, keys.SigningKey], Sequence[Mapping[str, Any]]] | None" = None,
    anchor_keys: Any = None,
    legacy_real: bool = False,
) -> Holder:
    """Mint a complete, valid card with one active device.

    `stage="real"` earns its stage the way charter v1.7 says a card does: with
    no `anchors` given, the issuer attests an `onion` anchor for a freshly
    generated holder onion address -- the old rule's one way to REAL, recorded
    as the new rule's anchor. `anchors(ain, root)` builds any other set over
    the subject and root key minted here. `legacy_real=True` mints the
    onion-era shape, `stage: "real"` with no `anchors` member at all.
    """
    root = new_key()
    device = new_key()
    dh = keys.AgreementKey.generate()
    subject = ain or new_ain()
    anchor_set: list[dict[str, Any]] | None = None
    if anchors is not None:
        anchor_set = [dict(a) for a in anchors(subject, root)]
    elif stage == "real" and not legacy_real:
        holder_onion, _ = onion_issuer()
        anchor_set = [
            anchors_mod.make_anchor(
                issuer_key,
                kind="onion",
                attester=issuer,
                evidence=holder_onion,
                ain=subject,
                issuer=issuer,
                root_key=root.public_key,
                verified_at=bound_at,
            )
        ]

    statement = card_mod.binding_statement(
        ain=subject,
        issuer=issuer,
        root_key=root.public_key,
        generation=generation,
        bound_at=bound_at,
    )
    binding_sig = card_mod.sign_binding(root, statement)
    attestation = card_mod.device_attestation(
        ain=subject,
        issuer=issuer,
        sign_key=device.public_key,
        dh_key=dh.public_key,
        added_at=bound_at,
    )
    entry = card_mod.device_entry(
        attestation, card_mod.sign_device_attestation(root, attestation)
    )
    document = card_mod.mint(
        issuer_key=issuer_key,
        issuer=issuer,
        ain=subject,
        root_key=root.public_key,
        bound_at=bound_at,
        binding_sig=binding_sig,
        generation=generation,
        kind=kind,
        stage=None if anchor_set is not None else stage,
        devices=[entry],
        channels=list(channels),
        issued_at=issued_at,
        anchors=anchor_set,
        anchor_keys=anchor_keys,
        legacy_real=legacy_real,
    )
    if document["payload"]["stage"] != stage and anchors is None:
        raise AssertionError(f"make_holder asked for {stage}, minted {document['payload']['stage']}")
    return Holder(
        ain=subject,
        issuer=issuer,
        root=root,
        device=device,
        dh=dh,
        card=document,
    )


def key_set(
    issuer: str,
    *signing_keys: keys.SigningKey,
    resolved_at: str | None = NOW,
    status: str = "active",
    not_before: str = GENESIS_AT,
) -> card_mod.IssuerKeySet:
    """The key set a verifier would hold for an issuer after resolving it."""
    return card_mod.IssuerKeySet(
        issuer=issuer,
        keys=tuple(
            card_mod.IssuerKey.from_public_key(
                key.public_key, status=status, not_before=not_before
            )
            for key in signing_keys
        ),
        resolved_at=resolved_at,
    )


def well_known(
    issuer: str,
    *signing_keys: keys.SigningKey,
    key_chain_tip: str = "",
    statuses: Sequence[str] = (),
    not_befores: Sequence[str] = (),
) -> dict[str, Any]:
    """The document an https issuer publishes, in the shape the parser accepts."""
    entries = []
    for index, key in enumerate(signing_keys):
        entries.append(
            card_mod.IssuerKey.from_public_key(
                key.public_key,
                status=statuses[index] if index < len(statuses) else "active",
                not_before=not_befores[index] if index < len(not_befores) else GENESIS_AT,
            )
        )
    return issuers.build_well_known(
        issuer=issuer, keys=entries, key_chain_tip=key_chain_tip
    )


def keychain(
    subject: str, entries: Sequence[tuple[keys.SigningKey, str]]
) -> list[dict[str, Any]]:
    """An attested key-history chain; the first entry is the self-signed genesis.

    Old key signs new: the block introducing entry *i* is signed by entry
    *i - 1*, which is what lets a verifier holding any historical key walk
    forward to the current one without re-trusting the transport.
    """
    blocks: list[dict[str, Any]] = []
    previous_hash = ledger.ZERO_HASH
    for index, (key, not_before) in enumerate(entries):
        signer = entries[0][0] if index == 0 else entries[index - 1][0]
        detail: dict[str, Any] = {
            "alg": "ed25519",
            "key_id": key.fingerprint,
            "not_before": not_before,
            "public_key": key.public_key,
        }
        if index == 0:
            detail["self_signed"] = True
        body = ledger.make_keychain_block(
            index=index,
            subject=subject,
            issuer_key_id=signer.fingerprint,
            event="issuer_key_added",
            detail=detail,
            ts=not_before,
            prev_hash=previous_hash,
        )
        block = ledger.seal_block(body, signer, ledger.KEYCHAIN)
        blocks.append(block)
        previous_hash = block["hash"]
    return blocks


def revoke_block(
    subject: str,
    blocks: Sequence[Mapping[str, Any]],
    *,
    key_id: str,
    signer: keys.SigningKey,
    at: str,
    reason: str = "key_compromise_reported",
) -> dict[str, Any]:
    """One `issuer_key_revoked` block extending an existing key history."""
    body = ledger.make_keychain_block(
        index=len(blocks),
        subject=subject,
        issuer_key_id=signer.fingerprint,
        event="issuer_key_revoked",
        detail={"key_id": key_id, "revoked_at": at, "reason": reason},
        ts=at,
        prev_hash=blocks[-1]["hash"],
    )
    return ledger.seal_block(body, signer, ledger.KEYCHAIN)


class _FixtureClockDirectory(issuers.IssuerDirectory):
    """An `IssuerDirectory` whose resolution clock is the suite's fixture instant.

    The resolver form -- `IssuerDirectory.__call__`, which is what card
    verification step 8 holds -- stamps `resolved_at` from the wall clock,
    while every card in this suite is verified at `NOW`. A key set resolved by
    the real clock is therefore days *ahead* of the verifier, and D-4 now
    refuses a key set resolved more than the skew tolerance in the future --
    correctly, because in a deployment the resolver and the verifier read one
    clock, and a key set stamped ahead of the verifier walks past the
    revocation-window ceiling however far ahead it is.

    Freezing the fixture's resolver is the honest fix: the inconsistency was in
    the harness, not in the check. Nothing in the package changes, and a test
    that wants a stale or future-dated set still builds one explicitly with
    `key_set(..., resolved_at=...)`.
    """

    def __init__(self, fetcher: issuers.Fetcher, *, now: str) -> None:
        super().__init__(fetcher)
        self._now = now

    def resolve(self, issuer: str, *, now: str | None = None, force: bool = False):
        return super().resolve(issuer, now=now or self._now, force=force)

    def is_stale(self, issuer: str, *, now: str | None = None) -> bool:
        return super().is_stale(issuer, now=now or self._now)


def directory(
    *published: tuple[str, Mapping[str, Any]], now: str = NOW
) -> issuers.IssuerDirectory:
    """A directory over a static fetcher, so no test ever touches the network."""
    fetcher = issuers.StaticFetcher()
    for issuer, document in published:
        fetcher.publish(issuer, document)
    return _FixtureClockDirectory(fetcher, now=now)
