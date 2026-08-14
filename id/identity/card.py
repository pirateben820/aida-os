"""
The member card — a portable, self-signed identity document.

    { "version": 1, "payload": {...}, "signature": "<hex>" }

The card is signed by the MEMBER's key and verified against the public
key inside its own payload. That single loop is what makes it portable:
an instance that has never heard of the member, has no network, and
shares no state with the issuing machine can still check the signature
and know the document was not altered.

What is deliberately NOT on a card
----------------------------------
No rank. No trust score. No capabilities. No roles.

Those are judgements a particular community made, and a self-signed
document is exactly the wrong place for them — anyone can run an
instance, so anyone could write "rank: admiral" into their own card and
sign it validly. Rank travels, if at all, as an `attestation` signed by
an instance (see `attest.py`), and it is only ever *evidence* for a
local decision. `FORBIDDEN_FIELDS` enforces this at import time so the
rule cannot quietly rot: adding one of those fields to `CardPayload`
raises before a single card is issued.

What a card says
----------------
"This AIN belongs to this key, the holder calls themself this, these
are their other devices, and their history is at this ledger tip." Who
you are, not what you are owed.

Freshness
---------
`seq` increments on every reissue and `expires_at` is ~90 days out.
Two cards for the same key are resolved by taking the higher `seq` —
no consensus, no peers, no clock agreement, just a comparison. The
expiry is what makes revocation tractable at all: a card the member
stops renewing dies on its own, which is the only revocation signal
that reliably reaches a verifier that has been offline for a month.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterable

from pydantic import BaseModel, Field

from . import ain as ain_mod
from . import canonical, keys

CARD_KIND = "aida.card/v1"
DEFAULT_TTL_DAYS = 90
ZERO_TIP = "0" * 64

#: Field names that must never appear on a self-signed document.
#: `home_rank`/`home_trust` are the namespaced spellings used on
#: attestations; they are banned here too so the two document types can
#: never be confused for one another.
FORBIDDEN_FIELDS = frozenset({
    "rank", "trust_score", "trust", "capabilities", "roles",
    "home_rank", "home_trust", "email",
})


class EquivocationError(Exception):
    """
    Raised when one key signed two different documents at one sequence
    number — the failure a blockchain would prevent by ordering writes.

    It is detected rather than prevented, which is the honest trade:
    the verifier keeps the last tip it saw per key (one extra column,
    Certificate Transparency's trick) and shouts when a new document
    contradicts it. Detection is enough, because the member is the only
    party harmed and the evidence is self-proving — two signatures by
    the same key over conflicting claims.
    """


class DeviceKey(BaseModel):
    """
    A subkey for one device, certified by the member's master key.

    The pattern is OpenPGP's master-signs-subkeys, not OpenPGP itself:
    the laptop and the phone each hold their own key, the master signs
    the card that lists them, and losing a device revokes one subkey
    instead of burning the identity. The master key stays offline-ish —
    it is only needed to reissue a card.
    """
    label: str                      # "laptop", "phone" — the member's own words
    public_key: str                 # "ed25519:<b64>"
    added_at: str                   # canonical UTC timestamp
    revoked_at: str = ""            # set, never deleted — history is evidence

    def is_active(self) -> bool:
        return not self.revoked_at


class CardPayload(BaseModel):
    """The signed claims of a member card."""

    kind: str = CARD_KIND
    ain: str
    public_key: str                 # the member master key that signs this card
    ain_derivation: str = ain_mod.DERIVATION_V1
    display_name: str = ""

    seq: int = 0                    # monotonic; higher wins
    issued_at: str = ""
    expires_at: str = ""

    device_keys: list[DeviceKey] = Field(default_factory=list)
    ledger_tip: str = ZERO_TIP      # tip of <AIN>.chain when this card was cut

    schema_version: int = 1


_leaked = FORBIDDEN_FIELDS & set(CardPayload.model_fields)
if _leaked:  # pragma: no cover - import-time guard, must never fire
    raise RuntimeError(
        f"CardPayload declares self-asserted authority fields: {sorted(_leaked)}. "
        "A self-signed card cannot carry rank, trust, or capabilities — "
        "those belong on an instance-signed attestation (identity/attest.py)."
    )


class MemberCard(BaseModel):
    """A card plus the member's detached signature over it."""

    version: int = 1
    payload: CardPayload
    signature: str = ""

    # -- bytes & identity ---------------------------------------------

    def canonical_bytes(self) -> bytes:
        """The exact bytes the member signed."""
        return canonical.canonical_bytes(self.payload.model_dump())

    def sha256(self) -> str:
        """Hash of the signed bytes — how a presentation names this card."""
        return canonical.digest(self.payload.model_dump())

    def fingerprint(self) -> str:
        return keys.fingerprint(self.payload.public_key)

    # -- io ------------------------------------------------------------

    def to_json(self) -> str:
        return json.dumps(self.model_dump(), indent=2, sort_keys=True)

    def to_file(self, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.to_json(), encoding="utf-8")
        return path

    @classmethod
    def from_json(cls, raw: str) -> "MemberCard":
        return cls.model_validate(json.loads(raw))

    @classmethod
    def from_file(cls, path: Path) -> "MemberCard":
        return cls.from_json(path.read_text(encoding="utf-8"))


@dataclass
class CardVerdict:
    """
    The result of checking a card. Never a bare bool — a caller usually
    needs to tell "forged" from "merely stale" to say something useful.
    """
    ok: bool = False
    reasons: list[str] = field(default_factory=list)
    ain: str = ""
    public_key: str = ""
    seq: int = -1
    signature_valid: bool = False
    expired: bool = False
    revoked: bool = False
    ain_bound: bool = False         # AIN is derived from the signing key

    def __bool__(self) -> bool:
        return self.ok


def issue_card(
    private_key,
    *,
    display_name: str = "",
    ain: str = "",
    seq: int = 0,
    ttl_days: int = DEFAULT_TTL_DAYS,
    device_keys: Iterable[DeviceKey] = (),
    ledger_tip: str = ZERO_TIP,
    now: datetime | None = None,
) -> MemberCard:
    """
    Build and self-sign a card.

    With no `ain` the number is derived from the key, which is the path
    every new member takes. Passing an existing `ain` grandfathers a
    number that was randomly assigned before derivation existed; the
    card records which of the two it is in `ain_derivation`, so a
    verifier can apply a stricter rule to new identities without
    invalidating people who enrolled early.
    """
    keys.require_crypto()
    moment = now or canonical.utcnow()
    public_key = keys.public_of(private_key)

    number = ain_mod.normalize(ain) if ain else ain_mod.derive(public_key)

    payload = CardPayload(
        ain=number,
        public_key=public_key,
        ain_derivation=ain_mod.derivation_of(number, public_key),
        display_name=display_name,
        seq=seq,
        issued_at=canonical.to_iso(moment),
        expires_at=canonical.expiry(ttl_days, now=moment),
        # Copied, not aliased: `reissue()` passes the previous card's
        # list straight through, and two cards sharing one mutable list
        # would let an edit to the new card silently rewrite the old.
        device_keys=[d.model_copy(deep=True) for d in device_keys],
        ledger_tip=ledger_tip or ZERO_TIP,
    )

    card = MemberCard(payload=payload)
    card.signature = keys.sign(private_key, card.canonical_bytes())
    return card


def reissue(
    private_key,
    previous: MemberCard,
    *,
    display_name: str | None = None,
    device_keys: Iterable[DeviceKey] | None = None,
    ledger_tip: str | None = None,
    ttl_days: int = DEFAULT_TTL_DAYS,
    now: datetime | None = None,
) -> MemberCard:
    """
    Cut a fresh card carrying `seq + 1`, keeping the AIN.

    Reissue is the whole update mechanism: adding a device, rotating a
    ledger tip, or simply renewing before expiry all produce a new card
    that supersedes the old one by sequence number alone.
    """
    prev = previous.payload
    return issue_card(
        private_key,
        display_name=prev.display_name if display_name is None else display_name,
        ain=prev.ain,
        seq=prev.seq + 1,
        ttl_days=ttl_days,
        device_keys=prev.device_keys if device_keys is None else device_keys,
        ledger_tip=prev.ledger_tip if ledger_tip is None else ledger_tip,
        now=now,
    )


def verify_card(
    card: MemberCard,
    *,
    now: datetime | None = None,
    revoked_keys: Iterable[str] = (),
    require_derived_ain: bool = False,
) -> CardVerdict:
    """
    Check a card offline, against nothing but itself.

    No network, no registry, no shared secret — this is the property
    that has to hold for tier 1 discovery (member hands you the file)
    to keep working forever.

    `revoked_keys` is the verifier's own sticky deny list. Revocation
    is monotone per verifier: once a key has been seen revoked it stays
    revoked here, so a freshly-signed higher-`seq` card cannot
    un-revoke it. That asymmetry is what closes the revocation race —
    the attacker who stole the key can always mint a newer card, but
    they can never take back the revocation you already saw.
    """
    moment = now or canonical.utcnow()
    verdict = CardVerdict()
    reasons = verdict.reasons
    p = card.payload

    verdict.ain = p.ain
    verdict.public_key = p.public_key
    verdict.seq = p.seq

    if p.kind != CARD_KIND:
        reasons.append(f"unknown document kind {p.kind!r} (expected {CARD_KIND!r})")

    if card.version != 1:
        reasons.append(f"unsupported card version {card.version}")

    # Signature — against the key in the payload, which is the point.
    try:
        verdict.signature_valid = keys.verify(
            p.public_key, card.canonical_bytes(), card.signature
        )
    except keys.CryptoUnavailable:
        raise
    if not verdict.signature_valid:
        reasons.append("signature does not verify against the card's own public key")

    # Freshness.
    try:
        if canonical.parse_iso(p.expires_at) <= moment:
            verdict.expired = True
            reasons.append(f"card expired at {p.expires_at}")
    except ValueError:
        reasons.append(f"unreadable expires_at {p.expires_at!r}")
    try:
        if canonical.parse_iso(p.issued_at) > moment:
            reasons.append(f"card is issued in the future ({p.issued_at})")
    except ValueError:
        reasons.append(f"unreadable issued_at {p.issued_at!r}")

    if p.seq < 0:
        reasons.append("seq must not be negative")

    # The number.
    if not ain_mod.validate(p.ain):
        reasons.append(f"AIN {p.ain!r} fails the offline checksum")
    verdict.ain_bound = ain_mod.is_derived_from(p.ain, p.public_key)
    if not verdict.ain_bound:
        if p.ain_derivation == ain_mod.DERIVATION_V1:
            reasons.append("card claims a derived AIN that its key does not produce")
        elif require_derived_ain:
            reasons.append("AIN is not derived from the signing key")

    # Revocation — sticky, and checked last so the reason reads clearly.
    if p.public_key in set(revoked_keys):
        verdict.revoked = True
        reasons.append("key is on this verifier's revocation list")

    verdict.ok = not reasons
    return verdict


def choose_newer(a: MemberCard, b: MemberCard) -> MemberCard:
    """
    Given two cards for the same member, return the one that wins.

    This is the entire "conflicting updates" story, and the reason no
    consensus mechanism is needed anywhere in this design. Both cards
    have exactly one legitimate author, so there is nothing to agree
    about: verify both signatures, take the higher `seq`. Milliseconds,
    offline, no peers.

    Callers must verify both cards first — this compares sequence
    numbers and does not re-check signatures.
    """
    if a.payload.public_key != b.payload.public_key:
        raise ValueError("cards are signed by different keys — not the same member")
    if b.payload.seq > a.payload.seq:
        return b
    if a.payload.seq > b.payload.seq:
        return a
    # Equal seq with different content means the key signed two
    # different cards at the same sequence number: either two copies of
    # the master key are in use, or someone is equivocating. Refuse to
    # pick — `store.remember_identity` records this as evidence.
    if a.sha256() != b.sha256():
        raise EquivocationError(
            f"two different cards for {a.payload.ain} at seq {a.payload.seq}"
        )
    return a
