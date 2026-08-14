"""
Attestations — what one instance is willing to say about a member.

A card says "I am this key". An attestation says "and *we* know them" —
signed by an instance, about a member, with an expiry. It is the ONLY
way rank ever travels between machines.

The art is the point
--------------------
Ben's framing, and it is the right one: an attestation is an abstract
signed statement that nobody outside a design document cares about, so
give it a **face**. If you joined a server, you get to wear that
server's card background. The art *is* the attestation, rendered.

    "the background art from the cards — if you joined you can have it,
     if you display it. So if you are part of X server you have your
     card with their background."

That makes the crypto legible without explaining any of it. You cannot
wear a background you were not given, because the art is named by the
issuer's KEY (`AttestationArt.background_sha256` pinned inside the
signed payload), not by a label anyone can type. Someone can absolutely
mint a background that says "Pantheon" — signed by their own key, so it
renders as *their* server's art, attributed to a key nobody recognises.
Forging the label is possible and pointless; forging the key is not
possible.

Note that `wearable_art()` does NOT require the issuer to be on the
allowlist. Art is cosmetic and self-attributing: letting an unknown
instance grant a background costs nothing, while letting it grant rank
would cost everything. Which brings us to —

Weight is zero, not low
-----------------------
An attestation from an issuer that is not on this instance's allowlist
has weight **exactly 0.0**. Not "low", not "provisional", not "0.1
pending review". Zero.

That one rule is what stops self-promotion. Anyone can run an instance,
declare themselves Admiral, and sign a perfectly valid attestation
saying so. With a zero floor, what they have produced is a real
document that is inert everywhere except their own box — the effort
buys nothing, so nobody bothers. Any nonzero default, however small,
turns "spin up instances" into a strategy.

`home_rank` / `home_trust` are named that way on purpose: they are
what some *other* home says, in a namespace that cannot be assigned to
a local field by accident. There is no `rank` key on this document to
copy from — `NAMESPACED_ONLY` fails the import if one appears.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterable

from pydantic import BaseModel, Field

from . import canonical, keys

ATTESTATION_KIND = "aida.attestation/v1"
DEFAULT_TTL_DAYS = 30

#: The only two weights that exist. There is no middle.
WEIGHT_NONE = 0.0
WEIGHT_ALLOWLISTED = 1.0

#: Local field names that must never appear on a foreign document.
NAMESPACED_ONLY = frozenset({"rank", "trust_score", "trust", "capabilities", "roles"})


class AttestationArt(BaseModel):
    """
    The wearable form of the attestation — a server's card background.

    `background_sha256` pins the exact image bytes inside the signed
    payload, so the art a member displays is the art the issuer granted;
    swapping the file for a fancier one breaks the signature. `asset_url`
    is only a hint about where to fetch those bytes — any mirror will
    do, because the hash decides whether they are the right bytes.
    """
    background_id: str = ""         # issuer's own slug, e.g. "pantheon-deepwater"
    background_sha256: str = ""     # content hash of the image — the real name
    asset_url: str = ""             # optional hint; the hash is authoritative
    accent: str = ""                # hex colour for card chrome, e.g. "#1B4B5A"
    badge_label: str = ""           # short text on the badge, e.g. "Pantheon"

    def is_present(self) -> bool:
        return bool(self.background_sha256 or self.background_id)


class AttestationPayload(BaseModel):
    """What an instance signs about a member."""

    kind: str = ATTESTATION_KIND

    # W3C Verifiable Credentials field names, because they are good
    # names and cost nothing to borrow. The JSON-LD context, the DID
    # resolution stack and the proof suites are NOT borrowed — that
    # machinery is disproportionate for a Raspberry Pi and buys
    # interoperability with an ecosystem this network does not touch.
    issuer: str                     # instance public key, "ed25519:<b64>"
    issuer_label: str = ""          # human name, decorative, NOT identity
    subject: str                    # member's public key — bound to the KEY,
                                    # not the AIN, so a legacy AIN cannot be
                                    # pointed at someone else's attestation
    subject_ain: str = ""           # convenience for display and lookup
    issued_at: str = ""
    expires_at: str = ""

    membership: str = ""            # what they belong to, e.g. "pantheon"

    # Namespaced claims. "home" = the issuer's house, the issuer's rules.
    home_rank: str = ""
    home_trust: int = 0

    art: AttestationArt = Field(default_factory=AttestationArt)

    schema_version: int = 1


_leaked = NAMESPACED_ONLY & set(AttestationPayload.model_fields)
if _leaked:  # pragma: no cover - import-time guard, must never fire
    raise RuntimeError(
        f"AttestationPayload declares un-namespaced authority fields: {sorted(_leaked)}. "
        "Foreign claims must be spelled home_rank / home_trust so they can "
        "never be assigned into local_members by a careless dict update."
    )


class Attestation(BaseModel):
    """An attestation plus the issuing instance's signature."""

    version: int = 1
    payload: AttestationPayload
    signature: str = ""

    def canonical_bytes(self) -> bytes:
        return canonical.canonical_bytes(self.payload.model_dump())

    def sha256(self) -> str:
        """Stable id — how a presentation refers to this attestation."""
        return canonical.digest(self.payload.model_dump())

    def to_json(self) -> str:
        return json.dumps(self.model_dump(), indent=2, sort_keys=True)

    def to_file(self, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.to_json(), encoding="utf-8")
        return path

    @classmethod
    def from_json(cls, raw: str) -> "Attestation":
        return cls.model_validate(json.loads(raw))

    @classmethod
    def from_file(cls, path: Path) -> "Attestation":
        return cls.from_json(path.read_text(encoding="utf-8"))


@dataclass
class AttestationVerdict:
    """Everything a caller needs to decide what, if anything, this is worth."""
    signature_valid: bool = False
    expired: bool = False
    subject_matches: bool = True
    issuer_allowlisted: bool = False
    weight: float = WEIGHT_NONE
    art_ok: bool = False            # may this member display the background?
    reasons: list[str] = field(default_factory=list)

    @property
    def usable(self) -> bool:
        """Signature good and not expired — says nothing about authority."""
        return self.signature_valid and not self.expired and self.subject_matches

    def __bool__(self) -> bool:
        return self.weight > WEIGHT_NONE


def issue_attestation(
    instance_private_key,
    *,
    subject_public_key: str,
    subject_ain: str = "",
    membership: str = "",
    home_rank: str = "",
    home_trust: int = 0,
    art: AttestationArt | None = None,
    issuer_label: str = "",
    ttl_days: int = DEFAULT_TTL_DAYS,
    now: datetime | None = None,
) -> Attestation:
    """
    Sign a statement about a member with this instance's key.

    Short-lived by default (30 days). Expiry is doing real work here:
    it is the only revocation signal that reaches a verifier who has
    been offline, so an attestation that stops being renewed stops
    being true without anyone needing to reach anyone.
    """
    keys.require_crypto()
    moment = now or canonical.utcnow()
    # Reject anything that isn't a well-formed key before signing it.
    keys.raw_public_bytes(subject_public_key)

    payload = AttestationPayload(
        issuer=keys.public_of(instance_private_key),
        issuer_label=issuer_label,
        subject=subject_public_key,
        subject_ain=subject_ain,
        issued_at=canonical.to_iso(moment),
        expires_at=canonical.expiry(ttl_days, now=moment),
        membership=membership,
        home_rank=home_rank,
        home_trust=home_trust,
        art=art or AttestationArt(),
    )
    att = Attestation(payload=payload)
    att.signature = keys.sign(instance_private_key, att.canonical_bytes())
    return att


def verify_attestation(
    att: Attestation,
    *,
    subject_public_key: str = "",
    allowlist: Iterable[str] = (),
    now: datetime | None = None,
) -> AttestationVerdict:
    """
    Check an attestation and compute its weight on THIS instance.

    `allowlist` is the set of issuer public keys whose word this
    instance has decided to take. Maintaining it is a human judgement
    call, forever — budget it like moderation, not like configuration.
    Everything not on it lands at weight 0.0.
    """
    moment = now or canonical.utcnow()
    verdict = AttestationVerdict()
    reasons = verdict.reasons
    p = att.payload

    if p.kind != ATTESTATION_KIND:
        reasons.append(f"unknown document kind {p.kind!r}")

    verdict.signature_valid = keys.verify(
        p.issuer, att.canonical_bytes(), att.signature
    )
    if not verdict.signature_valid:
        reasons.append("signature does not verify against the issuer key")

    try:
        if canonical.parse_iso(p.expires_at) <= moment:
            verdict.expired = True
            reasons.append(f"attestation expired at {p.expires_at}")
    except ValueError:
        verdict.expired = True
        reasons.append(f"unreadable expires_at {p.expires_at!r}")

    if subject_public_key:
        verdict.subject_matches = p.subject == subject_public_key
        if not verdict.subject_matches:
            reasons.append("attestation is about a different key than the card")

    verdict.issuer_allowlisted = p.issuer in set(allowlist)

    # The rule. Nothing here produces a value between 0 and 1.
    if verdict.usable and verdict.issuer_allowlisted:
        verdict.weight = WEIGHT_ALLOWLISTED
    else:
        verdict.weight = WEIGHT_NONE
        if verdict.usable and not verdict.issuer_allowlisted:
            reasons.append(
                f"issuer {_describe(p.issuer)} is not on this "
                "instance's allowlist — weight 0"
            )

    # Art needs a valid signature, not authority. See module docstring.
    verdict.art_ok = verdict.usable and p.art.is_present()

    return verdict


def _describe(spec: str) -> str:
    """Fingerprint a key for a human-readable reason, or echo it if malformed."""
    try:
        return keys.fingerprint(spec)
    except keys.KeyFormatError:
        return repr(spec)


def wearable_art(att: Attestation, verdict: AttestationVerdict) -> AttestationArt | None:
    """
    The background this member has earned the right to display, or None.

    "If you joined you can have it, if you display it." Joining is
    proven by an unexpired signature from the server's key; displaying
    it is the member's choice, expressed in a presentation.
    """
    return att.payload.art if verdict.art_ok else None


def suggest_local_rank(
    pairs: Iterable[tuple[Attestation, AttestationVerdict]],
) -> list[dict]:
    """
    Turn attestations into SUGGESTIONS for a human admin.

    Note what this returns: dicts keyed `suggested_home_rank`, never
    `rank`. There is no shape here that could be splatted into a
    local_members row and silently grant anything. Weight-0 issuers are
    dropped entirely rather than listed as weak candidates, so the
    admin's screen never fills with self-promoted strangers.
    """
    out: list[dict] = []
    for att, verdict in pairs:
        if verdict.weight <= WEIGHT_NONE:
            continue
        p = att.payload
        out.append({
            "issuer": p.issuer,
            "issuer_label": p.issuer_label,
            "membership": p.membership,
            "subject": p.subject,
            "subject_ain": p.subject_ain,
            "suggested_home_rank": p.home_rank,
            "suggested_home_trust": p.home_trust,
            "expires_at": p.expires_at,
            "requires_admin_approval": True,
        })
    return out
