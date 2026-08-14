"""
Presentations — the member choosing what to hand over.

    "you give someone a card with x background, you can kinda show what
     you want to show — maybe you're a billionaire but want to look
     normal, or you're in a pinch and want some help. you can pick the
     card art but still have control of what they can do."

That is selective disclosure, and framing it as *picking a card* is
what makes it usable. Nobody wants a checklist of claim predicates.
Everybody understands handing over one card instead of another.

A presentation is a bundle the member signs:

    card            their self-signed card (always included, whole —
                    it is what proves the key owns the AIN)
    attestations    whichever ones they chose to include
    background      which server's art to wear on this occasion
    disclose        which optional card fields to reveal
    audience        who it was made for
    expires_at      short by default — a presentation is a moment,
                    not a credential

Two things the member does NOT get to choose, on purpose:

1. **The anchor always shows.** AIN, public key and seq are in
   `ALWAYS_DISCLOSED`. A presentation that hid the key would be
   unverifiable, and one that hid the AIN would be untraceable to the
   ledger — you can withhold your name, never your identity.

2. **"What they can do" is not in the bundle at all.** The second half
   of Ben's sentence is handled by the security boundary rather than by
   this file: rank and capability are computed locally from
   `local_members`, so a presentation can look as impressive as the
   member likes without moving a single permission. Choosing the
   fanciest art and choosing your privileges are simply different
   systems — which is what makes it safe to let people pick freely.

Showing less is cheap; showing more is what costs. A "look normal"
presentation is just one with `disclose=[]` and no attestations, and it
still verifies.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterable

from pydantic import BaseModel, Field

from . import canonical, keys
from .attest import (
    Attestation,
    AttestationVerdict,
    WEIGHT_NONE,
    verify_attestation,
    wearable_art,
)
from .card import CardVerdict, MemberCard, verify_card

PRESENTATION_KIND = "aida.presentation/v1"
DEFAULT_TTL_DAYS = 7

#: Card fields every presentation reveals — the identity anchor.
ALWAYS_DISCLOSED = ("kind", "ain", "public_key", "seq", "ain_derivation",
                    "issued_at", "expires_at")

#: Card fields the member may choose to reveal.
DISCLOSABLE = ("display_name", "device_keys", "ledger_tip")


class PresentationPayload(BaseModel):
    """The member's signed choices about this hand-over."""

    kind: str = PRESENTATION_KIND
    ain: str
    public_key: str                 # must match the enclosed card
    card_sha256: str                # pins the exact card in this bundle
    card_seq: int = 0

    audience: str = ""              # free text: "pantheon door", "@someone"
    issued_at: str = ""
    expires_at: str = ""

    disclose: list[str] = Field(default_factory=list)     # subset of DISCLOSABLE
    background: str = ""            # issuer KEY of the art to wear (not a label)
    attestation_ids: list[str] = Field(default_factory=list)  # sha256 of each

    schema_version: int = 1


class Presentation(BaseModel):
    """A member-signed bundle: the choices, the card, the attestations."""

    version: int = 1
    payload: PresentationPayload
    signature: str = ""
    card: MemberCard
    attestations: list[Attestation] = Field(default_factory=list)

    def canonical_bytes(self) -> bytes:
        """
        Only the choices are signed directly.

        The card and attestations carry their own signatures and are
        pinned into these bytes by hash, so nothing in the bundle can be
        swapped without breaking something.
        """
        return canonical.canonical_bytes(self.payload.model_dump())

    def to_json(self) -> str:
        return json.dumps(self.model_dump(), indent=2, sort_keys=True)

    def to_file(self, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.to_json(), encoding="utf-8")
        return path

    @classmethod
    def from_json(cls, raw: str) -> "Presentation":
        return cls.model_validate(json.loads(raw))

    @classmethod
    def from_file(cls, path: Path) -> "Presentation":
        return cls.from_json(path.read_text(encoding="utf-8"))


@dataclass
class PresentationVerdict:
    ok: bool = False
    reasons: list[str] = field(default_factory=list)
    card: CardVerdict | None = None
    attestations: list[tuple[Attestation, AttestationVerdict]] = field(
        default_factory=list
    )
    expired: bool = False
    signature_valid: bool = False
    art_unavailable: bool = False   # asked to wear art they no longer hold

    def __bool__(self) -> bool:
        return self.ok


def build_presentation(
    private_key,
    card: MemberCard,
    *,
    disclose: Iterable[str] = (),
    attestations: Iterable[Attestation] = (),
    background: str = "",
    audience: str = "",
    ttl_days: int = DEFAULT_TTL_DAYS,
    now: datetime | None = None,
) -> Presentation:
    """
    Bundle and sign a presentation.

    `background` names the issuer key whose art to wear; it must be one
    of the included attestations, so "wear the Pantheon background"
    always ships the evidence that Pantheon granted it.
    """
    keys.require_crypto()
    moment = now or canonical.utcnow()

    public_key = keys.public_of(private_key)
    if public_key != card.payload.public_key:
        raise ValueError("cannot present a card signed by a different key")

    disclose = list(disclose)   # walked twice below
    unknown = [f for f in disclose if f not in DISCLOSABLE]
    if unknown:
        raise ValueError(
            f"not disclosable: {unknown}. Choose from {list(DISCLOSABLE)} "
            f"(these are always shown: {list(ALWAYS_DISCLOSED)})"
        )

    bundle = list(attestations)
    if background and background not in {a.payload.issuer for a in bundle}:
        raise ValueError(
            "background names an issuer with no attestation in this bundle — "
            "you may only wear art you can prove was granted to you"
        )

    payload = PresentationPayload(
        ain=card.payload.ain,
        public_key=public_key,
        card_sha256=card.sha256(),
        card_seq=card.payload.seq,
        audience=audience,
        issued_at=canonical.to_iso(moment),
        expires_at=canonical.expiry(ttl_days, now=moment),
        disclose=sorted(set(disclose)),
        background=background,
        attestation_ids=[a.sha256() for a in bundle],
    )

    pres = Presentation(payload=payload, card=card, attestations=bundle)
    pres.signature = keys.sign(private_key, pres.canonical_bytes())
    return pres


def verify_presentation(
    pres: Presentation,
    *,
    allowlist: Iterable[str] = (),
    revoked_keys: Iterable[str] = (),
    now: datetime | None = None,
    require_derived_ain: bool = False,
) -> PresentationVerdict:
    """Verify the whole bundle offline: choices, card, and every attestation."""
    moment = now or canonical.utcnow()
    verdict = PresentationVerdict()
    reasons = verdict.reasons
    p = pres.payload

    if p.kind != PRESENTATION_KIND:
        reasons.append(f"unknown document kind {p.kind!r}")

    verdict.signature_valid = keys.verify(
        p.public_key, pres.canonical_bytes(), pres.signature
    )
    if not verdict.signature_valid:
        reasons.append("presentation signature does not verify")

    try:
        if canonical.parse_iso(p.expires_at) <= moment:
            verdict.expired = True
            reasons.append(f"presentation expired at {p.expires_at}")
    except ValueError:
        verdict.expired = True
        reasons.append(f"unreadable expires_at {p.expires_at!r}")

    # The bundle must be the bundle that was signed.
    if p.public_key != pres.card.payload.public_key:
        reasons.append("presentation and card are signed by different keys")
    if p.card_sha256 != pres.card.sha256():
        reasons.append("enclosed card is not the card this presentation pins")

    present_ids = [a.sha256() for a in pres.attestations]
    if present_ids != list(p.attestation_ids):
        reasons.append("enclosed attestations do not match the signed list")

    unknown = [f for f in p.disclose if f not in DISCLOSABLE]
    if unknown:
        reasons.append(f"presentation discloses unknown fields: {unknown}")

    verdict.card = verify_card(
        pres.card,
        now=moment,
        revoked_keys=revoked_keys,
        require_derived_ain=require_derived_ain,
    )
    if not verdict.card.ok:
        reasons.extend(f"card: {r}" for r in verdict.card.reasons)

    # `ok` means the bundle is authentic and internally consistent. An
    # attestation that merely LAPSED does not make the identity fake —
    # it carries no weight and shows no art, and `render()` drops it. A
    # forged or misdirected one is different: that is someone editing
    # the bundle, so it fails the whole thing.
    for att in pres.attestations:
        av = verify_attestation(
            att,
            subject_public_key=pres.card.payload.public_key,
            allowlist=allowlist,
            now=moment,
        )
        verdict.attestations.append((att, av))
        short = att.sha256()[:8]
        if not av.signature_valid:
            reasons.append(f"attestation {short}: signature does not verify")
        elif not av.subject_matches:
            reasons.append(f"attestation {short}: is about a different key")

    if p.background:
        holders = {a.payload.issuer for a, av in verdict.attestations if av.art_ok}
        verdict.art_unavailable = p.background not in holders

    verdict.ok = not reasons
    return verdict


def render(pres: Presentation, verdict: PresentationVerdict) -> dict:
    """
    What the recipient actually sees.

    Built by *selecting* from the card rather than by copying it and
    deleting fields, so a field added to `CardPayload` tomorrow is
    invisible here until someone puts it in `DISCLOSABLE` on purpose.

    `claims` only ever contains weight-1 attestations, and each claim
    keeps its `home_` prefix and its issuer. `art` is filled from a
    merely-valid attestation, allowlisted or not, because a background
    is decoration and a rank is authority.
    """
    card = pres.card.payload.model_dump()
    out: dict = {f: card[f] for f in ALWAYS_DISCLOSED if f in card}
    out["fingerprint"] = pres.card.fingerprint()
    out["verified"] = bool(verdict.ok)
    out["audience"] = pres.payload.audience

    for f in pres.payload.disclose:
        if f in DISCLOSABLE and f in card:
            out[f] = card[f]

    # Art — cosmetic, so valid-signature is the bar.
    out["art"] = None
    for att, av in verdict.attestations:
        if att.payload.issuer == pres.payload.background:
            art = wearable_art(att, av)
            if art is not None:
                out["art"] = art.model_dump()
                out["art_issuer"] = att.payload.issuer
                out["art_issuer_label"] = att.payload.issuer_label
            break

    # Claims — authority, so allowlisted-only.
    out["claims"] = [
        {
            "issuer": att.payload.issuer,
            "issuer_label": att.payload.issuer_label,
            "membership": att.payload.membership,
            "home_rank": att.payload.home_rank,
            "home_trust": att.payload.home_trust,
            "expires_at": att.payload.expires_at,
        }
        for att, av in verdict.attestations
        if av.weight > WEIGHT_NONE
    ]

    # Memberships worth showing as badges even from unknown issuers —
    # "they say they know me" is a true and harmless thing to display.
    out["badges"] = [
        {
            "issuer": att.payload.issuer,
            "label": att.payload.issuer_label or att.payload.membership,
            "recognised": av.weight > WEIGHT_NONE,
        }
        for att, av in verdict.attestations
        if av.usable
    ]
    return out
