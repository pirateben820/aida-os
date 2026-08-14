"""
.id file format — AIDA OS session token.

An .id file describes a logged-in user. It is created at login, lives in
/run/aida/sessions/<session_id>.id, and is readable by any agent or
service that needs to know who is present.

    { "version": 1, "payload": {...},
      "signature": "...",          # by the INSTANCE key
      "member_signature": "..." }  # by the MEMBER key (optional)

This file is LOCAL. It is a session token, not an identity — it carries
rank, trust and capabilities, which are judgements this machine made,
and it is signed by this machine. Handing it to another instance means
nothing there, and it should not be treated as if it did.

The portable document is `card.MemberCard`: self-signed by the member,
carrying no rank, no trust and no capabilities. `to_card()` below cuts
one from a session.

`member_signature` exists because `payload.public_key` used to be pure
decoration — nothing ever verified against it, so the member's key was
listed on a document their key had never touched. Now the member can
countersign their own session payload, and `verify.verify_member_signature()`
checks it against the key in the payload.
"""
from __future__ import annotations

import json
from pathlib import Path

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Sub-models
# ---------------------------------------------------------------------------

class CapabilityGrant(BaseModel):
    """What the user is explicitly allowed and denied."""
    can: list[str] = Field(default_factory=list)
    cannot: list[str] = Field(default_factory=list)


class AchievementStamp(BaseModel):
    """A badge earned by the user — shown on the card back panel."""
    id: str                 # stable slug, e.g. "first_node"
    label: str              # display name, e.g. "First Node"
    icon: str               # Tabler icon name, e.g. "server"
    earned_at: str          # ISO-8601 UTC


class SignedAgreement(BaseModel):
    """
    Proof the user accepted a terms/contract document.

    The user signs the SHA-256 of the document text with their own key,
    so 'I signed the terms' is cryptographically provable — not just a
    checkbox in a database. Discord servers and websites can require
    specific agreement ids before granting access.
    """
    id: str                 # stable slug, e.g. "tos-v2", "discord-conduct-v1"
    label: str              # display name, e.g. "AIDA Network Terms v2"
    doc_sha256: str         # hash of the exact document text that was accepted
    signed_at: str          # ISO-8601 UTC
    user_signature: str = ""  # hex Ed25519 sig by USER key over doc_sha256


class VerifiedChannel(BaseModel):
    """An external account the user proved they control during enrollment."""
    kind: str               # "discord" | "email" | "github" | "matrix" | ...
    handle: str             # public handle, e.g. "benp#0042" — NOT the raw email
    verified_at: str        # ISO-8601 UTC


class IdPayload(BaseModel):
    """All verifiable claims inside an .id file."""

    # Identity
    uid: str                        # stable user identifier (UUID4, no PII)
    ain: str = ""                   # AIDA Identity Number — permanent citizen
                                    # number, e.g. "AIDA-7K3M-XR9P-2QW4-H".
                                    # Assigned once at enrollment, never changes.
                                    # This is what Discord bots / websites use
                                    # to look up rank + privileges via the
                                    # public /identity/lookup/{ain} endpoint.
    username: str                   # login name
    display_name: str               # human-readable name shown in UI
    email: str = ""                 # optional — only set if user provided it

    # Card display fields
    rank: str = "user"              # e.g. "pathfinder", "captain" — cosmetic tier label
    node: str = ""                  # home machine/cluster label shown on card front
    enrolled_year: int = 1          # year number within the AIDA OS epoch (not a real year)
    trust_score: int = 0            # 0–10; updated by aidad based on behaviour history
    title: str = ""                 # freeform subtitle shown on card, e.g. "System Architect"

    # Session
    session_id: str                 # unique to this login session
    issued_at: str                  # ISO-8601 UTC
    expires_at: str                 # ISO-8601 UTC

    # Cryptography
    public_key: str                 # "ed25519:<base64>" — private key never stored here
    public_key_fingerprint: str = ""  # short hex shown on card back, e.g. "8F3A 7C21 9D4B"

    # Onion anchor — what upgrades a LOCAL id to a REAL (network) id.
    # A v3 .onion address IS an Ed25519 public key; ownership is proven
    # by challenge-response over Tor (identity/onion.py). Any node on
    # the network can independently re-verify this anchor.
    onion_address: str = ""         # 56-char v3 address, no ".onion" suffix
    onion_verified_at: str = ""     # ISO-8601 UTC; empty = not yet proven

    # Roles & permissions
    roles: list[str] = Field(default_factory=list)          # e.g. ["user", "admin"]
    capabilities: CapabilityGrant = Field(default_factory=CapabilityGrant)

    # Achievements
    stamps: list[AchievementStamp] = Field(default_factory=list)

    # Signed terms / contracts — provable acceptance, queryable by AIN
    agreements: list[SignedAgreement] = Field(default_factory=list)

    # External accounts proven at enrollment (public handles only)
    verified_channels: list[VerifiedChannel] = Field(default_factory=list)

    # Card art — paths filled by aidad image generation after first login
    card_art_url: str = ""          # /var/aida/user-art/<uid>-bg.png
    avatar_url: str = ""            # /var/aida/user-art/<uid>-avatar.png
    card_art_prompt: str = ""       # prompt used to generate card_art_url

    # System context
    issuer: str = "aida-os/local"   # who signed this
    machine_id: str = ""            # hostname or machine UUID
    schema_version: int = 1


class IdentityFile(BaseModel):
    """Top-level .id document — payload plus detached signatures."""
    version: int = 1
    payload: IdPayload
    signature: str          # hex Ed25519 by the INSTANCE key, over canonical bytes
    member_signature: str = ""   # hex Ed25519 by payload.public_key, same bytes

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def canonical_bytes(self) -> bytes:
        """
        Stable bytes that were (or will be) signed.

        Delegates to `canonical.canonical_bytes` so this document is
        serialised exactly like cards, attestations and ledger blocks —
        one implementation, one set of bytes, no cross-format drift.
        """
        from . import canonical
        return canonical.canonical_bytes(self.payload.model_dump())

    def sign_as_member(self, private_key) -> str:
        """
        Countersign this session with the member's own key.

        Makes `payload.public_key` mean something on this document: the
        member is asserting the session is theirs, rather than the
        machine asserting it on their behalf.
        """
        from . import keys
        expected = keys.public_of(private_key)
        if self.payload.public_key and self.payload.public_key != expected:
            raise ValueError(
                "key does not match payload.public_key — refusing to countersign "
                "a session issued to somebody else"
            )
        self.payload.public_key = expected
        self.member_signature = keys.sign(private_key, self.canonical_bytes())
        return self.member_signature

    def to_card(self, private_key, *, seq: int = 0, ledger_tip: str = "", **kwargs):
        """
        Cut a portable member card from this session.

        Only the durable facts cross over — AIN, key, display name.
        Rank, trust, capabilities and the session id are left behind by
        construction: `CardPayload` has nowhere to put them.
        """
        from . import card as card_mod
        return card_mod.issue_card(
            private_key,
            display_name=self.payload.display_name,
            ain=self.payload.ain,
            seq=seq,
            ledger_tip=ledger_tip or card_mod.ZERO_TIP,
            **kwargs,
        )

    def to_file(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(self.model_dump(), indent=2, sort_keys=True),
            encoding="utf-8",
        )

    @classmethod
    def from_file(cls, path: Path) -> "IdentityFile":
        raw = json.loads(path.read_text(encoding="utf-8"))
        return cls.model_validate(raw)

    # ------------------------------------------------------------------
    # Convenience accessors
    # ------------------------------------------------------------------

    def is_expired(self) -> bool:
        from . import canonical
        return canonical.utcnow() > canonical.parse_iso(self.payload.expires_at)

    def can(self, capability: str) -> bool:
        """Return True if the user has an explicit 'can' grant for capability."""
        caps = self.payload.capabilities
        if capability in caps.cannot:
            return False
        return capability in caps.can

    def has_role(self, role: str) -> bool:
        return role in self.payload.roles

    def grade(self) -> str:
        """
        "real"  — onion anchor verified: other nodes will trust this id
                  because they can independently challenge the address.
        "local" — valid on this node only.
        """
        p = self.payload
        return "real" if (p.onion_address and p.onion_verified_at) else "local"

    def has_agreed(self, agreement_id: str) -> bool:
        """True if the user has signed the given terms/contract document."""
        return any(a.id == agreement_id for a in self.payload.agreements)

    def public_record(self) -> dict:
        """
        The PUBLIC subset served at /identity/lookup/{ain}.

        Everything a Discord bot or website is allowed to see: signed
        agreements for gating, verified handles for "this discord
        account really is this person". Never email, capabilities,
        session ids, or keys.

        Note `home_rank` / `home_trust`. Anything leaving this instance
        is namespaced, because the receiving side has a `rank` column
        and a `trust_score` column and the gap between those two names
        is the only thing stopping `local.update(remote)` from handing
        a stranger authority. Renaming on the way out means the mistake
        raises a KeyError instead of granting something. What the number
        means is a decision for whoever receives it — this is one
        machine's opinion, not a credential.
        """
        p = self.payload
        return {
            "ain": p.ain,
            "username": p.username,
            "display_name": p.display_name,
            "home_rank": p.rank,
            "home_trust": p.trust_score,
            "title": p.title,
            "stamps_count": len(p.stamps),
            "agreements": [a.id for a in p.agreements],
            "verified_channels": [
                {"kind": c.kind, "handle": c.handle} for c in p.verified_channels
            ],
            "issuer": p.issuer,
            "public_key_fingerprint": p.public_key_fingerprint,
            "grade": self.grade(),
            "onion_address": p.onion_address,  # public by design — it's the contact point
        }

    def summary(self) -> str:
        """Single-line human readable description — safe to log."""
        return (
            f"{self.payload.display_name} ({self.payload.username})"
            f" | session={self.payload.session_id[:8]}"
            f" | roles={','.join(self.payload.roles)}"
            f" | expires={self.payload.expires_at}"
        )
