"""
.id file format — AIDA OS identity token.

An .id file is a signed JSON document that describes a logged-in user.
It is created at login, lives in /run/aida/sessions/<session_id>.id,
and is readable by any agent or service that needs to know who is present.

Structure
---------
{
  "version": 1,
  "payload": { ... },   # all claims
  "signature": "..."    # Ed25519 over canonical JSON of payload, hex-encoded
}

The payload is the single source of truth. The signature lets any party
verify the file has not been tampered with since the system issued it.
"""
from __future__ import annotations

import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated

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


class Anchor(BaseModel):
    """
    One piece of earned trust toward REAL (identity/anchors.py).

    A card starts LOCAL and becomes REAL once its anchors reach 100 points:
    an official node's countersign, a linked account, vouches from REAL
    members, play history on an official place, a passkey-held key, or a
    Tor onion. The attesting node signs the anchor; `expires_at` empty means
    it does not expire.
    """
    kind: str               # countersign | onion | vouch | linked_account | play_history | passkey
    attester: str           # who checked: a node, or (vouch) the voucher's AIN
    evidence: str           # what was checked, e.g. "github:benp", "voice_check", "<56>.onion"
    verified_at: str        # ISO-8601 UTC
    expires_at: str = ""    # ISO-8601 UTC; "" = never
    sig: str = ""           # hex signature by the attesting node's key


class Device(BaseModel):
    """
    One device holding a copy of this identity.

    The ROOT key (payload.public_key, held only in the user's wallet)
    signs each device's public key. So "is this really Ben's laptop?"
    is answerable by anyone holding Ben's card, with no server involved.

    Devices are never deleted — revoking sets revoked_at, so the history
    of which keys were ever live stays readable.
    """
    id: str                 # stable device id (uuid4)
    label: str              # "Ben's phone" — shown in the wallet UI
    public_key: str         # "ed25519:<base64>" — this device's signing key
    added_at: str           # ISO-8601 UTC
    root_signature: str = ""  # hex Ed25519 sig by the ROOT key over signing_bytes()
    revoked_at: str = ""    # set on removal; never deleted

    def signing_bytes(self) -> bytes:
        """
        The exact bytes the root key signs to vouch for this device.

        Excludes `label`, which is local UI text and nobody else's
        business — keeping it unsigned means it stays out of the public
        record without breaking anyone's ability to verify the device.

        Excludes `revoked_at`: revocation is the node's and the ledger's
        business, and re-signing on revoke would need the wallet present
        at exactly the moment it may have been lost.
        """
        return json.dumps(
            {
                "id": self.id,
                "public_key": self.public_key,
                "added_at": self.added_at,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode()

    def is_active(self) -> bool:
        return not self.revoked_at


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
    kind: str = "human"             # "human" | "agent". Cards must show which:
                                    # nobody should have to work out whether a
                                    # roster entry is a person or an AI.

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
    public_key: str                 # "ed25519:<base64>" — the ROOT key. Private half
                                    # lives only in the owner's wallet, never here.
    public_key_fingerprint: str = ""  # short hex shown on card back, e.g. "8F3A 7C21 9D4B"

    # Devices holding this identity. Each device key is signed by the root
    # key above, so a device can be trusted without trusting the server.
    devices: list["Device"] = Field(default_factory=list)

    # Anchors — what upgrades a LOCAL id to a REAL (network) id, since
    # 2026-10-28: enough trust points from any of six kinds (anchors.py).
    anchors: list["Anchor"] = Field(default_factory=list)

    # Onion anchor, the pre-2026-10-28 field pair. Still read: a proven onion
    # counts as one `onion` anchor (100 points, REAL on its own), so every id
    # that was REAL is still REAL. A v3 .onion address IS an Ed25519 public
    # key; ownership is proven by challenge-response over Tor (onion.py).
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
    """Top-level .id document — payload + detached signature."""
    version: int = 1
    payload: IdPayload
    signature: str          # hex-encoded Ed25519 signature over canonical_json(payload)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def canonical_bytes(self) -> bytes:
        """Stable bytes that were (or will be) signed — sorted keys, no whitespace."""
        return json.dumps(
            self.payload.model_dump(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode()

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
        exp = datetime.fromisoformat(self.payload.expires_at)
        return datetime.now(timezone.utc) > exp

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
        "real"  — the anchors (countersign, linked accounts, vouches, play
                  history, passkey, Tor onion) score at least 100 points
                  right now (identity/anchors.py). A pre-2026-10-28 onion
                  proof counts as one onion anchor.
        "local" — not there yet, or an anchor expired or was revoked.

        Computed from the anchors and the clock, never stored.
        """
        from . import anchors

        return anchors.grade(self.payload)

    def anchor_points(self) -> int:
        """The trust points the anchors earn right now (REAL at 100)."""
        from . import anchors

        return anchors.total(self.payload)

    def has_agreed(self, agreement_id: str) -> bool:
        """True if the user has signed the given terms/contract document."""
        return any(a.id == agreement_id for a in self.payload.agreements)

    def active_devices(self) -> list["Device"]:
        """Devices that have not been revoked."""
        return [d for d in self.payload.devices if d.is_active()]

    def device(self, device_id: str) -> "Device | None":
        """Look up one device by id, revoked or not."""
        return next((d for d in self.payload.devices if d.id == device_id), None)

    def public_record(self) -> dict:
        """
        The PUBLIC subset served at /identity/lookup/{ain}.

        This is everything a Discord bot or website is allowed to see:
        rank + trust for privilege mapping, signed agreements for gating,
        verified handles for "this discord account really is this person".
        Never includes email, capabilities, session ids, or keys.
        """
        p = self.payload
        return {
            "ain": p.ain,
            "username": p.username,
            "display_name": p.display_name,
            "kind": p.kind,
            "rank": p.rank,
            "trust_score": p.trust_score,
            "title": p.title,
            "stamps_count": len(p.stamps),
            "agreements": [a.id for a in p.agreements],
            "verified_channels": [
                {"kind": c.kind, "handle": c.handle} for c in p.verified_channels
            ],
            "issuer": p.issuer,
            "public_key": p.public_key,        # root key — public by definition, and
                                               # what others need to verify devices
            "public_key_fingerprint": p.public_key_fingerprint,
            "devices": [                        # what others encrypt to. Labels are
                {                               # deliberately omitted — local UI only.
                    "id": d.id,
                    "public_key": d.public_key,
                    "added_at": d.added_at,
                    "root_signature": d.root_signature,
                }
                for d in self.active_devices()
            ],
            "grade": self.grade(),
            "anchor_points": self.anchor_points(),
            "anchors": [                        # what made it REAL; public by design,
                {                               # like a Keybase proof list
                    "kind": a.kind,
                    "attester": a.attester,
                    "evidence": a.evidence,
                    "verified_at": a.verified_at,
                    "expires_at": a.expires_at,
                }
                for a in p.anchors
            ],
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
