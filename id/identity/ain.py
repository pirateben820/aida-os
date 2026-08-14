"""
AIN — AIDA Identity Number.

A permanent citizen number, like an SSN for the AIDA network.
Format:  AIDA-XXXX-XXXX-XXXX-C

  - 12 base-32 characters (Crockford alphabet — no I, L, O, U so it
    can be read aloud or typed without ambiguity)
  - C is a checksum character so any Discord bot or website can
    validate the format OFFLINE before ever calling the lookup API
  - Assigned ONCE at enrollment, never changes, survives re-installs
    (it is bound to the uid, not the machine)

What external services get from an AIN
--------------------------------------
An AIN by itself reveals NOTHING — it's just a pointer. A service
(Discord bot, website) calls the public lookup endpoint:

    GET /identity/lookup/{ain}

and receives only the PUBLIC subset:

    { ain, username, rank, trust_score, stamps_count,
      agreements: ["tos-v2", "discord-conduct-v1"],
      verified_channels: ["discord:benp#0042", "email"] }

No email address, no capabilities, no session data. The service then
maps rank -> its own privileges (e.g. Discord role sync).
"""
from __future__ import annotations

import base64
import hashlib
import secrets

# Crockford base-32 — no I, L, O, U
_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

# Domain separator for key-derived AINs. Bumping this string produces a
# different number from the same key, so it is versioned in the card as
# `ain_derivation`. Never reuse a tag with different derivation rules.
DERIVATION_V1 = "derived-v1"
_DERIVE_DOMAIN = b"aida-ain-v1"

# AINs issued before key derivation existed. They carry no cryptographic
# binding to a key, so a verifier can only take the issuing instance's
# word for them — see `is_derived_from`.
LEGACY = "legacy"

_BODY_LEN = 12          # Crockford chars in the body
_BODY_BITS = _BODY_LEN * 5   # 60 bits of address space


def _checksum(body: str) -> str:
    """One checksum char over the 12 body chars (mod-32 weighted sum)."""
    total = 0
    for i, ch in enumerate(body):
        total += (i + 1) * _ALPHABET.index(ch)
    return _ALPHABET[total % 32]


def _format(body: str) -> str:
    return f"AIDA-{body[0:4]}-{body[4:8]}-{body[8:12]}-{_checksum(body)}"


def generate() -> str:
    """
    Generate a random AIN.

    Kept for tests and for identities that genuinely have no key yet
    (guest passes). Prefer `derive()`: a random AIN needs a registry
    file to stay attached to a person, and two instances can mint the
    same number because neither knows what the other issued.
    """
    body = "".join(secrets.choice(_ALPHABET) for _ in range(_BODY_LEN))
    return _format(body)


def _raw_key_bytes(public_key: str) -> bytes:
    """
    Decode "ed25519:<b64>" (or a bare "<b64>") to its 32 raw bytes.

    Deliberately duplicated from `keys.raw_public_bytes` rather than
    imported: this module must stay importable with nothing but the
    stdlib, so a bot can validate and derive AINs without installing
    `cryptography` or even the rest of this package.
    """
    text = (public_key or "").strip()
    if text.startswith("ed25519:"):
        text = text[len("ed25519:"):]
    elif ":" in text:
        raise ValueError(f"unsupported key algorithm in {public_key!r}")
    if not text:
        raise ValueError("public key is empty")
    try:
        raw = base64.b64decode(text, validate=True)
    except Exception as exc:
        raise ValueError(f"public key is not valid base64: {exc}") from exc
    if len(raw) != 32:
        raise ValueError(f"Ed25519 public key must be 32 bytes, got {len(raw)}")
    return raw


def derive(public_key: str) -> str:
    """
    Derive a member's permanent AIN from their public key.

    This removes the last piece of state that could strand an identity.
    A random AIN only means something while `/var/lib/aida/ain_registry.json`
    survives; a derived AIN is recomputable by anyone holding the key,
    on any machine, forever — and two instances handed the same key
    independently arrive at the same number, which is what makes global
    uniqueness a property of the format instead of a coordination problem.

    Format is unchanged: AIDA-XXXX-XXXX-XXXX-C, Crockford base-32, same
    offline checksum, so every existing bot keeps working.

    60 bits of address space. Distinct keys collide with ~50% odds only
    around a billion members; a *targeted* collision means finding a
    second Ed25519 key hashing into the same 60 bits, which costs about
    2**60 work and buys the attacker a duplicate number, not a valid
    signature — the card still fails verification against the real key.
    """
    raw = _raw_key_bytes(public_key)
    digest = hashlib.sha256(_DERIVE_DOMAIN + b":" + raw).digest()
    n = int.from_bytes(digest[:8], "big") >> (64 - _BODY_BITS)
    body = ""
    for _ in range(_BODY_LEN):
        body = _ALPHABET[n & 31] + body
        n >>= 5
    return _format(body)


def is_derived_from(ain: str, public_key: str) -> bool:
    """
    True if `ain` is exactly the AIN that `public_key` derives to.

    This is the check that turns an AIN from a claim into a fact: a
    verifier recomputes it offline and does not have to trust whoever
    handed the card over. Legacy (pre-derivation) AINs return False —
    they are not wrong, they are merely unbound, and callers decide
    whether to accept that (see `card.verify_card(require_derived_ain=)`).
    """
    try:
        return normalize(ain) == derive(public_key)
    except ValueError:
        return False


def derivation_of(ain: str, public_key: str) -> str:
    """Return DERIVATION_V1 if the AIN is key-bound, else LEGACY."""
    return DERIVATION_V1 if is_derived_from(ain, public_key) else LEGACY


def validate(ain: str) -> bool:
    """
    Offline format + checksum validation.
    Any bot can call this without touching the network.
    """
    parts = ain.strip().upper().split("-")
    if len(parts) != 5 or parts[0] != "AIDA":
        return False
    body = "".join(parts[1:4])
    if len(body) != 12 or any(c not in _ALPHABET for c in body):
        return False
    return _checksum(body) == parts[4]


def normalize(ain: str) -> str:
    """
    Uppercase and re-hyphenate a loosely-typed AIN.

    Accepts both the full form (AIDA-XXXX-XXXX-XXXX-C) and a bare
    13-char body+checksum. The "AIDA" prefix is itself made of valid
    Crockford chars (A, D, A), so it must be dropped BEFORE filtering
    or it would inflate the significant-char count to 17.
    """
    text = "".join(ain.upper().split()).replace("-", "")
    if text.startswith("AIDA") and len(text) != 13:
        text = text[4:]
    raw = "".join(c for c in text if c in _ALPHABET)
    if len(raw) != 13:
        raise ValueError(f"AIN must have 13 significant chars, got {len(raw)}")
    return f"AIDA-{raw[0:4]}-{raw[4:8]}-{raw[8:12]}-{raw[12]}"
