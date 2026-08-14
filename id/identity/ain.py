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

import secrets

# Crockford base-32 — no I, L, O, U
_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def _checksum(body: str) -> str:
    """One checksum char over the 12 body chars (mod-32 weighted sum)."""
    total = 0
    for i, ch in enumerate(body):
        total += (i + 1) * _ALPHABET.index(ch)
    return _ALPHABET[total % 32]


def generate() -> str:
    """Generate a new random AIN. Called once, at enrollment."""
    body = "".join(secrets.choice(_ALPHABET) for _ in range(12))
    chk = _checksum(body)
    return f"AIDA-{body[0:4]}-{body[4:8]}-{body[8:12]}-{chk}"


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
