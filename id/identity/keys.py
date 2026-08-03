"""
Ed25519 helpers for keys the node does not own.

The rest of the identity system signs with the *system* key and can fall
back to a dev HMAC stub when `cryptography` is absent. This module is
different: it verifies signatures made by keys held in users' wallets,
where there is no shared secret to fall back to.

So there is no fallback here. If `cryptography` is missing, verification
raises instead of returning False — a missing library is a broken node,
not a failed signature, and the two must never be confused. Silently
returning False would look like "that user's signature was bad"; silently
returning True would be a catastrophe.
"""
from __future__ import annotations

import base64
import hashlib

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    _CRYPTO_AVAILABLE = True
except ImportError:  # pragma: no cover - environment-dependent
    _CRYPTO_AVAILABLE = False


class CryptoUnavailable(RuntimeError):
    """Raised when real Ed25519 verification is needed but unavailable."""


def require_crypto() -> None:
    if not _CRYPTO_AVAILABLE:
        raise CryptoUnavailable(
            "Ed25519 verification requires the 'cryptography' package. "
            'Install it with:  pip install -e "./id[full]"'
        )


def parse_public_key(public_key: str) -> bytes:
    """
    Accept "ed25519:<base64>" or a bare base64 key and return 32 raw bytes.

    Raises ValueError on anything that is not a well-formed Ed25519 key,
    so callers never get a short or malformed key into a signature check.
    """
    if not public_key:
        raise ValueError("empty public key")
    body = public_key.split(":", 1)[1] if public_key.startswith("ed25519:") else public_key
    body = body.strip()
    try:
        raw = base64.b64decode(body, validate=True)
    except Exception as exc:
        raise ValueError(f"public key is not valid base64: {exc}") from exc
    if len(raw) != 32:
        raise ValueError(f"Ed25519 public key must be 32 bytes, got {len(raw)}")
    return raw


def format_public_key(raw: bytes) -> str:
    """Raw 32 bytes -> the canonical "ed25519:<base64>" string."""
    if len(raw) != 32:
        raise ValueError(f"Ed25519 public key must be 32 bytes, got {len(raw)}")
    return "ed25519:" + base64.b64encode(raw).decode()


def verify(public_key: str, data: bytes, signature_hex: str) -> bool:
    """
    True if signature_hex is a valid Ed25519 signature over data.

    Raises CryptoUnavailable if the library is missing, and ValueError if
    the key is malformed. Returns False only for an actually-bad signature.
    """
    require_crypto()
    raw = parse_public_key(public_key)
    try:
        sig = bytes.fromhex(signature_hex)
    except (ValueError, TypeError):
        return False
    try:
        Ed25519PublicKey.from_public_bytes(raw).verify(sig, data)
        return True
    except InvalidSignature:
        return False
    except Exception:
        return False


def fingerprint(public_key: str) -> str:
    """
    Short human-comparable fingerprint shown on the card back.

    SHA-256 of the raw key, first 6 bytes, grouped: "8F3A 7C21 9D4B".
    Short enough to read aloud, long enough that collisions are not a
    practical concern for a members-only network.
    """
    raw = parse_public_key(public_key)
    digest = hashlib.sha256(raw).hexdigest().upper()
    return " ".join(digest[i:i + 4] for i in range(0, 12, 4))
