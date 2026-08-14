"""
Verify and load .id session files.

Agents call `load()` to get a verified IdentityFile for the active
session. The active session path is read from the AIDA_SESSION env var,
which aidad sets when it spawns agent processes.

Two signatures, two different questions
---------------------------------------
`signature` is the instance's, and answers "did this machine issue this
session?" That is the right question for a session token and the wrong
question for an identity — it was previously the ONLY check, which is
why `payload.public_key` was decoration and why a card meant nothing on
any other machine.

`member_signature` is the member's, and answers "does the person named
here agree?" Verified against `payload.public_key`, so the key in the
document is finally load-bearing.

For anything portable, use `card.verify_card()` instead. It checks a
self-signed card against its own embedded key and needs no shared state
with the issuer — no key file, no registry, no network.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import socket
from pathlib import Path

from .model import IdentityFile

log = logging.getLogger(__name__)

_SYSTEM_PUBLIC_KEY_PATH = Path("/etc/aida/identity/public.key")
_SESSION_DIR = Path("/run/aida/sessions")

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    from cryptography.exceptions import InvalidSignature
    _CRYPTO_AVAILABLE = True
except ImportError:
    _CRYPTO_AVAILABLE = False


class IdentityError(Exception):
    """Raised when an .id file is missing, expired, or has an invalid signature."""


def _verify_sig(public_key_path: Path, data: bytes, sig_hex: str) -> bool:
    """Return True if sig_hex is a valid instance signature over data."""
    try:
        sig_bytes = bytes.fromhex(sig_hex)
    except ValueError:
        return False

    if _CRYPTO_AVAILABLE and public_key_path.exists():
        try:
            raw_pem = public_key_path.read_bytes()
            key = load_pem_public_key(raw_pem)
            key.verify(sig_bytes, data)
            return True
        except Exception:
            return False

    # Dev fallback: HMAC-SHA256 over a machine-local secret. Valid only
    # for session tokens, which never leave this machine — `keys.py`
    # has no equivalent, so nothing portable can be signed this way.
    seed = socket.gethostname() + str(os.getuid() if hasattr(os, "getuid") else 0)
    secret = hashlib.sha256(seed.encode()).digest()
    expected = hmac.new(secret, data, hashlib.sha256).digest()
    return hmac.compare_digest(expected, sig_bytes)


def verify_member_signature(id_file: IdentityFile) -> bool:
    """
    Check the member's countersignature against `payload.public_key`.

    Returns False when absent, malformed, or wrong. Callers that care
    should pass `require_member_signature=True` to `load()` rather than
    treating a missing signature as acceptable.
    """
    from . import keys

    if not id_file.member_signature or not id_file.payload.public_key:
        return False
    if not keys.CRYPTO_AVAILABLE:
        return False
    return keys.verify(
        id_file.payload.public_key,
        id_file.canonical_bytes(),
        id_file.member_signature,
    )


def load(
    session_id: str | None = None,
    session_dir: Path = _SESSION_DIR,
    public_key_path: Path = _SYSTEM_PUBLIC_KEY_PATH,
    skip_signature: bool = False,
    require_member_signature: bool = False,
) -> IdentityFile:
    """
    Load and verify the .id file for a session.

    If session_id is None, reads AIDA_SESSION from the environment.
    Raises IdentityError on any failure.
    """
    sid = session_id or os.environ.get("AIDA_SESSION")
    if not sid:
        raise IdentityError("No session_id provided and AIDA_SESSION not set")

    path = session_dir / f"{sid}.id"
    if not path.exists():
        raise IdentityError(f"Identity file not found: {path}")

    try:
        id_file = IdentityFile.from_file(path)
    except Exception as exc:
        raise IdentityError(f"Failed to parse identity file: {exc}") from exc

    if id_file.is_expired():
        raise IdentityError(
            f"Identity for '{id_file.payload.username}' expired at {id_file.payload.expires_at}"
        )

    if not skip_signature:
        valid = _verify_sig(public_key_path, id_file.canonical_bytes(), id_file.signature)
        if not valid:
            raise IdentityError("Identity file signature is invalid — possible tampering")

    if require_member_signature and not verify_member_signature(id_file):
        raise IdentityError(
            "Session is not countersigned by the member's key — "
            "the instance vouches for it but the person does not"
        )

    log.info("Identity verified: %s", id_file.summary())
    return id_file


def load_all(
    session_dir: Path = _SESSION_DIR,
    public_key_path: Path = _SYSTEM_PUBLIC_KEY_PATH,
) -> list[IdentityFile]:
    """Return all valid (non-expired, valid-sig) sessions in session_dir."""
    results = []
    for p in session_dir.glob("*.id"):
        sid = p.stem
        try:
            results.append(load(sid, session_dir=session_dir, public_key_path=public_key_path))
        except IdentityError as exc:
            log.debug("Skipping %s: %s", p.name, exc)
    return results
