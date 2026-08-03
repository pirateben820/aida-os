"""
Verify and load .id files.

Agents call `load()` to get a verified IdentityFile for the active session.
The active session path is read from the AIDA_SESSION env var, which
aidad sets when it spawns agent processes.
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
    """Return True if sig_hex is a valid signature over data."""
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
        except (InvalidSignature, Exception):
            return False

    # Dev fallback: HMAC-SHA256
    seed = socket.gethostname() + str(os.getuid() if hasattr(os, "getuid") else 0)
    secret = hashlib.sha256(seed.encode()).digest()
    expected = hmac.new(secret, data, hashlib.sha256).digest()
    return hmac.compare_digest(expected, sig_bytes)


def load(
    session_id: str | None = None,
    session_dir: Path = _SESSION_DIR,
    public_key_path: Path = _SYSTEM_PUBLIC_KEY_PATH,
    skip_signature: bool = False,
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
