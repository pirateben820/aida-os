"""
Member keys — Ed25519, held by the PERSON, not by the instance.

This is the hinge the whole federation design turns on. Before this
module existed, a card was signed by `/etc/aida/identity/private.key`
— the machine's key. That made a card a server-custodied session
cookie: worthless on another instance and gone if the machine died.
Here the member holds the key, so the card is theirs.

Key locations
-------------
    ~/.aida/identity/member.key      the master key (PEM, PKCS#8)
    ~/.aida/identity/member.pub      the public half, "ed25519:<b64>"
    /etc/aida/identity/instance.key  the INSTANCE key — signs
                                     attestations *about* members,
                                     never signs a member's card

No dev fallback
---------------
`issuer._sign()` degrades to HMAC-SHA256 when `cryptography` is
missing, which is tolerable for a machine-local session token and
fatal for anything portable: an HMAC "signature" cannot be checked by
anyone who does not hold the secret, so a card carrying one is
unverifiable everywhere except the box that made it. This module has
no fallback at all — it raises `CryptoUnavailable` instead of emitting
a document that looks signed and is not.
"""
from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    from cryptography.hazmat.primitives.serialization import (
        BestAvailableEncryption,
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
        load_pem_private_key,
    )
    from cryptography.exceptions import InvalidSignature
    CRYPTO_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised only on bare installs
    CRYPTO_AVAILABLE = False

ALGORITHM = "ed25519"
_PREFIX = f"{ALGORITHM}:"

INSTANCE_KEY_PATH = Path("/etc/aida/identity/instance.key")


def member_key_dir() -> Path:
    """
    Where this user's keys live.

    Resolved lazily: aidad runs as a systemd unit that may have no HOME,
    and `Path.home()` raises there — an import-time crash for something
    only the CLI needs. AIDA_IDENTITY_HOME overrides for tests and for
    keys kept on removable media.
    """
    override = os.environ.get("AIDA_IDENTITY_HOME")
    if override:
        return Path(override)
    try:
        return Path.home() / ".aida" / "identity"
    except (RuntimeError, KeyError):  # pragma: no cover - no HOME set
        return Path("/var/lib/aida/identity")


def member_key_path() -> Path:
    return member_key_dir() / "member.key"


def member_pub_path() -> Path:
    return member_key_dir() / "member.pub"


class CryptoUnavailable(RuntimeError):
    """Raised when a real signature is required and `cryptography` is absent."""


class KeyFormatError(ValueError):
    """Raised when a public key string is not a well-formed ed25519 spec."""


def require_crypto() -> None:
    if not CRYPTO_AVAILABLE:
        raise CryptoUnavailable(
            "portable identity documents require Ed25519; "
            "install the extra:  pip install -e '.[full]'"
        )


# ---------------------------------------------------------------------------
# Public key strings — "ed25519:<standard base64 of the 32 raw bytes>"
# ---------------------------------------------------------------------------

def raw_public_bytes(public_key: str) -> bytes:
    """
    Decode a public key spec to its 32 raw bytes.

    Accepts "ed25519:<b64>" or a bare "<b64>". Stdlib only, so `ain`
    can derive a number from a key without pulling in `cryptography`.
    """
    if not isinstance(public_key, str) or not public_key.strip():
        raise KeyFormatError("public key is empty")
    text = public_key.strip()
    if text.startswith(_PREFIX):
        text = text[len(_PREFIX):]
    elif ":" in text:
        raise KeyFormatError(f"unsupported key algorithm in {public_key!r}")
    try:
        raw = base64.b64decode(text, validate=True)
    except Exception as exc:
        raise KeyFormatError(f"public key is not valid base64: {exc}") from exc
    if len(raw) != 32:
        raise KeyFormatError(f"Ed25519 public key must be 32 bytes, got {len(raw)}")
    return raw


def public_spec(raw: bytes) -> str:
    """Render 32 raw bytes as the canonical "ed25519:<b64>" string."""
    if len(raw) != 32:
        raise KeyFormatError(f"Ed25519 public key must be 32 bytes, got {len(raw)}")
    return _PREFIX + base64.b64encode(raw).decode()


def fingerprint(public_key: str) -> str:
    """
    Short human-comparable fingerprint, e.g. "8F3A 7C21 9D4B".

    Shown on the card back and read aloud when two people verify a key
    in person. 48 bits — enough for a human check against a *specific*
    expected key, never enough to look one up.
    """
    raw = raw_public_bytes(public_key)
    hexed = hashlib.sha256(raw).hexdigest()[:12].upper()
    return " ".join(hexed[i:i + 4] for i in range(0, 12, 4))


# ---------------------------------------------------------------------------
# Keypair lifecycle
# ---------------------------------------------------------------------------

def generate():
    """Create a new Ed25519 private key object."""
    require_crypto()
    return Ed25519PrivateKey.generate()


def public_of(private_key) -> str:
    """Return the "ed25519:<b64>" spec for a private key object."""
    require_crypto()
    raw = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return public_spec(raw)


def save_private(private_key, path: Path, passphrase: str = "") -> Path:
    """
    Write a private key as PKCS#8 PEM with owner-only permissions.

    A passphrase is optional and recommended for exported backups; the
    live key on the member's own machine is normally unencrypted so
    login does not need a second secret.
    """
    require_crypto()
    encryption = (
        BestAvailableEncryption(passphrase.encode()) if passphrase else NoEncryption()
    )
    pem = private_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, encryption)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(pem)
    try:
        os.chmod(path, 0o600)
    except (OSError, NotImplementedError):  # pragma: no cover - Windows/CI
        pass
    return path


def load_private(path: Path, passphrase: str = ""):
    """Load a PKCS#8 PEM private key."""
    require_crypto()
    if not path.exists():
        raise FileNotFoundError(f"no key at {path}")
    return load_pem_private_key(
        path.read_bytes(), password=passphrase.encode() if passphrase else None
    )


def load_or_create(path: Path | None = None, pub_path: Path | None = None):
    """
    Return the member's key, creating it on first use.

    Returns (private_key, public_spec). The public half is written
    alongside as plain text so other tools can read it without
    touching the private key file.
    """
    require_crypto()
    path = path or member_key_path()
    if path.exists():
        key = load_private(path)
    else:
        key = generate()
        save_private(key, path)
    spec = public_of(key)
    target = pub_path if pub_path is not None else path.with_suffix(".pub")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(spec + "\n", encoding="utf-8")
    except OSError:  # pragma: no cover - read-only home
        pass
    return key, spec


# ---------------------------------------------------------------------------
# Sign / verify
# ---------------------------------------------------------------------------

def sign(private_key, data: bytes) -> str:
    """Sign bytes, returning a hex-encoded Ed25519 signature."""
    require_crypto()
    return private_key.sign(data).hex()


def verify(public_key: str, data: bytes, signature_hex: str) -> bool:
    """
    Check a hex Ed25519 signature over `data` against a public key spec.

    Returns False for every failure mode — bad hex, malformed key,
    wrong signature — so callers never have to distinguish "invalid"
    from "unparseable". Both mean: do not trust this document.
    """
    require_crypto()
    if not signature_hex:
        return False
    try:
        sig = bytes.fromhex(signature_hex)
        raw = raw_public_bytes(public_key)
    except (ValueError, KeyFormatError):
        return False
    try:
        Ed25519PublicKey.from_public_bytes(raw).verify(sig, data)
        return True
    except (InvalidSignature, ValueError):
        return False
