"""
Create and sign .id session files.

The system keypair lives at /etc/aida/identity/{private,public}.key and
is generated once at first boot by `aida-keygen` (see setup/). Member
keypairs live in /home/<user>/.aida/identity/ and are managed by
`keys.py`.

Two keys, two roles
-------------------
The INSTANCE key signs the session: "this machine issued this login".
The MEMBER key countersigns: "and I am the person it was issued to".

Only the first is required, because a session token never leaves the
machine that made it. Portable documents are a different code path
entirely — `card.issue_card()` — and that one has no fallback: it
signs with the member's Ed25519 key or it raises.

The HMAC fallback
-----------------
`_sign()` still degrades to HMAC-SHA256 when `cryptography` is missing,
so a dev box without the `[full]` extra can run. That is safe for a
session token and would be a disaster for a card: an HMAC "signature"
is unverifiable by anyone who does not hold the secret, so the document
would look signed and be worthless everywhere else. Pass `strict=True`
— as every portable path does — to make the fallback raise instead.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import socket
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .model import CapabilityGrant, IdPayload, IdentityFile
from . import ain as ain_mod

log = logging.getLogger(__name__)

_SYSTEM_PRIVATE_KEY_PATH = Path("/etc/aida/identity/private.key")
_SESSION_DIR = Path("/run/aida/sessions")
_AIN_REGISTRY = Path("/var/lib/aida/ain_registry.json")  # uid -> AIN (cache)

# Try to import Ed25519 support; fall back gracefully in dev environments.
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
        load_pem_private_key,
    )
    _CRYPTO_AVAILABLE = True
except ImportError:
    _CRYPTO_AVAILABLE = False


class InsecureSigningRefused(RuntimeError):
    """Raised when a real signature was required and only the HMAC stub exists."""


def _sign(private_key_path: Path, data: bytes, strict: bool = False) -> str:
    """Sign data and return hex-encoded signature."""
    if _CRYPTO_AVAILABLE and private_key_path.exists():
        raw_pem = private_key_path.read_bytes()
        key = load_pem_private_key(raw_pem, password=None)
        return key.sign(data).hex()

    if strict:
        missing = "cryptography is not installed" if not _CRYPTO_AVAILABLE \
            else f"no key at {private_key_path}"
        raise InsecureSigningRefused(
            f"refusing to sign with the HMAC dev stub ({missing}). "
            "An HMAC signature cannot be verified by anyone else, so a "
            "document carrying one is unusable off this machine. "
            "Install the extra:  pip install -e '.[full]'"
        )

    # Dev fallback: HMAC-SHA256 keyed on a machine-local secret.
    # NOT cryptographically equivalent to Ed25519 — session tokens only.
    secret = _dev_secret()
    return hmac.new(secret, data, hashlib.sha256).hexdigest()


def _dev_secret() -> bytes:
    """Derive a stable local secret for dev-mode signing."""
    seed = socket.gethostname() + str(os.getuid() if hasattr(os, "getuid") else 0)
    return hashlib.sha256(seed.encode()).digest()


def _ain_for_uid(
    uid: str,
    registry_path: Path = _AIN_REGISTRY,
    public_key: str = "",
) -> str:
    """
    Return the user's permanent AIN.

    With a public key, the number is DERIVED from it — the same key
    yields the same AIN on every machine, forever, so the registry
    becomes a cache rather than the thing the identity depends on.
    Deleting `/var/lib/aida/ain_registry.json` used to erase every
    "permanent" number on the box; now it costs a recomputation.

    Without a key we fall back to a random number and the registry is
    load-bearing again. That path exists for guest passes and for
    identities created before keys, and it is the one to avoid.
    """
    if public_key:
        try:
            return ain_mod.derive(public_key)
        except ValueError:
            log.warning("public_key is malformed; falling back to registry AIN")

    registry: dict = {}
    if registry_path.exists():
        try:
            registry = json.loads(registry_path.read_text(encoding="utf-8"))
        except Exception:
            registry = {}

    if uid in registry:
        return registry[uid]

    new_ain = ain_mod.generate()
    registry[uid] = new_ain
    try:
        registry_path.parent.mkdir(parents=True, exist_ok=True)
        registry_path.write_text(json.dumps(registry, indent=2), encoding="utf-8")
        from . import ledger
        ledger.append_local(new_ain, "enrolled", detail={"uid": uid})
    except Exception:
        pass  # dev environments without /var/lib/aida
    return new_ain


def issue(
    *,
    username: str,
    display_name: str,
    uid: str | None = None,
    email: str = "",
    roles: list[str] | None = None,
    capabilities: CapabilityGrant | None = None,
    ttl_hours: int = 24,
    public_key_b64: str = "",
    private_key_path: Path = _SYSTEM_PRIVATE_KEY_PATH,
    session_dir: Path = _SESSION_DIR,
    member_private_key=None,
    ain_registry: Path = _AIN_REGISTRY,
) -> IdentityFile:
    """
    Create, sign, and write an .id file for a user session.

    Pass `member_private_key` to bind the session to a real member key:
    the AIN is then derived from it, `payload.public_key` is filled from
    it, and the member countersigns. Without it you get the old
    behaviour — an instance-signed token with an unbound number.

    Returns the IdentityFile. The file is written to
    session_dir/<session_id>.id automatically.
    """
    now = datetime.now(timezone.utc)
    expires = now + timedelta(hours=ttl_hours)
    session_id = str(uuid.uuid4())
    user_uid = uid or str(uuid.uuid4())

    if member_private_key is not None:
        from . import keys
        public_key = keys.public_of(member_private_key)
    elif public_key_b64:
        public_key = f"ed25519:{public_key_b64}"
    else:
        public_key = "ed25519:"

    payload = IdPayload(
        uid=user_uid,
        ain=_ain_for_uid(
            user_uid,
            registry_path=ain_registry,
            public_key=public_key if member_private_key else "",
        ),
        username=username,
        display_name=display_name,
        email=email,
        session_id=session_id,
        issued_at=now.isoformat(),
        expires_at=expires.isoformat(),
        public_key=public_key,
        roles=roles or ["user"],
        capabilities=capabilities or CapabilityGrant(),
        machine_id=socket.gethostname(),
    )

    id_file = IdentityFile(
        payload=payload,
        signature="",   # placeholder — we sign after constructing canonical bytes
    )

    if member_private_key is not None:
        # Countersign first: it mutates public_key, which is inside the
        # bytes the instance signature covers.
        id_file.sign_as_member(member_private_key)

    id_file.signature = _sign(private_key_path, id_file.canonical_bytes())

    out_path = session_dir / f"{session_id}.id"
    id_file.to_file(out_path)

    return id_file


def revoke(session_id: str, session_dir: Path = _SESSION_DIR) -> bool:
    """Delete the .id file for a session. Returns True if it existed."""
    path = session_dir / f"{session_id}.id"
    if path.exists():
        path.unlink()
        return True
    return False
