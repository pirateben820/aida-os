"""
Create and sign .id files.

The system keypair lives at /etc/aida/identity/{private,public}.key
and is generated once at first boot by `aida-keygen` (see setup/).
User keypairs are generated at account creation and stored in
/home/<user>/.aida/identity/.

Signing uses Ed25519 via the standard `cryptography` library.
If the library is absent, issuer falls back to a HMAC-SHA256 stub
so the rest of the system can still run (signature won't be
verifiable externally, but the format is intact).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import socket
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .model import CapabilityGrant, IdPayload, IdentityFile
from . import ain as ain_mod

_SYSTEM_PRIVATE_KEY_PATH = Path("/etc/aida/identity/private.key")
_SESSION_DIR = Path("/run/aida/sessions")
_AIN_REGISTRY = Path("/var/lib/aida/ain_registry.json")  # uid -> permanent AIN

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


def _sign(private_key_path: Path, data: bytes) -> str:
    """Sign data and return hex-encoded signature."""
    if _CRYPTO_AVAILABLE and private_key_path.exists():
        raw_pem = private_key_path.read_bytes()
        key = load_pem_private_key(raw_pem, password=None)
        sig = key.sign(data)
        return sig.hex()
    # Dev fallback: HMAC-SHA256 keyed on a machine-local secret.
    # NOT cryptographically equivalent to Ed25519 — for development only.
    secret = _dev_secret()
    return hmac.new(secret, data, hashlib.sha256).hexdigest()


def _dev_secret() -> bytes:
    """Derive a stable local secret for dev-mode signing."""
    seed = socket.gethostname() + str(os.getuid() if hasattr(os, "getuid") else 0)
    return hashlib.sha256(seed.encode()).digest()


def _ain_for_uid(
    uid: str,
    registry_path: Path = _AIN_REGISTRY,
    ledger_dir: Path | None = None,
) -> str:
    """
    Return the user's permanent AIN, creating one on first enrollment.

    The AIN survives logout, re-install, and re-login — it is bound to
    the uid in a persistent registry, never regenerated.
    """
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
        led = {"ledger_dir": ledger_dir} if ledger_dir is not None else {}
        ledger.append(new_ain, "enrolled", detail={"uid": uid}, **led)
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
    kind: str = "human",
    private_key_path: Path = _SYSTEM_PRIVATE_KEY_PATH,
    session_dir: Path = _SESSION_DIR,
    ain_registry_path: Path = _AIN_REGISTRY,
    ledger_dir: Path | None = None,
) -> IdentityFile:
    """
    Create, sign, and write an .id file for a user session.

    Returns the IdentityFile object. The file is written to
    session_dir/<session_id>.id automatically.

    `public_key_b64` is the owner's ROOT key. Note that nothing here
    proves the caller holds the matching private half — see claim.py,
    which verifies a signature before calling this.
    """
    now = datetime.now(timezone.utc)
    expires = now + timedelta(hours=ttl_hours)
    session_id = str(uuid.uuid4())
    user_uid = uid or str(uuid.uuid4())

    payload = IdPayload(
        uid=user_uid,
        ain=_ain_for_uid(user_uid, ain_registry_path, ledger_dir),
        username=username,
        display_name=display_name,
        email=email,
        kind=kind,
        session_id=session_id,
        issued_at=now.isoformat(),
        expires_at=expires.isoformat(),
        public_key=f"ed25519:{public_key_b64}" if public_key_b64 else "ed25519:",
        roles=roles or ["user"],
        capabilities=capabilities or CapabilityGrant(),
        machine_id=socket.gethostname(),
    )

    id_file = IdentityFile(
        payload=payload,
        signature="",   # placeholder — we sign after constructing canonical bytes
    )

    sig = _sign(private_key_path, id_file.canonical_bytes())
    id_file.signature = sig

    out_path = session_dir / f"{session_id}.id"
    id_file.to_file(out_path)

    return id_file


def resign(
    id_file: IdentityFile,
    private_key_path: Path | None = None,
    session_dir: Path | None = None,
) -> IdentityFile:
    """
    Re-sign an .id file after its payload was modified, and write it back.

    Any change to the payload invalidates the signature, so every path
    that edits a card must end here. `trust.apply_event` does the same
    thing inline; this is the general version for everyone else.
    """
    key_path = private_key_path if private_key_path is not None else _SYSTEM_PRIVATE_KEY_PATH
    out_dir = session_dir if session_dir is not None else _SESSION_DIR

    id_file.signature = _sign(key_path, id_file.canonical_bytes())

    path = out_dir / f"{id_file.payload.session_id}.id"
    if path.exists():
        id_file.to_file(path)
    return id_file


def revoke(session_id: str, session_dir: Path = _SESSION_DIR) -> bool:
    """Delete the .id file for a session. Returns True if it existed."""
    path = session_dir / f"{session_id}.id"
    if path.exists():
        path.unlink()
        return True
    return False
