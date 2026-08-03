"""
Claim flow — how a wallet gets a card.

You do not *receive* a card, you *claim* one. Two halves have to meet:

    Discord proves a human holds an account.
    The wallet proves it holds a private key.

Neither is enough alone. The node issues a card only when it sees both in
the same exchange, and it never at any point touches a private key.

    bot                          wallet                        node
     │  create_claim()            │                             │
     ├── code ──► DM ────────────►│                             │
     │                            │ generate root keypair       │
     │                            │ sign the code               │
     │                            ├── redeem(code, pubkey, ────►│
     │                            │          signature)          │
     │                            │                    verify sig│
     │                            │◄──────── signed .id card ────┤

Why the signature matters: `issuer.issue()` writes whatever public key it
is handed into the payload, with nothing proving the caller holds the
matching private half. Verifying a signature over the claim code — a
value only that Discord DM contained — is what turns an unverified claim
into a card.
"""
from __future__ import annotations

import json
import logging
import secrets
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from . import keys as keys_mod
from . import ledger as ledger_mod
from . import trust as trust_mod
from .model import CapabilityGrant, Device, IdentityFile, VerifiedChannel

log = logging.getLogger(__name__)

_CLAIM_DIR = Path("/run/aida/claims")
_CITIZEN_REGISTRY = Path("/var/lib/aida/citizens.json")
_CLAIM_TTL = 600  # 10 minutes — long enough to install the app, short
                  # enough that a leaked code is stale before it is useful

# Crockford base-32, same alphabet as the AIN: no I, L, O, U, so a code
# can be read aloud or retyped without ambiguity.
_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

# Namespace for deriving a stable uid from an external account. Using
# uuid5 means the same Discord account always maps to the same uid,
# without ever storing the account id in the identity itself.
_UID_NAMESPACE = uuid.UUID("a1da0000-0000-4000-8000-000000000001")


class ClaimError(Exception):
    """Raised when a claim cannot be created or redeemed."""


# ---------------------------------------------------------------------------
# Codes
# ---------------------------------------------------------------------------

def _generate_code() -> str:
    """12 Crockford chars in 3 groups — 60 bits, typeable, unambiguous."""
    body = "".join(secrets.choice(_ALPHABET) for _ in range(12))
    return f"{body[0:4]}-{body[4:8]}-{body[8:12]}"


def normalize_code(code: str) -> str:
    """Accept sloppy input — lowercase, missing or extra hyphens, spaces."""
    raw = "".join(c for c in code.strip().upper() if c in _ALPHABET)
    if len(raw) != 12:
        raise ClaimError(f"claim code must have 12 significant characters, got {len(raw)}")
    return f"{raw[0:4]}-{raw[4:8]}-{raw[8:12]}"


def _claim_path(code: str, claim_dir: Path) -> Path:
    return claim_dir / f"{code.replace('-', '')}.json"


def uid_for_channel(channel_kind: str, channel_id: str) -> str:
    """
    Deterministic uid for an external account.

    The same Discord account always resolves to the same uid — which is
    what makes an AIN survive a reinstall — while the raw account id
    never appears in the identity itself.
    """
    return str(uuid.uuid5(_UID_NAMESPACE, f"{channel_kind}:{channel_id}"))


# ---------------------------------------------------------------------------
# Step 1 — the bot creates a claim
# ---------------------------------------------------------------------------

def create_claim(
    *,
    channel_kind: str,
    channel_id: str,
    handle: str,
    display_name: str = "",
    username: str = "",
    roles: list[str] | None = None,
    capabilities: CapabilityGrant | None = None,
    ttl_seconds: int = _CLAIM_TTL,
    claim_dir: Path = _CLAIM_DIR,
    citizen_registry: Path = _CITIZEN_REGISTRY,
) -> str:
    """
    Create a single-use claim code for an external account.

    Called by the Discord bot, which DMs the returned code to the user.
    Roles and capabilities are decided by the bot — that is where "if
    roles and level" is enforced, because Discord is what knows them.

    Raises ClaimError if this account already holds a live identity.
    """
    uid = uid_for_channel(channel_kind, channel_id)

    existing = _read_registry(citizen_registry).get(uid)
    if existing and existing.get("public_key"):
        raise ClaimError(
            f"{channel_kind} account already holds identity {existing['ain']}. "
            "Discord cannot re-issue a card — recover with the recovery "
            "phrase or through guardians."
        )

    code = _generate_code()
    claim_dir.mkdir(parents=True, exist_ok=True)
    _claim_path(code, claim_dir).write_text(
        json.dumps(
            {
                "code": code,
                "uid": uid,
                "channel_kind": channel_kind,
                "channel_id": channel_id,
                "handle": handle,
                "display_name": display_name or handle,
                "username": username or handle,
                "roles": roles or ["user"],
                "capabilities": (capabilities or CapabilityGrant()).model_dump(),
                "created": time.time(),
                "ttl": ttl_seconds,
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    log.info("Claim created for %s:%s (expires in %ss)", channel_kind, handle, ttl_seconds)
    return code


# ---------------------------------------------------------------------------
# Step 2 — the wallet redeems it
# ---------------------------------------------------------------------------

def redeem(
    *,
    code: str,
    root_public_key: str,
    signature: str,
    device_id: str = "",
    device_public_key: str = "",
    device_root_signature: str = "",
    device_added_at: str = "",
    device_label: str = "",
    ttl_hours: int = 24,
    claim_dir: Path = _CLAIM_DIR,
    citizen_registry: Path = _CITIZEN_REGISTRY,
    session_dir: Path | None = None,
    private_key_path: Path | None = None,
    ain_registry_path: Path | None = None,
    ledger_dir: Path | None = None,
) -> IdentityFile:
    """
    Redeem a claim code and issue the card.

    The wallet must sign the *normalized* code string with its root key.
    That signature is the whole point: it proves the caller holds the
    private half of the key it is asking the node to write into the card.

    Optionally registers the wallet's first device in the same call. The
    device key must itself be signed by the root key.
    """
    from . import issuer as issuer_mod  # imported late; issuer imports model

    code = normalize_code(code)
    path = _claim_path(code, claim_dir)
    if not path.exists():
        raise ClaimError("claim code not found — it may have been used already")

    data = json.loads(path.read_text(encoding="utf-8"))

    if time.time() - data["created"] > data.get("ttl", _CLAIM_TTL):
        path.unlink()
        raise ClaimError("claim code expired — ask the bot for a new one")

    # --- the proof ---------------------------------------------------
    # Verify BEFORE consuming the code, so a wallet that fumbles its
    # signature can retry rather than burning the claim.
    try:
        ok = keys_mod.verify(root_public_key, code.encode(), signature)
    except ValueError as exc:
        raise ClaimError(f"malformed root public key: {exc}") from exc
    if not ok:
        raise ClaimError("signature does not match the public key — claim refused")

    device = None
    if device_public_key:
        # Every field the root signature covers must come from the wallet.
        # If the node stamped `added_at` itself, the wallet could not know
        # what it had signed and no device would ever verify. The node's
        # own view of when this happened is the ledger block below.
        if not device_id or not device_added_at:
            raise ClaimError("device_id and device_added_at are required with a device key")
        device = Device(
            id=device_id,
            label=device_label or "first device",
            public_key=device_public_key,
            added_at=device_added_at,
            root_signature=device_root_signature,
        )
        try:
            device_ok = keys_mod.verify(
                root_public_key, device.signing_bytes(), device_root_signature
            )
        except ValueError as exc:
            raise ClaimError(f"malformed device public key: {exc}") from exc
        if not device_ok:
            raise ClaimError("device key is not signed by the root key — claim refused")

    # --- issue -------------------------------------------------------
    # Canonicalise the key once, so the card never records whatever
    # spacing or prefix variant the wallet happened to send.
    canonical_root = keys_mod.format_public_key(keys_mod.parse_public_key(root_public_key))

    caps = CapabilityGrant.model_validate(data["capabilities"])
    issue_kwargs: dict = {
        "username": data["username"],
        "display_name": data["display_name"],
        "uid": data["uid"],
        "roles": data["roles"],
        "capabilities": caps,
        "ttl_hours": ttl_hours,
        "public_key_b64": canonical_root.split(":", 1)[1],
    }
    if session_dir is not None:
        issue_kwargs["session_dir"] = session_dir
    if private_key_path is not None:
        issue_kwargs["private_key_path"] = private_key_path
    if ain_registry_path is not None:
        issue_kwargs["ain_registry_path"] = ain_registry_path
    if ledger_dir is not None:
        issue_kwargs["ledger_dir"] = ledger_dir

    id_file = issuer_mod.issue(**issue_kwargs)

    p = id_file.payload
    p.public_key_fingerprint = keys_mod.fingerprint(canonical_root)
    p.verified_channels = [
        VerifiedChannel(
            kind=data["channel_kind"],
            handle=data["handle"],
            verified_at=datetime.now(timezone.utc).isoformat(),
        )
    ]
    if device:
        p.devices = [device]

    # A claimed card starts at crew. first_login is +2 and the PIM door
    # asks for 3 — one step short, deliberately. Discord gets you a card,
    # not a room.
    trust_kwargs: dict = {}
    if session_dir is not None:
        trust_kwargs["session_dir"] = session_dir
    if private_key_path is not None:
        trust_kwargs["private_key_path"] = private_key_path
    if ledger_dir is not None:
        trust_kwargs["ledger_dir"] = ledger_dir
    trust_mod.apply_event(id_file, "first_login", **trust_kwargs)

    # apply_event only relabels rank when a tier boundary is crossed, and
    # 0 -> 2 stays inside crew. Without this the card would keep the
    # IdPayload default of "user", which is not a rank at all.
    p.rank = trust_mod.rank_for_score(p.trust_score)

    issuer_mod.resign(id_file, private_key_path=private_key_path, session_dir=session_dir)

    # --- record ------------------------------------------------------
    _write_citizen(
        citizen_registry,
        data["uid"],
        {
            "ain": p.ain,
            "public_key": p.public_key,
            "channel_kind": data["channel_kind"],
            "handle": data["handle"],
            "claimed_at": datetime.now(timezone.utc).isoformat(),
        },
    )

    led = {"ledger_dir": ledger_dir} if ledger_dir is not None else {}
    _safe_ledger(p.ain, "card_claimed",
                 actor=f"{data['channel_kind']}:{data['handle']}",
                 detail={"fingerprint": p.public_key_fingerprint}, **led)
    _safe_ledger(p.ain, "channel_verified",
                 actor=f"{data['channel_kind']}:{data['handle']}",
                 detail={"kind": data["channel_kind"]}, **led)
    if device:
        _safe_ledger(p.ain, "device_added", detail={"device_id": device.id}, **led)

    path.unlink()  # single use — consumed only after everything succeeded

    log.info("Card claimed: %s by %s:%s", p.ain, data["channel_kind"], data["handle"])
    return id_file


# ---------------------------------------------------------------------------
# Registry helpers
# ---------------------------------------------------------------------------

def _read_registry(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        log.warning("Citizen registry unreadable at %s — treating as empty", path)
        return {}


def _write_citizen(path: Path, uid: str, record: dict) -> None:
    registry = _read_registry(path)
    registry[uid] = record
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(registry, indent=2, sort_keys=True), encoding="utf-8")


def _safe_ledger(ain: str, event: str, **kwargs) -> None:
    """Ledger failures must never lose a card that was otherwise issued."""
    try:
        ledger_mod.append(ain, event, **kwargs)
    except Exception as exc:  # pragma: no cover - filesystem-dependent
        log.warning("Ledger append failed for %s/%s: %s", ain, event, exc)


def purge_expired(claim_dir: Path = _CLAIM_DIR) -> int:
    """Delete expired claim files. Returns how many were removed."""
    if not claim_dir.exists():
        return 0
    removed = 0
    for p in claim_dir.glob("*.json"):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if time.time() - data["created"] > data.get("ttl", _CLAIM_TTL):
                p.unlink()
                removed += 1
        except Exception:
            p.unlink()  # unparseable claim file is not worth keeping
            removed += 1
    return removed
