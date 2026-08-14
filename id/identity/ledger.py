"""
Two ledgers, because there were always two kinds of fact.

The old single chain was described as append-only and single-writer. It
was neither. Blocks carried no signature, so `verify_chain()` could only
re-link SHA-256 hashes — and anyone who could write the file could
rebuild it from block 0 and have it verify clean. Meanwhile `trust`,
`enroll` and the HTTP API all appended *into the member's* chain, so
"single-writer" described an intention, not the code.

Splitting it fixes both problems at once, because the two failures had
the same cause: two different things were sharing one file.

    <ledger>/member/<AIN>.chain      the member's own history.
                                     Signed by the MEMBER's key, one
                                     writer, portable. Travels with the
                                     card.

    <ledger>/instance/<id>/<AIN>.log what THIS machine observed about
                                     them. Unsigned, many writers,
                                     local. Never travels.

The split also closes a privacy leak that was never intentional. Every
lookup used to be appended to the member's chain, and `GET
/identity/ledger/{ain}` published that chain — so asking who somebody
was also published the list of everyone who had ever asked. Lookups are
observations, so they now go to the instance log, which is not served.

Member block layout
-------------------
{
  "index": 3, "prev_hash": "...", "ts": "...", "ain": "...",
  "event": "device_added", "detail": {...},
  "signer": "ed25519:<b64>",     # whose key signed this block
  "sig":    "<hex>",             # over canonical(block minus sig, hash)
  "hash":   "..."                # over canonical(block minus hash)
}

`hash` covers `sig`, so the signature is inside the chain-link and a
block cannot be re-signed without rewriting every block after it. That
is the piece the old design was missing: an `index` is already the
counter a blockchain would give you, and adding one signature per block
is the whole difference between "tamper-evident to a stranger" and
"tamper-evident to whoever cannot write this file".
"""
from __future__ import annotations

import json
import logging
import os
import re
import socket
from datetime import datetime
from pathlib import Path

from . import canonical, keys

log = logging.getLogger(__name__)

LEDGER_DIR = Path("/var/lib/aida/ledger")
_LEDGER_DIR = LEDGER_DIR  # kept: older code imported the private name

GENESIS_HASH = "0" * 64

#: Events only the member may write, into the portable chain.
MEMBER_EVENTS = frozenset({
    "genesis",              # chain opened; binds the AIN to the key
    "device_added",
    "device_revoked",
    "key_rotated",
    "agreement_signed",     # member signs the hash of a document
    "revoked",              # member burns their own key
    "card_issued",
})

#: Events an instance writes about a member, into its local log.
INSTANCE_EVENTS = frozenset({
    "enrolled",
    "login", "logout",
    "rank_changed",
    "trust_event",
    "stamp_earned",
    "discord_role_sync",
    "lookup",
    "onion_verified",
    "capability_violation",
    "card_shared",
    "guest_pass_issued",
    "member_joined",
    "admission_denied",
    "card_imported",
    "attestation_issued",
})

KNOWN_EVENTS = sorted(MEMBER_EVENTS | INSTANCE_EVENTS)


class LedgerError(Exception):
    """Raised when a block is written to the wrong chain, or unsigned."""


def _now() -> str:
    return canonical.to_iso(canonical.utcnow())


def instance_id() -> str:
    """
    Stable id for this machine's observation log.

    Overridable via AIDA_INSTANCE_ID so two instances restored from the
    same image do not silently share a log directory.
    """
    raw = os.environ.get("AIDA_INSTANCE_ID") or socket.gethostname() or "local"
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", raw)
    return safe or "local"


def _safe_ain(ain: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "", ain).upper()


def member_path(ain: str, ledger_dir: Path = LEDGER_DIR) -> Path:
    return ledger_dir / "member" / f"{_safe_ain(ain)}.chain"


def local_path(
    ain: str, ledger_dir: Path = LEDGER_DIR, inst: str | None = None
) -> Path:
    return ledger_dir / "instance" / (inst or instance_id()) / f"{_safe_ain(ain)}.log"


def legacy_path(ain: str, ledger_dir: Path = LEDGER_DIR) -> Path:
    """
    Where blocks lived before the split.

    Those blocks are unsigned and were written by several parties, so
    they cannot be promoted into the member chain — that would be
    asserting the member authored things they never signed. They are
    read back as instance observations, which is what they always were.
    """
    return ledger_dir / f"{_safe_ain(ain)}.chain"


def _read_lines(path: Path) -> list[dict]:
    if not path.exists():
        return []
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return []
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def _append_line(path: Path, block: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(block, sort_keys=True, separators=(",", ":")) + "\n")


# ---------------------------------------------------------------------------
# The member chain — signed, single-writer, portable
# ---------------------------------------------------------------------------

def append_member(
    ain: str,
    event: str,
    *,
    private_key,
    detail: dict | None = None,
    ledger_dir: Path = LEDGER_DIR,
    now: datetime | None = None,
) -> dict:
    """
    Append a signed block to the member's own chain.

    Requires the member's private key. There is no unsigned path into
    this file, which is what makes "one legitimate author" true rather
    than intended — and is exactly why no consensus mechanism is needed
    to order these writes.
    """
    if event not in MEMBER_EVENTS:
        raise LedgerError(
            f"{event!r} is an instance observation, not a member act — "
            f"use append_local(). Member events: {sorted(MEMBER_EVENTS)}"
        )
    keys.require_crypto()

    path = member_path(ain, ledger_dir)
    blocks = _read_lines(path)
    prev_hash = blocks[-1]["hash"] if blocks else GENESIS_HASH
    index = blocks[-1]["index"] + 1 if blocks else 0

    if index == 0 and event != "genesis":
        raise LedgerError("the first member block must be 'genesis'")

    block = {
        "index": index,
        "prev_hash": prev_hash,
        "ts": canonical.to_iso(now or canonical.utcnow()),
        "ain": ain,
        "event": event,
        "detail": detail or {},
        "signer": keys.public_of(private_key),
    }
    block["sig"] = keys.sign(
        private_key, canonical.canonical_bytes(block, exclude=("sig", "hash"))
    )
    block["hash"] = canonical.digest(block, exclude=("hash",))

    _append_line(path, block)
    log.info("Member ledger %s #%d %s", ain, index, event)
    return block


def open_chain(
    ain: str,
    *,
    private_key,
    ledger_dir: Path = LEDGER_DIR,
    legacy_ain: str = "",
    now: datetime | None = None,
) -> dict:
    """
    Write the genesis block binding this AIN to this key.

    `legacy_ain` grandfathers a number that was randomly assigned before
    AINs were derived from keys: the member signs "this old number is
    mine", which is the strongest statement available after the fact,
    and verifiers can tell it apart from a derived AIN and decide for
    themselves.
    """
    detail = {"public_key": keys.public_of(private_key)}
    if legacy_ain:
        detail["legacy_ain"] = legacy_ain
        detail["note"] = "AIN predates key derivation; claimed by signature"
    return append_member(
        ain, "genesis", private_key=private_key, detail=detail,
        ledger_dir=ledger_dir, now=now,
    )


def read(ain: str, ledger_dir: Path = LEDGER_DIR) -> list[dict]:
    """The member's portable chain (oldest first)."""
    return _read_lines(member_path(ain, ledger_dir))


def verify_chain(
    ain: str,
    ledger_dir: Path = LEDGER_DIR,
    *,
    public_key: str = "",
) -> tuple[bool, int]:
    """
    Re-link, re-hash, and re-check the signature on every block.

    Returns (ok, first_bad_index); first_bad_index is -1 when ok.

    Unlike the old version, rebuilding this file from block 0 does NOT
    produce something that verifies: every block carries a signature by
    the member's key, so forging history needs the key, not just write
    access to the disk.

    Single-writer is checked, not assumed. Every block must be signed by
    the same key as genesis, unless a `key_rotated` block changes it —
    and a rotation must itself be signed by the OUTGOING key, so the
    chain of authority never has a gap.
    """
    blocks = read(ain, ledger_dir)
    if not blocks:
        return True, -1

    if blocks[0].get("event") != "genesis":
        return False, blocks[0].get("index", 0)

    expected_signer = public_key or blocks[0].get("signer", "")
    prev_hash = GENESIS_HASH

    for block in blocks:
        index = block.get("index", -1)

        if block.get("prev_hash") != prev_hash:
            return False, index
        if canonical.digest(block, exclude=("hash",)) != block.get("hash"):
            return False, index

        signer = block.get("signer", "")
        if signer != expected_signer:
            return False, index
        if not keys.verify(
            signer,
            canonical.canonical_bytes(block, exclude=("sig", "hash")),
            block.get("sig", ""),
        ):
            return False, index

        if block.get("event") == "key_rotated":
            # Signed by the old key above; authority moves after this block.
            new_key = (block.get("detail") or {}).get("new_public_key", "")
            if not new_key:
                return False, index
            expected_signer = new_key

        prev_hash = block["hash"]

    return True, -1


def anchor(ain: str, ledger_dir: Path = LEDGER_DIR) -> str:
    """
    Tip hash of the member chain — 64 hex chars committing to the whole
    history. Goes into the card as `ledger_tip`, and can be posted
    anywhere public for a free external timestamp.
    """
    blocks = read(ain, ledger_dir)
    return blocks[-1]["hash"] if blocks else GENESIS_HASH


# ---------------------------------------------------------------------------
# The instance log — unsigned, many writers, local
# ---------------------------------------------------------------------------

def append_local(
    ain: str,
    event: str,
    actor: str = "aidad",
    detail: dict | None = None,
    ledger_dir: Path = LEDGER_DIR,
    inst: str | None = None,
) -> dict:
    """
    Record what this instance observed. Not signed, and not published.

    These entries are hash-linked too, which makes local tampering
    evident to the operator, but they claim nothing about the member and
    are never served over HTTP.
    """
    if event in MEMBER_EVENTS:
        raise LedgerError(
            f"{event!r} is the member's to write — use append_member() with "
            "their key. An instance cannot author a member's history."
        )

    path = local_path(ain, ledger_dir, inst)
    blocks = _read_lines(path)
    prev_hash = blocks[-1]["hash"] if blocks else GENESIS_HASH
    index = blocks[-1]["index"] + 1 if blocks else 0

    block = {
        "index": index,
        "prev_hash": prev_hash,
        "ts": _now(),
        "ain": ain,
        "event": event,
        "actor": actor,
        "detail": detail or {},
        "instance": inst or instance_id(),
    }
    block["hash"] = canonical.digest(block, exclude=("hash",))

    _append_line(path, block)
    log.info("Instance log %s #%d %s by %s", ain, index, event, actor)
    return block


def read_local(
    ain: str,
    ledger_dir: Path = LEDGER_DIR,
    inst: str | None = None,
    include_legacy: bool = True,
) -> list[dict]:
    """
    This instance's observations, oldest first. Operator-only.

    Pre-split blocks are folded in when present: they were unsigned and
    multi-writer, so an observation log is the only honest place for them.
    """
    blocks: list[dict] = []
    if include_legacy:
        blocks.extend(_read_lines(legacy_path(ain, ledger_dir)))
    blocks.extend(_read_lines(local_path(ain, ledger_dir, inst)))
    return blocks


def verify_local(
    ain: str, ledger_dir: Path = LEDGER_DIR, inst: str | None = None
) -> tuple[bool, int]:
    """
    Re-link the instance log. Detects local truncation and edits.

    This is genuinely weaker than the member chain and always will be:
    the writer and the verifier are the same party, so anyone who can
    write the file can rewrite it consistently. It catches accidents and
    careless tampering, not a determined operator — and it does not need
    to catch one, because nothing here travels or grants anything.
    """
    prev_hash = GENESIS_HASH
    for block in _read_lines(local_path(ain, ledger_dir, inst)):
        if block.get("prev_hash") != prev_hash:
            return False, block.get("index", -1)
        if canonical.digest(block, exclude=("hash",)) != block.get("hash"):
            return False, block.get("index", -1)
        prev_hash = block["hash"]
    return True, -1


# ---------------------------------------------------------------------------
# Compatibility
# ---------------------------------------------------------------------------

def append(
    ain: str,
    event: str,
    actor: str = "aidad",
    detail: dict | None = None,
    ledger_dir: Path = LEDGER_DIR,
) -> dict:
    """
    Route a legacy `append()` call to the correct chain.

    Every existing caller — `trust.apply_event`, `enroll.admit`,
    `issuer._ain_for_uid`, the HTTP API — writes observations, so they
    all land in the instance log and keep working unchanged. Member
    events raise instead of being silently forged.
    """
    if event in MEMBER_EVENTS:
        raise LedgerError(
            f"{event!r} must be signed by the member — call append_member() "
            "with their private key."
        )
    return append_local(ain, event, actor=actor, detail=detail, ledger_dir=ledger_dir)
