"""
Identity ledger — blockchain-style tamper-evident audit trail.

Every action tied to an AIN is appended as a block to a local hash
chain at /var/lib/aida/ledger/<ain>.chain (JSON lines, one block per
line). Each block contains the SHA-256 of the previous block, so the
history CANNOT be edited or truncated without breaking every later
block — the same guarantee a blockchain gives, with no tokens, no
network, no fees.

Block layout
------------
{
  "index": 42,
  "prev_hash": "ab3f...",          # sha256 of previous block line
  "ts": "2026-07-04T12:00:00Z",
  "ain": "AIDA-7K3M-XR9P-2QW4-H",
  "event": "discord_role_sync",    # what happened
  "actor": "discord:guild/123",    # who/where it happened
  "detail": {...},                 # free-form, small
  "hash": "9c1e..."                # sha256 of this block (minus hash field)
}

Verification: replay the file, re-hash every block, check the links.
`verify_chain()` does this and reports the first broken block.

Anchoring (optional, free): `anchor()` returns the tip hash — post it
anywhere public (Discord, gist, a real chain) to timestamp the entire
history externally.
"""
from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger(__name__)

_LEDGER_DIR = Path("/var/lib/aida/ledger")

# Well-known events the AI records. Anything can be logged, but these
# are what aidad and external bridges (Discord bot, web) emit.
KNOWN_EVENTS = [
    "enrolled",              # AIN created
    "agreement_signed",      # user signed terms/contract
    "login", "logout",
    "rank_changed",          # trust tier crossed a boundary
    "stamp_earned",
    "discord_role_sync",     # a Discord server mapped rank -> role
    "lookup",                # an external service queried this AIN
    "capability_violation",
    "card_shared",           # public card link/QR generated
    "guest_pass_issued",
    "onion_verified",        # a Tor onion challenge passed (one anchor kind)
    "anchor_added",          # an anchor toward REAL; detail carries grade + points after
    "anchor_revoked",        # an anchor stopped counting (expired, abuse, ...)
    "grade_changed",         # LOCAL <-> REAL, because of the two above
]


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _block_hash(block: dict) -> str:
    body = {k: v for k, v in block.items() if k != "hash"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def _chain_path(ain: str, ledger_dir: Path = _LEDGER_DIR) -> Path:
    safe = ain.replace("-", "")
    return ledger_dir / f"{safe}.chain"


def append(
    ain: str,
    event: str,
    actor: str = "aidad",
    detail: dict | None = None,
    ledger_dir: Path = _LEDGER_DIR,
) -> dict:
    """Append one block to the AIN's chain. Returns the block."""
    path = _chain_path(ain, ledger_dir)
    path.parent.mkdir(parents=True, exist_ok=True)

    prev_hash = "0" * 64
    index = 0
    if path.exists():
        lines = path.read_text(encoding="utf-8").strip().splitlines()
        if lines:
            last = json.loads(lines[-1])
            prev_hash = last["hash"]
            index = last["index"] + 1

    block = {
        "index": index,
        "prev_hash": prev_hash,
        "ts": _now(),
        "ain": ain,
        "event": event,
        "actor": actor,
        "detail": detail or {},
    }
    block["hash"] = _block_hash(block)

    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(block, sort_keys=True, separators=(",", ":")) + "\n")

    log.info("Ledger %s #%d %s by %s", ain, index, event, actor)
    return block


def read(ain: str, ledger_dir: Path = _LEDGER_DIR) -> list[dict]:
    """Return the full chain for an AIN (oldest first)."""
    path = _chain_path(ain, ledger_dir)
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text(encoding="utf-8").strip().splitlines()]


def verify_chain(ain: str, ledger_dir: Path = _LEDGER_DIR) -> tuple[bool, int]:
    """
    Re-hash and re-link every block.
    Returns (ok, first_bad_index). first_bad_index is -1 when ok.
    """
    blocks = read(ain, ledger_dir)
    prev_hash = "0" * 64
    for b in blocks:
        if b["prev_hash"] != prev_hash or _block_hash(b) != b["hash"]:
            return False, b["index"]
        prev_hash = b["hash"]
    return True, -1


def anchor(ain: str, ledger_dir: Path = _LEDGER_DIR) -> str:
    """
    Return the tip hash of the chain — 64 hex chars that commit to the
    ENTIRE history. Post this anywhere public (Discord message, gist,
    or an on-chain tx) to externally timestamp the ledger for free.
    """
    blocks = read(ain, ledger_dir)
    return blocks[-1]["hash"] if blocks else "0" * 64
